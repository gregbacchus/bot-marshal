//! An agent talking to marshal's IMAP listener, with a scripted mail server behind it.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use marshal_config::mail::{MailAuthMechanism, MailCategory, MailFilterConfig};
use marshal_imap::ImapServer;
use marshal_imap::proto::{Limits, Token, parse, read_message};
use marshal_imap::session::Account;
use marshal_imap::upstream::UpstreamTarget;
use marshal_mail::classify::Scores;
use marshal_mail::{ClassifyError, MailClassifier, MailFilter, MailView};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

const LIMITS: Limits = Limits { max_line: 1 << 20, max_literal: 1 << 24 };
const TOKEN: &str = "agent-token-0123456789";

const NEWSLETTER: &[u8] =
    b"From: news@shop.example\r\nSubject: December deals\r\n\r\nHalf price on everything.\r\n";
const RESET: &[u8] = b"From: no-reply@accounts.google.com\r\nSubject: Reset your password\r\n\r\nUse 482913 to reset.\r\n";
const ORDER: &[u8] =
    b"From: orders@shop.example\r\nSubject: Your order\r\n\r\nYour pickup code is 482913.\r\n";

// ---- a scripted mail server --------------------------------------------------------------

#[derive(Default)]
struct Mailbox {
    /// (uid, flags, raw)
    messages: Vec<(u32, &'static str, Vec<u8>)>,
    drafts: Vec<Vec<u8>>,
}

async fn mail_server(state: Arc<Mutex<Mailbox>>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::spawn(server_session(stream, state.clone()));
        }
    });
    addr
}

fn numbers(set: &str, max: u32) -> Vec<u32> {
    let mut out = Vec::new();
    for part in set.split(',') {
        let bound = |s: &str| if s == "*" { max } else { s.parse().unwrap() };
        match part.split_once(':') {
            Some((a, b)) => out.extend(bound(a).min(bound(b))..=bound(a).max(bound(b))),
            None => out.push(bound(part)),
        }
    }
    out
}

fn string(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(format!("{{{}}}\r\n", bytes.len()).as_bytes());
    out.extend_from_slice(bytes);
}

async fn server_session(stream: TcpStream, state: Arc<Mutex<Mailbox>>) {
    let (read, mut write) = stream.into_split();
    let mut reader = BufReader::new(read);
    write.write_all(b"* OK fake ready\r\n").await.unwrap();
    while let Ok(Some(frame)) = read_message(&mut reader, Some(&mut write), LIMITS).await {
        let tokens = parse(&frame).unwrap();
        let tag = tokens[0].atom().unwrap().to_owned();
        let mut args: Vec<Token> = tokens[1..].to_vec();
        let mut uid_mode = false;
        if args[0].is_atom("UID") {
            uid_mode = true;
            args.remove(0);
        }
        let command = args[0].atom().unwrap().to_ascii_uppercase();
        let mut out = Vec::new();
        match command.as_str() {
            "LOGIN" => {
                let ok = args[1].astring().unwrap() == "me@example.com"
                    && args[2].astring().unwrap() == "app-password";
                out.extend_from_slice(if ok { b"OK logged in" } else { b"NO bad" });
            }
            "EXAMINE" => {
                let n = state.lock().unwrap().messages.len();
                out.extend_from_slice(
                    format!(
                        "* {n} EXISTS\r\n* OK [UIDVALIDITY 7] ok\r\n* OK [PERMANENTFLAGS (\\Seen \\Deleted \\*)] ok\r\n\
                         * CAPABILITY IMAP4rev1 X-GM-EXT-1\r\n"
                    )
                    .as_bytes(),
                );
                out.extend_from_slice(b"OK [READ-ONLY] examined");
            }
            "FETCH" => {
                let state = state.lock().unwrap();
                let max = if uid_mode {
                    state.messages.last().map(|m| m.0).unwrap_or(0)
                } else {
                    state.messages.len() as u32
                };
                let wanted = numbers(args[1].atom().unwrap(), max);
                let items: Vec<String> = match &args[2] {
                    Token::List(list) => {
                        list.iter().map(|t| t.atom().unwrap().to_ascii_uppercase()).collect()
                    }
                    t => vec![t.atom().unwrap().to_ascii_uppercase()],
                };
                for (i, (uid, flags, raw)) in state.messages.iter().enumerate() {
                    let seq = i as u32 + 1;
                    if !wanted.contains(if uid_mode { uid } else { &seq }) {
                        continue;
                    }
                    let mut parts: Vec<Vec<u8>> = Vec::new();
                    if uid_mode && !items.contains(&"UID".to_owned()) {
                        parts.push(format!("UID {uid}").into_bytes());
                    }
                    for item in &items {
                        let mut p = Vec::new();
                        match item.as_str() {
                            "UID" => p.extend_from_slice(format!("UID {uid}").as_bytes()),
                            "FLAGS" => p.extend_from_slice(format!("FLAGS ({flags})").as_bytes()),
                            "INTERNALDATE" => p.extend_from_slice(b"INTERNALDATE \"01-Dec-2026 10:00:00 +1300\""),
                            "BODY.PEEK[]" | "BODY[]" => {
                                p.extend_from_slice(b"BODY[] ");
                                string(&mut p, raw);
                            }
                            "ENVELOPE" => p.extend_from_slice(b"ENVELOPE (NIL \"from-the-server\" NIL NIL NIL NIL NIL NIL NIL NIL)"),
                            other => panic!("fake server got item {other}"),
                        }
                        parts.push(p);
                    }
                    out.extend_from_slice(format!("* {seq} FETCH (").as_bytes());
                    out.extend_from_slice(&parts.join(&b' '));
                    out.extend_from_slice(b")\r\n");
                }
                out.extend_from_slice(b"OK fetched");
            }
            "SEARCH" => {
                let state = state.lock().unwrap();
                let needle =
                    args.get(2).and_then(Token::astring).unwrap_or_default().to_ascii_lowercase();
                let all = args[1].is_atom("ALL");
                let mut line = String::from("* SEARCH");
                for (i, (uid, _, raw)) in state.messages.iter().enumerate() {
                    if all || String::from_utf8_lossy(raw).to_ascii_lowercase().contains(&needle) {
                        line.push_str(&format!(" {}", if uid_mode { *uid } else { i as u32 + 1 }));
                    }
                }
                out.extend_from_slice(format!("{line}\r\nOK searched").as_bytes());
            }
            "APPEND" => {
                let Some(Token::Str(message)) = args.last() else { panic!() };
                assert_eq!(
                    args[2],
                    Token::List(vec![Token::Atom("\\Draft".into()), Token::Atom("\\Seen".into())])
                );
                state.lock().unwrap().drafts.push(message.clone());
                out.extend_from_slice(b"OK [APPENDUID 7 99] appended");
            }
            "IDLE" => {
                write.write_all(b"+ idling\r\n* 4 EXISTS\r\n").await.unwrap();
                let mut line = Vec::new();
                tokio::io::AsyncBufReadExt::read_until(&mut reader, b'\n', &mut line)
                    .await
                    .unwrap();
                assert_eq!(line, b"DONE\r\n");
                out.extend_from_slice(b"OK idle done");
            }
            "LIST" => out.extend_from_slice(
                b"* LIST () \"/\" INBOX\r\n* LIST (\\Drafts) \"/\" Drafts\r\nOK listed",
            ),
            "NOOP" | "CLOSE" => out.extend_from_slice(b"OK"),
            "LOGOUT" => out.extend_from_slice(b"* BYE\r\nOK bye"),
            other => panic!("fake server got command {other} — marshal should not send it"),
        }
        // Prefix the tag to the final line.
        let last = out.iter().rposition(|&b| b == b'\n').map(|i| i + 1).unwrap_or(0);
        let mut response = out[..last].to_vec();
        response.extend_from_slice(format!("{tag} ").as_bytes());
        response.extend_from_slice(&out[last..]);
        response.extend_from_slice(b"\r\n");
        write.write_all(&response).await.unwrap();
    }
}

#[derive(Debug)]
struct Fixed(&'static str);

#[async_trait::async_trait]
impl marshal_core::SecretSource for Fixed {
    fn name(&self) -> &str {
        "fixed"
    }
    async fn resolve(&self) -> marshal_core::Result<marshal_core::SecretValue> {
        Ok(marshal_core::SecretValue::new(self.0))
    }
}

// ---- a scripted classifier ---------------------------------------------------------------

#[derive(Debug)]
struct Quiet;

#[async_trait::async_trait]
impl MailClassifier for Quiet {
    async fn score(
        &self,
        view: &MailView,
        categories: &[MailCategory],
    ) -> Result<Scores, ClassifyError> {
        // Draft moderation flags requests for money; mail is otherwise all clear.
        Ok(categories
            .iter()
            .map(|c| {
                let hit = c.name == "risky_request" && view.text.contains("wire");
                (c.name.clone(), if hit { 0.9 } else { 0.01 })
            })
            .collect())
    }
}

// ---- an agent ----------------------------------------------------------------------------

struct Agent {
    reader: BufReader<tokio::net::tcp::OwnedReadHalf>,
    writer: tokio::net::tcp::OwnedWriteHalf,
    next: u32,
}

impl Agent {
    async fn connect(addr: SocketAddr) -> (Self, Vec<u8>) {
        let (read, writer) = TcpStream::connect(addr).await.unwrap().into_split();
        let mut agent = Self { reader: BufReader::new(read), writer, next: 1 };
        let greeting = agent.frame().await;
        (agent, greeting)
    }

    async fn frame(&mut self) -> Vec<u8> {
        read_message(&mut self.reader, None::<&mut tokio::io::Sink>, LIMITS).await.unwrap().unwrap()
    }

    /// Send a command; return every response line up to and including the tagged one.
    async fn run(&mut self, command: &[u8]) -> (String, Vec<Vec<u8>>) {
        let tag = format!("t{}", self.next);
        self.next += 1;
        self.writer.write_all(format!("{tag} ").as_bytes()).await.unwrap();
        self.writer.write_all(command).await.unwrap();
        self.writer.write_all(b"\r\n").await.unwrap();
        let mut frames = Vec::new();
        loop {
            let frame = self.frame().await;
            if frame.starts_with(format!("{tag} ").as_bytes()) {
                return (String::from_utf8_lossy(&frame).into_owned(), frames);
            }
            frames.push(frame);
        }
    }
}

fn joined(frames: &[Vec<u8>]) -> String {
    frames.iter().map(|f| String::from_utf8_lossy(f).into_owned()).collect()
}

async fn setup() -> (SocketAddr, Arc<Mutex<Mailbox>>) {
    let state = Arc::new(Mutex::new(Mailbox {
        messages: vec![
            (10, "\\Seen", NEWSLETTER.to_vec()),
            (11, "", RESET.to_vec()),
            (12, "", ORDER.to_vec()),
        ],
        drafts: Vec::new(),
    }));
    let upstream = mail_server(state.clone()).await;
    let config: MailFilterConfig = marshal_config::from_yaml(
        "classifier: { dialect: system_one, model: nimble, base_url: 'http://localhost:11434' }",
    )
    .unwrap();
    let filter = MailFilter::with_classifier(config, Arc::new(Quiet)).unwrap();
    let account = Account {
        name: "personal".into(),
        token: TOKEN.into(),
        target: UpstreamTarget {
            host: "127.0.0.1".into(),
            port: upstream.port(),
            tls: false,
            username: "me@example.com".into(),
            mechanism: MailAuthMechanism::Login,
            credential: Arc::new(Fixed("app-password")),
        },
        writes: vec![marshal_config::from_yaml(
            "mailbox: Drafts\nflags: ['\\Draft', '\\Seen']\nchecks:\n  categories:\n    - { name: risky_request, label: a request for money, question: 'Does this ask for money?' }\n",
        )
        .unwrap()],
        filter: Arc::new(filter),
        concurrency: 2,
        max_search_results: 100,
        cache: moka::future::Cache::new(100),
    };
    let server = ImapServer::with_accounts("127.0.0.1:0".parse().unwrap(), vec![account]);
    let listener = server.bind().await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(server.serve(listener));
    (addr, state)
}

async fn logged_in() -> (Agent, Arc<Mutex<Mailbox>>) {
    let (addr, state) = setup().await;
    let (mut agent, _) = Agent::connect(addr).await;
    let (done, _) = agent.run(format!("LOGIN personal {TOKEN}").as_bytes()).await;
    assert!(done.contains(" OK "), "{done}");
    (agent, state)
}

#[tokio::test]
async fn login_needs_the_marshal_token_not_the_mailbox_password() {
    let (addr, _) = setup().await;
    let (mut agent, greeting) = Agent::connect(addr).await;
    assert!(String::from_utf8_lossy(&greeting).contains("bot-marshal"));
    let (done, _) = agent.run(b"SELECT INBOX").await;
    assert!(done.contains(" NO "), "{done}");
    let (done, _) = agent.run(b"LOGIN personal app-password").await;
    assert!(done.contains("NO [AUTHENTICATIONFAILED]"), "{done}");
    let (done, _) = agent.run(format!("LOGIN personal {TOKEN}").as_bytes()).await;
    assert!(done.contains(" OK "), "{done}");
}

#[tokio::test]
async fn authenticate_plain_works() {
    let (addr, _) = setup().await;
    let (mut agent, _) = Agent::connect(addr).await;
    let plain = marshal_core::encoding::base64_encode(format!("\0personal\0{TOKEN}").as_bytes());
    let (done, _) = agent.run(format!("AUTHENTICATE PLAIN {plain}").as_bytes()).await;
    assert!(done.contains(" OK "), "{done}");
}

#[tokio::test]
async fn the_mailbox_is_read_only_and_server_details_are_hidden() {
    let (mut agent, _) = logged_in().await;
    let (done, frames) = agent.run(b"SELECT INBOX").await;
    let text = joined(&frames);
    assert!(done.contains(" OK SELECT completed"), "{done}");
    let (done, _) = agent.run(b"EXAMINE INBOX").await;
    assert!(done.contains("OK [READ-ONLY]"), "{done}");
    assert!(text.contains("* 3 EXISTS"));
    assert!(text.contains("[PERMANENTFLAGS ()]"), "{text}");
    assert!(!text.contains("X-GM-EXT-1"), "{text}");
    for command in
        ["STORE 1 +FLAGS (\\Deleted)", "UID MOVE 10 Trash", "EXPUNGE", "COPY 1 Archive", "CREATE x"]
    {
        let (done, _) = agent.run(command.as_bytes()).await;
        assert!(done.contains("NO [CANNOT]"), "{command}: {done}");
    }
}

#[tokio::test]
async fn fetch_serves_originals_placeholders_and_redactions_in_place() {
    let (mut agent, _) = logged_in().await;
    agent.run(b"SELECT INBOX").await;
    let (done, frames) = agent.run(b"FETCH 1:* (UID BODY.PEEK[])").await;
    assert!(done.contains("OK FETCH completed"), "{done}");
    assert_eq!(frames.len(), 3, "one response per message: {}", joined(&frames));
    let text = joined(&frames);
    assert!(!text.contains("482913"), "no code from the reset or the order: {text}");
    assert!(!text.contains("accounts.google.com"));
    let served = |seq: u32| {
        let frame =
            frames.iter().find(|f| f.starts_with(format!("* {seq} FETCH").as_bytes())).unwrap();
        let tokens = parse(frame).unwrap();
        let Token::List(items) = &tokens[3] else { panic!() };
        let body = items
            .iter()
            .find_map(|t| match t {
                Token::Str(b) => Some(b.clone()),
                _ => None,
            })
            .unwrap();
        MailView::parse(&body).unwrap()
    };
    assert!(served(1).text.contains("Half price on everything."), "newsletter served whole");
    let order = served(3);
    assert_eq!(order.subject, "Your order");
    assert!(order.text.contains("Your pickup code is [code removed]."), "{}", order.text);

    let view = served(2);
    assert_eq!(
        view.subject, "[Withheld by bot-marshal]",
        "a subject rule matched, so it is hidden"
    );
    assert!(view.text.contains("Reason: it looks like sign-in or account-security mail."));
    assert!(view.text.contains("ask the mailbox owner"));
    assert!(view.text.contains("has been logged"));

    // ENVELOPE: the server's answer for the newsletter, marshal's for the others.
    let (_, frames) = agent.run(b"UID FETCH 10:12 ENVELOPE").await;
    let text = joined(&frames);
    assert!(text.contains("from-the-server"), "{text}");
    assert!(text.contains("[Withheld by bot-marshal]"), "{text}");
    assert!(text.contains("\"Your order\""), "{text}");

    // Flags-only fetches go straight through.
    let (done, frames) = agent.run(b"FETCH 1:3 (FLAGS)").await;
    assert!(done.contains(" OK "));
    assert!(joined(&frames).contains("FLAGS (\\Seen)"));
}

#[tokio::test]
async fn content_searches_cannot_confirm_withheld_or_redacted_text() {
    let (mut agent, _) = logged_in().await;
    agent.run(b"SELECT INBOX").await;
    let (done, frames) = agent.run(b"UID SEARCH TEXT 482913").await;
    assert!(done.contains(" OK "), "{done}");
    assert_eq!(joined(&frames).trim(), "* SEARCH");
    let (_, frames) = agent.run(b"SEARCH TEXT \"Half price\"").await;
    assert_eq!(joined(&frames).trim(), "* SEARCH 1");
    let (_, frames) = agent.run(b"SEARCH ALL").await;
    assert_eq!(joined(&frames).trim(), "* SEARCH 1 2 3", "slots stay, so counts stay true");
}

#[tokio::test]
async fn writes_are_moderated_and_go_only_to_configured_mailboxes() {
    let (mut agent, state) = logged_in().await;
    let draft = b"Subject: Lunch\r\n\r\nFriday at noon?\r\n";
    let append = |mailbox: &str, body: &[u8]| {
        let mut command = format!("APPEND {mailbox} {{{}+}}\r\n", body.len()).into_bytes();
        command.extend_from_slice(body);
        command
    };
    let (done, _) = agent.run(&append("Drafts", draft)).await;
    assert!(done.contains(" OK "), "{done}");
    assert_eq!(state.lock().unwrap().drafts, vec![draft.to_vec()]);

    let (done, _) = agent.run(&append("INBOX", draft)).await;
    assert!(done.contains("NO [CANNOT]") && done.contains("\"Drafts\""), "{done}");
    let (done, _) =
        agent.run(&append("Drafts", b"Subject: x\r\n\r\nYour code is 551204\r\n")).await;
    assert!(
        done.contains("NO [CANNOT]") && done.contains("a code or PIN") && !done.contains("551204"),
        "{done}"
    );
    let (done, _) =
        agent.run(&append("Drafts", b"Subject: x\r\n\r\nPlease wire the money today\r\n")).await;
    assert!(done.contains("a request for money"), "{done}");
    assert_eq!(state.lock().unwrap().drafts.len(), 1);
}

#[tokio::test]
async fn idle_relays_new_mail_counts() {
    let (mut agent, _) = logged_in().await;
    agent.run(b"SELECT INBOX").await;
    agent.writer.write_all(b"t99 IDLE\r\n").await.unwrap();
    assert_eq!(agent.frame().await, b"+ idling\r\n");
    assert_eq!(agent.frame().await, b"* 4 EXISTS\r\n");
    agent.writer.write_all(b"DONE\r\n").await.unwrap();
    let done = agent.frame().await;
    assert!(done.starts_with(b"t99 OK"), "{}", String::from_utf8_lossy(&done));
}

#[tokio::test]
async fn list_and_logout_pass_through() {
    let (mut agent, _) = logged_in().await;
    let (done, frames) = agent.run(b"LIST \"\" *").await;
    assert!(done.contains(" OK "));
    assert!(joined(&frames).contains("(\\Drafts) \"/\" Drafts"));
    let (done, frames) = agent.run(b"LOGOUT").await;
    assert!(done.contains(" OK "));
    assert!(joined(&frames).contains("* BYE"));
}

#[test]
fn config_refuses_unsafe_listeners() {
    let yaml = |listen: &str, security: &str| {
        format!(
            "listen: '{listen}'\naccounts:\n  personal:\n    login_token_env: T\n    upstream: {{ host: imap.example.com, security: {security}, username: u, auth: {{ mechanism: login, source: {{ type: env, var: P }} }} }}\n    filter:\n      classifier: {{ dialect: system_one, model: m, base_url: 'http://localhost:1' }}\n"
        )
    };
    let source =
        |_: &str, raw: &serde_json::Value| -> Result<Arc<dyn marshal_core::SecretSource>, String> {
            assert_eq!(raw["type"], "env");
            Ok(Arc::new(Fixed("pw")))
        };
    let env = |name: &str| match name {
        "T" => Some("x".repeat(20)),
        "P" => Some("pw".into()),
        _ => None,
    };
    let no_models =
        |_: &str| -> Option<(Arc<dyn marshal_core::DecisionService>, std::time::Duration)> { None };
    let ok: marshal_config::mail::ImapListener =
        marshal_config::from_yaml(&yaml("127.0.0.1:1143", "tls")).unwrap();
    let (_, secrets) = ImapServer::build(&ok, env, source, no_models).unwrap();
    assert_eq!(secrets.len(), 1, "the agent token; the caller seeds from sources it built");
    let public: marshal_config::mail::ImapListener =
        marshal_config::from_yaml(&yaml("0.0.0.0:1143", "tls")).unwrap();
    assert!(
        ImapServer::build(&public, env, source, no_models)
            .unwrap_err()
            .to_string()
            .contains("loopback")
    );
    let plain: marshal_config::mail::ImapListener =
        marshal_config::from_yaml(&yaml("127.0.0.1:1143", "plain")).unwrap();
    assert!(
        ImapServer::build(&plain, env, source, no_models)
            .unwrap_err()
            .to_string()
            .contains("upstream.security")
    );
    let bad_flag = format!(
        "{}    writes: [{{ mailbox: Drafts, flags: ['\\Recent'], checks: {{ categories: [] }} }}]\n",
        yaml("127.0.0.1:1143", "tls")
    );
    let bad_flag: marshal_config::mail::ImapListener =
        marshal_config::from_yaml(&bad_flag).unwrap();
    assert!(
        ImapServer::build(&bad_flag, env, source, no_models)
            .unwrap_err()
            .to_string()
            .contains("writes[0].flags")
    );
    let short = |name: &str| if name == "T" { Some("short".into()) } else { Some("pw".into()) };
    assert!(
        ImapServer::build(&ok, short, source, no_models)
            .unwrap_err()
            .to_string()
            .contains("login_token_env")
    );
    let _ = BTreeMap::<(), ()>::new();
}
