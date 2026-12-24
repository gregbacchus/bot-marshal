//! One agent connection: authenticate it, open marshal's own connection to the mailbox, and
//! answer each command with only what the filter allows.
//!
//! The agent sees a read-only mailbox whose message numbers, counts and UIDs are the real
//! ones. Messages the filter withholds are replaced in place by a placeholder; redacted ones
//! by their rebuilt text. The only write is `APPEND` to the drafts mailbox, after
//! moderation. Everything else that would change the mailbox is refused.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use futures::StreamExt;
use marshal_config::mail::MailWriteTarget;
use marshal_mail::{MailFilter, Outcome, Reason, Verdict};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};

use crate::fetch::{self, Item, Meta};
use crate::proto::{Limits, Token, parse, read_message, to_segments};
use crate::upstream::{Status, Upstream, UpstreamError, UpstreamTarget, kind, tokens};

const AGENT_LIMITS: Limits = Limits { max_line: 64 * 1024, max_literal: 8 << 20 };
const PRE_AUTH_CAPS: &str = "IMAP4rev1 LITERAL+ ID AUTH=PLAIN";
const CAPS: &str = "IMAP4rev1 LITERAL+ ID IDLE NAMESPACE";
const CLASSIFY_BATCH: usize = 25;
/// The longest a failed login delays its reply, to slow guessing.
const LOGIN_FAILURE_DELAY: Duration = Duration::from_secs(1);

/// Everything one mailbox needs, shared by its connections.
pub struct Account {
    pub name: String,
    pub token: String,
    pub target: UpstreamTarget,
    /// The mailboxes the agent may `APPEND` to, each with its own checks.
    pub writes: Vec<MailWriteTarget>,
    pub filter: Arc<MailFilter>,
    pub concurrency: usize,
    pub max_search_results: usize,
    /// What to serve per message, by mailbox, UIDVALIDITY and UID. Content is immutable
    /// for a given UID, so a decision stays right for as long as UIDVALIDITY does.
    pub cache: moka::future::Cache<(String, u32, u32), Arc<Entry>>,
}

impl std::fmt::Debug for Account {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Account").field("name", &self.name).finish_non_exhaustive()
    }
}

#[derive(Debug)]
pub struct Entry {
    pub verdict: Arc<Verdict>,
    /// The bytes served in place of the original. `None` when the original is served.
    pub served: Option<Arc<Vec<u8>>>,
}

impl Entry {
    /// Whether a content search may report this message. A redaction that removed only
    /// attachments leaves the text the search matched; one that removed codes or links
    /// does not, and reporting the hit would confirm what was removed.
    fn searchable(&self) -> bool {
        match self.verdict.outcome {
            Outcome::Allow => true,
            Outcome::Block => false,
            Outcome::Redact => self.verdict.reasons.iter().all(|r| match r {
                Reason::Redacted { codes, links, cards, .. } => codes + links + cards == 0,
                _ => true,
            }),
        }
    }
}

struct Selected {
    mailbox: String,
    uidvalidity: Option<u32>,
}

struct Session {
    reader: BufReader<OwnedReadHalf>,
    writer: OwnedWriteHalf,
    peer: String,
    accounts: Arc<BTreeMap<String, Arc<Account>>>,
    account: Option<Arc<Account>>,
    upstream: Option<Upstream>,
    selected: Option<Selected>,
}

pub async fn serve(stream: TcpStream, accounts: Arc<BTreeMap<String, Arc<Account>>>) {
    let peer = stream.peer_addr().map(|a| a.to_string()).unwrap_or_else(|_| "unknown".into());
    let (read, write) = stream.into_split();
    let mut session = Session {
        reader: BufReader::new(read),
        writer: write,
        peer,
        accounts,
        account: None,
        upstream: None,
        selected: None,
    };
    if let Err(err) = session.run().await {
        tracing::debug!(target: "marshal::imap", peer = %session.peer, error = %err, "imap session ended");
    }
}

#[derive(Debug, thiserror::Error)]
enum SessionError {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Upstream(#[from] UpstreamError),
}

type Result<T> = std::result::Result<T, SessionError>;

enum Flow {
    Continue,
    Close,
}

impl Session {
    async fn run(&mut self) -> Result<()> {
        self.write(
            format!("* OK [CAPABILITY {PRE_AUTH_CAPS}] bot-marshal IMAP ready\r\n").as_bytes(),
        )
        .await?;
        loop {
            let frame =
                match read_message(&mut self.reader, Some(&mut self.writer), AGENT_LIMITS).await {
                    Ok(Some(frame)) => frame,
                    Ok(None) => return Ok(()),
                    Err(err) if err.kind() == std::io::ErrorKind::InvalidData => {
                        self.write(format!("* BYE {err}\r\n").as_bytes()).await?;
                        return Ok(());
                    }
                    Err(err) => return Err(err.into()),
                };
            let tokens = match parse(&frame) {
                Ok(t) if t.len() >= 2 && t[0].atom().is_some() && t[1].atom().is_some() => t,
                _ => {
                    self.write(b"* BAD malformed command\r\n").await?;
                    continue;
                }
            };
            let tag = tokens[0].atom().unwrap_or_default().to_owned();
            match self.command(&tag, &tokens[1..]).await {
                Ok(Flow::Continue) => {}
                Ok(Flow::Close) => return Ok(()),
                Err(SessionError::Upstream(err)) => {
                    tracing::warn!(target: "marshal::imap", peer = %self.peer, error = %err, "mail server connection failed");
                    self.write(b"* BYE bot-marshal lost the connection to the mail server\r\n")
                        .await?;
                    return Ok(());
                }
                Err(err) => return Err(err),
            }
        }
    }

    async fn write(&mut self, bytes: &[u8]) -> Result<()> {
        self.writer.write_all(bytes).await?;
        self.writer.flush().await?;
        Ok(())
    }

    async fn reply(&mut self, tag: &str, status: &str, text: &str) -> Result<Flow> {
        self.write(format!("{tag} {status} {text}\r\n").as_bytes()).await?;
        Ok(Flow::Continue)
    }

    fn accessor(&self) -> String {
        match &self.account {
            Some(a) => format!("imap:{}@{}", a.name, self.peer),
            None => format!("imap:@{}", self.peer),
        }
    }

    async fn command(&mut self, tag: &str, tokens: &[Token]) -> Result<Flow> {
        let name = tokens[0].atom().unwrap_or_default().to_ascii_uppercase();
        let args = &tokens[1..];
        let authed = self.upstream.is_some();
        match name.as_str() {
            "CAPABILITY" => {
                let caps = if authed { CAPS } else { PRE_AUTH_CAPS };
                self.write(format!("* CAPABILITY {caps}\r\n").as_bytes()).await?;
                self.reply(tag, "OK", "CAPABILITY completed").await
            }
            "NOOP" | "CHECK" if authed => self.forward_simple(tag, &name, "NOOP", &[]).await,
            "NOOP" => self.reply(tag, "OK", "NOOP completed").await,
            "ID" => {
                self.write(b"* ID (\"name\" \"bot-marshal\")\r\n").await?;
                self.reply(tag, "OK", "ID completed").await
            }
            "LOGOUT" => {
                if let Some(upstream) = self.upstream.as_mut() {
                    let _ = upstream.run(&to_segments(&[Token::Atom("LOGOUT".into())])).await;
                }
                self.write(b"* BYE bot-marshal logging out\r\n").await?;
                self.reply(tag, "OK", "LOGOUT completed").await?;
                Ok(Flow::Close)
            }
            "STARTTLS" | "COMPRESS" | "ENABLE" => {
                self.reply(tag, "BAD", "not supported by bot-marshal").await
            }
            "LOGIN" if !authed => {
                let (Some(user), Some(pass)) =
                    (args.first().and_then(Token::astring), args.get(1).and_then(Token::astring))
                else {
                    return self.reply(tag, "BAD", "LOGIN needs a user name and password").await;
                };
                self.login(tag, &user, &pass).await
            }
            "AUTHENTICATE" if !authed => self.authenticate(tag, args).await,
            "LOGIN" | "AUTHENTICATE" => self.reply(tag, "BAD", "already authenticated").await,
            _ if !authed => self.reply(tag, "NO", "log in first").await,
            "SELECT" | "EXAMINE" => self.select(tag, &name, args).await,
            "LIST" | "LSUB" | "STATUS" | "NAMESPACE" => {
                self.forward_simple(tag, &name, &name, args).await
            }
            "CLOSE" | "UNSELECT" if self.selected.is_some() => {
                // The mailbox was opened with EXAMINE, so CLOSE expunges nothing.
                self.selected = None;
                self.forward_simple(tag, &name, "CLOSE", &[]).await
            }
            "FETCH" => self.fetch(tag, false, args).await,
            "SEARCH" => self.search(tag, false, args).await,
            "UID" => {
                let sub =
                    args.first().and_then(Token::atom).unwrap_or_default().to_ascii_uppercase();
                match sub.as_str() {
                    "FETCH" => self.fetch(tag, true, &args[1..]).await,
                    "SEARCH" => self.search(tag, true, &args[1..]).await,
                    _ => self.read_only(tag).await,
                }
            }
            "APPEND" => self.append(tag, args).await,
            "IDLE" => self.idle(tag).await,
            "STORE" | "COPY" | "MOVE" | "EXPUNGE" | "CREATE" | "DELETE" | "RENAME"
            | "SUBSCRIBE" | "UNSUBSCRIBE" => self.read_only(tag).await,
            _ => self.reply(tag, "BAD", "unknown or unsupported command").await,
        }
    }

    fn writable(&self) -> String {
        let names: Vec<String> = self
            .account
            .as_ref()
            .map(|a| a.writes.iter().map(|w| format!("\"{}\"", w.mailbox)).collect())
            .unwrap_or_default();
        if names.is_empty() {
            "no mailbox accepts APPEND".into()
        } else {
            format!("messages can be saved with APPEND to {}", names.join(", "))
        }
    }

    async fn read_only(&mut self, tag: &str) -> Result<Flow> {
        let writable = self.writable();
        self.reply(
            tag,
            "NO",
            &format!("[CANNOT] bot-marshal gives read-only access to this mailbox; {writable}"),
        )
        .await
    }

    // ---- authentication -------------------------------------------------------------

    async fn login(&mut self, tag: &str, user: &str, pass: &str) -> Result<Flow> {
        let account = self
            .accounts
            .get(user)
            .filter(|a| constant_time_eq(a.token.as_bytes(), pass.as_bytes()))
            .cloned();
        let Some(account) = account else {
            tracing::warn!(target: "marshal::mail::access", peer = %self.peer, user, "imap login refused");
            tokio::time::sleep(LOGIN_FAILURE_DELAY).await;
            return self.reply(tag, "NO", "[AUTHENTICATIONFAILED] invalid credentials").await;
        };
        match Upstream::connect(&account.target).await {
            Ok(upstream) => {
                tracing::info!(target: "marshal::mail::access", peer = %self.peer, account = %account.name, "imap login");
                self.upstream = Some(upstream);
                self.account = Some(account);
                self.reply(tag, "OK", &format!("[CAPABILITY {CAPS}] logged in")).await
            }
            Err(err) => {
                tracing::warn!(target: "marshal::imap", account = %account.name, error = %err, "mail server login failed");
                self.reply(tag, "NO", "[UNAVAILABLE] bot-marshal could not reach the mail server")
                    .await
            }
        }
    }

    async fn authenticate(&mut self, tag: &str, args: &[Token]) -> Result<Flow> {
        if !args.first().is_some_and(|t| t.is_atom("PLAIN")) {
            return self.reply(tag, "NO", "only AUTHENTICATE PLAIN is supported").await;
        }
        let response = match args.get(1).and_then(Token::astring) {
            Some(initial) => initial,
            None => {
                self.write(b"+ \r\n").await?;
                let mut line = String::new();
                self.reader.read_line(&mut line).await?;
                line.trim().to_owned()
            }
        };
        if response == "*" {
            return self.reply(tag, "BAD", "authentication cancelled").await;
        }
        let standard = response.replace('+', "-").replace('/', "_");
        let decoded = marshal_core::encoding::base64url_decode(&standard).unwrap_or_default();
        let mut fields = decoded.split(|&b| b == 0);
        let (_authz, user, pass) = (fields.next(), fields.next(), fields.next());
        match (user.map(String::from_utf8_lossy), pass.map(String::from_utf8_lossy)) {
            (Some(user), Some(pass)) => self.login(tag, &user, &pass).await,
            _ => self.reply(tag, "BAD", "malformed PLAIN response").await,
        }
    }

    // ---- forwarding -----------------------------------------------------------------

    fn upstream(&mut self) -> &mut Upstream {
        self.upstream.as_mut().expect("authenticated sessions have an upstream")
    }

    /// Send a command whose responses carry no message content, relaying what is safe.
    async fn forward_simple(
        &mut self,
        tag: &str,
        name: &str,
        upstream_name: &str,
        args: &[Token],
    ) -> Result<Flow> {
        let mut command = vec![Token::Atom(upstream_name.into())];
        command.extend_from_slice(args);
        let done = self.upstream().run(&to_segments(&command)).await?;
        self.relay(&done.untagged).await?;
        let (status, text) = completion(&done.status, &done.completion, name);
        self.reply(tag, status, &text).await
    }

    /// Relay untagged responses an agent may see: counts, flag changes, mailbox lists.
    /// Anything carrying message content, or advertising the server's own capabilities, is
    /// dropped.
    async fn relay(&mut self, frames: &[Vec<u8>]) -> Result<()> {
        for frame in frames {
            if let Some(out) = relayable(frame) {
                self.write(&out).await?;
            }
        }
        Ok(())
    }

    async fn select(&mut self, tag: &str, name: &str, args: &[Token]) -> Result<Flow> {
        let Some(mailbox) = args.first().and_then(Token::astring) else {
            return self.reply(tag, "BAD", "missing mailbox").await;
        };
        self.selected = None;
        // Always EXAMINE: the upstream mailbox is opened read-only, so nothing the agent
        // does can set \Seen or expunge.
        let command = [Token::Atom("EXAMINE".into()), args[0].clone()];
        let done = self.upstream().run(&to_segments(&command)).await?;
        let mut uidvalidity = None;
        for frame in &done.untagged {
            if let Some(v) = response_code_number(frame, "UIDVALIDITY") {
                uidvalidity = Some(v);
            }
        }
        self.relay(&done.untagged).await?;
        if done.status == Status::Ok {
            self.selected = Some(Selected { mailbox, uidvalidity });
            // EXAMINE says read-only. SELECT says nothing: some clients (Python's imaplib,
            // which many agent tools use) treat a read-only SELECT as an error rather than
            // a mode. Writes are refused either way, and PERMANENTFLAGS () already tells a
            // client that no flag change will stick.
            let code = if name == "EXAMINE" { "[READ-ONLY] " } else { "" };
            self.reply(tag, "OK", &format!("{code}{name} completed")).await
        } else {
            let (status, text) = completion(&done.status, &done.completion, name);
            self.reply(tag, status, &text).await
        }
    }

    // ---- FETCH ----------------------------------------------------------------------

    async fn fetch(&mut self, tag: &str, uid_mode: bool, args: &[Token]) -> Result<Flow> {
        if self.selected.is_none() {
            return self.reply(tag, "NO", "no mailbox selected").await;
        }
        let (Some(set), Some(items_token)) = (args.first(), args.get(1)) else {
            return self.reply(tag, "BAD", "FETCH needs a message set and items").await;
        };
        let Some(items) = fetch::parse_items(items_token) else {
            return self.reply(tag, "BAD", "unsupported FETCH item").await;
        };
        let name = if uid_mode { "UID FETCH" } else { "FETCH" };
        if !items.iter().any(Item::is_content) {
            // Flags, UIDs and arrival dates only: nothing the filter governs.
            let mut command = uid_prefix(uid_mode);
            command.extend([Token::Atom("FETCH".into()), set.clone(), items_token.clone()]);
            let done = self.upstream().run(&to_segments(&command)).await?;
            self.relay(&done.untagged).await?;
            let (status, text) = completion(&done.status, &done.completion, name);
            return self.reply(tag, status, &text).await;
        }

        let mut pending = Vec::new();
        let metas = self.metas(uid_mode, set, &mut pending).await?;
        let entries = self.entries(&metas, &mut pending).await?;

        let allowed: Vec<u32> = metas
            .iter()
            .filter(|m| entries.get(&m.uid).is_some_and(|e| e.served.is_none()))
            .map(|m| m.uid)
            .collect();
        if !allowed.is_empty() {
            let command = [
                Token::Atom("UID".into()),
                Token::Atom("FETCH".into()),
                Token::Atom(uid_set(&allowed)),
                items_token.clone(),
            ];
            let done = self.upstream().run(&to_segments(&command)).await?;
            for frame in done.untagged {
                match kind(&frame) {
                    Some((Some(_), k)) if k == "FETCH" => {
                        // Only the messages just cleared; anything else is dropped.
                        if fetch_uid(&frame).is_some_and(|u| allowed.contains(&u)) {
                            self.write(&frame).await?;
                        } else if let Some(out) = relayable(&frame) {
                            self.write(&out).await?;
                        }
                    }
                    _ => pending.push(frame),
                }
            }
        }
        let accessor = self.accessor();
        let filter = self.account.as_ref().map(|a| a.filter.clone()).expect("authenticated");
        for meta in &metas {
            let Some(entry) = entries.get(&meta.uid) else { continue };
            let Some(served) = &entry.served else { continue };
            if entry.verdict.outcome == Outcome::Block {
                filter.log_withheld_access(&entry.verdict, &accessor);
            }
            let response = fetch::respond(meta, served, &items, uid_mode);
            self.write(&response).await?;
        }
        self.relay(&pending).await?;
        self.reply(tag, "OK", &format!("{name} completed")).await
    }

    /// Sequence number, UID, flags and arrival date of every message in the set.
    async fn metas(
        &mut self,
        uid_mode: bool,
        set: &Token,
        pending: &mut Vec<Vec<u8>>,
    ) -> Result<Vec<Meta>> {
        let mut command = uid_prefix(uid_mode);
        command.extend([
            Token::Atom("FETCH".into()),
            set.clone(),
            Token::List(vec![
                Token::Atom("UID".into()),
                Token::Atom("FLAGS".into()),
                Token::Atom("INTERNALDATE".into()),
            ]),
        ]);
        let done = self.upstream().run(&to_segments(&command)).await?;
        let mut metas = Vec::new();
        for frame in done.untagged {
            match parse_meta(&frame) {
                Some(meta) => metas.push(meta),
                None => pending.push(frame),
            }
        }
        Ok(metas)
    }

    /// The decision for every message, classifying the ones not already cached.
    async fn entries(
        &mut self,
        metas: &[Meta],
        pending: &mut Vec<Vec<u8>>,
    ) -> Result<HashMap<u32, Arc<Entry>>> {
        let account = self.account.clone().expect("authenticated");
        let selected = self.selected.as_ref().expect("checked by the caller");
        let mailbox = selected.mailbox.clone();
        let uidvalidity = selected.uidvalidity;
        let mut entries = HashMap::new();
        let mut missing = Vec::new();
        for meta in metas {
            let cached = match uidvalidity {
                Some(v) => account.cache.get(&(mailbox.clone(), v, meta.uid)).await,
                None => None,
            };
            match cached {
                Some(entry) => {
                    entries.insert(meta.uid, entry);
                }
                None => missing.push(meta.uid),
            }
        }
        for batch in missing.chunks(CLASSIFY_BATCH) {
            let command = [
                Token::Atom("UID".into()),
                Token::Atom("FETCH".into()),
                Token::Atom(uid_set(batch)),
                Token::List(vec![Token::Atom("UID".into()), Token::Atom("BODY.PEEK[]".into())]),
            ];
            let done = self.upstream().run(&to_segments(&command)).await?;
            let mut bodies = Vec::new();
            for frame in done.untagged {
                match parse_body(&frame) {
                    Some(pair) => bodies.push(pair),
                    None => pending.push(frame),
                }
            }
            let filter = account.filter.clone();
            let decided: Vec<(u32, Arc<Entry>)> = futures::stream::iter(bodies)
                .map(|(uid, raw)| {
                    let filter = filter.clone();
                    async move {
                        let verdict = filter.decide(&raw).await;
                        let served = (verdict.outcome != Outcome::Allow)
                            .then(|| Arc::new(filter.render(&raw, &verdict)));
                        (uid, Arc::new(Entry { verdict, served }))
                    }
                })
                .buffer_unordered(account.concurrency.max(1))
                .collect()
                .await;
            for (uid, entry) in decided {
                if let Some(v) = uidvalidity {
                    account.cache.insert((mailbox.clone(), v, uid), entry.clone()).await;
                }
                entries.insert(uid, entry);
            }
        }
        Ok(entries)
    }

    // ---- SEARCH ---------------------------------------------------------------------

    async fn search(&mut self, tag: &str, uid_mode: bool, criteria: &[Token]) -> Result<Flow> {
        if self.selected.is_none() {
            return self.reply(tag, "NO", "no mailbox selected").await;
        }
        let name = if uid_mode { "UID SEARCH" } else { "SEARCH" };
        if !searches_content(criteria) {
            let mut command = uid_prefix(uid_mode);
            command.push(Token::Atom("SEARCH".into()));
            command.extend_from_slice(criteria);
            let done = self.upstream().run(&to_segments(&command)).await?;
            for frame in &done.untagged {
                if matches!(kind(frame), Some((None, k)) if k == "SEARCH") {
                    self.write(frame).await?;
                }
            }
            self.relay(&done.untagged).await?;
            let (status, text) = completion(&done.status, &done.completion, name);
            return self.reply(tag, status, &text).await;
        }

        // A search on content could confirm what a withheld or redacted message says, so
        // every hit is checked and only those whose served content still matches are kept.
        let mut command = vec![Token::Atom("UID".into()), Token::Atom("SEARCH".into())];
        command.extend_from_slice(criteria);
        let done = self.upstream().run(&to_segments(&command)).await?;
        if done.status != Status::Ok {
            let (status, text) = completion(&done.status, &done.completion, name);
            return self.reply(tag, status, &text).await;
        }
        let mut pending = Vec::new();
        let mut uids = Vec::new();
        for frame in done.untagged {
            if matches!(kind(&frame), Some((None, ref k)) if k == "SEARCH") {
                uids.extend(search_numbers(&frame));
            } else {
                pending.push(frame);
            }
        }
        let limit = self.account.as_ref().map(|a| a.max_search_results).unwrap_or_default();
        if uids.len() > limit {
            self.relay(&pending).await?;
            return self
                .reply(
                    tag,
                    "NO",
                    &format!(
                        "[LIMIT] this search matches {} messages; bot-marshal checks at most \
                         {limit}. Narrow the search",
                        uids.len()
                    ),
                )
                .await;
        }
        let mut results = Vec::new();
        if !uids.is_empty() {
            let set = Token::Atom(uid_set(&uids));
            let metas = self.metas(true, &set, &mut pending).await?;
            let entries = self.entries(&metas, &mut pending).await?;
            for meta in &metas {
                if entries.get(&meta.uid).is_some_and(|e| e.searchable()) {
                    results.push(if uid_mode { meta.uid } else { meta.seq });
                }
            }
        }
        results.sort_unstable();
        let mut line = String::from("* SEARCH");
        for n in results {
            line.push_str(&format!(" {n}"));
        }
        line.push_str("\r\n");
        self.write(line.as_bytes()).await?;
        self.relay(&pending).await?;
        self.reply(tag, "OK", &format!("{name} completed")).await
    }

    // ---- APPEND ---------------------------------------------------------------------

    async fn append(&mut self, tag: &str, args: &[Token]) -> Result<Flow> {
        let account = self.account.clone().expect("authenticated");
        let mailbox = args.first().and_then(Token::astring).unwrap_or_default();
        let Some(target) = account.writes.iter().find(|w| w.mailbox == mailbox) else {
            let writable = self.writable();
            return self
                .reply(
                    tag,
                    "NO",
                    &format!("[CANNOT] bot-marshal does not allow writing there; {writable}"),
                )
                .await;
        };
        let Some(Token::Str(message)) = args.last().filter(|_| args.len() >= 2) else {
            return self.reply(tag, "BAD", "APPEND needs a message").await;
        };
        let verdict = account.filter.moderate_write(message, &target.checks).await;
        if !verdict.accepted {
            tracing::warn!(
                target: "marshal::mail::access",
                accessor = %self.accessor(),
                mailbox = %target.mailbox,
                content_id = %verdict.content_id,
                reasons = ?verdict.reasons,
                "write refused"
            );
            return self.reply(tag, "NO", &format!("[CANNOT] {}", verdict.refusal())).await;
        }
        tracing::info!(
            target: "marshal::mail::access",
            accessor = %self.accessor(),
            mailbox = %target.mailbox,
            content_id = %verdict.content_id,
            "write accepted"
        );
        // The agent's own flags and date are not passed on: the location decides.
        let flags = target.flags.iter().map(|f| Token::Atom(f.clone())).collect();
        let command = [
            Token::Atom("APPEND".into()),
            args[0].clone(),
            Token::List(flags),
            Token::Str(message.clone()),
        ];
        let done = self.upstream().run(&to_segments(&command)).await?;
        self.relay(&done.untagged).await?;
        let (status, text) = completion(&done.status, &done.completion, "APPEND");
        self.reply(tag, status, &text).await
    }

    // ---- IDLE -----------------------------------------------------------------------

    async fn idle(&mut self, tag: &str) -> Result<Flow> {
        let idle_tag = self.upstream().start(&to_segments(&[Token::Atom("IDLE".into())])).await?;
        self.write(b"+ idling\r\n").await?;
        loop {
            // Wait for either side to have data, without consuming any: a half-read frame
            // must never be dropped by the branch that lost.
            let agent_ready = tokio::select! {
                r = self.reader.fill_buf() => { r?; true }
                r = self.upstream.as_mut().expect("authenticated").readable() => { r?; false }
            };
            if agent_ready {
                let mut line = String::new();
                if self.reader.read_line(&mut line).await? == 0 {
                    return Ok(Flow::Close);
                }
                if line.trim().eq_ignore_ascii_case("DONE") {
                    break;
                }
                // Anything else during IDLE is a protocol error; end the idle.
                break;
            }
            let frame = self.upstream().frame().await?;
            if frame.starts_with(b"+") {
                continue;
            }
            if let Some(out) = relayable(&frame) {
                self.write(&out).await?;
            }
        }
        self.upstream().write_raw(b"DONE\r\n").await?;
        let done = self.upstream().finish(&idle_tag, Vec::new()).await?;
        self.relay(&done.untagged).await?;
        let (status, text) = completion(&done.status, &done.completion, "IDLE");
        self.reply(tag, status, &text).await
    }
}

// ---- helpers --------------------------------------------------------------------------

fn uid_prefix(uid_mode: bool) -> Vec<Token> {
    if uid_mode { vec![Token::Atom("UID".into())] } else { Vec::new() }
}

fn uid_set(uids: &[u32]) -> String {
    uids.iter().map(u32::to_string).collect::<Vec<_>>().join(",")
}

/// A completion for the agent: the upstream status, with its text kept only when it is a
/// failure worth explaining and stripped of response codes marshal does not pass on.
fn completion(status: &Status, text: &[u8], name: &str) -> (&'static str, String) {
    match status {
        Status::Ok => ("OK", format!("{name} completed")),
        Status::No | Status::Bad => {
            let label = if *status == Status::No { "NO" } else { "BAD" };
            let text = String::from_utf8_lossy(text);
            let detail = text.get(label.len()..).unwrap_or_default().trim();
            let detail = strip_code(detail);
            (label, if detail.is_empty() { format!("{name} failed") } else { detail })
        }
    }
}

const PASSED_CODES: &[&str] = &[
    "ALERT",
    "UIDVALIDITY",
    "UIDNEXT",
    "UNSEEN",
    "READ-ONLY",
    "TRYCREATE",
    "NONEXISTENT",
    "PARSE",
    "CANNOT",
    "LIMIT",
    "SERVERBUG",
];

/// Remove a leading response code unless marshal passes it on.
fn strip_code(text: &str) -> String {
    let text = text.trim();
    let Some(rest) = text.strip_prefix('[') else { return text.to_owned() };
    let Some(close) = rest.find(']') else { return text.to_owned() };
    let code = rest[..close].split_whitespace().next().unwrap_or_default().to_ascii_uppercase();
    if PASSED_CODES.contains(&code.as_str()) {
        text.to_owned()
    } else {
        rest[close + 1..].trim().to_owned()
    }
}

/// What, if anything, of an untagged upstream frame the agent may see.
fn relayable(frame: &[u8]) -> Option<Vec<u8>> {
    let (number, name) = kind(frame)?;
    match (number, name.as_str()) {
        (Some(_), "EXISTS" | "EXPUNGE" | "RECENT") => Some(frame.to_vec()),
        (Some(_), "FETCH") => fetch_is_metadata(frame).then(|| frame.to_vec()),
        (None, "FLAGS" | "LIST" | "LSUB" | "STATUS" | "NAMESPACE" | "BYE") => Some(frame.to_vec()),
        (None, "OK" | "NO" | "BAD") => {
            let text = String::from_utf8_lossy(frame);
            let body = text.trim_end().splitn(3, ' ').nth(2).unwrap_or_default();
            let upper = body.to_ascii_uppercase();
            // Access mode is marshal's to state, in its own completion (see `select`).
            let body = if upper.starts_with("[READ-WRITE]") || upper.starts_with("[READ-ONLY]") {
                body[body.find(']').unwrap_or(0) + 1..].trim().to_owned()
            } else if upper.starts_with("[PERMANENTFLAGS") {
                let close = body.find(']').unwrap_or(body.len() - 1);
                format!("[PERMANENTFLAGS ()]{}", &body[close + 1..])
            } else {
                strip_code(body)
            };
            Some(format!("* {name} {body}\r\n").into_bytes())
        }
        _ => None,
    }
}

/// An unsolicited `FETCH` that carries only flags, UID, arrival date or mod-sequence.
fn fetch_is_metadata(frame: &[u8]) -> bool {
    let Some(tokens) = tokens(frame) else { return false };
    let Some(Token::List(items)) = tokens.get(3) else { return false };
    items.chunks(2).all(|pair| {
        pair[0].atom().is_some_and(|a| {
            matches!(a.to_ascii_uppercase().as_str(), "FLAGS" | "UID" | "INTERNALDATE" | "MODSEQ")
        })
    })
}

fn fetch_items(frame: &[u8]) -> Option<(u32, Vec<Token>)> {
    let tokens = tokens(frame)?;
    let seq = tokens.get(1)?.atom()?.parse().ok()?;
    if !tokens.get(2)?.is_atom("FETCH") {
        return None;
    }
    match tokens.get(3)? {
        Token::List(items) => Some((seq, items.clone())),
        _ => None,
    }
}

fn item<'a>(items: &'a [Token], name: &str) -> Option<&'a Token> {
    items.chunks(2).find(|pair| pair[0].is_atom(name)).and_then(|pair| pair.get(1))
}

fn fetch_uid(frame: &[u8]) -> Option<u32> {
    let (_, items) = fetch_items(frame)?;
    item(&items, "UID")?.atom()?.parse().ok()
}

fn parse_meta(frame: &[u8]) -> Option<Meta> {
    let (seq, items) = fetch_items(frame)?;
    let uid = item(&items, "UID")?.atom()?.parse().ok()?;
    let flags = match item(&items, "FLAGS") {
        Some(Token::List(flags)) => {
            let names: Vec<&str> = flags.iter().filter_map(Token::atom).collect();
            format!("({})", names.join(" "))
        }
        _ => "()".into(),
    };
    let internal_date = match item(&items, "INTERNALDATE") {
        Some(Token::Str(d)) => String::from_utf8_lossy(d).into_owned(),
        _ => String::new(),
    };
    Some(Meta { seq, uid, flags, internal_date })
}

fn parse_body(frame: &[u8]) -> Option<(u32, Vec<u8>)> {
    let (_, items) = fetch_items(frame)?;
    let uid = item(&items, "UID")?.atom()?.parse().ok()?;
    match item(&items, "BODY[]")? {
        Token::Str(raw) => Some((uid, raw.clone())),
        _ => None,
    }
}

fn search_numbers(frame: &[u8]) -> Vec<u32> {
    String::from_utf8_lossy(frame)
        .split_whitespace()
        .skip(2)
        .filter_map(|n| n.parse().ok())
        .collect()
}

fn response_code_number(frame: &[u8], code: &str) -> Option<u32> {
    let text = String::from_utf8_lossy(frame);
    let start = text.find(&format!("[{code} "))? + code.len() + 2;
    text[start..].split(']').next()?.trim().parse().ok()
}

/// Search keys whose matching depends only on flags, dates, sizes of nothing, or UIDs.
/// Anything else — including keys marshal does not recognise — is treated as a search on
/// content.
fn searches_content(criteria: &[Token]) -> bool {
    let mut i = 0;
    while i < criteria.len() {
        match &criteria[i] {
            Token::List(inner) => {
                if searches_content(inner) {
                    return true;
                }
            }
            Token::Str(_) => return true,
            Token::Atom(a) => {
                let upper = a.to_ascii_uppercase();
                match upper.as_str() {
                    "ALL" | "ANSWERED" | "DELETED" | "DRAFT" | "FLAGGED" | "NEW" | "OLD"
                    | "RECENT" | "SEEN" | "UNANSWERED" | "UNDELETED" | "UNDRAFT" | "UNFLAGGED"
                    | "UNSEEN" | "NOT" | "OR" => {}
                    // Keys taking one argument that is a date, a flag keyword or a set.
                    "BEFORE" | "ON" | "SINCE" | "SENTBEFORE" | "SENTON" | "SENTSINCE"
                    | "KEYWORD" | "UNKEYWORD" | "UID" | "CHARSET" => i += 1,
                    _ if upper.bytes().all(|b| b.is_ascii_digit() || b"*:,".contains(&b)) => {}
                    _ => return true,
                }
            }
        }
        i += 1;
    }
    false
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() || a.is_empty() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn criteria(s: &str) -> Vec<Token> {
        parse(format!("{s}\r\n").as_bytes()).unwrap()
    }

    #[test]
    fn content_searches_are_recognised_conservatively() {
        assert!(!searches_content(&criteria("ALL")));
        assert!(!searches_content(&criteria("UNSEEN SINCE 1-Dec-2026")));
        assert!(!searches_content(&criteria("UID 1:100 NOT DELETED")));
        assert!(!searches_content(&criteria("OR SEEN (FLAGGED KEYWORD $Important)")));
        assert!(searches_content(&criteria("SUBJECT reset")));
        assert!(searches_content(&criteria("TEXT \"482913\"")));
        assert!(searches_content(&criteria("NOT (BODY code)")));
        assert!(searches_content(&criteria("LARGER 1000")));
        assert!(searches_content(&criteria("X-GM-RAW anything")));
    }

    #[test]
    fn untagged_responses_are_filtered() {
        assert!(relayable(b"* 3 EXISTS\r\n").is_some());
        assert!(relayable(b"* 3 FETCH (FLAGS (\\Seen) UID 7)\r\n").is_some());
        assert!(relayable(b"* 3 FETCH (UID 7 BODY[] {2}\r\nhi)\r\n").is_none());
        assert!(relayable(b"* 3 FETCH (UID 7 ENVELOPE NIL)\r\n").is_none());
        assert!(relayable(b"* CAPABILITY IMAP4rev1 X-GM-EXT-1\r\n").is_none());
        assert!(relayable(b"* SEARCH 1 2 3\r\n").is_none());
        assert_eq!(relayable(b"* OK [READ-WRITE] ok\r\n").unwrap(), b"* OK ok\r\n");
        assert_eq!(
            relayable(b"* OK [PERMANENTFLAGS (\\Deleted \\Seen \\*)] Flags permitted\r\n").unwrap(),
            b"* OK [PERMANENTFLAGS ()] Flags permitted\r\n"
        );
        assert_eq!(
            relayable(b"* OK [UIDVALIDITY 3] valid\r\n").unwrap(),
            b"* OK [UIDVALIDITY 3] valid\r\n"
        );
        assert_eq!(relayable(b"* OK [CAPABILITY IMAP4rev1 X] hi\r\n").unwrap(), b"* OK hi\r\n");
    }

    #[test]
    fn completions_keep_useful_failures_only() {
        assert_eq!(
            completion(&Status::Ok, b"OK [READ-WRITE] done", "SELECT"),
            ("OK", "SELECT completed".into())
        );
        assert_eq!(
            completion(&Status::No, b"NO [NONEXISTENT] Unknown Mailbox", "SELECT"),
            ("NO", "[NONEXISTENT] Unknown Mailbox".into())
        );
        assert_eq!(
            completion(&Status::No, b"NO [WEBALERT https://x] go here", "LOGIN"),
            ("NO", "go here".into())
        );
    }

    #[test]
    fn tokens_compare_in_constant_time_and_never_match_empty() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"", b""));
    }
}
