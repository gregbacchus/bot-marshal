//! marshal's XOAUTH2 login to the mail server, against scripted servers.

use std::sync::{Arc, Mutex};

use marshal_config::mail::MailAuthMechanism;
use marshal_imap::proto::{Limits, read_message};
use marshal_imap::upstream::{Upstream, UpstreamError, UpstreamTarget};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

const LIMITS: Limits = Limits { max_line: 1 << 16, max_literal: 1 << 16 };
const TOKEN: &str = "ya29.test-access-token";

#[derive(Debug)]
struct Token(&'static str);

#[async_trait::async_trait]
impl marshal_core::SecretSource for Token {
    fn name(&self) -> &str {
        "imap-personal"
    }
    async fn resolve(&self) -> marshal_core::Result<marshal_core::SecretValue> {
        Ok(marshal_core::SecretValue::new(self.0))
    }
}

#[derive(Clone, Copy)]
struct Server {
    greeting_caps: bool,
    sasl_ir: bool,
    xoauth2: bool,
}

fn expected_response() -> String {
    marshal_core::encoding::base64_encode(
        format!("user=me@example.com\x01auth=Bearer {TOKEN}\x01\x01").as_bytes(),
    )
}

/// Records every line marshal sent. Accepts only the expected XOAUTH2 response.
async fn server(mode: Server) -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let record = seen.clone();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (read, mut write) = stream.into_split();
        let mut reader = BufReader::new(read);
        let mut caps = String::from("IMAP4rev1");
        if mode.sasl_ir {
            caps.push_str(" SASL-IR");
        }
        if mode.xoauth2 {
            caps.push_str(" AUTH=XOAUTH2");
        }
        let greeting = if mode.greeting_caps {
            format!("* OK [CAPABILITY {caps}] ready\r\n")
        } else {
            "* OK ready\r\n".into()
        };
        write.write_all(greeting.as_bytes()).await.unwrap();
        loop {
            let Ok(Some(frame)) =
                read_message(&mut reader, None::<&mut tokio::io::Sink>, LIMITS).await
            else {
                return;
            };
            let line = String::from_utf8_lossy(&frame).trim_end().to_owned();
            record.lock().unwrap().push(line.clone());
            let (tag, rest) = line.split_once(' ').unwrap();
            if rest == "CAPABILITY" {
                write
                    .write_all(format!("* CAPABILITY {caps}\r\n{tag} OK\r\n").as_bytes())
                    .await
                    .unwrap();
            } else if let Some(arg) = rest.strip_prefix("AUTHENTICATE XOAUTH2") {
                let response = match arg.trim() {
                    "" => {
                        write.write_all(b"+ \r\n").await.unwrap();
                        let mut l = String::new();
                        reader.read_line(&mut l).await.unwrap();
                        record.lock().unwrap().push(l.trim_end().to_owned());
                        l.trim_end().to_owned()
                    }
                    inline => inline.to_owned(),
                };
                if response == expected_response() {
                    write
                        .write_all(format!("{tag} OK authenticated\r\n").as_bytes())
                        .await
                        .unwrap();
                } else {
                    // Gmail's shape: an error challenge, then NO after the client's empty line.
                    write.write_all(b"+ eyJzdGF0dXMiOiI0MDAifQ==\r\n").await.unwrap();
                    let mut l = String::new();
                    reader.read_line(&mut l).await.unwrap();
                    record.lock().unwrap().push(format!("<{}>", l.trim_end()));
                    write
                        .write_all(
                            format!("{tag} NO [AUTHENTICATIONFAILED] Invalid credentials\r\n")
                                .as_bytes(),
                        )
                        .await
                        .unwrap();
                }
            } else {
                write.write_all(format!("{tag} BAD unexpected\r\n").as_bytes()).await.unwrap();
            }
        }
    });
    (port, seen)
}

fn target(port: u16, token: &'static str) -> UpstreamTarget {
    UpstreamTarget {
        host: "127.0.0.1".into(),
        port,
        tls: false,
        username: "me@example.com".into(),
        mechanism: MailAuthMechanism::Xoauth2,
        credential: Arc::new(Token(token)),
    }
}

#[tokio::test]
async fn sends_the_token_inline_when_the_server_allows_it() {
    let (port, seen) = server(Server { greeting_caps: true, sasl_ir: true, xoauth2: true }).await;
    Upstream::connect(&target(port, TOKEN)).await.unwrap();
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0], format!("m1 AUTHENTICATE XOAUTH2 {}", expected_response()));
}

#[tokio::test]
async fn waits_for_a_continuation_without_sasl_ir_and_asks_for_capabilities() {
    let (port, seen) = server(Server { greeting_caps: false, sasl_ir: false, xoauth2: true }).await;
    Upstream::connect(&target(port, TOKEN)).await.unwrap();
    let seen = seen.lock().unwrap();
    assert_eq!(seen[0], "m1 CAPABILITY");
    assert_eq!(seen[1], "m2 AUTHENTICATE XOAUTH2");
    assert_eq!(seen[2], expected_response());
}

#[tokio::test]
async fn a_rejected_token_answers_the_error_challenge_and_fails() {
    let (port, seen) = server(Server { greeting_caps: true, sasl_ir: true, xoauth2: true }).await;
    let err = Upstream::connect(&target(port, "expired-token")).await.unwrap_err();
    assert!(matches!(err, UpstreamError::LoginRefused), "{err}");
    assert_eq!(seen.lock().unwrap().last().unwrap(), "<>", "an empty line ends the exchange");
    assert!(!err.to_string().contains("expired-token"));
}

#[tokio::test]
async fn a_server_without_xoauth2_is_refused_before_the_token_is_sent() {
    let (port, seen) = server(Server { greeting_caps: true, sasl_ir: true, xoauth2: false }).await;
    let err = Upstream::connect(&target(port, TOKEN)).await.unwrap_err();
    assert!(matches!(err, UpstreamError::MechanismUnavailable(_)), "{err}");
    assert!(seen.lock().unwrap().is_empty());
}
