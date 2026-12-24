//! marshal's own connection to the real mailbox.
//!
//! The agent never sees this connection or its credentials: marshal logs in as the mailbox
//! owner and issues commands on the agent's behalf, one at a time, reading every response
//! before deciding what the agent gets.

use std::io;
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, ReadHalf, WriteHalf};
use tokio::net::TcpStream;

use marshal_config::mail::MailAuthMechanism;
use marshal_core::SecretSource;

use crate::proto::{Limits, Segment, Token, parse, read_message, to_segments};

pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

#[derive(Debug, Clone)]
pub struct UpstreamTarget {
    pub host: String,
    pub port: u16,
    /// Implicit TLS (port 993). Off only for a loopback server, which config enforces.
    pub tls: bool,
    pub username: String,
    pub mechanism: MailAuthMechanism,
    /// The password or access token. Resolved on every login, so an OAuth2 source can hand
    /// back a refreshed token without marshal restarting.
    pub credential: Arc<dyn SecretSource>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Ok,
    No,
    Bad,
}

/// The end of one command: every untagged frame it produced, and the tagged completion.
#[derive(Debug)]
pub struct Done {
    pub status: Status,
    pub untagged: Vec<Vec<u8>>,
    /// The completion line after its tag, e.g. `OK [READ-ONLY] EXAMINE completed\r\n`.
    pub completion: Vec<u8>,
}

#[derive(Debug, thiserror::Error)]
pub enum UpstreamError {
    #[error("connecting to the mail server: {0}")]
    Io(#[from] io::Error),
    #[error("the mail server closed the connection")]
    Closed,
    #[error("the mail server refused the login")]
    LoginRefused,
    #[error("the mail server does not offer {0}")]
    MechanismUnavailable(&'static str),
    #[error("could not obtain the mailbox credential: {0}")]
    Credential(String),
    #[error("the mail server sent something unexpected: {0}")]
    Protocol(&'static str),
}

pub const UPSTREAM_LIMITS: Limits = Limits { max_line: 1 << 20, max_literal: 64 << 20 };

pub struct Upstream {
    reader: BufReader<ReadHalf<Box<dyn Stream>>>,
    writer: WriteHalf<Box<dyn Stream>>,
    next_tag: u32,
}

impl std::fmt::Debug for Upstream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Upstream").field("next_tag", &self.next_tag).finish_non_exhaustive()
    }
}

impl Upstream {
    pub async fn connect(target: &UpstreamTarget) -> Result<Self, UpstreamError> {
        let tcp = TcpStream::connect((target.host.as_str(), target.port)).await?;
        let stream: Box<dyn Stream> = if target.tls {
            let mut config = (*marshal_http::default_tls_config()).clone();
            config.alpn_protocols = vec![b"imap".to_vec()];
            let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
            let name = rustls::pki_types::ServerName::try_from(target.host.clone())
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            Box::new(connector.connect(name, tcp).await?)
        } else {
            Box::new(tcp)
        };
        let (read, write) = tokio::io::split(stream);
        let mut upstream = Self { reader: BufReader::new(read), writer: write, next_tag: 1 };
        let greeting = upstream.frame().await?;
        if !greeting.starts_with(b"* OK") {
            return Err(UpstreamError::Protocol("greeting was not OK"));
        }
        let credential = target
            .credential
            .resolve()
            .await
            .map_err(|e| UpstreamError::Credential(e.to_string()))?;
        match target.mechanism {
            MailAuthMechanism::Login => {
                let login = [
                    Token::Atom("LOGIN".into()),
                    Token::Str(target.username.clone().into_bytes()),
                    Token::Str(credential.expose().as_bytes().to_vec()),
                ];
                let done = upstream.run(&to_segments(&login)).await?;
                if done.status != Status::Ok {
                    return Err(UpstreamError::LoginRefused);
                }
            }
            MailAuthMechanism::Xoauth2 => {
                let caps = match capabilities_in(&greeting) {
                    Some(caps) => caps,
                    None => upstream.capabilities().await?,
                };
                if !caps.iter().any(|c| c == "AUTH=XOAUTH2") {
                    return Err(UpstreamError::MechanismUnavailable("AUTH=XOAUTH2"));
                }
                let response = xoauth2(&target.username, credential.expose());
                upstream.xoauth2(&response, caps.iter().any(|c| c == "SASL-IR")).await?;
            }
        }
        Ok(upstream)
    }

    async fn capabilities(&mut self) -> Result<Vec<String>, UpstreamError> {
        let done = self.run(&to_segments(&[Token::Atom("CAPABILITY".into())])).await?;
        Ok(done
            .untagged
            .iter()
            .filter(|f| matches!(kind(f), Some((None, k)) if k == "CAPABILITY"))
            .flat_map(|f| {
                String::from_utf8_lossy(f)
                    .split_whitespace()
                    .skip(2)
                    .map(str::to_ascii_uppercase)
                    .collect::<Vec<_>>()
            })
            .collect())
    }

    /// `AUTHENTICATE XOAUTH2`, with the initial response inline when the server allows it
    /// (RFC 4959). A failure arrives as a `+` challenge carrying an error description, to
    /// which the client must answer with an empty line before the server sends `NO`.
    async fn xoauth2(&mut self, response: &str, sasl_ir: bool) -> Result<(), UpstreamError> {
        let tag = self.tag();
        let line = if sasl_ir {
            format!("{tag} AUTHENTICATE XOAUTH2 {response}\r\n")
        } else {
            format!("{tag} AUTHENTICATE XOAUTH2\r\n")
        };
        self.write_raw(line.as_bytes()).await?;
        let mut sent = sasl_ir;
        loop {
            let frame = self.frame().await?;
            if let Some(done) = completion(&tag, &frame) {
                return match done.status {
                    Status::Ok => Ok(()),
                    _ => Err(UpstreamError::LoginRefused),
                };
            }
            if frame.starts_with(b"+") {
                if sent {
                    // The server's error challenge. Its content is not logged: it can echo
                    // account details.
                    self.write_raw(b"\r\n").await?;
                } else {
                    self.write_raw(format!("{response}\r\n").as_bytes()).await?;
                    sent = true;
                }
            }
        }
    }

    /// Wait until the server has sent something, consuming nothing. Safe to cancel.
    pub async fn readable(&mut self) -> Result<(), UpstreamError> {
        use tokio::io::AsyncBufReadExt;
        if self.reader.fill_buf().await?.is_empty() {
            return Err(UpstreamError::Closed);
        }
        Ok(())
    }

    pub async fn frame(&mut self) -> Result<Vec<u8>, UpstreamError> {
        read_message(&mut self.reader, None::<&mut tokio::io::Sink>, UPSTREAM_LIMITS)
            .await?
            .ok_or(UpstreamError::Closed)
    }

    fn tag(&mut self) -> String {
        let tag = format!("m{}", self.next_tag);
        self.next_tag += 1;
        tag
    }

    /// Send a command and collect everything up to its completion.
    pub async fn run(&mut self, command: &[Segment]) -> Result<Done, UpstreamError> {
        let tag = self.tag();
        let mut untagged = Vec::new();
        if let Some(done) = self.send(&tag, command, &mut untagged).await? {
            return Ok(done);
        }
        self.finish(&tag, untagged).await
    }

    /// Send a command without waiting for its completion — for `IDLE`, whose completion
    /// comes only after `DONE`.
    pub async fn start(&mut self, command: &[Segment]) -> Result<String, UpstreamError> {
        let tag = self.tag();
        let mut untagged = Vec::new();
        if self.send(&tag, command, &mut untagged).await?.is_some() {
            return Err(UpstreamError::Protocol("command completed before it started"));
        }
        Ok(tag)
    }

    pub async fn write_raw(&mut self, bytes: &[u8]) -> Result<(), UpstreamError> {
        self.writer.write_all(bytes).await?;
        self.writer.flush().await?;
        Ok(())
    }

    /// Read frames until `tag` completes.
    pub async fn finish(
        &mut self,
        tag: &str,
        mut untagged: Vec<Vec<u8>>,
    ) -> Result<Done, UpstreamError> {
        loop {
            let frame = self.frame().await?;
            if let Some(done) = completion(tag, &frame) {
                return Ok(Done { untagged, ..done });
            }
            if !frame.starts_with(b"+") {
                untagged.push(frame);
            }
        }
    }

    /// Write the command, waiting for `+` before each literal. `Some` if the server
    /// completed the command early (refusing a literal).
    async fn send(
        &mut self,
        tag: &str,
        command: &[Segment],
        untagged: &mut Vec<Vec<u8>>,
    ) -> Result<Option<Done>, UpstreamError> {
        self.writer.write_all(tag.as_bytes()).await?;
        self.writer.write_all(b" ").await?;
        for segment in command {
            match segment {
                Segment::Text(text) => self.writer.write_all(text).await?,
                Segment::Literal(data) => {
                    self.writer.write_all(b"\r\n").await?;
                    self.writer.flush().await?;
                    loop {
                        let frame = self.frame().await?;
                        if frame.starts_with(b"+") {
                            break;
                        }
                        if let Some(done) = completion(tag, &frame) {
                            return Ok(Some(Done { untagged: std::mem::take(untagged), ..done }));
                        }
                        untagged.push(frame);
                    }
                    self.writer.write_all(data).await?;
                }
            }
        }
        self.writer.write_all(b"\r\n").await?;
        self.writer.flush().await?;
        Ok(None)
    }
}

fn completion(tag: &str, frame: &[u8]) -> Option<Done> {
    let rest = frame.strip_prefix(tag.as_bytes())?.strip_prefix(b" ")?;
    let status = if rest.starts_with(b"OK") {
        Status::Ok
    } else if rest.starts_with(b"NO") {
        Status::No
    } else {
        Status::Bad
    };
    Some(Done { status, untagged: Vec::new(), completion: rest.to_vec() })
}

/// Parse an untagged frame, tolerating free text: only the leading tokens are needed to know
/// what kind of response it is, and response text can hold anything.
pub fn kind(frame: &[u8]) -> Option<(Option<u32>, String)> {
    let line = frame.split(|&b| b == b'\r' || b == b'\n').next()?;
    let mut words = line.split(|&b| b == b' ');
    if words.next()? != b"*" {
        return None;
    }
    let first = std::str::from_utf8(words.next()?).ok()?;
    if let Ok(n) = first.parse::<u32>() {
        let name = std::str::from_utf8(words.next()?).ok()?;
        return Some((Some(n), name.to_ascii_uppercase()));
    }
    Some((None, first.to_ascii_uppercase()))
}

/// The tokens of a `FETCH` or `SEARCH` response, which marshal needs in full.
pub fn tokens(frame: &[u8]) -> Option<Vec<Token>> {
    parse(frame).ok()
}

/// The SASL XOAUTH2 initial response, base64-encoded.
fn xoauth2(username: &str, token: &str) -> String {
    marshal_core::encoding::base64_encode(
        format!("user={username}\x01auth=Bearer {token}\x01\x01").as_bytes(),
    )
}

/// Capabilities announced in a greeting's `[CAPABILITY ...]` code, uppercased.
fn capabilities_in(greeting: &[u8]) -> Option<Vec<String>> {
    let text = String::from_utf8_lossy(greeting);
    let start = text.find("[CAPABILITY ")? + "[CAPABILITY ".len();
    let end = text[start..].find(']')? + start;
    Some(text[start..end].split_whitespace().map(str::to_ascii_uppercase).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xoauth2_response_matches_the_documented_format() {
        // The example in Google's XOAUTH2 protocol documentation.
        assert_eq!(
            xoauth2("someuser@example.com", "ya29.vF9dft4qmTc2Nvb3RlckBhdHRhdmlzdGEuY29tCg"),
            "dXNlcj1zb21ldXNlckBleGFtcGxlLmNvbQFhdXRoPUJlYXJlciB5YTI5LnZGOWRmdDRxbVRjMk52\
             YjNSbGNrQmhkSFJoZG1semRHRXVZMjl0Q2cBAQ=="
                .replace(' ', "")
        );
    }

    #[test]
    fn greeting_capabilities_are_read() {
        let caps =
            capabilities_in(b"* OK [CAPABILITY IMAP4rev1 SASL-IR AUTH=XOAUTH2] ready\r\n").unwrap();
        assert!(caps.contains(&"AUTH=XOAUTH2".to_owned()) && caps.contains(&"SASL-IR".to_owned()));
        assert!(capabilities_in(b"* OK ready\r\n").is_none());
    }
}
