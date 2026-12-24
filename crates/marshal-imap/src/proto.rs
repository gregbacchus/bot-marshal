//! Just enough of IMAP's syntax to read commands, read responses, and write both.
//!
//! IMAP frames a command or response as a line that may embed literals (`{n}\r\n` followed by
//! `n` raw bytes) and then continues. [`read_message`] reads one whole frame, sending the
//! continuation request a synchronising literal needs when reading from a client. [`parse`]
//! turns a frame into tokens. Both are bounded: a peer cannot make marshal buffer without
//! limit by announcing a huge literal or never ending a line.

use std::io;

use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt};

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_line: usize,
    pub max_literal: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Token {
    Atom(String),
    /// A quoted string or a literal: the decoded bytes, without quoting.
    Str(Vec<u8>),
    List(Vec<Token>),
}

impl Token {
    pub fn atom(&self) -> Option<&str> {
        match self {
            Self::Atom(a) => Some(a),
            _ => None,
        }
    }

    /// The text of an atom or a string, as an IMAP "astring".
    pub fn astring(&self) -> Option<String> {
        match self {
            Self::Atom(a) => Some(a.clone()),
            Self::Str(s) => String::from_utf8(s.clone()).ok(),
            Self::List(_) => None,
        }
    }

    pub fn is_atom(&self, name: &str) -> bool {
        self.atom().is_some_and(|a| a.eq_ignore_ascii_case(name))
    }
}

/// Read one frame: a line, and every literal it embeds, raw. `None` at a clean end of
/// stream. When `continuation` is given (reading from a client), a synchronising literal
/// gets a `+` before marshal reads it, as the protocol requires.
pub async fn read_message<R, W>(
    reader: &mut R,
    mut continuation: Option<&mut W>,
    limits: Limits,
) -> io::Result<Option<Vec<u8>>>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut out = Vec::new();
    let mut line_len = 0usize;
    loop {
        let start = out.len();
        let n =
            read_line_bounded(reader, &mut out, limits.max_line.saturating_sub(line_len)).await?;
        if n == 0 {
            if out.is_empty() {
                return Ok(None);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "connection closed mid-command",
            ));
        }
        line_len += n;
        let Some((size, sync)) = trailing_literal(&out[start..]) else {
            return Ok(Some(out));
        };
        if size > limits.max_literal {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("literal of {size} bytes exceeds the {} byte limit", limits.max_literal),
            ));
        }
        if sync && let Some(w) = continuation.as_mut() {
            w.write_all(b"+ Ready for literal data\r\n").await?;
            w.flush().await?;
        }
        let at = out.len();
        out.resize(at + size, 0);
        reader.read_exact(&mut out[at..]).await?;
    }
}

async fn read_line_bounded<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max: usize,
) -> io::Result<usize> {
    let mut total = 0;
    loop {
        let buf = reader.fill_buf().await?;
        if buf.is_empty() {
            return Ok(total);
        }
        let (used, done) = match buf.iter().position(|&b| b == b'\n') {
            Some(i) => (i + 1, true),
            None => (buf.len(), false),
        };
        if total + used > max {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "line too long"));
        }
        out.extend_from_slice(&buf[..used]);
        reader.consume(used);
        total += used;
        if done {
            return Ok(total);
        }
    }
}

/// `{n}\r\n` or `{n+}\r\n` at the end of a line: the size and whether it synchronises.
fn trailing_literal(line: &[u8]) -> Option<(usize, bool)> {
    let line = line.strip_suffix(b"\r\n").or_else(|| line.strip_suffix(b"\n"))?;
    let line = line.strip_suffix(b"}")?;
    let open = line.iter().rposition(|&b| b == b'{')?;
    let inner = &line[open + 1..];
    let (digits, sync) = match inner.strip_suffix(b"+") {
        Some(d) => (d, false),
        None => (inner, true),
    };
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) || digits.len() > 12 {
        return None;
    }
    std::str::from_utf8(digits).ok()?.parse().ok().map(|n| (n, sync))
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("malformed at byte {at}: {what}")]
pub struct ParseError {
    pub at: usize,
    pub what: &'static str,
}

/// Tokenise a whole frame (as [`read_message`] returns it), excluding the final CRLF.
pub fn parse(raw: &[u8]) -> Result<Vec<Token>, ParseError> {
    let mut p = Parser { raw, at: 0 };
    let tokens = p.sequence(false)?;
    p.skip_spaces();
    match &raw[p.at..] {
        b"" | b"\r\n" | b"\n" => Ok(tokens),
        _ => Err(ParseError { at: p.at, what: "trailing data" }),
    }
}

struct Parser<'a> {
    raw: &'a [u8],
    at: usize,
}

impl Parser<'_> {
    fn err(&self, what: &'static str) -> ParseError {
        ParseError { at: self.at, what }
    }

    fn peek(&self) -> Option<u8> {
        self.raw.get(self.at).copied()
    }

    fn skip_spaces(&mut self) {
        while self.peek() == Some(b' ') {
            self.at += 1;
        }
    }

    fn sequence(&mut self, in_list: bool) -> Result<Vec<Token>, ParseError> {
        let mut tokens = Vec::new();
        loop {
            self.skip_spaces();
            match self.peek() {
                None | Some(b'\r' | b'\n') => {
                    return if in_list { Err(self.err("unclosed list")) } else { Ok(tokens) };
                }
                Some(b')') => {
                    if in_list {
                        self.at += 1;
                        return Ok(tokens);
                    }
                    return Err(self.err("unbalanced ')'"));
                }
                Some(b'(') => {
                    self.at += 1;
                    tokens.push(Token::List(self.sequence(true)?));
                }
                Some(b'"') => tokens.push(Token::Str(self.quoted()?)),
                Some(b'{') => tokens.push(Token::Str(self.literal()?)),
                Some(_) => tokens.push(Token::Atom(self.atom()?)),
            }
        }
    }

    fn quoted(&mut self) -> Result<Vec<u8>, ParseError> {
        self.at += 1;
        let mut out = Vec::new();
        loop {
            match self.peek() {
                None | Some(b'\r' | b'\n') => return Err(self.err("unterminated string")),
                Some(b'"') => {
                    self.at += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    let escaped = self.raw.get(self.at + 1).copied();
                    match escaped {
                        Some(c @ (b'"' | b'\\')) => out.push(c),
                        _ => return Err(self.err("bad escape")),
                    }
                    self.at += 2;
                }
                Some(c) => {
                    out.push(c);
                    self.at += 1;
                }
            }
        }
    }

    fn literal(&mut self) -> Result<Vec<u8>, ParseError> {
        let close = self.raw[self.at..]
            .iter()
            .position(|&b| b == b'}')
            .ok_or_else(|| self.err("unterminated literal size"))?;
        let inner = &self.raw[self.at + 1..self.at + close];
        let digits = inner.strip_suffix(b"+").unwrap_or(inner);
        let size: usize = std::str::from_utf8(digits)
            .ok()
            .and_then(|d| d.parse().ok())
            .ok_or_else(|| self.err("bad literal size"))?;
        self.at += close + 1;
        if self.raw.get(self.at..self.at + 2) == Some(b"\r\n") {
            self.at += 2;
        } else if self.peek() == Some(b'\n') {
            self.at += 1;
        } else {
            return Err(self.err("literal size not followed by CRLF"));
        }
        let data =
            self.raw.get(self.at..self.at + size).ok_or_else(|| self.err("short literal"))?;
        self.at += size;
        Ok(data.to_vec())
    }

    /// An atom, where a `[` opens a section that runs to its matching `]` regardless of
    /// spaces and parentheses inside: `BODY[HEADER.FIELDS (FROM TO)]<0.512>` is one token,
    /// as is a response code like `[UIDVALIDITY 3]`.
    fn atom(&mut self) -> Result<String, ParseError> {
        let start = self.at;
        let mut depth = 0usize;
        while let Some(c) = self.peek() {
            match c {
                b'[' => depth += 1,
                b']' if depth > 0 => depth -= 1,
                b'\r' | b'\n' => break,
                b' ' | b'(' | b')' | b'"' | b'{' if depth == 0 => break,
                _ => {}
            }
            self.at += 1;
        }
        if depth > 0 {
            return Err(self.err("unclosed '['"));
        }
        if self.at == start {
            return Err(self.err("empty atom"));
        }
        String::from_utf8(self.raw[start..self.at].to_vec()).map_err(|_| self.err("non-UTF-8 atom"))
    }
}

/// Write `bytes` as an IMAP string: quoted when that is safe, a literal otherwise. Only for
/// server-to-client data, where a literal needs no continuation.
pub fn push_string(out: &mut Vec<u8>, bytes: &[u8]) {
    let quotable = bytes.len() < 1024 && bytes.iter().all(|&b| (0x20..0x7f).contains(&b));
    if quotable {
        out.push(b'"');
        for &b in bytes {
            if b == b'"' || b == b'\\' {
                out.push(b'\\');
            }
            out.push(b);
        }
        out.push(b'"');
    } else {
        out.extend_from_slice(format!("{{{}}}\r\n", bytes.len()).as_bytes());
        out.extend_from_slice(bytes);
    }
}

pub fn push_nstring(out: &mut Vec<u8>, bytes: Option<&[u8]>) {
    match bytes {
        Some(b) => push_string(out, b),
        None => out.extend_from_slice(b"NIL"),
    }
}

/// Re-serialise tokens for sending to the upstream server. Strings that cannot be quoted
/// become synchronising literals, which the upstream client sends one segment at a time.
pub fn to_segments(tokens: &[Token]) -> Vec<Segment> {
    let mut segments = vec![Segment::Text(Vec::new())];
    write_tokens(tokens, &mut segments);
    segments
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Segment {
    Text(Vec<u8>),
    Literal(Vec<u8>),
}

fn text(segments: &mut Vec<Segment>) -> &mut Vec<u8> {
    if !matches!(segments.last(), Some(Segment::Text(_))) {
        segments.push(Segment::Text(Vec::new()));
    }
    match segments.last_mut() {
        Some(Segment::Text(t)) => t,
        _ => unreachable!("just pushed a text segment"),
    }
}

fn write_tokens(tokens: &[Token], segments: &mut Vec<Segment>) {
    for (i, token) in tokens.iter().enumerate() {
        if i > 0 {
            text(segments).push(b' ');
        }
        match token {
            Token::Atom(a) => text(segments).extend_from_slice(a.as_bytes()),
            Token::List(items) => {
                text(segments).push(b'(');
                write_tokens(items, segments);
                text(segments).push(b')');
            }
            Token::Str(bytes) => {
                let quotable =
                    bytes.len() < 1024 && bytes.iter().all(|&b| (0x20..0x7f).contains(&b));
                if quotable {
                    let mut q = Vec::new();
                    push_string(&mut q, bytes);
                    text(segments).extend_from_slice(&q);
                } else {
                    text(segments).extend_from_slice(format!("{{{}}}", bytes.len()).as_bytes());
                    segments.push(Segment::Literal(bytes.clone()));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn atom(s: &str) -> Token {
        Token::Atom(s.into())
    }

    #[test]
    fn parses_commands_with_sections_lists_and_literals() {
        let raw =
            b"a1 UID FETCH 1:* (UID BODY.PEEK[HEADER.FIELDS (FROM SUBJECT)]<0.512> FLAGS)\r\n";
        let tokens = parse(raw).unwrap();
        assert_eq!(
            tokens,
            vec![
                atom("a1"),
                atom("UID"),
                atom("FETCH"),
                atom("1:*"),
                Token::List(vec![
                    atom("UID"),
                    atom("BODY.PEEK[HEADER.FIELDS (FROM SUBJECT)]<0.512>"),
                    atom("FLAGS")
                ])
            ]
        );
        let raw = b"a2 LOGIN \"me\\\"x\" {3}\r\npw!\r\n";
        assert_eq!(
            parse(raw).unwrap(),
            vec![
                atom("a2"),
                atom("LOGIN"),
                Token::Str(b"me\"x".to_vec()),
                Token::Str(b"pw!".to_vec())
            ]
        );
        let raw = b"* 1 FETCH (UID 7 BODY[] {5}\r\nhello FLAGS (\\Seen))\r\n";
        let tokens = parse(raw).unwrap();
        assert_eq!(
            tokens[3],
            Token::List(vec![
                atom("UID"),
                atom("7"),
                atom("BODY[]"),
                Token::Str(b"hello".to_vec()),
                atom("FLAGS"),
                Token::List(vec![atom("\\Seen")])
            ])
        );
    }

    #[test]
    fn malformed_frames_are_errors() {
        assert!(parse(b"a1 (unclosed\r\n").is_err());
        assert!(parse(b"a1 \"unterminated\r\n").is_err());
        assert!(parse(b"a1 BODY[open\r\n").is_err());
        assert!(parse(b"a1 {10}\r\nshort\r\n").is_err());
    }

    #[tokio::test]
    async fn reads_frames_with_literals_and_sends_continuations() {
        let input = b"a1 LOGIN {2}\r\nme {3+}\r\npw!\r\na2 NOOP\r\n".to_vec();
        let mut reader = tokio::io::BufReader::new(&input[..]);
        let mut writer = Vec::new();
        let limits = Limits { max_line: 1024, max_literal: 1024 };
        let first = read_message(&mut reader, Some(&mut writer), limits).await.unwrap().unwrap();
        assert_eq!(first, b"a1 LOGIN {2}\r\nme {3+}\r\npw!\r\n");
        assert_eq!(writer, b"+ Ready for literal data\r\n", "only the synchronising literal");
        let second = read_message(&mut reader, Some(&mut writer), limits).await.unwrap().unwrap();
        assert_eq!(second, b"a2 NOOP\r\n");
        assert!(read_message(&mut reader, Some(&mut writer), limits).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn limits_are_enforced() {
        let limits = Limits { max_line: 16, max_literal: 4 };
        let mut sink = Vec::new();
        let long = b"a1 NOOP xxxxxxxxxxxxxxxxxxxxxxxx\r\n".to_vec();
        assert!(
            read_message(&mut tokio::io::BufReader::new(&long[..]), Some(&mut sink), limits)
                .await
                .is_err()
        );
        let big = b"a1 X {5}\r\n12345\r\n".to_vec();
        assert!(
            read_message(&mut tokio::io::BufReader::new(&big[..]), Some(&mut sink), limits)
                .await
                .is_err()
        );
    }

    #[test]
    fn serialises_strings_as_quoted_or_literal() {
        let segments = to_segments(&[
            atom("A"),
            Token::Str(b"plain".to_vec()),
            Token::Str(b"line\r\nbreak".to_vec()),
        ]);
        assert_eq!(
            segments,
            vec![
                Segment::Text(b"A \"plain\" {11}".to_vec()),
                Segment::Literal(b"line\r\nbreak".to_vec())
            ]
        );
    }
}
