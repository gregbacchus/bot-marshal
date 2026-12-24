//! FETCH: which items were asked for, and answering them from a message marshal built.
//!
//! A redacted message and a placeholder are both single-part `text/plain` messages (see
//! `marshal_mail::synth`), so every item can be computed from their bytes here without a
//! general MIME model. Messages served unchanged are fetched from the upstream server with
//! the agent's own item list instead, so their answers are exactly the server's.

use mail_parser::{Address, MessageParser};

use crate::proto::{Token, push_nstring, push_string};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Item {
    Uid,
    Flags,
    InternalDate,
    Size,
    Envelope,
    /// `BODY` without a section: the non-extensible body structure.
    Body,
    BodyStructure,
    /// `BODY[...]`, `BODY.PEEK[...]` and the `RFC822*` forms.
    Section {
        name: String,
        section: Section,
        partial: Option<(usize, usize)>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Section {
    Full,
    Header,
    Text,
    HeaderFields {
        names: Vec<String>,
        not: bool,
    },
    /// A numbered part path, with an optional `MIME`/`HEADER`/`TEXT` tail.
    Part {
        path: Vec<u32>,
        tail: Option<String>,
    },
}

impl Item {
    /// Whether answering it reveals anything of the message. Only flags, UID and the
    /// arrival date do not, and those are served straight from the upstream server.
    pub fn is_content(&self) -> bool {
        !matches!(self, Self::Uid | Self::Flags | Self::InternalDate)
    }
}

/// Parse a FETCH item list: a macro, one item, or a parenthesised list. `None` for anything
/// marshal does not serve, which the caller answers with `BAD`.
pub fn parse_items(token: &Token) -> Option<Vec<Item>> {
    let items = match token {
        Token::Atom(a) => match a.to_ascii_uppercase().as_str() {
            "ALL" => vec![Item::Flags, Item::InternalDate, Item::Size, Item::Envelope],
            "FAST" => vec![Item::Flags, Item::InternalDate, Item::Size],
            "FULL" => vec![Item::Flags, Item::InternalDate, Item::Size, Item::Envelope, Item::Body],
            _ => vec![parse_item(a)?],
        },
        Token::List(list) => {
            list.iter().map(|t| t.atom().and_then(parse_item)).collect::<Option<Vec<_>>>()?
        }
        Token::Str(_) => return None,
    };
    (!items.is_empty()).then_some(items)
}

fn parse_item(atom: &str) -> Option<Item> {
    let upper = atom.to_ascii_uppercase();
    Some(match upper.as_str() {
        "UID" => Item::Uid,
        "FLAGS" => Item::Flags,
        "INTERNALDATE" => Item::InternalDate,
        "RFC822.SIZE" => Item::Size,
        "ENVELOPE" => Item::Envelope,
        "BODY" => Item::Body,
        "BODYSTRUCTURE" => Item::BodyStructure,
        "RFC822" => Item::Section { name: "RFC822".into(), section: Section::Full, partial: None },
        "RFC822.HEADER" => {
            Item::Section { name: "RFC822.HEADER".into(), section: Section::Header, partial: None }
        }
        "RFC822.TEXT" => {
            Item::Section { name: "RFC822.TEXT".into(), section: Section::Text, partial: None }
        }
        _ => {
            let rest = upper.strip_prefix("BODY.PEEK[").or_else(|| upper.strip_prefix("BODY["))?;
            let close = rest.rfind(']')?;
            // Keep the agent's own spelling of the section for the response name.
            let offset = atom.len() - rest.len();
            let spec = &atom[offset..offset + close];
            let section = parse_section(&rest[..close])?;
            let tail = &rest[close + 1..];
            let partial = if tail.is_empty() {
                None
            } else {
                let inner = tail.strip_prefix('<')?.strip_suffix('>')?;
                let (start, len) = inner.split_once('.')?;
                Some((start.parse().ok()?, len.parse().ok()?))
            };
            Item::Section { name: format!("BODY[{spec}]"), section, partial }
        }
    })
}

fn parse_section(spec: &str) -> Option<Section> {
    let spec = spec.trim();
    if spec.is_empty() {
        return Some(Section::Full);
    }
    if spec == "HEADER" {
        return Some(Section::Header);
    }
    if spec == "TEXT" {
        return Some(Section::Text);
    }
    for (prefix, not) in [("HEADER.FIELDS.NOT", true), ("HEADER.FIELDS", false)] {
        if let Some(list) = spec.strip_prefix(prefix) {
            let list = list.trim().strip_prefix('(')?.strip_suffix(')')?;
            let names = list
                .split_whitespace()
                .map(|n| n.trim_matches('"').to_ascii_lowercase())
                .collect::<Vec<_>>();
            return (!names.is_empty()).then_some(Section::HeaderFields { names, not });
        }
    }
    let mut path = Vec::new();
    let mut tail = None;
    for part in spec.split('.') {
        match part.parse::<u32>() {
            Ok(n) if tail.is_none() && n > 0 => path.push(n),
            _ if tail.is_none()
                && !path.is_empty()
                && matches!(part, "MIME" | "HEADER" | "TEXT") =>
            {
                tail = Some(part.to_owned());
            }
            _ => return None,
        }
    }
    Some(Section::Part { path, tail })
}

/// What marshal knows about one message apart from its content.
#[derive(Debug, Clone, Default)]
pub struct Meta {
    pub seq: u32,
    pub uid: u32,
    /// The `FLAGS (...)` list as the server sent it, re-serialised.
    pub flags: String,
    pub internal_date: String,
}

/// Build a `* seq FETCH (...)` response for a message marshal built.
pub fn respond(meta: &Meta, message: &[u8], items: &[Item], include_uid: bool) -> Vec<u8> {
    let mut parts: Vec<Vec<u8>> = Vec::new();
    let mut uid_done = false;
    for item in items {
        let mut out = Vec::new();
        match item {
            Item::Uid => {
                uid_done = true;
                out.extend_from_slice(format!("UID {}", meta.uid).as_bytes());
            }
            Item::Flags => out.extend_from_slice(format!("FLAGS {}", meta.flags).as_bytes()),
            Item::InternalDate => {
                out.extend_from_slice(b"INTERNALDATE ");
                push_string(&mut out, meta.internal_date.as_bytes());
            }
            Item::Size => {
                out.extend_from_slice(format!("RFC822.SIZE {}", message.len()).as_bytes())
            }
            Item::Envelope => {
                out.extend_from_slice(b"ENVELOPE ");
                envelope(&mut out, message);
            }
            Item::Body => {
                out.extend_from_slice(b"BODY ");
                structure(&mut out, message, false);
            }
            Item::BodyStructure => {
                out.extend_from_slice(b"BODYSTRUCTURE ");
                structure(&mut out, message, true);
            }
            Item::Section { name, section, partial } => {
                let data = section_bytes(message, section);
                out.extend_from_slice(name.as_bytes());
                let data = match partial {
                    Some((start, len)) => {
                        out.extend_from_slice(format!("<{start}>").as_bytes());
                        let from = (*start).min(data.len());
                        let to = from.saturating_add(*len).min(data.len());
                        data[from..to].to_vec()
                    }
                    None => data,
                };
                out.push(b' ');
                push_string(&mut out, &data);
            }
        }
        parts.push(out);
    }
    if include_uid && !uid_done {
        parts.insert(0, format!("UID {}", meta.uid).into_bytes());
    }
    let mut response = format!("* {} FETCH (", meta.seq).into_bytes();
    response.extend_from_slice(&parts.join(&b' '));
    response.extend_from_slice(b")\r\n");
    response
}

fn split(message: &[u8]) -> (&[u8], &[u8]) {
    match message.windows(4).position(|w| w == b"\r\n\r\n") {
        Some(i) => (&message[..i + 4], &message[i + 4..]),
        None => (message, b""),
    }
}

/// Header lines, each with its continuation lines.
fn header_lines(header: &[u8]) -> Vec<&[u8]> {
    let mut lines: Vec<&[u8]> = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i + 1 < header.len() {
        if &header[i..i + 2] == b"\r\n" {
            let next = header.get(i + 2).copied();
            if !matches!(next, Some(b' ' | b'\t')) {
                if i > start {
                    lines.push(&header[start..i + 2]);
                }
                start = i + 2;
            }
            i += 2;
        } else {
            i += 1;
        }
    }
    lines
}

fn section_bytes(message: &[u8], section: &Section) -> Vec<u8> {
    let (header, body) = split(message);
    match section {
        Section::Full => message.to_vec(),
        Section::Header => header.to_vec(),
        Section::Text => body.to_vec(),
        Section::HeaderFields { names, not } => {
            let mut out = Vec::new();
            for line in header_lines(header) {
                let name = line.split(|&b| b == b':').next().unwrap_or_default();
                let name = String::from_utf8_lossy(name).trim().to_ascii_lowercase();
                if names.contains(&name) != *not {
                    out.extend_from_slice(line);
                }
            }
            out.extend_from_slice(b"\r\n");
            out
        }
        // A built message has exactly one part, which is its body.
        Section::Part { path, tail } if path == &[1] => match tail.as_deref() {
            None => body.to_vec(),
            Some("MIME") => {
                let mut out = Vec::new();
                for line in header_lines(header) {
                    if line.len() > 8 && line[..8].eq_ignore_ascii_case(b"content-") {
                        out.extend_from_slice(line);
                    }
                }
                out.extend_from_slice(b"\r\n");
                out
            }
            Some(_) => Vec::new(),
        },
        Section::Part { .. } => Vec::new(),
    }
}

fn structure(out: &mut Vec<u8>, message: &[u8], extensible: bool) {
    let (_, body) = split(message);
    let lines = body.windows(2).filter(|w| w == b"\r\n").count();
    out.extend_from_slice(
        format!(
            "(\"TEXT\" \"PLAIN\" (\"CHARSET\" \"utf-8\") NIL NIL \"BASE64\" {} {}",
            body.len(),
            lines
        )
        .as_bytes(),
    );
    if extensible {
        out.extend_from_slice(b" NIL NIL NIL NIL");
    }
    out.push(b')');
}

fn envelope(out: &mut Vec<u8>, message: &[u8]) {
    let parsed = MessageParser::default().parse(message);
    let raw = |name: &str| {
        parsed.as_ref().and_then(|m| m.header_raw(name)).map(|v| v.trim().as_bytes().to_vec())
    };
    out.push(b'(');
    push_nstring(out, raw("Date").as_deref());
    out.push(b' ');
    push_nstring(out, raw("Subject").as_deref());
    let from = parsed.as_ref().and_then(|m| m.from());
    let sender = parsed.as_ref().and_then(|m| m.sender()).or(from);
    let reply_to = parsed.as_ref().and_then(|m| m.reply_to()).or(from);
    for list in [
        from,
        sender,
        reply_to,
        parsed.as_ref().and_then(|m| m.to()),
        parsed.as_ref().and_then(|m| m.cc()),
        parsed.as_ref().and_then(|m| m.bcc()),
    ] {
        out.push(b' ');
        addresses(out, list);
    }
    out.push(b' ');
    push_nstring(out, raw("In-Reply-To").as_deref());
    out.push(b' ');
    push_nstring(out, raw("Message-ID").as_deref());
    out.push(b')');
}

fn addresses(out: &mut Vec<u8>, list: Option<&Address<'_>>) {
    let addrs: Vec<_> = list.map(|a| a.iter().collect()).unwrap_or_default();
    if addrs.is_empty() {
        out.extend_from_slice(b"NIL");
        return;
    }
    out.push(b'(');
    for addr in addrs {
        let (mailbox, host) = match addr.address().and_then(|a| a.rsplit_once('@')) {
            Some((m, h)) => (Some(m.as_bytes()), Some(h.as_bytes())),
            None => (addr.address().map(str::as_bytes), None),
        };
        out.push(b'(');
        push_nstring(out, addr.name().map(str::as_bytes));
        out.extend_from_slice(b" NIL ");
        push_nstring(out, mailbox);
        out.push(b' ');
        push_nstring(out, host);
        out.push(b')');
    }
    out.push(b')');
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::parse;

    const MSG: &[u8] = b"Date: Tue, 1 Dec 2026 10:00:00 +1300\r\nFrom: bot-marshal <withheld@bot-marshal.invalid>\r\n\
Subject: [Withheld by bot-marshal]\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\
Content-Transfer-Encoding: base64\r\n\r\naGVsbG8=\r\n";

    fn items(list: &str) -> Vec<Item> {
        let tokens = parse(format!("{list}\r\n").as_bytes()).unwrap();
        parse_items(&tokens[0]).unwrap()
    }

    #[test]
    fn parses_items_and_macros() {
        assert_eq!(items("FAST"), vec![Item::Flags, Item::InternalDate, Item::Size]);
        assert_eq!(
            items("(UID BODY.PEEK[HEADER.FIELDS (From Subject)]<0.100>)"),
            vec![
                Item::Uid,
                Item::Section {
                    name: "BODY[HEADER.FIELDS (From Subject)]".into(),
                    section: Section::HeaderFields {
                        names: vec!["from".into(), "subject".into()],
                        not: false
                    },
                    partial: Some((0, 100)),
                }
            ]
        );
        assert!(matches!(
            items("BODY[1.MIME]")[0],
            Item::Section { section: Section::Part { .. }, .. }
        ));
        let tokens = parse(b"(X-GM-LABELS)\r\n").unwrap();
        assert!(parse_items(&tokens[0]).is_none(), "unadvertised extensions are refused");
        let tokens = parse(b"BODY[0]\r\n").unwrap();
        assert!(parse_items(&tokens[0]).is_none());
    }

    #[test]
    fn answers_items_from_the_built_message() {
        let meta = Meta {
            seq: 3,
            uid: 42,
            flags: "(\\Seen)".into(),
            internal_date: "01-Dec-2026 10:00:00 +1300".into(),
        };
        let out = respond(
            &meta,
            MSG,
            &items("(FLAGS RFC822.SIZE BODY.PEEK[HEADER.FIELDS (SUBJECT)] BODYSTRUCTURE)"),
            true,
        );
        let text = String::from_utf8(out.clone()).unwrap();
        assert!(text.starts_with("* 3 FETCH (UID 42 FLAGS (\\Seen) RFC822.SIZE "), "{text}");
        assert!(
            text.contains(
                "BODY[HEADER.FIELDS (SUBJECT)] \"Subject: [Withheld by bot-marshal]\r\n\r\n\""
            ) || text.contains("BODY[HEADER.FIELDS (SUBJECT)] {"),
            "{text}"
        );
        assert!(text.contains("BODYSTRUCTURE (\"TEXT\" \"PLAIN\" (\"CHARSET\" \"utf-8\") NIL NIL \"BASE64\" 10 1 NIL NIL NIL NIL)"), "{text}");
        assert!(parse(&out).is_ok(), "the response is well-formed");

        let out = respond(&meta, MSG, &items("(BODY[1] BODY[]<0.4> ENVELOPE)"), false);
        let tokens = parse(&out).unwrap();
        let Token::List(list) = &tokens[3] else { panic!() };
        assert_eq!(list[1], Token::Str(b"aGVsbG8=\r\n".to_vec()));
        assert_eq!(list[2], Token::Atom("BODY[]<0>".into()));
        assert_eq!(list[3], Token::Str(b"Date".to_vec()));
        let Token::List(envelope) = &list[5] else { panic!() };
        assert_eq!(envelope[1], Token::Str(b"[Withheld by bot-marshal]".to_vec()));
        assert_eq!(
            envelope[2],
            Token::List(vec![Token::List(vec![
                Token::Str(b"bot-marshal".to_vec()),
                Token::Atom("NIL".into()),
                Token::Str(b"withheld".to_vec()),
                Token::Str(b"bot-marshal.invalid".to_vec()),
            ])])
        );
    }
}
