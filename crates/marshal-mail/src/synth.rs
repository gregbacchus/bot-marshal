//! The messages an agent is served in place of the original.
//!
//! Both are plain single-part `text/plain` messages. That is a deliberate simplification:
//! every IMAP fetch item (size, envelope, body structure, any section) can be answered from
//! them without a general MIME writer, and there is no structure left in which a removed part
//! could survive by accident.

use mail_parser::MessageParser;
use marshal_core::encoding::base64_encode;

use crate::filter::Notice;
use crate::message::AttachmentInfo;

/// Headers copied from the original into a redacted message, so threading and display still
/// work. `Subject` is not here: it is redacted like the body and written separately.
const KEPT_HEADERS: &[&str] =
    &["Date", "From", "To", "Cc", "Reply-To", "Message-ID", "In-Reply-To", "References"];

/// A message that says the original was withheld, why, and what to do about it. Keeps the
/// original `Date` so the agent's view of the mailbox still sorts correctly, and the subject
/// only when the filter has cleared it; nothing else of the original survives.
pub fn placeholder(raw: &[u8], content_id: &str, notice: &Notice) -> Vec<u8> {
    let date = MessageParser::default()
        .parse(raw)
        .and_then(|m| m.header_raw("Date").map(clean_header_value));
    let mut out = String::new();
    if let Some(date) = date {
        out.push_str(&format!("Date: {date}\r\n"));
    }
    out.push_str("From: bot-marshal <withheld@bot-marshal.invalid>\r\n");
    let subject = match &notice.subject {
        Some(subject) => format!("[Withheld] {subject}"),
        None => "[Withheld by bot-marshal]".into(),
    };
    out.push_str(&format!("Subject: {}\r\n", encode_word(&subject)));
    out.push_str(&format!("Message-ID: <{content_id}@withheld.bot-marshal.invalid>\r\n"));
    out.push_str("X-Bot-Marshal: withheld\r\n");
    let body = format!(
        "bot-marshal withheld the content of this message.\n\n\
         Reason: {}.\n\n\
         If you need this message, ask the mailbox owner to provide its content, and explain \
         why access is justified.\n\n\
         This attempt to access the message has been logged.\n",
        notice.reason
    );
    push_text_body(&mut out, &body);
    out.into_bytes()
}

/// The original's headers and redacted text, with every attachment reduced to a line.
pub fn redacted(raw: &[u8], subject: &str, text: &str, attachments: &[AttachmentInfo]) -> Vec<u8> {
    let parsed = MessageParser::default().parse(raw);
    let mut out = String::new();
    if let Some(message) = &parsed {
        for name in KEPT_HEADERS {
            if let Some(value) = message.header_raw(*name) {
                out.push_str(&format!("{name}: {}\r\n", clean_header_value(value)));
            }
        }
    }
    out.push_str(&format!("Subject: {}\r\n", encode_word(subject)));
    out.push_str("X-Bot-Marshal: redacted\r\n");
    let mut body = text.to_owned();
    if !attachments.is_empty() {
        body.push_str("\n\n[bot-marshal removed ");
        body.push_str(&attachments.len().to_string());
        body.push_str(if attachments.len() == 1 { " attachment" } else { " attachments" });
        body.push(':');
        for attachment in attachments {
            body.push_str("\n- ");
            body.push_str(attachment.name.as_deref().unwrap_or("(unnamed)"));
            body.push_str(&format!(" ({}, {} bytes)", attachment.content_type, attachment.size));
        }
        body.push(']');
    }
    body.push('\n');
    push_text_body(&mut out, &body);
    out.into_bytes()
}

/// MIME headers and a base64 body. Base64 rather than 8bit so no line-length or charset rule
/// can be broken by whatever text the original contained.
fn push_text_body(out: &mut String, body: &str) {
    out.push_str("MIME-Version: 1.0\r\n");
    out.push_str("Content-Type: text/plain; charset=utf-8\r\n");
    out.push_str("Content-Transfer-Encoding: base64\r\n\r\n");
    let body = body.replace("\r\n", "\n").replace('\n', "\r\n");
    let encoded = base64_encode(body.as_bytes());
    for line in encoded.as_bytes().chunks(76) {
        out.push_str(std::str::from_utf8(line).expect("base64 is ascii"));
        out.push_str("\r\n");
    }
}

/// A raw header value made safe to copy: surrounding whitespace removed, and any line break
/// that is not a fold (a break followed by a space or tab) turned into a space, so a value
/// cannot end the header and start another.
fn clean_header_value(raw: &str) -> String {
    let normalized = raw.trim().replace("\r\n", "\n");
    let mut out = String::with_capacity(normalized.len());
    let mut chars = normalized.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\n' if matches!(chars.peek(), Some(' ' | '\t')) => out.push_str("\r\n"),
            '\n' | '\r' => out.push(' '),
            _ => out.push(c),
        }
    }
    out
}

/// RFC 2047 encoded-word for a non-ASCII subject; plain ASCII is written as is, with line
/// breaks removed.
fn encode_word(text: &str) -> String {
    let flat: String = text.chars().map(|c| if c == '\r' || c == '\n' { ' ' } else { c }).collect();
    if flat.is_ascii() && !flat.contains("=?") {
        flat
    } else {
        format!("=?utf-8?B?{}?=", base64_encode(flat.as_bytes()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::MailView;

    #[test]
    fn placeholder_keeps_only_the_date_and_a_cleared_subject() {
        let raw = b"Date: Tue, 1 Dec 2026 10:00:00 +1300\r\nFrom: no-reply@accounts.example\r\n\
Subject: Your code 482913\r\n\r\nUse 482913 to sign in\r\n";
        let hidden = Notice { reason: "it appears to contain sign-in codes".into(), subject: None };
        let out = placeholder(raw, "abc123", &hidden);
        let text = String::from_utf8(out.clone()).unwrap();
        assert!(text.starts_with("Date: Tue, 1 Dec 2026 10:00:00 +1300\r\n"));
        assert!(!text.contains("482913"));
        assert!(!text.contains("accounts.example"));
        let view = MailView::parse(&out).unwrap();
        assert_eq!(view.subject, "[Withheld by bot-marshal]");
        assert!(view.text.contains("Reason: it appears to contain sign-in codes."));
        assert!(view.text.contains("ask the mailbox owner"));
        assert!(view.text.contains("has been logged"));

        let shown = Notice { reason: "x".into(), subject: Some("Quarterly statement".into()) };
        let view = MailView::parse(&placeholder(raw, "abc123", &shown)).unwrap();
        assert_eq!(view.subject, "[Withheld] Quarterly statement");
    }

    #[test]
    fn redacted_message_round_trips_and_drops_attachments() {
        let raw = b"Date: Tue, 1 Dec 2026 10:00:00 +1300\r\nFrom: Shop <orders@shop.example>\r\n\
To: me@example.com\r\nMessage-ID: <1@shop.example>\r\nSubject: Order\r\n\r\nbody\r\n";
        let attachments = vec![AttachmentInfo {
            name: Some("invoice.pdf".into()),
            content_type: "application/pdf".into(),
            size: 1200,
        }];
        let out = redacted(raw, "Commande reçue", "Your order shipped.", &attachments);
        let view = MailView::parse(&out).unwrap();
        assert_eq!(view.subject, "Commande reçue");
        assert_eq!(view.from.as_deref(), Some("orders@shop.example"));
        assert!(view.text.contains("Your order shipped."));
        assert!(view.text.contains("invoice.pdf (application/pdf, 1200 bytes)"));
        assert!(view.attachments.is_empty());
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("Message-ID: <1@shop.example>\r\n"));
        assert!(text.lines().all(|l| l.len() <= 998));
    }

    #[test]
    fn header_values_cannot_inject_headers() {
        assert_eq!(clean_header_value(" a\r\n b "), "a\r\n b");
        assert_eq!(clean_header_value("a\nX-Evil: 1"), "a X-Evil: 1");
        assert_eq!(encode_word("a\r\nBcc: x"), "a  Bcc: x");
    }
}
