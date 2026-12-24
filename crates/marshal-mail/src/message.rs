//! The parts of a message the filter reasons about, decoded once.
//!
//! The classifier, the rules and the redactor all want the same things: who sent it, what
//! it is called, its readable text, and what is attached. Parsing MIME is the expensive and
//! fiddly part, so it happens once here and everything downstream works on plain strings.

use mail_parser::{Address, Message, MessageParser, MimeHeaders};

/// How deep forwarded messages are followed. A message attached inside a message is the
/// classic way a password reset ends up in an ordinary-looking thread, so they are read; a
/// bound stops a crafted message from nesting without end.
const MAX_NESTING: usize = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachmentInfo {
    pub name: Option<String>,
    pub content_type: String,
    pub size: usize,
}

#[derive(Debug, Clone, Default)]
pub struct MailView {
    /// The `From` address, lowercased. `None` when absent or unparseable.
    pub from: Option<String>,
    pub from_name: Option<String>,
    pub to: Vec<String>,
    pub subject: String,
    /// Readable text of every text part, HTML converted to text, followed by the text of
    /// any attached messages.
    pub text: String,
    pub attachments: Vec<AttachmentInfo>,
}

impl MailView {
    /// `None` when the bytes are not a message at all; the caller withholds those.
    pub fn parse(raw: &[u8]) -> Option<Self> {
        let message = MessageParser::default().parse(raw)?;
        let mut view = Self::default();
        if let Some(addr) = message.from().and_then(Address::first) {
            view.from = addr.address().map(str::to_ascii_lowercase);
            view.from_name = addr.name().map(str::to_owned);
        }
        view.to = addresses(message.to());
        view.subject = message.subject().unwrap_or_default().to_owned();
        collect(&message, &mut view, 0);
        Some(view)
    }
}

fn addresses(address: Option<&Address<'_>>) -> Vec<String> {
    address
        .map(|a| a.iter().filter_map(|addr| addr.address()).map(str::to_ascii_lowercase).collect())
        .unwrap_or_default()
}

fn collect(message: &Message<'_>, view: &mut MailView, depth: usize) {
    for index in 0..message.text_body_count() {
        if let Some(text) = message.body_text(index) {
            if !view.text.is_empty() {
                view.text.push_str("\n\n");
            }
            view.text.push_str(text.trim());
        }
    }
    for part in message.attachments() {
        if let Some(inner) = part.message()
            && depth < MAX_NESTING
        {
            view.text.push_str("\n\n--- attached message ---\n");
            if let Some(from) = inner.from().and_then(Address::first).and_then(|a| a.address()) {
                view.text.push_str("From: ");
                view.text.push_str(from);
                view.text.push('\n');
            }
            if let Some(subject) = inner.subject() {
                view.text.push_str("Subject: ");
                view.text.push_str(subject);
                view.text.push('\n');
            }
            collect(inner, view, depth + 1);
        }
        let content_type = part
            .content_type()
            .map(|ct| match ct.subtype() {
                Some(sub) => format!("{}/{}", ct.ctype(), sub),
                None => ct.ctype().to_owned(),
            })
            .unwrap_or_else(|| "application/octet-stream".into());
        view.attachments.push(AttachmentInfo {
            name: part.attachment_name().map(str::to_owned),
            content_type: content_type.to_ascii_lowercase(),
            size: part.len(),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_headers_text_and_attachments() {
        let raw = b"From: \"Bank\" <Alerts@Bank.example>\r\nTo: me@example.com\r\nSubject: Statement\r\n\
MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n\
Content-Type: text/plain; charset=utf-8\r\n\r\nYour statement is ready.\r\n--b\r\n\
Content-Type: application/pdf; name=\"statement.pdf\"\r\nContent-Disposition: attachment; filename=\"statement.pdf\"\r\n\
Content-Transfer-Encoding: base64\r\n\r\nJVBERi0=\r\n--b--\r\n";
        let view = MailView::parse(raw).unwrap();
        assert_eq!(view.from.as_deref(), Some("alerts@bank.example"));
        assert_eq!(view.from_name.as_deref(), Some("Bank"));
        assert_eq!(view.to, vec!["me@example.com"]);
        assert_eq!(view.subject, "Statement");
        assert!(view.text.contains("Your statement is ready."));
        assert_eq!(view.attachments.len(), 1);
        assert_eq!(view.attachments[0].name.as_deref(), Some("statement.pdf"));
        assert_eq!(view.attachments[0].content_type, "application/pdf");
    }

    #[test]
    fn html_only_mail_becomes_text() {
        let raw = b"From: a@example.com\r\nSubject: Hi\r\nContent-Type: text/html\r\n\r\n<p>Hello <b>there</b></p>\r\n";
        let view = MailView::parse(raw).unwrap();
        assert!(view.text.contains("Hello"), "{:?}", view.text);
        assert!(!view.text.contains("<b>"));
    }

    #[test]
    fn forwarded_messages_are_read() {
        let raw = b"From: friend@example.com\r\nSubject: Fwd\r\nMIME-Version: 1.0\r\n\
Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nsee below\r\n--b\r\n\
Content-Type: message/rfc822\r\n\r\nFrom: no-reply@accounts.example\r\nSubject: Reset your password\r\n\r\nUse code 482913\r\n--b--\r\n";
        let view = MailView::parse(raw).unwrap();
        assert!(view.text.contains("Reset your password"), "{:?}", view.text);
        assert!(view.text.contains("482913"));
    }
}
