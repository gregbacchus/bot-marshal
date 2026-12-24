//! The IMAP listener agents use to read mail through marshal.
//!
//! An agent logs in to marshal, not to the mailbox. marshal holds the mailbox password,
//! connects to the real server itself, and answers the agent's commands with what
//! [`marshal_mail::MailFilter`] allows: the original message, a redacted rebuild, or a
//! placeholder that explains why the message was withheld. The mailbox is read-only to the
//! agent apart from saving moderated drafts. See ADR-0046.

pub mod fetch;
pub mod proto;
pub mod server;
pub mod session;
pub mod upstream;

pub use server::{BuildError, ImapServer, source_label};
