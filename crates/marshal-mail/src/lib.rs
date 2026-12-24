//! Deciding what an agent may read from a mailbox.
//!
//! An agent given a mailbox can read password resets, sign-in codes and identity documents
//! as easily as newsletters. This crate decides, per message, whether the agent sees it
//! whole, sees it with the dangerous parts removed, or sees only a placeholder saying it
//! was withheld. The IMAP listener that serves the result is built on top of it.
//!
//! # Shape of a decision
//!
//! 1. Deterministic [rules](rules) run first: senders and subjects that are always
//!    account-security mail. They can only withhold, never approve.
//! 2. A [classifier](classify) asks a System One decision model one yes/no question per
//!    restricted category, over the headers and the decoded text, chunked to fit.
//! 3. Deterministic [redaction](redact) then removes codes, tokenised links and card numbers
//!    from mail that is otherwise served.
//!
//! # Failing closed
//!
//! Every way a decision can go wrong ends in withholding: a message that will not parse, a
//! classifier that errors or times out, an answer that does not validate, or a message too
//! long to classify whole. Only a complete, valid classification below every threshold lets
//! a message through, and then only after redaction.
//!
//! Decisions are cached by message content. IMAP message content is immutable for a given
//! UID, and a content key also covers the same message seen in two mailboxes (Gmail's
//! labels), so one classification serves every view of it.

pub mod classify;
pub mod filter;
pub mod message;
pub mod redact;
pub mod rules;
pub mod synth;

pub use classify::{ClassifyError, MailClassifier, SystemOneMailClassifier};
pub use filter::{
    BuildError, MailFilter, Notice, Outcome, Reason, Verdict, WriteVerdict, validate_categories,
};
pub use message::{AttachmentInfo, MailView};
