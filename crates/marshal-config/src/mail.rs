//! The mail filter: what an agent may read from a mailbox marshal holds for it.
//!
//! This is the schema only. The behaviour lives in `marshal-mail`, and the IMAP listener that
//! serves filtered mail to an agent is configured separately once it exists.
//!
//! Every default here leans towards withholding. A message that cannot be classified, whose
//! classification fails, or that is too long to classify whole is withheld, not passed.

use std::time::Duration;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailFilterConfig {
    /// Deterministic checks that run before the model. They can only withhold or redact,
    /// never approve: a rule match is a reason to stop, not a reason to skip the model.
    #[serde(default)]
    pub rules: MailRules,
    pub classifier: MailClassifierConfig,
    /// The restricted kinds of mail. Each becomes one yes/no question to the model.
    #[serde(default = "default_categories")]
    pub categories: Vec<MailCategory>,
    #[serde(default)]
    pub redaction: MailRedaction,
    #[serde(default)]
    pub placeholder: MailPlaceholder,
    /// Decisions cached by message content, so re-reading a message costs nothing.
    #[serde(default = "default_cache_entries")]
    pub cache_entries: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailRules {
    /// Marshal's own list of senders and subjects that are always account-security mail
    /// (sign-in codes, password resets, security alerts from the large providers). On by
    /// default; turning it off leaves only the operator's lists and the model.
    #[serde(default = "yes")]
    pub builtin: bool,
    /// Sender addresses to withhold: `name@example.com`, `*@example.com`, or `example.com`
    /// (which also matches subdomains). Compared case-insensitively against the `From`
    /// address. Spoofable, which is fine for a rule that can only withhold.
    #[serde(default)]
    pub block_senders: Vec<String>,
    /// Case-insensitive regular expressions matched against the decoded subject.
    #[serde(default)]
    pub block_subjects: Vec<String>,
}

impl Default for MailRules {
    fn default() -> Self {
        Self { builtin: true, block_senders: Vec::new(), block_subjects: Vec::new() }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "dialect", rename_all = "snake_case", deny_unknown_fields)]
pub enum MailClassifierConfig {
    /// A System One decision service (`POST /v1/systemone`), such as a local Ollama.
    SystemOne {
        model: String,
        /// `http(s)://host[:port]`, without a path.
        base_url: String,
        #[serde(default)]
        api_key_env: Option<String>,
        /// Mail bodies go to this service. A non-loopback `base_url` is refused unless this
        /// is set, so mail never leaves the machine by accident.
        #[serde(default)]
        allow_remote: bool,
        /// A category triggers when the model's probability of "yes" reaches this. Low on
        /// purpose: a missed password reset costs more than a withheld newsletter.
        #[serde(default = "default_threshold")]
        threshold: f64,
        #[serde(default = "default_timeout", with = "crate::duration")]
        timeout: Duration,
        /// The message text is split into chunks of at most this many characters, each
        /// sent with the headers. The service never truncates, so an oversized request
        /// fails rather than being judged on part of the message.
        #[serde(default = "default_chunk_chars")]
        max_chunk_chars: usize,
        /// A message needing more chunks than this is withheld unclassified.
        #[serde(default = "default_max_chunks")]
        max_chunks: usize,
    },
    /// A model marshal runs itself, named under `decision.models`. Mail never leaves the
    /// process. The model reads a long chunk as overlapping windows, so a chunk is never
    /// judged on its beginning alone.
    Embedded {
        model: String,
        #[serde(default = "default_threshold")]
        threshold: f64,
        /// The message text is split into chunks of at most this many characters, each
        /// classified with the headers. A category's score is its highest over all chunks.
        #[serde(default = "default_chunk_chars")]
        max_chunk_chars: usize,
        /// A message needing more chunks than this is withheld unclassified.
        #[serde(default = "default_max_chunks")]
        max_chunks: usize,
    },
    /// No model: only the rules decide, so anything they do not match is served. Requires
    /// the acknowledgement because that is allow-by-default for unrecognised mail.
    RulesOnly { i_understand_unmatched_mail_is_allowed: bool },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailCategory {
    /// Short identifier, used as the question name and in audit records.
    pub name: String,
    /// How a placeholder describes this category to the agent ("sign-in or account
    /// security"). Defaults to the name with underscores as spaces.
    #[serde(default)]
    pub label: Option<String>,
    /// The yes/no question asked about each message, phrased so that "yes" means
    /// restricted.
    pub question: String,
    #[serde(default)]
    pub action: MailAction,
    /// Overrides the classifier's threshold for this category.
    #[serde(default)]
    pub threshold: Option<f64>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MailAction {
    /// Replace the whole message with a placeholder.
    #[default]
    Block,
    /// Serve the message with codes, sign-in links, card numbers and attachments removed.
    Redact,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailRedaction {
    /// Apply redaction to every served message, not only to ones a `redact` category
    /// matched. Cheap insurance against a model miss.
    #[serde(default = "yes")]
    pub always: bool,
    #[serde(default = "yes")]
    pub codes: bool,
    #[serde(default = "yes")]
    pub links: bool,
    #[serde(default = "yes")]
    pub card_numbers: bool,
    /// Remove attachments, keeping a line naming each one.
    #[serde(default = "yes")]
    pub attachments: bool,
}

impl Default for MailRedaction {
    fn default() -> Self {
        Self { always: true, codes: true, links: true, card_numbers: true, attachments: true }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailPlaceholder {
    /// Say why the message was withheld: the category's label, the rule, or the failure.
    #[serde(default = "yes")]
    pub reason: bool,
    /// Show the original subject, unless it is itself judged sensitive: a subject rule
    /// matched, it contains a code, link or card number, or the classifier flags the subject
    /// on its own. When that check cannot be made, the subject is hidden.
    #[serde(default = "yes")]
    pub subject: bool,
}

impl Default for MailPlaceholder {
    fn default() -> Self {
        Self { reason: true, subject: true }
    }
}

/// One mailbox an agent may write to with `APPEND`, and the checks a message must pass
/// before it is stored there. Nothing is writable unless it is listed, and each location
/// names its own checks: what is safe to save as a draft is not necessarily what is safe to
/// file somewhere else.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailWriteTarget {
    /// The mailbox name exactly as the server lists it.
    pub mailbox: String,
    /// Flags every stored message gets, such as `\Draft`. The agent's own flags and date
    /// are ignored.
    #[serde(default)]
    pub flags: Vec<String>,
    pub checks: MailWriteChecks,
}

/// A message failing any check is refused — never altered — so the agent knows what it
/// wrote is not what was stored.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailWriteChecks {
    /// Yes/no questions about the message; "yes" at or above the threshold refuses it. No
    /// default: name the questions this location needs, or `[]` for none. A category's
    /// `action` does not apply here.
    pub categories: Vec<MailCategory>,
    #[serde(default = "default_write_max_bytes")]
    pub max_bytes: usize,
    #[serde(default)]
    pub allow_attachments: bool,
    /// Refuse text containing something shaped like a sign-in code.
    #[serde(default = "yes")]
    pub codes: bool,
    /// Refuse text containing a payment card number.
    #[serde(default = "yes")]
    pub card_numbers: bool,
}

fn yes() -> bool {
    true
}
fn default_threshold() -> f64 {
    0.25
}
fn default_timeout() -> Duration {
    Duration::from_secs(10)
}
fn default_chunk_chars() -> usize {
    4000
}
fn default_max_chunks() -> usize {
    16
}
fn default_cache_entries() -> u64 {
    10_000
}
fn default_write_max_bytes() -> usize {
    256 * 1024
}

impl MailCategory {
    pub fn label(&self) -> String {
        self.label.clone().unwrap_or_else(|| self.name.replace('_', " "))
    }
}

fn category(name: &str, label: &str, question: &str) -> MailCategory {
    MailCategory {
        name: name.into(),
        label: Some(label.into()),
        question: question.into(),
        action: MailAction::Block,
        threshold: None,
    }
}

/// The categories used when the config names none.
pub fn default_categories() -> Vec<MailCategory> {
    vec![
        category(
            "account_security",
            "sign-in or account security",
            "Is this message about signing in to or securing an account: a password reset, a \
             sign-in or verification code, a magic sign-in link, two-factor setup, a recovery \
             code, or a new-sign-in or security alert?",
        ),
        category(
            "identity",
            "identity documents or numbers",
            "Does this message contain or request identity documents or identity numbers, \
             such as a passport, driver licence, national ID, tax or social security number, \
             or an identity verification check?",
        ),
        category(
            "financial_credentials",
            "bank or payment card details",
            "Does this message contain full bank account numbers, payment card numbers, \
             security codes, or credentials for a financial account?",
        ),
    ]
}

/// `listeners.imap`: the IMAP port agents use to read mail through marshal.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImapListener {
    /// A loopback `host:port`. The listener speaks plain IMAP (no TLS), so it refuses any
    /// address another machine could reach.
    pub listen: String,
    /// Mailboxes, by the name an agent logs in with.
    pub accounts: std::collections::BTreeMap<String, MailAccount>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailAccount {
    /// Variable in marshal's environment holding the password the agent logs in with. It
    /// opens this account through marshal only; it is not the mailbox password.
    pub login_token_env: String,
    pub upstream: MailUpstream,
    /// The mailboxes an agent may write to, each with its own checks. Empty, the default,
    /// means the account is entirely read-only.
    #[serde(default)]
    pub writes: Vec<MailWriteTarget>,
    pub filter: MailFilterConfig,
    /// Messages classified at once when a fetch needs several.
    #[serde(default = "default_classify_concurrency")]
    pub classify_concurrency: usize,
    /// A search on message content is answered only when every hit can be checked; above
    /// this many hits the agent is asked to narrow it.
    #[serde(default = "default_search_limit")]
    pub max_search_results: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailUpstream {
    pub host: String,
    #[serde(default = "default_imaps_port")]
    pub port: u16,
    #[serde(default)]
    pub security: MailSecurity,
    pub username: String,
    /// How marshal proves it is `username`. The agent never sees the credential.
    pub auth: MailAuth,
}

/// A SASL mechanism and where its credential comes from.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailAuth {
    pub mechanism: MailAuthMechanism,
    /// A secret source, in exactly the shape a `request_transforms.secrets[].source` takes:
    /// `{ type: env, var: ... }`, `{ type: file, ... }` or `{ type: oauth2, ... }`. Kept as
    /// a raw value here because the source schema lives with the code that builds sources.
    pub source: serde_json::Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MailAuthMechanism {
    /// `LOGIN` with the source's value as the password: an app password, or a local bridge.
    Login,
    /// `AUTHENTICATE XOAUTH2` with the source's value as an OAuth2 access token: Gmail,
    /// Microsoft 365 / Outlook.com, and others.
    Xoauth2,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MailSecurity {
    /// Implicit TLS, normally port 993.
    #[default]
    Tls,
    /// No encryption. Accepted only for a loopback server: a local bridge or a test server.
    Plain,
}

fn default_classify_concurrency() -> usize {
    4
}
fn default_search_limit() -> usize {
    500
}
fn default_imaps_port() -> u16 {
    993
}
