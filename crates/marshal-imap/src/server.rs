//! Building accounts from config and accepting agent connections.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use marshal_config::mail::{ImapListener, MailClassifierConfig, MailSecurity};
use marshal_core::{DecisionService, SecretSource};
use marshal_mail::MailFilter;
use tokio::net::TcpListener;

use crate::session::{self, Account};
use crate::upstream::UpstreamTarget;

#[derive(Debug, thiserror::Error)]
pub enum BuildError {
    #[error("listeners.imap.listen: {0}")]
    Listen(String),
    #[error("listeners.imap.accounts.{account}.{field}: {reason}")]
    Account { account: String, field: String, reason: String },
    #[error("listeners.imap.accounts.{account}.filter: {source}")]
    Filter {
        account: String,
        #[source]
        source: marshal_mail::BuildError,
    },
}

#[derive(Debug, Clone)]
pub struct ImapServer {
    listen: SocketAddr,
    accounts: Arc<BTreeMap<String, Arc<Account>>>,
}

impl ImapServer {
    /// Build every account. `env` reads marshal's environment; `source` builds the secret
    /// source an account's `upstream.auth.source` describes, given a label for it
    /// (`imap-<account>`). Returns the agent tokens read, so the caller can teach its
    /// redactor before anything is logged; the caller owns the sources it built and seeds
    /// the redactor from those itself.
    pub fn build(
        config: &ImapListener,
        env: impl Fn(&str) -> Option<String>,
        source: impl Fn(&str, &serde_json::Value) -> Result<Arc<dyn SecretSource>, String>,
        decisions: impl Fn(&str) -> Option<(Arc<dyn DecisionService>, std::time::Duration)>,
    ) -> Result<(Self, Vec<(String, String)>), BuildError> {
        let listen = check_listen(&config.listen)?;
        let mut accounts = BTreeMap::new();
        let mut secrets = Vec::new();
        if config.accounts.is_empty() {
            return Err(BuildError::Listen("at least one account is required".into()));
        }
        for (name, account) in &config.accounts {
            let invalid = |field: &str, reason: String| BuildError::Account {
                account: name.clone(),
                field: field.to_owned(),
                reason,
            };
            let token =
                env(&account.login_token_env).filter(|t| t.len() >= 16).ok_or_else(|| {
                    invalid(
                        "login_token_env",
                        format!(
                            "{} must be set to at least 16 characters",
                            account.login_token_env
                        ),
                    )
                })?;
            let credential = source(&source_label(name), &account.upstream.auth.source)
                .map_err(|reason| invalid("upstream.auth.source", reason))?;
            let tls = match account.upstream.security {
                MailSecurity::Tls => true,
                MailSecurity::Plain if is_loopback(&account.upstream.host) => false,
                MailSecurity::Plain => {
                    return Err(invalid(
                        "upstream.security",
                        "plain is only allowed for a loopback mail server".into(),
                    ));
                }
            };
            if account.classify_concurrency == 0 {
                return Err(invalid("classify_concurrency", "must be at least 1".into()));
            }
            let embedded = match &account.filter.classifier {
                MailClassifierConfig::Embedded { model, .. } => decisions(model),
                _ => None,
            };
            let filter = MailFilter::with_decisions(account.filter.clone(), embedded)
                .map_err(|source| BuildError::Filter { account: name.clone(), source })?;
            let has_classifier = matches!(
                account.filter.classifier,
                MailClassifierConfig::SystemOne { .. } | MailClassifierConfig::Embedded { .. }
            );
            let mut mailboxes = std::collections::BTreeSet::new();
            for (index, write) in account.writes.iter().enumerate() {
                let field = |rest: &str| format!("writes[{index}]{rest}");
                if write.mailbox.is_empty() || !mailboxes.insert(write.mailbox.as_str()) {
                    return Err(invalid(&field(".mailbox"), "must be set and listed once".into()));
                }
                for flag in &write.flags {
                    if !valid_flag(flag) {
                        return Err(invalid(
                            &field(".flags"),
                            format!("{flag} is not a settable flag"),
                        ));
                    }
                }
                marshal_mail::validate_categories(&write.checks.categories)
                    .map_err(|e| invalid(&field(".checks"), e.to_string()))?;
                if !write.checks.categories.is_empty() && !has_classifier {
                    return Err(invalid(
                        &field(".checks.categories"),
                        "categories need a system_one or embedded classifier in filter.classifier"
                            .into(),
                    ));
                }
            }
            secrets.push((format!("imap:{name}:token"), token.clone()));

            accounts.insert(
                name.clone(),
                Arc::new(Account {
                    name: name.clone(),
                    token,
                    target: UpstreamTarget {
                        host: account.upstream.host.clone(),
                        port: account.upstream.port,
                        tls,
                        username: account.upstream.username.clone(),
                        mechanism: account.upstream.auth.mechanism,
                        credential,
                    },
                    writes: account.writes.clone(),
                    filter: Arc::new(filter),
                    concurrency: account.classify_concurrency,
                    max_search_results: account.max_search_results,
                    cache: moka::future::Cache::new(account.filter.cache_entries),
                }),
            );
        }
        Ok((Self { listen, accounts: Arc::new(accounts) }, secrets))
    }

    /// For tests and embedding: accounts built by the caller.
    pub fn with_accounts(listen: SocketAddr, accounts: Vec<Account>) -> Self {
        let accounts =
            accounts.into_iter().map(|a| (a.name.clone(), Arc::new(a))).collect::<BTreeMap<_, _>>();
        Self { listen, accounts: Arc::new(accounts) }
    }

    pub async fn bind(&self) -> std::io::Result<TcpListener> {
        TcpListener::bind(self.listen).await
    }

    /// Accept connections until the listener fails.
    pub async fn serve(self, listener: TcpListener) -> std::io::Result<()> {
        tracing::info!(target: "marshal::imap", listen = %listener.local_addr()?, accounts = ?self.accounts.keys().collect::<Vec<_>>(), "imap listener ready");
        loop {
            let (stream, _) = listener.accept().await?;
            let accounts = self.accounts.clone();
            tokio::spawn(session::serve(stream, accounts));
        }
    }
}

/// The name an account's upstream credential goes by: its label in the redactor and, for
/// an OAuth2 source, its key in the token store and its name for `marshal secrets oauth`.
pub fn source_label(account: &str) -> String {
    format!("imap-{account}")
}

fn check_listen(listen: &str) -> Result<SocketAddr, BuildError> {
    let addr: SocketAddr =
        listen.parse().map_err(|_| BuildError::Listen(format!("{listen} is not host:port")))?;
    if !addr.ip().is_loopback() {
        return Err(BuildError::Listen(format!(
            "{listen} is not a loopback address; the IMAP listener has no TLS, so it only \
             listens on loopback"
        )));
    }
    Ok(addr)
}

fn is_loopback(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// A system flag that can be set on a stored message, or a keyword.
fn valid_flag(flag: &str) -> bool {
    match flag.strip_prefix('\\') {
        Some(system) => ["Seen", "Answered", "Flagged", "Deleted", "Draft"]
            .iter()
            .any(|f| f.eq_ignore_ascii_case(system)),
        None => {
            !flag.is_empty()
                && flag.chars().all(|c| c.is_ascii_alphanumeric() || "$_.-".contains(c))
        }
    }
}
