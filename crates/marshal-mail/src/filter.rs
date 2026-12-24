//! Rules, classifier and redaction combined into one decision per message.

use std::sync::Arc;

use marshal_config::mail::{
    MailAction, MailCategory, MailClassifierConfig, MailFilterConfig, MailRedaction,
    MailWriteChecks,
};
use sha2::{Digest, Sha256};

use crate::classify::{ClassifyError, MailClassifier, SystemOneMailClassifier};
use crate::message::MailView;
use crate::redact::{Redactions, redact_text};
use crate::rules::{CompiledRules, RuleError};
use crate::synth;
use marshal_core::DecisionService;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Outcome {
    /// Served unchanged.
    Allow,
    /// Served as a rebuilt text-only message with codes, links, card numbers and
    /// attachments removed.
    Redact,
    /// Replaced by a placeholder.
    Block,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Redact => "redact",
            Self::Block => "block",
        }
    }
}

/// Why a message got its outcome. Never carries message content: these go to the audit log.
#[derive(Debug, Clone, PartialEq)]
pub enum Reason {
    Rule {
        rule: String,
    },
    Category {
        name: String,
        probability: f64,
        action: MailAction,
    },
    Redacted {
        codes: usize,
        links: usize,
        cards: usize,
        attachments: usize,
    },
    /// The message could not be classified, so it is withheld. `kind` names the failure.
    Unclassified {
        kind: &'static str,
    },
    /// A draft failed a check that is not a category: size, attachments, or drafts off.
    Refused {
        check: &'static str,
    },
}

#[derive(Debug, Clone)]
pub struct Verdict {
    pub outcome: Outcome,
    pub reasons: Vec<Reason>,
    /// SHA-256 of the message bytes, hex. Identifies the message in logs without content.
    pub content_id: String,
    /// For a blocked message: what its placeholder says.
    pub notice: Option<Notice>,
}

/// What a placeholder tells the agent about the message it replaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    /// Completes "withheld because ...". Generic when reasons are not shown.
    pub reason: String,
    /// The original subject, when it was checked and found not sensitive.
    pub subject: Option<String>,
}

/// Whether a message an agent wants to store may be stored.
#[derive(Debug, Clone)]
pub struct WriteVerdict {
    pub accepted: bool,
    pub reasons: Vec<Reason>,
    pub content_id: String,
    /// Human-readable labels of what failed, for the refusal the agent sees.
    pub failed: Vec<String>,
}

impl WriteVerdict {
    /// The text of the refusal. Names what failed, never the message's content.
    pub fn refusal(&self) -> String {
        format!(
            "bot-marshal refused this message because it has {}. Remove that and try again; \
             this attempt has been logged",
            self.failed.join(", ")
        )
    }
}

const GENERIC_REASON: &str = "it may contain sign-in, identity or other restricted information";
const UNCLASSIFIED_REASON: &str = "it could not be checked safely, so it is withheld by default";

#[derive(Debug, thiserror::Error)]
pub enum BuildError {
    #[error(transparent)]
    Rules(#[from] RuleError),
    #[error("classifier: {0}")]
    Classifier(String),
    #[error("categories[{index}]: {reason}")]
    Category { index: usize, reason: String },
    #[error("classifier: rules_only requires i_understand_unmatched_mail_is_allowed: true")]
    RulesOnlyUnacknowledged,
    #[error("classifier.api_key_env: {0} is not set")]
    MissingApiKey(String),
}

#[derive(Debug)]
pub struct MailFilter {
    config: MailFilterConfig,
    rules: CompiledRules,
    classifier: Option<Arc<dyn MailClassifier>>,
    default_threshold: f64,
    cache: moka::future::Cache<[u8; 32], Arc<Verdict>>,
}

impl MailFilter {
    /// Build from config, including the System One client it names. A config naming an
    /// embedded model needs [`Self::with_decisions`].
    pub fn new(config: MailFilterConfig) -> Result<Self, BuildError> {
        Self::with_decisions(config, None)
    }

    /// [`Self::new`], with the models marshal runs itself for an `embedded` classifier.
    pub fn with_decisions(
        config: MailFilterConfig,
        decisions: Option<(Arc<dyn DecisionService>, std::time::Duration)>,
    ) -> Result<Self, BuildError> {
        let classifier: Option<Arc<dyn MailClassifier>> = match &config.classifier {
            MailClassifierConfig::Embedded { model, max_chunk_chars, max_chunks, .. } => {
                let Some((service, timeout)) = decisions else {
                    return Err(BuildError::Classifier(format!(
                        "embedded model {model} needs decision.models configured"
                    )));
                };
                Some(Arc::new(
                    SystemOneMailClassifier::embedded(
                        model.clone(),
                        service,
                        timeout,
                        *max_chunk_chars,
                        *max_chunks,
                    )
                    .map_err(BuildError::Classifier)?,
                ))
            }
            MailClassifierConfig::SystemOne {
                model,
                base_url,
                api_key_env,
                allow_remote,
                timeout,
                max_chunk_chars,
                max_chunks,
                ..
            } => {
                let api_key = match api_key_env {
                    Some(var) => Some(
                        marshal_core::env::var(var)
                            .ok_or_else(|| BuildError::MissingApiKey(var.clone()))?,
                    ),
                    None => None,
                };
                Some(Arc::new(
                    SystemOneMailClassifier::new(
                        model.clone(),
                        base_url,
                        api_key,
                        *allow_remote,
                        *timeout,
                        *max_chunk_chars,
                        *max_chunks,
                    )
                    .map_err(BuildError::Classifier)?,
                ))
            }
            MailClassifierConfig::RulesOnly { i_understand_unmatched_mail_is_allowed } => {
                if !i_understand_unmatched_mail_is_allowed {
                    return Err(BuildError::RulesOnlyUnacknowledged);
                }
                None
            }
        };
        Self::build(config, classifier)
    }

    /// Build with a classifier supplied by the caller: tests, or an in-process model.
    pub fn with_classifier(
        config: MailFilterConfig,
        classifier: Arc<dyn MailClassifier>,
    ) -> Result<Self, BuildError> {
        Self::build(config, Some(classifier))
    }

    fn build(
        config: MailFilterConfig,
        classifier: Option<Arc<dyn MailClassifier>>,
    ) -> Result<Self, BuildError> {
        let default_threshold = match &config.classifier {
            MailClassifierConfig::SystemOne { threshold, .. }
            | MailClassifierConfig::Embedded { threshold, .. } => *threshold,
            MailClassifierConfig::RulesOnly { .. } => 1.0,
        };
        check_threshold(default_threshold).map_err(BuildError::Classifier)?;
        if classifier.is_some() && config.categories.is_empty() {
            return Err(BuildError::Category {
                index: 0,
                reason: "a classifier needs at least one category".into(),
            });
        }
        validate_categories(&config.categories)?;
        let rules = CompiledRules::new(&config.rules)?;
        let cache = moka::future::Cache::new(config.cache_entries);
        Ok(Self { config, rules, classifier, default_threshold, cache })
    }

    /// Decide what to serve for these message bytes.
    pub async fn decide(&self, raw: &[u8]) -> Arc<Verdict> {
        let key: [u8; 32] = Sha256::digest(raw).into();
        if let Some(hit) = self.cache.get(&key).await {
            return hit;
        }
        let content_id = hex(&key);
        let (verdict, cacheable) = self.evaluate(raw, content_id).await;
        let verdict = Arc::new(verdict);
        tracing::info!(
            target: "marshal::mail",
            content_id = %verdict.content_id,
            outcome = verdict.outcome.as_str(),
            reasons = ?verdict.reasons,
            "mail decision"
        );
        if cacheable {
            self.cache.insert(key, verdict.clone()).await;
        }
        verdict
    }

    async fn evaluate(&self, raw: &[u8], content_id: String) -> (Verdict, bool) {
        let Some(view) = MailView::parse(raw) else {
            let notice = self.notice(UNCLASSIFIED_REASON.into(), None);
            let verdict = Verdict {
                outcome: Outcome::Block,
                reasons: vec![Reason::Unclassified { kind: "unparseable" }],
                content_id,
                notice: Some(notice),
            };
            return (verdict, true);
        };
        if let Some(hit) = self.rules.matches(&view) {
            let reason = if hit.builtin {
                "it looks like sign-in or account-security mail".to_owned()
            } else {
                "it matched a rule the mailbox owner set for restricted mail".to_owned()
            };
            let subject = if hit.on_subject { None } else { self.visible_subject(&view).await };
            let verdict = Verdict {
                outcome: Outcome::Block,
                reasons: vec![Reason::Rule { rule: hit.rule }],
                content_id,
                notice: Some(self.notice(reason, subject)),
            };
            return (verdict, true);
        }

        let mut reasons = Vec::new();
        let mut outcome = Outcome::Allow;
        // The highest-scoring blocking category names the reason.
        let mut strongest: Option<(f64, String)> = None;
        if let Some(classifier) = &self.classifier {
            let scores = match classifier.score(&view, &self.config.categories).await {
                Ok(scores) => scores,
                Err(err) => return self.failed(&err, content_id),
            };
            for category in &self.config.categories {
                let Some(&p) = scores.get(&category.name) else {
                    let err = ClassifyError::Invalid(format!("no score for {}", category.name));
                    return self.failed(&err, content_id);
                };
                if p >= category.threshold.unwrap_or(self.default_threshold) {
                    let wanted = match category.action {
                        MailAction::Block => Outcome::Block,
                        MailAction::Redact => Outcome::Redact,
                    };
                    outcome = outcome.max(wanted);
                    if wanted == Outcome::Block && strongest.as_ref().is_none_or(|(q, _)| p > *q) {
                        strongest = Some((p, category.label()));
                    }
                    reasons.push(Reason::Category {
                        name: category.name.clone(),
                        probability: p,
                        action: category.action,
                    });
                }
            }
        }
        if outcome == Outcome::Block {
            let label = strongest.map(|(_, label)| label).unwrap_or_default();
            let subject = self.visible_subject(&view).await;
            let notice = self.notice(format!("it appears to contain {label}"), subject);
            return (Verdict { outcome, reasons, content_id, notice: Some(notice) }, true);
        }

        let redaction = &self.config.redaction;
        if outcome == Outcome::Redact || redaction.always {
            let (_, body) = redact_text(&view.text, redaction);
            let (_, subject) = redact_text(&view.subject, redaction);
            let attachments = if redaction.attachments { view.attachments.len() } else { 0 };
            let found = Redactions {
                codes: body.codes + subject.codes,
                links: body.links + subject.links,
                cards: body.cards + subject.cards,
            };
            if found.any() || attachments > 0 || outcome == Outcome::Redact {
                outcome = Outcome::Redact;
                reasons.push(Reason::Redacted {
                    codes: found.codes,
                    links: found.links,
                    cards: found.cards,
                    attachments: view.attachments.len(),
                });
            }
        }
        (Verdict { outcome, reasons, content_id, notice: None }, true)
    }

    fn notice(&self, reason: String, subject: Option<String>) -> Notice {
        let reason = if self.config.placeholder.reason { reason } else { GENERIC_REASON.into() };
        Notice { reason, subject }
    }

    /// The subject, if it may be shown on a placeholder. Every check must pass; any that
    /// cannot be made hides it.
    async fn visible_subject(&self, view: &MailView) -> Option<String> {
        let subject = view.subject.trim();
        if !self.config.placeholder.subject || subject.is_empty() {
            return None;
        }
        let strict = MailRedaction::default();
        if redact_text(subject, &strict).1.any() {
            return None;
        }
        // Without a sender, only the subject rules can match. A message withheld for its
        // sender may still have a subject a rule would withhold on its own.
        let alone = MailView { subject: subject.to_owned(), ..Default::default() };
        if self.rules.matches(&alone).is_some() {
            return None;
        }
        if let Some(classifier) = &self.classifier {
            let scores = classifier.score(&alone, &self.config.categories).await.ok()?;
            for category in &self.config.categories {
                let p = scores.get(&category.name)?;
                if *p >= category.threshold.unwrap_or(self.default_threshold) {
                    return None;
                }
            }
        }
        Some(subject.to_owned())
    }

    fn failed(&self, err: &ClassifyError, content_id: String) -> (Verdict, bool) {
        tracing::warn!(target: "marshal::mail", content_id = %content_id, error = %err, "mail withheld: classification failed");
        let verdict = Verdict {
            outcome: Outcome::Block,
            reasons: vec![Reason::Unclassified { kind: err.kind() }],
            content_id,
            notice: Some(self.notice(UNCLASSIFIED_REASON.into(), None)),
        };
        (verdict, !err.is_transient())
    }

    /// Check a message the agent wants to store, against the checks configured for where
    /// it is going. Not cached: each version of a draft is new content.
    pub async fn moderate_write(&self, raw: &[u8], checks: &MailWriteChecks) -> WriteVerdict {
        let content_id = hex(&Sha256::digest(raw));
        let mut verdict =
            WriteVerdict { accepted: false, reasons: Vec::new(), content_id, failed: Vec::new() };
        let refuse = |verdict: &mut WriteVerdict, check: &'static str, label: String| {
            verdict.reasons.push(Reason::Refused { check });
            verdict.failed.push(label);
        };
        if raw.len() > checks.max_bytes {
            refuse(&mut verdict, "too_large", format!("more than {} bytes", checks.max_bytes));
        } else if let Some(view) = MailView::parse(raw) {
            if !checks.allow_attachments && !view.attachments.is_empty() {
                refuse(&mut verdict, "attachments", "attachments".into());
            }
            // Links are not checked: an agent cannot see the tokens redaction hides, and
            // legitimate messages are full of links.
            let patterns = MailRedaction {
                codes: checks.codes,
                card_numbers: checks.card_numbers,
                links: false,
                ..MailRedaction::default()
            };
            let text = format!("{}\n{}", view.subject, view.text);
            let (_, found) = redact_text(&text, &patterns);
            if found.cards > 0 {
                refuse(&mut verdict, "card_number", "a payment card number".into());
            }
            if found.codes > 0 {
                refuse(&mut verdict, "code", "a code or PIN".into());
            }
            if !checks.categories.is_empty() {
                let unchecked = "content that could not be checked";
                match &self.classifier {
                    None => refuse(&mut verdict, "no_classifier", unchecked.into()),
                    Some(classifier) => match classifier.score(&view, &checks.categories).await {
                        Ok(scores) => {
                            for category in &checks.categories {
                                let threshold =
                                    category.threshold.unwrap_or(self.default_threshold);
                                match scores.get(&category.name) {
                                    Some(p) if *p < threshold => {}
                                    Some(p) => {
                                        verdict.reasons.push(Reason::Category {
                                            name: category.name.clone(),
                                            probability: *p,
                                            action: MailAction::Block,
                                        });
                                        verdict.failed.push(category.label());
                                    }
                                    None => refuse(
                                        &mut verdict,
                                        "classifier_invalid_answer",
                                        unchecked.into(),
                                    ),
                                }
                            }
                        }
                        Err(err) => {
                            verdict.reasons.push(Reason::Unclassified { kind: err.kind() });
                            verdict.failed.push(unchecked.into());
                        }
                    },
                }
            }
        } else {
            refuse(&mut verdict, "unparseable", "no valid message structure".into());
        }
        verdict.failed.dedup();
        verdict.accepted = verdict.reasons.is_empty();
        tracing::info!(
            target: "marshal::mail",
            content_id = %verdict.content_id,
            accepted = verdict.accepted,
            reasons = ?verdict.reasons,
            "write decision"
        );
        verdict
    }

    /// Record that an agent was served a placeholder. The placeholder tells the agent the
    /// attempt was logged; this is that log. Call it on every serve, cached or not.
    pub fn log_withheld_access(&self, verdict: &Verdict, accessor: &str) {
        tracing::warn!(
            target: "marshal::mail::access",
            accessor,
            content_id = %verdict.content_id,
            reasons = ?verdict.reasons,
            "withheld message requested"
        );
    }

    /// The bytes to serve for a message, given its verdict. Pure: logging a withheld
    /// message's access is [`Self::log_withheld_access`], because a served message may come
    /// from a cache rather than from here.
    pub fn render(&self, raw: &[u8], verdict: &Verdict) -> Vec<u8> {
        match verdict.outcome {
            Outcome::Allow => raw.to_vec(),
            Outcome::Block => {
                let fallback;
                let notice = match &verdict.notice {
                    Some(notice) => notice,
                    None => {
                        fallback = self.notice(GENERIC_REASON.into(), None);
                        &fallback
                    }
                };
                synth::placeholder(raw, &verdict.content_id[..16], notice)
            }
            Outcome::Redact => match MailView::parse(raw) {
                Some(view) => {
                    let (text, _) = redact_text(&view.text, &self.config.redaction);
                    let (subject, _) = redact_text(&view.subject, &self.config.redaction);
                    synth::redacted(raw, &subject, &text, &view.attachments)
                }
                // Unreachable for a verdict this filter produced, but never serve the original.
                None => synth::placeholder(
                    raw,
                    &verdict.content_id[..16],
                    &self.notice(UNCLASSIFIED_REASON.into(), None),
                ),
            },
        }
    }
}

/// Names, questions and thresholds of a category list, as the System One format requires.
/// Public so write checks configured elsewhere are held to the same rules.
pub fn validate_categories(categories: &[MailCategory]) -> Result<(), BuildError> {
    let mut seen = std::collections::BTreeSet::new();
    for (index, category) in categories.iter().enumerate() {
        let invalid = |reason: &str| BuildError::Category { index, reason: reason.into() };
        // The System One question-name rule: up to 100 ASCII letters, digits, `_`, `.`, `-`.
        if category.name.is_empty()
            || category.name.len() > 100
            || !category.name.chars().all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c))
        {
            return Err(invalid("name must be 1-100 of A-Z a-z 0-9 _ . -"));
        }
        if !seen.insert(category.name.as_str()) {
            return Err(invalid("duplicate name"));
        }
        if category.question.trim().is_empty() {
            return Err(invalid("question must not be empty"));
        }
        if let Some(t) = category.threshold {
            check_threshold(t).map_err(|r| invalid(&r))?;
        }
    }
    Ok(())
}

fn check_threshold(t: f64) -> Result<(), String> {
    if t.is_finite() && t > 0.0 && t <= 1.0 {
        Ok(())
    } else {
        Err("threshold must be greater than 0 and at most 1".into())
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
