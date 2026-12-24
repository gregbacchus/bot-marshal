//! Deterministic withholding: mail that is account-security mail by its sender or subject.
//!
//! These rules exist so the obvious cases never depend on a model. They can only withhold.
//! An allow rule ("always pass mail from my colleague") would be a bypass keyed on a `From`
//! header that anyone can forge, so there is deliberately no such thing.

use marshal_config::mail::MailRules;
use regex::{Regex, RegexBuilder};

use crate::message::MailView;

/// Senders whose mail is account-security mail by construction. Matched as domains, so
/// subdomains count. Kept short: a wrong entry here only withholds, but every entry should
/// be a sender that sends nothing else.
const BUILTIN_SENDER_DOMAINS: &[&str] =
    &["accounts.google.com", "accountprotection.microsoft.com", "id.apple.com"];

/// Subjects that name the restricted kinds of mail in the words providers actually use.
const BUILTIN_SUBJECTS: &[&str] = &[
    r"\breset\b.{0,20}\bpassword\b",
    r"\bpassword\b.{0,20}\b(reset|changed?|recovery|expir\w*)\b",
    r"\b(verification|security|sign[- ]?in|log[- ]?in|one[- ]time|confirmation|authentication|access|2fa|otp|mfa)\s+(code|pin|link)\b",
    r"\byour\b.{0,20}\bcode\b",
    r"\bcode\s+is\b",
    r"\b(magic|sign[- ]?in|log[- ]?in)\s+link\b",
    r"\b(new|unusual|suspicious|unrecognized|unrecognised)\b.{0,20}\b(sign[- ]?in|log[- ]?in|login|device|activity)\b",
    r"\bsecurity\s+(alert|notice|warning)\b",
    r"\b(two|2)[- ]?(factor|step)\b",
    r"\brecovery\s+(code|email|phone|key)\b",
    r"\bverify\s+your\s+(email|identity|account|device|phone)\b",
    r"\bconfirm\s+your\s+(email|identity|account)\b",
];

/// Which rule withheld a message, and whether it matched the subject (which then cannot be
/// shown in the placeholder).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleHit {
    pub rule: String,
    pub on_subject: bool,
    /// Marshal's own account-security rules, as opposed to the operator's.
    pub builtin: bool,
}

#[derive(Debug)]
pub struct CompiledRules {
    senders: Vec<(SenderPattern, bool)>,
    subjects: Vec<(String, Regex, bool)>,
}

#[derive(Debug)]
enum SenderPattern {
    Address(String),
    Domain(String),
}

#[derive(Debug, thiserror::Error)]
pub enum RuleError {
    #[error("rules.block_senders[{index}]: {reason}")]
    Sender { index: usize, reason: &'static str },
    #[error("rules.block_subjects[{index}]: {source}")]
    Subject {
        index: usize,
        #[source]
        source: regex::Error,
    },
}

impl CompiledRules {
    pub fn new(config: &MailRules) -> Result<Self, RuleError> {
        let mut senders = Vec::new();
        if config.builtin {
            senders.extend(
                BUILTIN_SENDER_DOMAINS.iter().map(|d| (SenderPattern::Domain((*d).into()), true)),
            );
        }
        for (index, raw) in config.block_senders.iter().enumerate() {
            let value = raw.trim().to_ascii_lowercase();
            let pattern = if let Some(domain) = value.strip_prefix("*@") {
                SenderPattern::Domain(domain.into())
            } else if value.contains('@') {
                SenderPattern::Address(value)
            } else {
                SenderPattern::Domain(value)
            };
            match &pattern {
                SenderPattern::Address(a) if a.starts_with('@') || a.ends_with('@') => {
                    return Err(RuleError::Sender { index, reason: "incomplete address" });
                }
                SenderPattern::Domain(d) if d.is_empty() || d.contains(['@', '*']) => {
                    return Err(RuleError::Sender {
                        index,
                        reason: "expected name@domain, *@domain or domain",
                    });
                }
                _ => {}
            }
            senders.push((pattern, false));
        }
        let mut subjects = Vec::new();
        let builtin: &[&str] = if config.builtin { BUILTIN_SUBJECTS } else { &[] };
        for (index, raw) in builtin.iter().enumerate() {
            let regex = compile(raw).expect("builtin subject patterns compile");
            subjects.push((format!("builtin subject {index}"), regex, true));
        }
        for (index, raw) in config.block_subjects.iter().enumerate() {
            let regex = compile(raw).map_err(|source| RuleError::Subject { index, source })?;
            subjects.push((format!("rules.block_subjects[{index}]"), regex, false));
        }
        Ok(Self { senders, subjects })
    }

    /// The first rule the message matches.
    pub fn matches(&self, view: &MailView) -> Option<RuleHit> {
        if let Some(from) = &view.from {
            let domain = from.rsplit_once('@').map(|(_, d)| d).unwrap_or_default();
            for (pattern, builtin) in &self.senders {
                let hit = match pattern {
                    SenderPattern::Address(a) => from == a,
                    SenderPattern::Domain(d) => {
                        domain == d
                            || domain.strip_suffix(d.as_str()).is_some_and(|p| p.ends_with('.'))
                    }
                };
                if hit {
                    let rule = match pattern {
                        SenderPattern::Address(a) => format!("sender {a}"),
                        SenderPattern::Domain(d) => format!("sender domain {d}"),
                    };
                    return Some(RuleHit { rule, on_subject: false, builtin: *builtin });
                }
            }
        }
        self.subjects.iter().find(|(_, regex, _)| regex.is_match(&view.subject)).map(
            |(name, _, builtin)| RuleHit {
                rule: name.clone(),
                on_subject: true,
                builtin: *builtin,
            },
        )
    }
}

fn compile(pattern: &str) -> Result<Regex, regex::Error> {
    RegexBuilder::new(pattern).case_insensitive(true).size_limit(1 << 20).build()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn view(from: &str, subject: &str) -> MailView {
        MailView { from: Some(from.into()), subject: subject.into(), ..Default::default() }
    }

    #[test]
    fn builtin_subjects_catch_the_usual_wording() {
        let rules = CompiledRules::new(&MailRules::default()).unwrap();
        for subject in [
            "Reset your password",
            "Your verification code",
            "Your Amazon one-time code is 123456",
            "Security alert: new sign-in on Windows",
            "Your magic link to sign in",
            "Turn on 2-step verification",
            "Verify your email address",
            "Password changed",
        ] {
            assert!(rules.matches(&view("x@shop.example", subject)).is_some(), "{subject}");
        }
        for subject in ["Your order has shipped", "Weekly newsletter", "Lunch on Friday?"] {
            assert!(rules.matches(&view("x@shop.example", subject)).is_none(), "{subject}");
        }
    }

    #[test]
    fn sender_patterns_match_domains_and_subdomains_only() {
        let config = MailRules {
            builtin: false,
            block_senders: vec![
                "*@bank.example".into(),
                "alerts@shop.example".into(),
                "id.example".into(),
            ],
            block_subjects: vec![],
        };
        let rules = CompiledRules::new(&config).unwrap();
        assert!(rules.matches(&view("a@bank.example", "hi")).is_some());
        assert!(rules.matches(&view("a@mail.bank.example", "hi")).is_some());
        assert!(rules.matches(&view("a@notbank.example", "hi")).is_none());
        assert!(rules.matches(&view("alerts@shop.example", "hi")).is_some());
        assert!(rules.matches(&view("orders@shop.example", "hi")).is_none());
        assert!(rules.matches(&view("x@id.example", "hi")).is_some());
        assert!(rules.matches(&view("x@google.com", "Reset your password")).is_none());
    }

    #[test]
    fn bad_patterns_name_their_config_path() {
        let config =
            MailRules { builtin: false, block_senders: vec![], block_subjects: vec!["(".into()] };
        let err = CompiledRules::new(&config).unwrap_err().to_string();
        assert!(err.starts_with("rules.block_subjects[0]"), "{err}");
    }
}
