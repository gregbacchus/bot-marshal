//! Removing the parts of otherwise-harmless mail that would hand an agent a credential.
//!
//! A shipping notice can carry a tracking link with a session token in it; a newsletter can
//! include a one-time unsubscribe code. Neither is restricted mail, and both should still lose
//! those values before an agent reads them. These patterns are deliberately blunt: replacing
//! an order number by mistake costs a little readability, while missing a sign-in code costs
//! the account.
//!
//! Every replacement is a fixed marker, never a partial value, so the agent learns that
//! something was there and nothing about what it was.

use std::sync::LazyLock;

use marshal_config::mail::MailRedaction;
use regex::Regex;

pub const CODE_MARKER: &str = "[code removed]";
pub const LINK_MARKER: &str = "[link removed]";
pub const CARD_MARKER: &str = "[card number removed]";

static URL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)\bhttps?://[^\s<>"'()\[\]{}]+"#).expect("url pattern"));
/// 13 to 19 digits, optionally grouped by single spaces or dashes: the shape of a payment
/// card number. Confirmed with the Luhn check before anything is replaced.
static CARD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b\d(?:[ -]?\d){12,18}\b").expect("card pattern"));
/// A standalone 6–8 digit number, or two groups of three: how sign-in codes are written.
static DIGIT_CODE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:\d{6,8}|\d{3}[ -]\d{3})\b").expect("code pattern"));
/// An alphanumeric code introduced by a word that says it is one.
static KEYWORD_CODE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:code|pin|otp|passcode|token|password)\b[^A-Za-z0-9\n]{0,20}([A-Za-z0-9-]{4,12})\b")
        .expect("keyword code pattern")
});

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Redactions {
    pub codes: usize,
    pub links: usize,
    pub cards: usize,
}

impl Redactions {
    pub fn any(&self) -> bool {
        self.codes + self.links + self.cards > 0
    }
}

/// Apply every enabled pattern. Links are found first and kept out of the code and card
/// passes, so a long-but-harmless URL is not mangled by a number in its path.
pub fn redact_text(text: &str, config: &MailRedaction) -> (String, Redactions) {
    let mut counts = Redactions::default();
    let mut out = String::with_capacity(text.len());
    let mut last = 0;
    for found in URL.find_iter(text) {
        out.push_str(&redact_plain(&text[last..found.start()], config, &mut counts));
        let url = found.as_str();
        // Sentence punctuation directly after a link is not part of it.
        let trimmed = url.trim_end_matches(['.', ',', ';', ':', '!', '?']);
        if config.links && carries_token(trimmed) {
            counts.links += 1;
            out.push_str(&origin(trimmed));
            out.push('/');
            out.push_str(LINK_MARKER);
        } else {
            out.push_str(trimmed);
        }
        out.push_str(&url[trimmed.len()..]);
        last = found.end();
    }
    out.push_str(&redact_plain(&text[last..], config, &mut counts));
    (out, counts)
}

fn redact_plain(text: &str, config: &MailRedaction, counts: &mut Redactions) -> String {
    let mut text = text.to_owned();
    if config.card_numbers {
        text = CARD
            .replace_all(&text, |caps: &regex::Captures<'_>| {
                let digits: Vec<u32> = caps[0].chars().filter_map(|c| c.to_digit(10)).collect();
                if luhn(&digits) {
                    counts.cards += 1;
                    CARD_MARKER.to_owned()
                } else {
                    caps[0].to_owned()
                }
            })
            .into_owned();
    }
    if config.codes {
        text = KEYWORD_CODE
            .replace_all(&text, |caps: &regex::Captures<'_>| {
                let code = caps.get(1).expect("group 1 always participates");
                if code.as_str().chars().any(|c| c.is_ascii_digit()) {
                    counts.codes += 1;
                    let whole = caps.get(0).expect("group 0");
                    let prefix = &caps[0][..code.start() - whole.start()];
                    format!("{prefix}{CODE_MARKER}")
                } else {
                    caps[0].to_owned()
                }
            })
            .into_owned();
        let before = DIGIT_CODE.find_iter(&text).count();
        counts.codes += before;
        text = DIGIT_CODE.replace_all(&text, CODE_MARKER).into_owned();
    }
    text
}

/// A link whose path or query carries something that looks like a token: a run of at least
/// 16 URL-safe characters mixing letters and digits. Sign-in, reset and tracking links all
/// look like this; documentation and article links mostly do not.
fn carries_token(url: &str) -> bool {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    let Some(at) = rest.find(['/', '?', '#']) else { return false };
    rest[at..]
        .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '%' | '.' | '~')))
        .any(|segment| {
            segment.len() >= 16
                && segment.chars().any(|c| c.is_ascii_digit())
                && segment.chars().any(|c| c.is_ascii_alphabetic())
        })
}

/// `scheme://host[:port]`, so the agent can still say where a link pointed.
fn origin(url: &str) -> String {
    let (scheme, rest) = url.split_once("://").unwrap_or(("https", url));
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    format!("{scheme}://{}", &rest[..end])
}

fn luhn(digits: &[u32]) -> bool {
    if !(13..=19).contains(&digits.len()) {
        return false;
    }
    let sum: u32 = digits
        .iter()
        .rev()
        .enumerate()
        .map(|(i, &d)| {
            if i % 2 == 1 {
                let doubled = d * 2;
                if doubled > 9 { doubled - 9 } else { doubled }
            } else {
                d
            }
        })
        .sum();
    sum.is_multiple_of(10)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all() -> MailRedaction {
        MailRedaction::default()
    }

    #[test]
    fn codes_are_replaced_with_a_fixed_marker() {
        let (out, n) = redact_text("Your code is 482913. Or use 482 913.", &all());
        assert_eq!(out, "Your code is [code removed]. Or use [code removed].");
        assert_eq!(n.codes, 2);
        let (out, _) = redact_text("Enter PIN: A7K2Q9 to continue", &all());
        assert_eq!(out, "Enter PIN: [code removed] to continue");
        let (out, n) = redact_text("Use the code word banana", &all());
        assert_eq!(out, "Use the code word banana");
        assert!(!n.any());
    }

    #[test]
    fn short_numbers_and_dates_survive() {
        let (out, n) = redact_text("Meet at 10:30 on 2026-12-24, room 4012, total $129.99", &all());
        assert_eq!(out, "Meet at 10:30 on 2026-12-24, room 4012, total $129.99");
        assert!(!n.any());
    }

    #[test]
    fn token_links_keep_only_their_origin() {
        let text = "Sign in: https://accounts.example.com/magic?token=a8F3kd92LmQ0xZ7wP1 now.\n\
                    Docs: https://docs.example.com/guide/getting-started.";
        let (out, n) = redact_text(text, &all());
        assert_eq!(
            out,
            "Sign in: https://accounts.example.com/[link removed] now.\n\
             Docs: https://docs.example.com/guide/getting-started."
        );
        assert_eq!(n.links, 1);
        assert_eq!(n.codes, 0);
    }

    #[test]
    fn numbers_inside_kept_links_are_not_touched() {
        let (out, n) = redact_text("See https://github.com/o/r/issues/123456", &all());
        assert_eq!(out, "See https://github.com/o/r/issues/123456");
        assert!(!n.any());
    }

    #[test]
    fn card_numbers_need_a_valid_checksum() {
        let (out, n) = redact_text("Card 4111 1111 1111 1111 on file", &all());
        assert_eq!(out, "Card [card number removed] on file");
        assert_eq!(n.cards, 1);
        let (out, n) = redact_text("Tracking 1234 5678 9012 3456", &all());
        assert_eq!(out, "Tracking 1234 5678 9012 3456");
        assert_eq!(n.cards, 0);
    }

    #[test]
    fn disabled_patterns_are_left_alone() {
        let config = MailRedaction { codes: false, links: false, card_numbers: false, ..all() };
        let text = "code 482913 https://x.example/a?t=a8F3kd92LmQ0xZ7wP1 4111111111111111";
        let (out, n) = redact_text(text, &config);
        assert_eq!(out, text);
        assert!(!n.any());
    }
}
