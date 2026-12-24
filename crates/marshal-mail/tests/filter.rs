//! The filter end to end with a scripted classifier: what is served for each kind of mail,
//! and that every failure withholds.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use marshal_config::mail::{MailCategory, MailFilterConfig};
use marshal_mail::classify::Scores;
use marshal_mail::{ClassifyError, MailClassifier, MailFilter, MailView, Outcome, Reason};

#[derive(Debug)]
enum Script {
    Scores(BTreeMap<&'static str, f64>),
    By(fn(&MailView, &str) -> f64),
    Fail(fn() -> ClassifyError),
}

#[derive(Debug)]
struct Scripted {
    script: Script,
    calls: AtomicUsize,
}

impl Scripted {
    fn scores(pairs: &[(&'static str, f64)]) -> Arc<Self> {
        Arc::new(Self {
            script: Script::Scores(pairs.iter().copied().collect()),
            calls: AtomicUsize::new(0),
        })
    }
    fn by(f: fn(&MailView, &str) -> f64) -> Arc<Self> {
        Arc::new(Self { script: Script::By(f), calls: AtomicUsize::new(0) })
    }
    fn failing(make: fn() -> ClassifyError) -> Arc<Self> {
        Arc::new(Self { script: Script::Fail(make), calls: AtomicUsize::new(0) })
    }
}

#[async_trait::async_trait]
impl MailClassifier for Scripted {
    async fn score(
        &self,
        view: &MailView,
        categories: &[MailCategory],
    ) -> Result<Scores, ClassifyError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        match &self.script {
            Script::Fail(make) => Err(make()),
            Script::By(f) => {
                Ok(categories.iter().map(|c| (c.name.clone(), f(view, &c.name))).collect())
            }
            Script::Scores(map) => Ok(categories
                .iter()
                .filter_map(|c| map.get(c.name.as_str()).map(|p| (c.name.clone(), *p)))
                .collect()),
        }
    }
}

fn config(extra: &str) -> MailFilterConfig {
    let yaml = format!(
        "classifier: {{ dialect: system_one, model: nimble, base_url: 'http://localhost:11434' }}\n{extra}"
    );
    marshal_config::from_yaml(&yaml).expect("test config parses")
}

const LOW: &[(&str, f64)] =
    &[("account_security", 0.02), ("identity", 0.01), ("financial_credentials", 0.03)];

const NEWSLETTER: &[u8] =
    b"From: news@shop.example\r\nTo: me@example.com\r\nSubject: December deals\r\n\
Date: Tue, 1 Dec 2026 10:00:00 +1300\r\n\r\nHalf price on everything this week.\r\n";

const RESET_IN_BODY: &[u8] = b"From: support@bank.example\r\nSubject: Important\r\n\r\n\
Use 482913 to finish resetting your password.\r\n";

#[tokio::test]
async fn ordinary_mail_is_served_unchanged() {
    let filter = MailFilter::with_classifier(config(""), Scripted::scores(LOW)).unwrap();
    let verdict = filter.decide(NEWSLETTER).await;
    assert_eq!(verdict.outcome, Outcome::Allow);
    assert_eq!(filter.render(NEWSLETTER, &verdict), NEWSLETTER);
}

#[tokio::test]
async fn a_rule_withholds_without_asking_the_model_about_the_message() {
    // The only call is the subject-only check for the placeholder; the body is never sent.
    let classifier =
        Scripted::by(|view, _| if view.text.is_empty() { 0.0 } else { panic!("body sent") });
    let filter = MailFilter::with_classifier(config(""), classifier.clone()).unwrap();
    let raw = b"From: no-reply@accounts.google.com\r\nSubject: Hello\r\n\r\nhi\r\n";
    let verdict = filter.decide(raw).await;
    assert_eq!(verdict.outcome, Outcome::Block);
    assert!(matches!(&verdict.reasons[0], Reason::Rule { .. }));
    assert_eq!(classifier.calls.load(Ordering::SeqCst), 1);
    assert_eq!(verdict.notice.as_ref().unwrap().subject.as_deref(), Some("Hello"));

    let by_subject = Scripted::scores(LOW);
    let filter = MailFilter::with_classifier(config(""), by_subject.clone()).unwrap();
    filter.decide(b"From: a@b.example\r\nSubject: Reset your password\r\n\r\nhi\r\n").await;
    assert_eq!(by_subject.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_model_yes_above_threshold_withholds_and_serves_only_a_placeholder() {
    let classifier = Scripted::scores(&[
        ("account_security", 0.31),
        ("identity", 0.0),
        ("financial_credentials", 0.0),
    ]);
    let filter = MailFilter::with_classifier(config(""), classifier).unwrap();
    let verdict = filter.decide(RESET_IN_BODY).await;
    assert_eq!(verdict.outcome, Outcome::Block);
    let served = filter.render(RESET_IN_BODY, &verdict);
    let text = String::from_utf8(served.clone()).unwrap();
    assert!(!text.contains("482913"));
    assert!(!text.contains("bank.example"));
    let view = MailView::parse(&served).unwrap();
    assert!(view.text.contains("Reason: it appears to contain sign-in or account security."));
    assert!(view.text.contains("ask the mailbox owner"));
    assert!(view.text.contains("has been logged"));
}

#[tokio::test]
async fn the_threshold_is_inclusive_and_per_category_overrides_apply() {
    let classifier = Scripted::scores(&[
        ("account_security", 0.25),
        ("identity", 0.0),
        ("financial_credentials", 0.0),
    ]);
    let filter = MailFilter::with_classifier(config(""), classifier).unwrap();
    assert_eq!(filter.decide(NEWSLETTER).await.outcome, Outcome::Block);

    let custom = config(
        "categories:\n  - { name: health, question: 'Is this about medical care?', threshold: 0.6 }\n",
    );
    let filter =
        MailFilter::with_classifier(custom, Scripted::scores(&[("health", 0.59)])).unwrap();
    assert_eq!(filter.decide(NEWSLETTER).await.outcome, Outcome::Allow);
}

#[tokio::test]
async fn every_classifier_failure_withholds() {
    let failures: [fn() -> ClassifyError; 4] = [
        || ClassifyError::Service("connection refused".into()),
        || ClassifyError::Timeout(std::time::Duration::from_secs(1)),
        || ClassifyError::Invalid("no answers".into()),
        || ClassifyError::TooLong { chunks: 20, max: 16 },
    ];
    for make in failures {
        let filter = MailFilter::with_classifier(config(""), Scripted::failing(make)).unwrap();
        let verdict = filter.decide(NEWSLETTER).await;
        assert_eq!(verdict.outcome, Outcome::Block, "{:?}", make());
        assert!(matches!(verdict.reasons[0], Reason::Unclassified { .. }));
    }
}

#[tokio::test]
async fn a_missing_score_withholds() {
    let filter =
        MailFilter::with_classifier(config(""), Scripted::scores(&[("account_security", 0.0)]))
            .unwrap();
    assert_eq!(filter.decide(NEWSLETTER).await.outcome, Outcome::Block);
}

#[tokio::test]
async fn transient_failures_are_retried_but_decisions_are_cached() {
    let failing = Scripted::failing(|| ClassifyError::Timeout(std::time::Duration::from_secs(1)));
    let filter = MailFilter::with_classifier(config(""), failing.clone()).unwrap();
    filter.decide(NEWSLETTER).await;
    filter.decide(NEWSLETTER).await;
    assert_eq!(failing.calls.load(Ordering::SeqCst), 2);

    let ok = Scripted::scores(LOW);
    let filter = MailFilter::with_classifier(config(""), ok.clone()).unwrap();
    filter.decide(NEWSLETTER).await;
    filter.decide(NEWSLETTER).await;
    assert_eq!(ok.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn unparseable_bytes_are_withheld() {
    let filter = MailFilter::with_classifier(config(""), Scripted::scores(LOW)).unwrap();
    let verdict = filter.decide(b"").await;
    assert_eq!(verdict.outcome, Outcome::Block);
}

#[tokio::test]
async fn allowed_mail_still_loses_codes_links_and_attachments() {
    let raw = b"From: orders@shop.example\r\nSubject: Your order\r\nMIME-Version: 1.0\r\n\
Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\n\
Track it at https://track.example/t/a8F3kd92LmQ0xZ7wP1 (code 551204).\r\n--b\r\n\
Content-Type: application/pdf; name=invoice.pdf\r\nContent-Disposition: attachment; filename=invoice.pdf\r\n\
Content-Transfer-Encoding: base64\r\n\r\nJVBERi0=\r\n--b--\r\n";
    let filter = MailFilter::with_classifier(config(""), Scripted::scores(LOW)).unwrap();
    let verdict = filter.decide(raw).await;
    assert_eq!(verdict.outcome, Outcome::Redact);
    let served = filter.render(raw, &verdict);
    let view = MailView::parse(&served).unwrap();
    assert!(!view.text.contains("551204"));
    assert!(!view.text.contains("a8F3kd92LmQ0xZ7wP1"));
    assert!(view.text.contains("https://track.example/[link removed]"));
    assert!(view.text.contains("invoice.pdf"));
    assert!(view.attachments.is_empty());
    assert_eq!(view.from.as_deref(), Some("orders@shop.example"));
}

#[tokio::test]
async fn redaction_can_be_limited_to_redact_categories() {
    let raw = b"From: a@shop.example\r\nSubject: Hi\r\n\r\ncode 551204\r\n";
    let filter = MailFilter::with_classifier(
        config("redaction: { always: false }\n"),
        Scripted::scores(LOW),
    )
    .unwrap();
    assert_eq!(filter.decide(raw).await.outcome, Outcome::Allow);

    let cfg = config(
        "redaction: { always: false }\ncategories:\n  - { name: codes, question: 'Does this contain a one-time code?', action: redact }\n",
    );
    let filter = MailFilter::with_classifier(cfg, Scripted::scores(&[("codes", 0.9)])).unwrap();
    let verdict = filter.decide(raw).await;
    assert_eq!(verdict.outcome, Outcome::Redact);
    assert!(!String::from_utf8(filter.render(raw, &verdict)).unwrap().contains("551204"));
}

#[test]
fn config_mistakes_are_refused() {
    let remote = marshal_config::from_yaml::<MailFilterConfig>(
        "classifier: { dialect: system_one, model: m, base_url: 'https://api.example.com' }",
    )
    .unwrap();
    assert!(MailFilter::new(remote).unwrap_err().to_string().contains("loopback"));

    let unacknowledged = marshal_config::from_yaml::<MailFilterConfig>(
        "classifier: { dialect: rules_only, i_understand_unmatched_mail_is_allowed: false }",
    )
    .unwrap();
    assert!(MailFilter::new(unacknowledged).is_err());

    let dup = config("categories:\n  - { name: a, question: q }\n  - { name: a, question: q }\n");
    assert!(
        MailFilter::with_classifier(dup, Scripted::scores(LOW))
            .unwrap_err()
            .to_string()
            .contains("categories[1]")
    );

    let bad_threshold = marshal_config::from_yaml::<MailFilterConfig>(
        "classifier: { dialect: system_one, model: m, base_url: 'http://localhost:1', threshold: 0 }",
    )
    .unwrap();
    assert!(MailFilter::new(bad_threshold).is_err());

    assert!(
        marshal_config::from_yaml::<MailFilterConfig>(
            "classifier: { dialect: system_one, model: m, base_url: 'http://localhost:1', min_confidence: 0.9 }"
        )
        .is_err(),
        "unknown fields are rejected"
    );
}

#[tokio::test]
async fn a_withheld_message_keeps_its_subject_only_when_the_subject_is_harmless() {
    // The body is about a reset; the subject on its own is not.
    let filter = MailFilter::with_classifier(
        config(""),
        Scripted::by(|view, name| {
            if name == "account_security" && view.text.contains("resetting") { 0.9 } else { 0.0 }
        }),
    )
    .unwrap();
    let verdict = filter.decide(RESET_IN_BODY).await;
    let view = MailView::parse(&filter.render(RESET_IN_BODY, &verdict)).unwrap();
    assert_eq!(view.subject, "[Withheld] Important");

    // The subject alone is flagged.
    let filter = MailFilter::with_classifier(
        config(""),
        Scripted::by(|view, name| {
            if name == "account_security" && view.subject.contains("Important") { 0.9 } else { 0.0 }
        }),
    )
    .unwrap();
    let verdict = filter.decide(RESET_IN_BODY).await;
    let view = MailView::parse(&filter.render(RESET_IN_BODY, &verdict)).unwrap();
    assert_eq!(view.subject, "[Withheld by bot-marshal]");

    // A subject rule match, or a code in the subject, hides it without asking.
    let filter = MailFilter::with_classifier(config(""), Scripted::scores(LOW)).unwrap();
    let raw = b"From: a@shop.example\r\nSubject: Your verification code\r\n\r\nhi\r\n";
    let verdict = filter.decide(raw).await;
    assert_eq!(verdict.notice.as_ref().unwrap().subject, None);
    let raw = b"From: no-reply@accounts.google.com\r\nSubject: Reset your password\r\n\r\nhi\r\n";
    let verdict = filter.decide(raw).await;
    assert_eq!(
        verdict.notice.as_ref().unwrap().subject,
        None,
        "a sender match still checks subject rules"
    );
    let raw = b"From: no-reply@accounts.google.com\r\nSubject: 551204 is yours\r\n\r\nhi\r\n";
    let verdict = filter.decide(raw).await;
    assert_eq!(verdict.notice.as_ref().unwrap().subject, None);
    assert!(verdict.notice.as_ref().unwrap().reason.contains("account-security"));
}

#[tokio::test]
async fn reasons_and_subjects_can_be_turned_off() {
    let filter = MailFilter::with_classifier(
        config("placeholder: { reason: false, subject: false }\n"),
        Scripted::by(|view, _| if view.text.contains("resetting") { 0.9 } else { 0.0 }),
    )
    .unwrap();
    let verdict = filter.decide(RESET_IN_BODY).await;
    let notice = verdict.notice.clone().unwrap();
    assert_eq!(notice.subject, None);
    assert!(!notice.reason.contains("account"));
}

#[tokio::test]
async fn a_classifier_failure_hides_the_subject_and_says_why() {
    let filter = MailFilter::with_classifier(
        config(""),
        Scripted::failing(|| ClassifyError::Service("down".into())),
    )
    .unwrap();
    let verdict = filter.decide(NEWSLETTER).await;
    let notice = verdict.notice.clone().unwrap();
    assert_eq!(notice.subject, None);
    assert!(notice.reason.contains("could not be checked"));
}

const DRAFT: &[u8] =
    b"From: me@example.com\r\nTo: friend@example.com\r\nSubject: Lunch\r\n\r\nFriday at noon?\r\n";

fn checks(yaml: &str) -> marshal_config::mail::MailWriteChecks {
    marshal_config::from_yaml(yaml).expect("checks parse")
}

const DRAFT_CHECKS: &str = "categories:\n  - { name: risky_request, label: a request for money, question: 'Does this ask the recipient to send money?' }\n";

#[tokio::test]
async fn a_harmless_message_is_accepted() {
    let filter = MailFilter::with_classifier(config(""), Scripted::by(|_, _| 0.01)).unwrap();
    let verdict = filter.moderate_write(DRAFT, &checks(DRAFT_CHECKS)).await;
    assert!(verdict.accepted, "{:?}", verdict.reasons);
}

#[tokio::test]
async fn writes_with_codes_cards_or_flagged_content_are_refused_with_a_reason() {
    let filter =
        MailFilter::with_classifier(
            config(""),
            Scripted::by(|view, name| {
                if name == "risky_request" && view.text.contains("wire") { 0.7 } else { 0.0 }
            }),
        )
        .unwrap();
    let cases: [(&[u8], &str); 3] = [
        (b"Subject: x\r\n\r\nThe code is 482913\r\n", "a code or PIN"),
        (b"Subject: x\r\n\r\nCard 4111 1111 1111 1111\r\n", "a payment card number"),
        (b"Subject: x\r\n\r\nPlease wire $5000 today\r\n", "a request for money"),
    ];
    for (raw, expect) in cases {
        let verdict = filter.moderate_write(raw, &checks(DRAFT_CHECKS)).await;
        assert!(!verdict.accepted);
        let refusal = verdict.refusal();
        assert!(refusal.contains(expect), "{refusal}");
        assert!(!refusal.contains("482913") && !refusal.contains("4111"));
    }
}

#[tokio::test]
async fn each_location_runs_only_its_own_checks() {
    let filter = MailFilter::with_classifier(config(""), Scripted::by(|_, _| 0.9)).unwrap();
    let code = b"Subject: x\r\n\r\nThe code is 482913\r\n";
    // No categories and code checks off: nothing to refuse.
    let lenient = checks("categories: []\ncodes: false\n");
    assert!(filter.moderate_write(code, &lenient).await.accepted);
    // The same message where categories apply.
    assert!(!filter.moderate_write(code, &checks(DRAFT_CHECKS)).await.accepted);
}

#[tokio::test]
async fn writes_fail_closed_and_respect_limits() {
    let failing = MailFilter::with_classifier(
        config(""),
        Scripted::failing(|| ClassifyError::Timeout(std::time::Duration::from_secs(1))),
    )
    .unwrap();
    assert!(!failing.moderate_write(DRAFT, &checks(DRAFT_CHECKS)).await.accepted);

    let filter = MailFilter::with_classifier(config(""), Scripted::by(|_, _| 0.0)).unwrap();
    let small = checks("categories: []\nmax_bytes: 10\n");
    assert!(!filter.moderate_write(DRAFT, &small).await.accepted);

    let with_attachment = b"Subject: x\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n\
--b\r\nContent-Type: text/plain\r\n\r\nsee file\r\n--b\r\nContent-Type: application/pdf; name=a.pdf\r\n\
Content-Disposition: attachment; filename=a.pdf\r\n\r\nJVBERi0=\r\n--b--\r\n";
    assert!(!filter.moderate_write(with_attachment, &checks("categories: []\n")).await.accepted);
    assert!(
        filter
            .moderate_write(with_attachment, &checks("categories: []\nallow_attachments: true\n"))
            .await
            .accepted
    );

    // Categories with no model to ask cannot pass.
    let rules_only = MailFilter::new(
        marshal_config::from_yaml(
            "classifier: { dialect: rules_only, i_understand_unmatched_mail_is_allowed: true }",
        )
        .unwrap(),
    )
    .unwrap();
    assert!(!rules_only.moderate_write(DRAFT, &checks(DRAFT_CHECKS)).await.accepted);

    assert!(
        marshal_config::from_yaml::<marshal_config::mail::MailWriteChecks>("max_bytes: 10\n")
            .is_err(),
        "categories must be named"
    );
}
