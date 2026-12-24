//! The System One mail classifier against a local stand-in for the decision service.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use marshal_config::mail::default_categories;
use marshal_mail::{ClassifyError, MailClassifier, MailView, SystemOneMailClassifier};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Serves `/v1/systemone`, recording each request body and answering every question with
/// `answer(question name, request state)`.
async fn service(
    answer: fn(&str, &Value) -> Value,
    status: u16,
) -> (String, Arc<Mutex<Vec<Value>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let record = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else { return };
            let record = record.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 8192];
                let body = loop {
                    let n = socket.read(&mut chunk).await.unwrap();
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    let text = String::from_utf8_lossy(&buf).to_string();
                    if let Some(end) = text.find("\r\n\r\n") {
                        let len: usize = text[..end]
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(|v| v.trim().parse().unwrap())
                            })
                            .unwrap_or(0);
                        if buf.len() >= end + 4 + len {
                            break serde_json::from_slice::<Value>(&buf[end + 4..end + 4 + len])
                                .unwrap();
                        }
                    }
                };
                let answers: serde_json::Map<String, Value> = body["questions"]
                    .as_object()
                    .unwrap()
                    .keys()
                    .map(|name| (name.clone(), answer(name, &body["state"])))
                    .collect();
                record.lock().unwrap().push(body);
                let payload = json!({"model": "nimble", "answers": answers}).to_string();
                let response = format!(
                    "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{payload}",
                    payload.len()
                );
                socket.write_all(response.as_bytes()).await.unwrap();
            });
        }
    });
    (format!("http://{addr}"), seen)
}

fn classifier(base_url: &str, chunk_chars: usize, max_chunks: usize) -> SystemOneMailClassifier {
    SystemOneMailClassifier::new(
        "nimble".into(),
        base_url,
        None,
        false,
        Duration::from_secs(5),
        chunk_chars,
        max_chunks,
    )
    .unwrap()
}

fn view(text: &str) -> MailView {
    MailView {
        from: Some("support@bank.example".into()),
        subject: "Hello".into(),
        text: text.into(),
        ..Default::default()
    }
}

#[tokio::test]
async fn long_mail_is_chunked_and_the_highest_score_wins() {
    // Only the chunk containing "reset" scores high.
    let (url, seen) = service(
        |name, state| {
            let hot =
                state["text"].as_str().unwrap().contains("reset") && name == "account_security";
            json!({"type": "noul", "noul": if hot { 0.8 } else { 0.05 }})
        },
        200,
    )
    .await;
    let text = format!("{} reset your password {}", "filler ".repeat(100), "filler ".repeat(100));
    let scores =
        classifier(&url, 300, 16).score(&view(&text), &default_categories()).await.unwrap();
    assert_eq!(scores["account_security"], 0.8);
    assert_eq!(scores["identity"], 0.05);
    let seen = seen.lock().unwrap();
    assert!(seen.len() > 1, "split into chunks");
    for body in seen.iter() {
        assert_eq!(
            body["state"]["from"], "support@bank.example",
            "headers travel with every chunk"
        );
        assert_eq!(body["questions"].as_object().unwrap().len(), 3);
    }
}

#[tokio::test]
async fn too_many_chunks_is_refused_before_any_call() {
    let (url, seen) = service(|_, _| json!({"type": "noul", "noul": 0.0}), 200).await;
    let err = classifier(&url, 300, 2)
        .score(&view(&"word ".repeat(1000)), &default_categories())
        .await
        .unwrap_err();
    assert!(matches!(err, ClassifyError::TooLong { .. }));
    assert!(seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn service_errors_omit_the_body() {
    let (url, _) = service(|_, _| json!({"echo": "Use 482913"}), 500).await;
    let err = classifier(&url, 4000, 4)
        .score(&view("Use 482913"), &default_categories())
        .await
        .unwrap_err();
    assert!(matches!(err, ClassifyError::Service(_)));
    assert!(!err.to_string().contains("482913"));
}

#[tokio::test]
async fn an_unreachable_service_is_an_error() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);
    let err =
        classifier(&url, 4000, 4).score(&view("hi"), &default_categories()).await.unwrap_err();
    assert!(err.is_transient());
}
