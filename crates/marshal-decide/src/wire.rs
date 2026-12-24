//! The System One wire format: what `POST /v1/systemone` takes and returns.
//!
//! Requests: `{"model": "...", "state": <string | object | array>, "questions": {"<id>":
//! {"type": "choice" | "score" | "noul", "instructions": <string | object>, "criteria": ...}}}`.
//! `criteria` is a choice's options (a list of labels, or labels mapped to descriptions), a
//! score's levels (a list, lowest first), or a noul's optional `{"false": ..., "true": ...}`
//! wording.
//!
//! Responses keep to the strict contract — `model`, `answers`, `usage` — with each answer
//! carrying only its type's fields, so a client validating against that contract accepts it.
//! Parsing is strict in the other direction too: an unknown field or an empty question set is
//! refused, never guessed at.

use laya::{Answer, LayaResult, Question, QuestionSet};
use serde_json::{Map, Value, json};

#[derive(Debug)]
pub struct Request {
    pub model: String,
    pub state: Value,
    pub questions: QuestionSet,
}

pub fn parse(body: &Value) -> Result<Request, String> {
    let object = body.as_object().ok_or("the request body must be a JSON object")?;
    for key in object.keys() {
        if !matches!(key.as_str(), "model" | "state" | "questions") {
            return Err(format!("unknown field `{key}`"));
        }
    }
    let model =
        object.get("model").and_then(Value::as_str).ok_or("`model` must be a string")?.to_owned();
    let state = object.get("state").cloned().ok_or("`state` is required")?;
    if state.is_null() {
        // Answered as a decision about the literal text `null` otherwise, at full confidence.
        return Err("`state` must not be null".into());
    }
    let questions = object
        .get("questions")
        .and_then(Value::as_object)
        .ok_or("`questions` must be an object")?;
    if questions.is_empty() {
        return Err("`questions` must not be empty".into());
    }
    let mut set = QuestionSet::new();
    for (id, question) in questions {
        let parsed = question_from(question).map_err(|e| format!("question `{id}`: {e}"))?;
        set.insert(id.clone(), parsed).map_err(|e| format!("question `{id}`: {e}"))?;
    }
    Ok(Request { model, state, questions: set })
}

fn question_from(value: &Value) -> Result<Question, String> {
    let object = value.as_object().ok_or("must be an object")?;
    for key in object.keys() {
        if !matches!(key.as_str(), "type" | "instructions" | "criteria") {
            return Err(format!("unknown field `{key}`"));
        }
    }
    let instructions = object.get("instructions").cloned().ok_or("`instructions` is required")?;
    if !(instructions.is_string() || instructions.is_object()) {
        return Err("`instructions` must be a string or an object".into());
    }
    let criteria = object.get("criteria");
    match object.get("type").and_then(Value::as_str) {
        Some("noul") => match criteria {
            None | Some(Value::Null) => Ok(Question::noul(instructions, Value::Null, Value::Null)),
            Some(Value::Object(wording)) => {
                for key in wording.keys() {
                    if !matches!(key.as_str(), "false" | "true") {
                        return Err(format!("noul criteria take `false` and `true`, not `{key}`"));
                    }
                }
                let side = |key: &str| wording.get(key).cloned().unwrap_or(Value::Null);
                Ok(Question::noul(instructions, side("false"), side("true")))
            }
            Some(_) => Err("noul `criteria` must be an object".into()),
        },
        Some("choice") => {
            let options: Vec<(String, Value)> = match criteria {
                Some(Value::Array(labels)) => labels
                    .iter()
                    .map(|label| {
                        label
                            .as_str()
                            .map(|l| (l.to_owned(), Value::Null))
                            .ok_or("choice labels must be strings")
                    })
                    .collect::<Result<_, _>>()?,
                Some(Value::Object(map)) => map
                    .iter()
                    .map(|(label, description)| (label.clone(), description.clone()))
                    .collect(),
                _ => return Err("choice `criteria` must be a list or an object".into()),
            };
            Question::choice(instructions, options).map_err(|e| e.to_string())
        }
        Some("score") => match criteria {
            Some(Value::Array(levels)) => {
                Question::score(instructions, levels.clone()).map_err(|e| e.to_string())
            }
            _ => Err("score `criteria` must be a list of levels".into()),
        },
        Some(other) => Err(format!("unsupported question type `{other}`")),
        None => Err("`type` must be a string".into()),
    }
}

/// The strict response body for `result`, answered under the name the caller asked for.
pub fn response(model: &str, result: &LayaResult) -> Value {
    let mut answers = Map::new();
    for (id, answer) in result.iter() {
        let value = match answer {
            Answer::Choice(c) => {
                // In the model's option order, as the caller listed them.
                let probabilities: Map<String, Value> =
                    c.probabilities.iter().map(|(label, p)| (label.clone(), json!(p))).collect();
                json!({
                    "type": "choice",
                    "choice": c.choice,
                    "confidence": answer.confidence(),
                    "probabilities": probabilities,
                })
            }
            Answer::Score(s) => json!({
                "type": "score",
                "score": s.score,
                "confidence": answer.confidence(),
                "probabilities": s.probabilities,
                "legend": s.legend,
            }),
            Answer::Noul(n) => json!({"type": "noul", "noul": n.probability}),
        };
        answers.insert(id.to_owned(), value);
    }
    let usage = result.usage();
    json!({
        "model": model,
        "answers": answers,
        "usage": {"input_tokens": usage.input_tokens, "output_tokens": usage.output_tokens},
    })
}

/// A JSON error body. The message describes the request's shape, never its content.
pub fn error(kind: &str, message: &str) -> Value {
    json!({"error": {"type": kind, "message": message}})
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(questions: Value) -> Value {
        json!({"model": "laya", "state": {"subject": "hi"}, "questions": questions})
    }

    #[test]
    fn parses_each_question_type() {
        let req = parse(&body(json!({
            "a": {"type": "noul", "instructions": "Is it?"},
            "b": {"type": "noul", "instructions": "Is it?", "criteria": {"true": "it is"}},
            "c": {"type": "choice", "instructions": "Which?", "criteria": ["x", "y"]},
            "d": {"type": "choice", "instructions": {"q": "Which?"}, "criteria": {"x": "ex"}},
            "e": {"type": "score", "instructions": "How much?", "criteria": ["low", "high"]},
        })))
        .unwrap();
        assert_eq!(req.model, "laya");
        assert_eq!(req.questions.len(), 5);
    }

    #[test]
    fn refuses_what_it_does_not_understand() {
        for (questions, expected) in [
            (json!({}), "must not be empty"),
            (json!({"a": {"type": "vote", "instructions": "?"}}), "unsupported question type"),
            (json!({"a": {"type": "noul"}}), "`instructions` is required"),
            (json!({"a": {"type": "noul", "instructions": "?", "extra": 1}}), "unknown field"),
            (
                json!({"a": {"type": "noul", "instructions": "?", "criteria": {"maybe": 1}}}),
                "not `maybe`",
            ),
            (json!({"a": {"type": "choice", "instructions": "?", "criteria": []}}), "at least one"),
            (
                json!({"a": {"type": "choice", "instructions": "?", "criteria": ["x", "x"]}}),
                "duplicate",
            ),
            (json!({"a": {"type": "score", "instructions": "?"}}), "list of levels"),
        ] {
            let err = parse(&body(questions)).unwrap_err();
            assert!(err.contains(expected), "{err} should mention {expected}");
        }
        assert!(parse(&json!({"model": "m", "state": null, "questions": {}})).is_err());
        assert!(
            parse(&json!({"model": "m", "state": "x", "questions": {}, "stream": true}))
                .unwrap_err()
                .contains("unknown field `stream`")
        );
    }
}
