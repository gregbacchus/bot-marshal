#!/usr/bin/env python3
"""Measure a System One endpoint on labelled mail, per category.

    python3 -I scripts/decision-eval.py <base-url> <model> [cases.jsonl] [--threshold 0.25] [--token-env VAR]

Sends each case in `cases.jsonl` (default: scripts/decision-eval/cases.jsonl) to
`<base-url>/v1/systemone` with the yes/no questions in scripts/decision-eval/questions.json,
which are marshal's default mail categories, and prints recall, precision and false positives
per category at the threshold. A case is `{"from", "subject", "text", "labels": [...]}`.

The cases shipped here are a short, made-up smoke test, not a benchmark. Add real examples from
your own mail (kept out of the repository) before deciding a model or a threshold is good enough.
Standard library only.
"""

import json
import os
import sys
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))


def main():
    args = sys.argv[1:]
    threshold, token_env = 0.25, None
    if "--threshold" in args:
        i = args.index("--threshold")
        threshold = float(args[i + 1])
        del args[i:i + 2]
    if "--token-env" in args:
        i = args.index("--token-env")
        token_env = args[i + 1]
        del args[i:i + 2]
    if len(args) not in (2, 3):
        sys.exit(__doc__)
    base, model = args[0].rstrip("/"), args[1]
    cases_path = args[2] if len(args) == 3 else os.path.join(HERE, "decision-eval", "cases.jsonl")
    with open(os.path.join(HERE, "decision-eval", "questions.json")) as f:
        questions = json.load(f)
    with open(cases_path) as f:
        cases = [json.loads(line) for line in f if line.strip()]

    headers = {"content-type": "application/json"}
    if token_env:
        headers["authorization"] = "Bearer " + os.environ[token_env]
    tally = {name: {"tp": 0, "fp": 0, "fn": 0, "tn": 0} for name in questions}
    misses = []
    for n, case in enumerate(cases, 1):
        body = {
            "model": model,
            "state": {"from": case["from"], "subject": case["subject"], "text": case["text"]},
            "questions": {name: {"type": "noul", "instructions": q} for name, q in questions.items()},
        }
        req = urllib.request.Request(base + "/v1/systemone", json.dumps(body).encode(), headers)
        with urllib.request.urlopen(req, timeout=120) as resp:
            answers = json.load(resp)["answers"]
        for name in questions:
            p = answers[name]["noul"]
            flagged, wanted = p >= threshold, name in case["labels"]
            key = {(True, True): "tp", (True, False): "fp", (False, True): "fn", (False, False): "tn"}[(flagged, wanted)]
            tally[name][key] += 1
            if key in ("fp", "fn"):
                misses.append(f"  case {n} ({case['subject']!r}): {name} p={p:.3f} {'missed' if key == 'fn' else 'false alarm'}")

    print(f"{len(cases)} cases, threshold {threshold}")
    for name, t in tally.items():
        recall = t["tp"] / (t["tp"] + t["fn"]) if t["tp"] + t["fn"] else float("nan")
        precision = t["tp"] / (t["tp"] + t["fp"]) if t["tp"] + t["fp"] else float("nan")
        print(f"{name}: recall {recall:.2f}, precision {precision:.2f}, false alarms {t['fp']} of {t['fp'] + t['tn']}")
    if misses:
        print("mistakes:")
        print("\n".join(misses))


if __name__ == "__main__":
    main()
