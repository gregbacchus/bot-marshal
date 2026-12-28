#!/usr/bin/env python3
"""Sends the two request kinds marshal would, to see how much memory the server needs.

    python3 -I size_load.py <base-url> judge|mail

"mail" asks every default category about a full 4000-character chunk. Standard library only.
"""

import json
import os
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))


def main():
    base, kind = sys.argv[1].rstrip("/"), sys.argv[2]
    with open(os.path.join(HERE, "questions.json")) as f:
        questions = json.load(f)
    words = "Hi team, the invoice for March is attached and the meeting moved to Tuesday at ten. "
    slowest = 0.0
    for i in range(20):
        if kind == "mail":
            state = {"from": "someone@example.com", "subject": f"Update {i}",
                     "text": (f"Message {i}. " + words * 60)[:4000]}
            asked = {k: {"type": "noul", "instructions": v} for k, v in questions.items()}
        else:
            state = {"method": "GET", "host": "docs.python.org", "path": f"/3/library/{i}.html",
                     "header_names": ["accept", "host", "user-agent"]}
            asked = {"verdict": {"type": "choice", "instructions": {"policy": "Allow documentation."},
                                 "criteria": {"allow": "Permitted", "deny": "Forbidden", "pass": "Unsure"}}}
        body = json.dumps({"model": "d3-lite", "state": state, "questions": asked}).encode()
        req = urllib.request.Request(base + "/v1/systemone", body, {"content-type": "application/json"})
        start = time.monotonic()
        with urllib.request.urlopen(req, timeout=300) as resp:
            json.load(resp)["answers"]
        slowest = max(slowest, time.monotonic() - start)
    print(f"::notice title={kind} timing::{len(asked)} question(s), slowest {slowest:.1f} s")


if __name__ == "__main__":
    main()
