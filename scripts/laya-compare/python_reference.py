"""Answer cases.json with Laya's own Python Agent on a local checkpoint, one JSON line per state."""
import json, sys
import laya

checkpoint, cases_path = sys.argv[1:]
cases = json.load(open(cases_path))
agent = laya.Agent(checkpoint, device="cpu")
for name, state in cases["states"].items():
    out = agent.predict(state, cases["questions"])
    slim = {}
    for q, a in out["answers"].items():
        slim[q] = {k: a[k] for k in ("choice", "noul", "probabilities", "confidence", "answer_confidence") if k in a}
    print(json.dumps({"path": "python", "state": name, "answers": slim}))
