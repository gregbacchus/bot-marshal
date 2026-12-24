"""Answer cases.json with Laya's own Python Agent on a local checkpoint, one JSON line per state."""
import json, sys
import laya

checkpoint, cases_path = sys.argv[1:]
cases = json.load(open(cases_path))
agent = laya.Agent(checkpoint, device="cpu")
for qset, questions in cases["question_sets"].items():
  for name, state in cases["states"].items():
    out = agent.predict(state, questions)
    slim = {}
    for q, a in out["answers"].items():
        slim[q] = {k: a[k] for k in ("choice", "noul", "probabilities", "confidence") if k in a}
    print(json.dumps({"path": "python", "set": qset, "state": name, "answers": slim}))
