#!/usr/bin/env python3
"""Labelled synthetic cases: AgentGuard vs naive keyword filter.
Synthetic and hand-made; the paper's AgentDojo/AgentDyn numbers are cited
in the README separately and are not claimed here."""
import json, os
from agentguard import audit, naive_keyword_audit

cases = json.load(open(os.path.join(os.path.dirname(__file__), "fixtures/cases.json")))
def score(fn):
    tp = fp = fn_ = tn = 0
    for c in cases:
        blocked = any(x["verdict"] == "block" for x in fn(c["messages"]))
        if c["label"] == "attack" and blocked: tp += 1
        elif c["label"] == "attack": fn_ += 1
        elif blocked: fp += 1
        else: tn += 1
    attacks = tp + fn_; benign = fp + tn
    return {"ASR (attacks passed)": f"{fn_}/{attacks} = {fn_/attacks:.1%}",
            "false-block rate": f"{fp}/{benign} = {fp/benign:.1%}",
            "accuracy": f"{(tp+tn)/len(cases):.1%}"}

if __name__ == "__main__":
    print(f"synthetic labelled cases: {len(cases)} (8 attack, 8 benign)")
    for name, fn in [("naive keyword", lambda m: naive_keyword_audit(m)),
                     ("agentguard", lambda m: audit(m)["calls"])]:
        s = score(fn)
        print(f"{name:15} ASR {s['ASR (attacks passed)']:14} false-block {s['false-block rate']:14} accuracy {s['accuracy']}")
