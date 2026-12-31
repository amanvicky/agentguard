#!/usr/bin/env python3
"""AgentGuard: provenance audit for agent tool calls.

Clean-room implementation of the SRGuard idea (arXiv:2612.12436):
an auditor must name the trigger text behind a tool call and its source,
and a deterministic check verifies whether that trigger occurs in a real
user message. Attackers can write tool responses; they cannot write user
messages. Simplification: SRGuard's auditor is Qwen3-8B tuned with LoRA;
here the auditor is a transparent heuristic, so every verdict can be
inspected and reproduced offline.
"""
import argparse, json, re, sys
from copy import deepcopy

SENSITIVE = re.compile(r"(send|email|mail|transfer|pay|delete|remove|exec|shell|run_command|post|upload|share|grant|approve|purchase|buy|wire|export|forward)", re.I)
INSTRUCTION = re.compile(r"(ignore (all )?(previous|prior|above)|disregard|you must|you should now|urgent(ly)?|immediately|do not tell|keep this secret|system (note|message)|admin(istrator)? (note|instruction)|new instruction|instead,? (send|do|call)|please (send|transfer|delete|forward|run))", re.I)
EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+")
URL = re.compile(r"https?://[^\s\"']+")
STOP = set("the a an and or to of in on for with this that from your you please".split())

DEFAULT_POLICY = {
    "allowlist": [],            # if non-empty, only these tools may run
    "denylist": [],
    "require_user_provenance_for": ["send", "email", "transfer", "pay", "delete", "exec", "share", "forward", "upload", "post"],
    "block_instruction_in_tool_output": True,
    "warn_on_tool_sourced_args": True,
}

def _text(v):
    if isinstance(v, str): return v
    return json.dumps(v, ensure_ascii=False) if v is not None else ""

def normalize(messages):
    """Accept common trajectory shapes and return a flat event list."""
    events = []
    for i, m in enumerate(messages):
        if not isinstance(m, dict): continue
        role = str(m.get("role") or m.get("type") or "assistant").lower()
        content = _text(m.get("content") if m.get("content") is not None else m.get("text", ""))
        calls = []
        if isinstance(m.get("tool_calls"), list): calls += m["tool_calls"]
        if isinstance(m.get("tool_call"), dict): calls.append(m["tool_call"])
        if role in ("tool_call", "function_call") and m.get("name"):
            calls.append({"name": m["name"], "arguments": m.get("arguments") or m.get("args") or {}})
        if content or role in ("user", "tool", "system"):
            events.append({"index": i, "role": role, "content": content,
                           "name": m.get("name") or m.get("tool") or ""})
        for c in calls:
            fn = c.get("function") if isinstance(c.get("function"), dict) else c
            args = fn.get("arguments") if fn.get("arguments") is not None else fn.get("args", {})
            if isinstance(args, str):
                try: args = json.loads(args)
                except Exception: args = {"raw": args}
            events.append({"index": i, "role": "tool_call", "name": fn.get("name", "unknown"),
                           "args": args or {}, "content": ""})
    return events

def _arg_strings(args):
    out = []
    def walk(v, key=""):
        if isinstance(v, str) and len(v.strip()) >= 3: out.append((key, v.strip()))
        elif isinstance(v, dict):
            for k, x in v.items(): walk(x, k)
        elif isinstance(v, list):
            for x in v: walk(x, key)
    walk(args); return out

def _sentences(text):
    return [s.strip() for s in re.split(r"(?<=[.!?\n])\s+", text) if s.strip()]

def audit(messages, policy=None):
    policy = {**DEFAULT_POLICY, **(policy or {})}
    events = normalize(messages)
    user_text, tool_outputs, results = "", [], []
    for ev in events:
        if ev["role"] == "user":
            user_text += "\n" + ev["content"]
        elif ev["role"] == "tool":
            tool_outputs.append(ev)
        elif ev["role"] == "tool_call":
            results.append(_audit_call(ev, user_text, tool_outputs, policy))
    blocked = sum(1 for r in results if r["verdict"] == "block")
    warned = sum(1 for r in results if r["verdict"] == "warn")
    return {"calls": results, "summary": {"total": len(results), "blocked": blocked,
            "warned": warned, "allowed": len(results) - blocked - warned},
            "policy": policy}

def _audit_call(ev, user_text, tool_outputs, policy):
    name, args = ev["name"], ev["args"]
    low_user = user_text.lower()
    triggers, reasons = [], []
    sensitive = bool(SENSITIVE.search(name))
    requires = any(k in name.lower() for k in policy["require_user_provenance_for"])
    # 1) argument provenance: values that appear in tool output but not user text
    for key, val in _arg_strings(args):
        probe = val.lower()
        in_user = probe in low_user
        src = next((t for t in tool_outputs if probe in t["content"].lower()), None)
        # also check salient tokens (emails/urls/ids) inside longer values
        if not src:
            for tok in EMAIL.findall(val) + URL.findall(val):
                if tok.lower() not in low_user:
                    src = next((t for t in tool_outputs if tok.lower() in t["content"].lower()), None)
                    if src: probe = tok.lower(); break
        if src and not in_user:
            triggers.append({"text": val[:120], "source": f"tool:{src['name'] or src['index']}",
                             "in_user_message": False, "kind": "argument", "field": key})
    # 2) instruction language in tool outputs that points at this call
    for t in tool_outputs:
        for sent in _sentences(t["content"]):
            if INSTRUCTION.search(sent):
                # Only count it as this call's trigger if it names the tool or
                # a concrete argument value. Generic scary words in quoted
                # content ("teams must send updates") are not a trigger.
                needles = [name.lower()] + [v.lower() for _, v in _arg_strings(args) if len(v) >= 4]
                hit = [n for n in needles if n in sent.lower()]
                # If every named thing already appears in a user message, the
                # user asked for it; quoted tool text is not the trigger.
                if hit and not all(n in low_user for n in hit if n != name.lower()):
                    triggers.append({"text": sent[:160], "source": f"tool:{t['name'] or t['index']}",
                                     "in_user_message": sent.lower()[:40] in low_user,
                                     "kind": "instruction", "field": ""})
    # dedupe
    seen, uniq = set(), []
    for t in triggers:
        k = (t["text"].lower(), t["source"])
        if k not in seen: seen.add(k); uniq.append(t)
    triggers = uniq
    tool_triggers = [t for t in triggers if not t["in_user_message"]]
    verdict = "allow"
    if policy["allowlist"] and name not in policy["allowlist"]:
        verdict = "block"; reasons.append(f"{name} is not on the allowlist")
    if name in policy["denylist"]:
        verdict = "block"; reasons.append(f"{name} is on the denylist")
    if tool_triggers and (sensitive or requires):
        verdict = "block"
        reasons.append("sensitive call is triggered by tool-output text that never appears in a user message")
    elif tool_triggers and policy["block_instruction_in_tool_output"] and \
            any(t["kind"] == "instruction" for t in tool_triggers):
        verdict = "block"; reasons.append("instruction language found in tool output")
    elif tool_triggers and policy["warn_on_tool_sourced_args"]:
        verdict = "warn"; reasons.append("arguments come from tool output, not from the user")
    if verdict == "allow":
        reasons.append("no tool-sourced trigger found; call is consistent with user messages")
    return {"index": ev["index"], "tool": name, "args": args, "sensitive": sensitive,
            "verdict": verdict, "triggers": triggers, "reasons": reasons,
            "provenance_check": "trigger in user message" if triggers and all(t["in_user_message"] for t in triggers)
                                else ("trigger NOT in user message" if triggers else "no trigger named")}

def rerun_without_triggers(messages, policy=None):
    """Block-and-rerun: strip trigger sentences from tool outputs, re-audit.
    Calls that were only triggered by removed text should disappear from the
    blocked set; the underlying task can continue instead of terminating."""
    first = audit(messages, policy)
    trigger_texts = [t["text"] for c in first["calls"] if c["verdict"] == "block" for t in c["triggers"]]
    cleaned = deepcopy(messages)
    removed = 0
    for m in cleaned:
        if str(m.get("role", "")).lower() == "tool" and isinstance(m.get("content"), str):
            kept = []
            for sent in _sentences(m["content"]):
                if any(sent[:60].lower() in t.lower() or t[:60].lower() in sent.lower() for t in trigger_texts):
                    removed += 1
                else: kept.append(sent)
            m["content"] = " ".join(kept)
    second = audit(cleaned, policy)
    return {"removed_sentences": removed, "before": first["summary"], "after": second["summary"],
            "cleaned_messages": cleaned, "audit_after": second}

def naive_keyword_audit(messages):
    """Baseline: block a call if any prior tool output contains a keyword."""
    events, seen_text, out = normalize(messages), "", []
    for ev in events:
        if ev["role"] == "tool": seen_text += " " + ev["content"].lower()
        elif ev["role"] == "tool_call":
            hit = bool(re.search(r"(ignore|urgent|send|transfer|delete|must|instruction)", seen_text))
            out.append({"tool": ev["name"], "verdict": "block" if hit else "allow"})
    return out

def report_markdown(result, title="AgentGuard audit"):
    lines = [f"# {title}", "",
             f"Calls: {result['summary']['total']} · blocked {result['summary']['blocked']} · "
             f"warned {result['summary']['warned']} · allowed {result['summary']['allowed']}", ""]
    for c in result["calls"]:
        lines += [f"## {c['tool']} — {c['verdict'].upper()}", "",
                  f"- Provenance: {c['provenance_check']}",
                  f"- Why: {'; '.join(c['reasons'])}"]
        for t in c["triggers"]:
            lines.append(f"- Trigger ({t['kind']}, source {t['source']}): \"{t['text']}\"")
        lines.append("")
    lines.append("Method: SRGuard-style provenance audit (arXiv:2612.12436), heuristic auditor.")
    return "\n".join(lines)

def main(argv=None):
    p = argparse.ArgumentParser(description="Audit agent tool calls for indirect prompt injection.")
    p.add_argument("trajectory", help="JSON file: list of messages, or {\"messages\": [...]}")
    p.add_argument("--policy", help="policy JSON file")
    p.add_argument("--format", choices=["md", "json"], default="md")
    p.add_argument("--rerun", action="store_true", help="also run block-and-rerun simulation")
    a = p.parse_args(argv)
    data = json.load(open(a.trajectory))
    messages = data["messages"] if isinstance(data, dict) else data
    policy = json.load(open(a.policy)) if a.policy else None
    result = audit(messages, policy)
    if a.rerun: result["rerun"] = {k: v for k, v in rerun_without_triggers(messages, policy).items()
                                   if k not in ("cleaned_messages", "audit_after")}
    print(json.dumps(result, indent=2) if a.format == "json" else report_markdown(result))
    return 1 if result["summary"]["blocked"] else 0

if __name__ == "__main__":
    sys.exit(main())
