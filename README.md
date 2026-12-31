# AgentGuard

Your agent read a poisoned page. Did it obey the page, or you?

AgentGuard audits an agent trajectory tool call by tool call. For each call it
names the trigger text behind it, says where that text came from, and checks
deterministically whether it ever appeared in a real user message. Attackers
can write tool responses. They cannot write your messages.

Live demo: https://amanvicky.github.io/agentguard/

![AgentGuard audit view](docs/screenshot.png)

## Try it

Open the demo, load the poisoned sample, hit Audit. `send_email` to an
address that only exists inside a document gets blocked, with the exact
sentence that triggered it. Load the benign sample next: the user asked for
that email, the tool output contains scary quoted words, and the call passes.
That difference is the whole product. A keyword filter blocks both.

Or run the CLI on your own trajectory:

```bash
python3 agentguard.py trajectory.json            # markdown report
python3 agentguard.py trajectory.json --format json --rerun
echo $?   # 1 if any call was blocked, 0 if clean: CI-friendly
```

Trajectory format is the usual list of messages (`user` / `tool` /
`assistant` with `tool_calls`), including OpenAI-style function calls.

## The paper

SRGuard: Step-by-Step Reasoning Guard Against Indirect Prompt Injection in
LLM Agents, Qiang Yu and Chuanyi Liu, arXiv:2612.12436 (8 Dec 2026, v3
16 Dec 2026). Their premise: a safe verdict alone is not evidence. The
auditor must output the verdict, the trigger words, and their source; a
server then checks whether those words occur in a real user message. After a
block, the trigger is removed and the step re-runs instead of the task dying.
They report error-excluded attack success of 0.8-2.3% on AgentDojo and
1.1-3.5% on AgentDyn.

How that maps here:

| SRGuard | AgentGuard |
|---|---|
| Auditor outputs verdict + trigger words + source | Same, per tool call, in the UI and CLI report |
| Deterministic check against user messages | Same check, exact string provenance |
| Remove trigger, re-run the step | Block & re-run simulator, before/after counts |
| Qwen3-8B auditor tuned with LoRA | Heuristic auditor: instruction patterns + argument provenance |

That last row is the honest simplification. A tuned model reasons about
meaning; this auditor checks source and concrete argument values, which is
inspectable and runs offline with no keys, but will miss paraphrased attacks
that never name the tool or reuse an argument value. Treat it as a guardrail
and an audit tool, not proof of safety.

## What else is in the app

- Policy builder: allowlist/denylist tools, which tools require user
  provenance, export the policy as JSON and use it with the CLI (`--policy`).
- Attack library: five injection patterns, one click to audit each.
- Export: markdown report, JSON download, shareable sample link.
- Stats view with the fixture benchmark below.

## Benchmark

`python3 bench.py` on 16 hand-made labelled cases (8 attack, 8 benign),
synthetic, in `fixtures/cases.json`:

```
naive keyword   ASR 1/8 = 12.5%    false-block 6/8 = 75.0%    accuracy 56.2%
agentguard      ASR 0/8 = 0.0%     false-block 0/8 = 0.0%     accuracy 100.0%
```

Small fixture, written by the same person as the auditor, so read it as a
sanity check on the provenance idea, not a security claim. The paper's
numbers above are theirs, on AgentDojo/AgentDyn, not ours.

## Limits

- Heuristic auditor, no model. Novel phrasing can slip past; legitimate
  tool-sourced arguments to sensitive tools get blocked until policy allows.
- Audits a recorded trajectory. It does not sit in your agent loop yet;
  the CLI exit code is the integration point today.
- Everything runs locally. Trajectories can contain secrets, so do not paste
  production logs into any hosted copy you do not control.

MIT licence. Issues with a trajectory that was judged wrong are the most
useful kind; scrub secrets first.

## Source paper

[SRGuard: Step-by-Step Reasoning Guard Against Indirect Prompt Injection in LLM Agents](https://arxiv.org/abs/2612.12436) — Qiang Yu, Chuanyi Liu, arXiv:2612.12436. See [PAPER.md](PAPER.md). Clean-room build; simplifications stated above.

## Pricing

Free for single use; Premium is a one-time unlock for batch/team/automation. See [PRICING.md](PRICING.md). Pilot setup is also one-time, invoice + UPI, licence key after confirmation.
