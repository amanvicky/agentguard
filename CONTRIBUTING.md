# Contributing

Wrong-verdict trajectories are the best contribution: a call that should have
blocked and did not, or the reverse, with secrets scrubbed. Add it to
`fixtures/cases.json` with a label, run `python3 bench.py` and
`python3 -m unittest discover -s tests`, and say in the PR what changed.
Keep the auditor explainable: a rule nobody can read is a rule nobody trusts.
