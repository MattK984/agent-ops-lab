"""Offline eval harness for the CVE triage agent (PROJ-2). See docs/cve-triage/evals.md.

python -m cve_triage.evals.freeze   labelled cases -> frozen model inputs (JSONL on stdout)
python -m cve_triage.evals.sync     frozen.jsonl -> LangSmith dataset (upsert)
python -m cve_triage.evals.run      one arm over the dataset, scored, as a LangSmith experiment
"""
