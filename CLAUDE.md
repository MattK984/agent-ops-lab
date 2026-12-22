# agent-ops-lab

## Agent skills

### Issue tracker

Issues live in GitHub Issues on MattK984/agent-ops-lab (public), managed with the `gh` CLI. See `docs/agents/issue-tracker.md`.

### Triage labels

The five default triage labels: needs-triage, needs-info, ready-for-agent, ready-for-human, wontfix. See `docs/agents/triage-labels.md`.

### Domain docs

Single-context: one `GLOSSARY.md` and `docs/adr/` at the repo root, both created when first needed. See `docs/agents/domain.md`.

## Working style

- Run the tests for what you changed, then the full suite once at the end. Don't re-run passing tests or benchmark unless asked.
- Exception: in a Software Factory job, the factory playbook decides which checks run and when.
- Do what was asked. List other work worth doing at the end and leave it alone.
- For migrations, guard or rule-floor changes, and bugs that are hard to reproduce, check as much as needed.
