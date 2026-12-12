# PROJ-1 Design: README and scheduling docs match what runs

Docs-only. Nothing is built or run differently; two Markdown files are rewritten so that every
claim traces to a file in the repo.

## A) Component structure

```
README.md
├── Status line                      (rewritten: runs daily with Telegram delivery, timer off in repo, next = 2.3)
├── Why this matters for a bank      (unchanged)
├── Automation #1: CVE triage agent
│   ├── How the four questions…      ("Who approved it?" row rewritten: notification vs action)
│   ├── What leaves the host         (NEW table, four destinations + short notes)
│   ├── Delivery                     (NEW, 2–3 lines + link to scheduling doc)
│   └── Results from the first runs  (byte-for-byte unchanged)
├── What's here                      (+ migrations 003, 004, CODING_STANDARDS.md, GLOSSARY.md, docs/agents/)
├── Guardrails                       (approval bullet reworded, heading without the avoided word)
├── Run it                           (migration loop 002 → 003 → 004)
├── Development                      (NEW: check command, Postgres tests, shell suite Linux-only, standards)
├── Roadmap                          (replaced with the table from the spec)
└── Stack / About                    (unchanged)

docs/cve-triage/scheduling.md
├── Pieces table                     (unchanged apart from wording)
├── What triggers each message       (NEW: P1 alert, weekly digest, failure alert)
├── Who controls what                (NEW)
├── Telegram delivery                (delivery-failure bullet replaced by "Recoverable delivery")
├── Recoverable delivery             (NEW: outbox, resend, --retry, give up after 2, duplicates)
├── Weekly digest                    (open finding per glossary; apply step for 003)
├── Notifications migration          (NEW: apply step for 004, idempotent)
├── Backlog pass                     (exit code mention aligned with the table)
├── Exit codes                       (NEW: the only table explaining exit codes)
└── Switch on / off                  (unchanged)
```

## B) Data model

None. The docs describe the existing `cve.notifications` table (migration 004) and the existing
settings in `.env.example` / `compose.yaml`.

## C) Tech decisions

- **Docs follow the code.** Every behaviour sentence was checked against its source:
  `ops/run-job.sh` (exit 0/2, failure alert, lock, kill switch), `cve_triage/triage.py` (exit 3/4,
  backlog pass), `cve_triage/weekly.py` (exit 3 only for its own digest), `cve_triage/notify.py`
  and `cve_triage/outbox.py` (`MAX_ATTEMPTS = 2`, warning line on a quiet day, duplicate on a
  failed attachment, `--retry` exits 3), `db/migrations/004_notifications.sql`.
- **Exit codes in one place.** The scheduling doc holds the only table; other sections mention a
  code only in passing. The README has none.
- **Glossary vocabulary only.** P1 alert, run digest, weekly digest, failure alert, notification,
  action, pair, rule priority, guard, deferred pair, backlog pass, open finding.
- **Results section untouched**, checked with a diff of that section against `main`.

## D) Dependencies

None.

## E) Backend needed?

No. No code, schema, unit, compose or settings change.

## Decision log

| Decision | Alternative | Trade-off |
|---|---|---|
| Recoverable-delivery detail lives in the scheduling doc; README only links | Full detail in README | README stays scannable; operators find detail where they operate |
| Acceptance via greps and file listings, no committed check script | A script under `ops/tests/` | Spec forbids non-Markdown changes; greps are enough for docs |
| Where code and spec wording differ slightly, docs follow the code and the PR names it | Change code | Out of scope by spec |
