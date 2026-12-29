# Design: PROJ-26 The weekly digest shows risk acceptances that need a new decision

**Spec:** [spec.md](spec.md) · **Issue:** #95

## A) Component structure

```
Weekly digest (Monday 07:00, as today)
+-- 1. Load: runs, analyses, open findings, counts (unchanged)
+-- 2. Acceptances (new): which open findings need a new decision?
|   +-- latest risk decision per pair, analyses and events before the end of the week
|   +-- the status logic of the explain tool decides
+-- 3. Markdown: new section directly before "Open now", only with a case
+-- 4. Telegram caption: one new line after "Deferred", only with a case
+-- 5. Stored counts: one new key, only with a case
```

## B) Data model

No table changes and nothing new is written about an acceptance. The stored counts of a digest get the key `acceptances`
with three numbers (no longer valid, ended, ends soon), only in a week with a case.

What the new step hands to the text is a short list of facts per case: host, CVE, priority, state, end date, days, the
fixed texts of what changed, and whether the decision is synthetic. Names and free text of a decision are not in it, so
they can't reach the file or the message.

## C) Technical decisions

- **The explain tool and the digest share the status logic and the way today's facts are put together.** Two versions
  would disagree one day.
- **The new step is separate from loading.** It needs the inventory; the existing counts don't, and stay as they are.
- **The open pairs come from what the digest has already read.** So the section and the "Open now" part can't disagree
  about what is open.
- **Few queries for all pairs, not some per pair.** One for the decisions, and one each for analyses and events of the
  accepted pairs.
- **The date is the UTC date of the end of the week.** CVSS, KEV and the inventory are today's values, as in the rest of
  the digest; the docs say so.

## D) Dependencies

None.

## E) Backend needed?

No new service, migration, role, timer or setting. `cve_agent` may already read everything needed.

## Decision Log

- **The list carries no text of the decision** | **Alternative:** carry the whole decision and leave the text out when
  rendering | **Trade-off:** a later change to the text can't leak a name by accident (2026-12-29)
- **The view for current decisions is not used** | **Alternative:** use it and drop newer decisions afterwards |
  **Trade-off:** its filter is repeated once, but a digest for an earlier date finds the decision that counted then (2026-12-29)

## Umsetzung

Built as planned. The status of one pair is decided in a step of its own without a database, so both limits of the window
are tested offline. The parameter of the status logic keeps its name (note G8).
