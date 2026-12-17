# agent-ops-lab

AI automations for settings where mistakes are expensive. Automation #1 triages CVEs against a synthetic bank estate and tells the operator what needs attention.

## Outgoing messages

**P1 alert**:
The daily Telegram message to the operator, sent only when a run has new or changed P1s; carries the run digest as an attachment.
_Avoid_: daily message, notification (as a synonym), report

**Run digest**:
The markdown summary of one triage run, grouped by priority and host.
_Avoid_: report, daily digest

**Weekly digest**:
The Monday summary of open findings and the week's numbers, sent to the operator with its markdown file.
_Avoid_: weekly report, weekly alert

**Failure alert**:
The plain message the host sends when a scheduled job fails or cannot start.
_Avoid_: error notification

**Notification**:
One stored outgoing message (a P1 alert or a weekly digest) that is pending, sent or given up.
_Avoid_: message, outbox entry

**Action**:
An effect outside the system beyond informing the operator, such as writing to another system or contacting a third party; requires human approval. Notifications to the operator are not actions.
_Avoid_: side effect

## Triage

**Pair**:
One CVE matched to one host in the inventory; the unit that gets a priority.
_Avoid_: finding (for an unassessed match), hit

**Rule priority**:
The priority set deterministically from CVSS, KEV and host facts, before any model involvement.
_Avoid_: base priority, default priority

**Guard**:
The hard rules that check a model assessment and restore the rule priority when it breaks them.
_Avoid_: validator, filter

**Deferred pair**:
A pair not yet assessed by the model, because it was over the per-run cap or its model call failed.
_Avoid_: skipped, pending pair

**Backlog pass**:
The second daily run that assesses deferred pairs without reading NVD.
_Avoid_: catch-up run, retry run

**Current finding**:
A pair that is not retired, with its latest analysis; what "open" means everywhere (weekly digest, deferred backlog, dashboard). Defined once in `cve.findings_as_of` / `cve.current_findings`.
_Avoid_: active finding, live finding

**Open finding**:
Same as current finding: a pair that is not retired, however old its latest analysis. Until PROJ-7 it meant "assessed in the last 30 days"; that age is now only the stale threshold of the weekly digest.
_Avoid_: open vulnerability, unresolved CVE, "assessed recently"

**Retired (finding)**:
A pair whose latest finding event is `retired` and comes after its latest analysis: the host was removed, its software moved past the fix, or the matcher is no longer sure (`needs_review`). Not a current finding; a later analysis or a `reopened` event makes it open again.
_Avoid_: closed, fixed, resolved, deleted

**Decision event**:
A finding event with `event = 'decision'`, written by a person with `python -m cve_triage.decide` (no run): `risk_accepted` or `acceptance_revoked`, with actor, rationale (options, risk, note, synthetic, basis) and end date. Never changes whether a pair is open or retired. See docs/cve-triage/decisions.md.
_Avoid_: approval, exception, waiver, ticket

**Risk acceptance**:
The latest decision event of a pair when its reason is `risk_accepted`: the risk is accepted by a named person until an end date (at most 365 days ahead), on a stored basis (latest analysis, CVSS, KEV, host hash).
_Avoid_: risk exception, sign-off, "accepted" without an end date

**Acceptance status**:
Whether a pair's decision still holds, computed by the explain tool: `valid`, `expired`, `invalidated` (KEV added, CVSS up, a later analysis raised the priority, host facts changed, or reopened after the decision), `revoked` or `none`. Never stored.
_Avoid_: approved, compliant

## Evals

**Eval case**:
One pair with the analyst's priority label and a one-line reason, kept in `cases.yaml`; the label is ground truth and never comes from model output.
_Avoid_: test case, sample

**Arm**:
One way of producing a priority for every eval case (`rules`, `model-no-recall`, `model-recall`), scored on the same frozen inputs.
_Avoid_: variant, configuration

**Missed P1**:
An eval case labelled P1 whose final priority is not P1; the most expensive mistake.
_Avoid_: false negative

**Unjustified downgrade**:
A final priority less urgent than the analyst's label.
_Avoid_: underestimate, too low
