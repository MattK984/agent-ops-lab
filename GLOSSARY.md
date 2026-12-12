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

**Open finding**:
The latest analysis of a pair from the recent window (30 days by default); means "assessed recently", not "unpatched".
_Avoid_: open vulnerability, unresolved CVE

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
