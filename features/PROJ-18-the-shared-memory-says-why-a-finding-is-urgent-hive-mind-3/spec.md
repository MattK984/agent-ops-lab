# PROJ-18: The shared memory says why a finding is urgent (Hive Mind 3)
Source: issue #62 (written with /grill-with-docs + /to-spec)

## Problem Statement

The shared memory (PROJ-16, PROJ-17) can say that a finding is urgent, but not why. Asked "Why is CVE-2025-22226 a P1?", a chat can only list the score and the KEV date and say that the memory does not state what the rule checks. The CVE agent knows the reason and stores it with every analysis; the sync does not copy it.

`overview` has a second gap: it shows neither KEV nor CVSS and lists the 30 newest open P1. A client needed 19 calls to find out which open P1 are known to be exploited, and on the sample data 2 of the 16 known exploited ones are not in the list at all.

## Solution

The sync also copies the reasons that code wrote: why the rule gave its priority, and what the guard did. Every open P1 and P2 in an answer then carries a `why` line with its own source row and trust tier. If the model raised or lowered a priority, the answer says so, and says that the model's reasoning is not in the memory. `overview` lists the known exploited P1 first, with CVSS and KEV date.

No new question, no new tool, no model call, and no change to the databases, roles or agents.

## User Stories

**Why is it urgent?**

1. As an operator, I want the reason of the rule next to each open P1 and P2, so that I know why it is urgent without a second system.
2. As an operator, I want to see what the guard did, so that I know whether the model's answer was accepted, corrected or rejected.
3. As an operator, I want to be told in plain words that the model raised a priority and from which one, so that I don't take it for a rule.
4. As an operator, I want to be told that a priority was lowered and which control was cited, so that I can check that control.
5. As an operator, I want the answer to say that the model's reasoning is not in the memory and where to look, so that I don't take a guess for it.
6. As an operator, I want the reason of exactly the assessment that is shown, so that an older reason never explains a newer priority.
7. As an operator, I want to be told when no reason is stored for an assessment, so that a gap doesn't look like an answer.
8. As an operator, I want the reasons in the answers about an asset, a CVE and a supplier, so that I get them whichever way I ask.
9. As an operator, I want the answers to stay short, so that P3 and P4 don't hide what matters.
10. As a user of the JSON output, I want the reason of every finding, also P3, P4 and retired ones, so that I can process them myself.

**Where to start**

11. As an operator, I want the known exploited P1 first in `overview`, so that I start with what attackers already use.
12. As an operator, I want CVSS and the KEV date on every open P1 in `overview`, so that one question is enough.
13. As an operator, I want to see at the top how many open P1 are in KEV and how many the model raised, so that I can judge the list.
14. As an operator, I want to see on each P1 whether the rule or the model made it one, so that I know what to check first.
15. As an operator, I want "not known" or "hidden" instead of "not in KEV" when the memory can't tell, so that nobody relies on a gap.
16. As an operator, I want a stable order for equal findings, so that two answers can be compared.

**Trust and time**

17. As an operator, I want the reason to carry its own source row and trust tier, so that I can tell a reason written by code from a priority written by a model.
18. As an operator, I want a reason that the tier filter hides to be counted as hidden, so that a short answer doesn't look complete.
19. As an auditor, I want `--as-of` to show the reason that was known at that time, also for the time before this job, so that I can judge a decision by what was known then.
20. As an operator, I want a reason in `changes` only together with its assessment, so that the same event isn't listed twice.

**Safety**

21. As a security reviewer, I want no text that a model or a parser wrote to reach the memory through the reasons, so that this job opens no new way in.
22. As a security reviewer, I want only two more keys selected from the evidence, so that rejected model output never leaves the source database.
23. As a security reviewer, I want the reasons printed inert, so that they can't act as a link or as formatting.

**Running it**

24. As the maintainer, I want the first sync to add the reasons and the second to add nothing, so that I can trust the counts.
25. As the maintainer, I want a missing or malformed reason not to stop the sync, so that one bad row doesn't cost a day.
26. As the maintainer, I want no SQL to apply and the stored facts unchanged, so that the update is one build and one sync.
27. As the maintainer, I want the consistency check to stay as it is, so that a failure still means the same.
28. As a user of a chat, I want the model told what `why` means, so that it doesn't invent the model's reasoning.

**Docs**

29. As a reader of the public repo, I want the docs to say what runs and which clients use it, so that I'm not told the chat is still missing.
30. As the maintainer, I want the working way to reach the server from another device in the docs, with its reasons, so that I can set it up again.
31. As a data protection officer, I want the docs to say that questions and answers go to the model provider, so that nobody believes the data stays on site.

## Implementation Decisions

"Decisions", "What to build", "Tests", "Not in this job", "Done when" and Appendix A are the agreed brief, word for word. Paths, names and numbers are given on purpose: they are part of the decision. The brief contradicts the code in some places. Those places and the gaps are settled in "Where the brief contradicts the code" and "Details settled while writing this spec", in Further Notes. **If one of them seems to contradict the brief, the settled text wins. Read both sections before you start.**

### Decisions

- **Copy the reasons that code wrote. Nothing the model wrote is added.** The model's rationale stays out, as before.
- **A new kind of fact, not a changed one.** The stored assessments keep their content. Otherwise all of them would be stored a second time.
- **No change to the databases, the roles or the agents.** The source reader may already read `evidence`.
- **No new question and no new tool.** The five answers get better.

### What to build

#### 1. A new fact: `priority_reason`

- From `cve.analyses`, one per analysis: cve `priority_reason` asset, origin `code`, source `cve.analyses#<id>`, `known_at` = `created_at` of
  the analysis. So the tier is `source`, and `--as-of` also works for the time before this job.
- Value: `rule_reason` (from `evidence.rule_reason`) and `guard_reasons` (a list, from `evidence.guard_reasons`).
- `guard_reasons` can quote what a model or a parser wrote. Use the same rule as the dashboard (`GUARD_REASONS` in
  `dashboard/src/db/queries.ts`): "no usable model output" without the rest; for a rejected answer only the kind of the problem. In addition:
  "cited_fields not in the input" without the names.
- Select the two keys in SQL. Never load the whole `evidence`: it also holds rejected model output.
- An analysis without `rule_reason` gives no fact. An empty or malformed value must not stop the sync.
- The first sync after this job adds one fact per stored analysis. The second adds nothing. The consistency check stays as it is.

#### 2. In the answers `asset`, `cve` and `supplier`

- The reason belongs to its assessment: match on the source reference, never "the newest reason" with another assessment.
- Each finding gets the reason in Markdown and JSON, with its own source row and tier, because the reason is `source` while the assessment can be
  `unconfirmed`. For example, on one line below the finding:
  `why: rule P1, because the CVE is in CISA KEV (known exploited); guard: agrees with rule floor [cve.analyses#1174, source]`
- **If the final priority is higher than the rule priority, say so in plain words:** "raised by the model from P2; the model's reasoning is
  not in the memory", and name the command that shows it: `python -m cve_triage.explain <CVE> <asset>`. On the sample data this is the case
  for 26 of the 65 open P1.
- The same for a lowered priority, with the control that the guard accepted.
- Keep the answers short: every open P1 and P2 shows its reason. P3 and P4 show it only in JSON.
- If the tier filter hides `source`, the reason is hidden and counted as hidden.

#### 3. In `overview`

- Each open P1 shows CVSS and the KEV date (or "not in KEV"), with the source row `cve.cves#<id>`, and whether the rule or the model made it a P1.
- **New order, known exploited first:** in KEV (newest KEV date first), then the higher CVSS, then the newest assessment. Still at most 30 in Markdown, then
  "and N more"; JSON has all.
- A new line at the top: how many of the open P1 are in KEV, and how many the model raised.
- The values come from the facts known at `--as-of`, not from today.

#### 4. In `changes`

- A reason is shown with its assessment, not as a line of its own. If the assessment is hidden, the reason is hidden too.

#### 5. The MCP server

- Same text as the command line, so no new code beyond the shared functions. The tool description of `memory_overview` says that the list
  starts with the known exploited ones.
- Add one line to the instructions: "`why` names the rule and what the guard did. If the model raised a priority, say that its reasoning is
  not in the memory."
- The answers must stay below the 40,000-character limit for the largest asset of the sample data. Test it.

#### 6. Docs

- `docs/hive/README.md`: the new fact in the table, the new order of `overview`, one example of a `why` line.
- **Correct the state** in `README.md`, `docs/hive/README.md` and `docs/hive/mcp.md`: since 2026-12-24 the MCP server runs, and two clients use it:
  a coding assistant and a chat (Open WebUI with Claude Haiku 5.5). Say that questions and answers go to the model provider.
- `docs/hive/mcp.md`, "Reach it from another device": use the plain TCP forward,
  `sudo tailscale serve --bg --tcp 4020 tcp://127.0.0.1:4020`, address `http://<server name>:4020/mcp`, and `HIVE_MCP_HOSTS=<server name>`.
  Give the reasons: Tailscale already encrypts the connection between the devices, and the HTTPS variant needs a certificate, which publishes the
  machine's name in the public certificate log. Add: if the access policy of the tailnet allows only listed ports, port 4020 must be added, or the
  connection times out without an error.
- `docs/hive/mcp.md`, "Open WebUI": two notes. Switch Open WebUI's built-in tools off, so that only the five tools are offered. Use a separate
  API key with a spend limit.
- `GLOSSARY.md`: the new term.

## Testing Decisions

A good test here checks what an operator, a client or the maintainer gets: the text and JSON of an answer, the counts of a sync, the exit code. It doesn't check private helpers. Expected values are exact (`CODING_STANDARDS.md`, rule 10).

**No new seam.** The four existing ones are enough: a sync with sample or made-up source rows, then a question through the command line; the same questions through a real MCP client; the same answers from Postgres; the Postgres tests of the loader, for what only the SQL does.

The tests, from the brief, word for word:

- **Sync:** first run adds one reason per analysis, second run adds none; an analysis without a reason; a rejected answer; a guard reason that quotes
  model text comes out without it.
- **As-of:** CVE-2025-22226 on 2026-12-22T13:00Z shows P2 with its own reason (lowered one level, with the control), not the one of the later P1.
- **An upgraded memory:** a memory filled by the version before this job gets the reasons with the next sync, and the older answers don't change.
- **Tiers:** the reason of an unconfirmed assessment is `source`; with `--tier unconfirmed` it is hidden and counted.
- **Overview:** order and counts of Appendix A; memory and Postgres give the same result.
- **MCP:** the ten sample calls again; no answer over the limit.
- **Injection:** no text from `rationale`, `rejected_output`, `model_error` or `cited_fields` appears in any answer.

Prior art, all in `hive/tests/`: the answers on the sample memory, the overview tests with their small made-up world, the sync tests ("loading twice adds nothing"), the tests with hostile text, and the Postgres tests that compare every answer with the in-memory store.

## Out of Scope

- The case study page (next step, after the ten questions were asked again).
- The model's rationale in the memory; embeddings; a new question; changes to `agents/*/src/`, `db/`, `ops/` or the dashboard.

## Acceptance

Done when:

- `python -m hive.ask cve CVE-2025-22226` answers "why" by itself, and all checks pass.
- On the server: `docker compose build hive`, one sync, `ops/hive-mcp.sh up`. No SQL to apply.

## Further Notes

Written against main `4a2a9aa`. This is PROJ-18. Builds on the shared memory (#56) and its MCP server (#59).

### Where the brief contradicts the code

Checked against main `4a2a9aa`. Every number in the brief and in Appendix A was counted again on the sample data and is right.

1. **`cve_triage.explain` does not show the model's reasoning.** The brief says to name "the command that shows it". That command prints state, decision, validity checks, history and host context, in Markdown and in JSON, but never the rationale of an analysis. Only the dashboard shows it ("What the model wrote", latest assessment only). `agents/*/src/` is out of scope, so the wording changes: the line still names the command, but for state and history, and names the dashboard for the reasoning. Never write that `explain` shows the reasoning.
2. **The dashboard's rule for `guard_reasons` lets one model text through.** When the model cites a control that the asset doesn't have, the guard writes `cited control '<text of the model>' is not listed for <asset>`. The result is then `corrected`, not `rejected`, so the dashboard's rule keeps the text. The brief's own test forbids that. Store "cited control is not listed for this asset", without the text. The sample has no such row, so test it with a made-up one. (The dashboard has the same gap. It is not part of this job.)
3. **"Every open P1 and P2 shows its reason" can't be done as written.** `asset` and `cve` show every open P1 but at most 10 other findings, and `scada-01` alone has 307 open P2. All of them would break the 40,000-character limit. So: every P1 and P2 **that is shown** has its reason. The limits of the lists stay as they are.
4. **The accepted control is not always in the reasons.** If the model lowers by more than one level, the guard clamps to one level and its reasons don't name the control. Only those two keys are read, so the line shows the guard's reasons as they are and doesn't name a control. Don't read `compensating_control` for it. Test it with a made-up row.
5. **The example line doesn't fit the stored text.** The stored reason is "CVE is in CISA KEV (known exploited)"; others start with "CVSS 9.1 >= 9.0 on …". "because the …" would not be a sentence for those. The reason is printed as stored after a colon: see detail 1.
6. **"The older answers don't change" is only true for the stored facts.** `known_at` is the time of the analysis, so an old `--as-of` answer gets `why` lines too, which the brief also asks for. The test means: ids, hashes, priorities, tiers and source rows of the existing facts stay the same. Numbers of hidden facts go up, because the answers use more facts; adapt the existing tests, for example "Hidden: 1273".
7. **`changes` can pass the 40,000 characters.** Since the beginning of the sample data it has 34,097 characters today and about 46,000 with the reasons. That is accepted: the existing cut with its last line applies. The limit must hold for every asset (the largest, `fw-ot-01`, has 14,934 today and about 21,000 with the reasons) and for all sample calls.
8. **"The ten sample calls":** the MCP sample has eight calls (Appendix A of PROJ-17). The ten questions are those of the command-line sample, which a test also sends through an MCP client. Run both sets again.
9. **A comment goes stale.** `db/roles/hive_source_reader_cve.sql` says that the sync picks three keys of `evidence`; now it is five. The grant is right and `db/` is out of scope, so leave the file alone. Correct the comment next to the query in the loader.
10. **More places describe the old state** than the brief lists: the glossary entry "Overview" and the table in `docs/hive/README.md` ("newest open P1"), the limits in `docs/hive/mcp.md` ("the newest assessments first"), its Claude Code command and its section "Connect a client" (still the HTTPS address), and "Left out on purpose" in `docs/hive/README.md` (a rejected answer now also shows the kind of the problem). Correct them too.

### Details settled while writing this spec

These fill gaps. If one seems to contradict the brief, the settled detail wins.

**The fact**

1. **Form of the line.** `why: rule <priority>: <rule reason>; guard: <guard reasons, joined with "; ">`, then the sentence for a raised or lowered priority, then the reference. Example:

   ```text
   - P1 CVE-2025-22226 on srv-virt-01, open (rule P1, guard passed): … [cve.analyses#1174, unconfirmed]
     - why: rule P1: CVE is in CISA KEV (known exploited); guard: agrees with rule floor [cve.analyses#1174, source]
   ```

   For a raised one, before the reference: `; raised by the model from P2, its reasoning is not in the memory (the dashboard shows it for the latest assessment; state and history: python -m cve_triage.explain CVE-2025-57740 fw-ot-01)`, with the command as code. "Lowered by the model from P1" works the same way. Without guard reasons, the guard part is left out.
2. **Raised or lowered** is worked out from the final and the rule priority of the assessment, not from the text of the reasons. A priority that the guard reset to the rule priority is neither.
3. **Clean before storing.** The loader shortens the guard reasons, so the memory never holds the quoted text and the sample and Postgres use the same code. Kinds that are shortened: "no usable model output"; for a rejected answer "identity mismatch", "invalid priority" and "mentions CVE ids that are not in the evidence"; "cited_fields not in the input"; "cited control is not listed for this asset". Everything else stays as stored. The wording is the one of the CVE agent, not the dashboard's.
4. **Malformed values.** `rule_reason` counts only if it is a non-empty JSON text; otherwise there is no fact. `guard_reasons` that is not a list becomes an empty list, and entries that are not text are dropped. Neither stops the sync. Test it with Postgres too, because the types are lost in the SQL if it only reads text.
5. **Inert.** Reasons are printed with the same function as other outside text, because they quote the inventory (zone, criticality, control). So `>=` appears escaped in Markdown. In JSON they are in `value`, because no model text is left in them.

**In the answers**

6. **Where it is in JSON:** each finding gets a key `reason` with the usual shape of a fact, or `null`. This holds for P1 to P4 and for retired findings. In Markdown, only open P1 and P2 have the line.
7. **No reason stored for this assessment** (or not yet, before the first sync after the update): Markdown says `why: no reason is stored for this assessment`, without a reference. Never use the reason of another assessment.
8. **Filter on tiers.** If the filter hides the reason, the line is left out and the reason is counted under "Hidden". If it hides the assessment, the reason is hidden as well and counted under "depend on a hidden one", also in `changes`, where that number is always 0 today.
9. **`changes`:** P1 and P2 that are shown have the `why` line; the pointer to the dashboard and the command is left out there to save room. In JSON the reason is under its assessment, not in the list `facts`. The counts under "New facts" don't list reasons.

**`overview`**

10. **One P1 as one line with two references,** each after the part it belongs to: `CVE on asset: CVSS 7.5, in CISA KEV since 2026-12-16 [cve.cves#…, source]; P1 by the rule, guard corrected [cve.analyses#1125, unconfirmed]`, or `raised to P1 by the model from P2`. Keep "needs review" and "deferred". In JSON the CVE's properties are a key of the P1. The reason itself is not repeated in `overview`.
11. **Not known and hidden.** If the CVE's properties were not known at that time, the line says so; if the filter hides them, it says "CVSS and KEV hidden". Neither may read as "not in KEV". Such P1 come after all others, and the order never uses a hidden value. The line at the top says for how many P1 the KEV date is not known or hidden.
12. **Order for equal findings:** KEV date, CVSS (a missing score last), time of the assessment, then CVE id and asset id, both ascending. This gives `bkp-01` before `scada-01`, as in Appendix A no. 2. Don't use the row number: it would turn them around. The JSON list has the same order.
13. **Heading and top line:** the section is called "Open P1, known exploited first". The line at the top is `16 of 65 open P1 are in CISA KEV; 26 were raised to P1 by the model`, with "among the facts shown" if a filter is on. No P1 of the sample is both.

**Docs and MCP**

14. **The new line goes into the server's `instructions` only.** The short rules line at the start of every tool result stays as it is.
15. **The forward:** also replace the command that ends it, and keep the warning about `funnel`. Say that `HIVE_MCP_HOSTS` takes the name exactly as in the address, without the port. Use only placeholder names.

### Appendix A: known answers on the sample data

Counted on 2026-12-24 from `dashboard/seed/plant.jsonl` (latest analysis per pair).

| # | Question | The answer must contain |
|---|---|---|
| 1 | `overview` | 65 open P1; 16 of them in KEV; 26 raised by the model |
| 2 | `overview`, first lines of the P1 list | `CVE-2026-145705` on `bkp-01` and `scada-01` (KEV 2026-12-16), then `CVE-2026-105519` on the same two (2026-12-10), then `CVE-2026-111497` on `scada-01` (2026-10-27) |
| 3 | `overview`, P1 list | all 16 known exploited ones come before the first one that is not in KEV |
| 4 | `cve CVE-2025-22226` | P1 on `srv-virt-01`; rule reason "CVE is in CISA KEV (known exploited)"; `cve.analyses#1174` |
| 5 | `cve CVE-2025-22226 --as-of 2026-12-22T13:00Z` | P2; the rule said P1 for the same reason; lowered one level, citing that ESXi and iDRAC management is reachable only from the OT admin jump host; `cve.analyses#254` |
| 6 | `cve CVE-2024-5535` | P1 on `plc-press-01`: CVSS 9.1 on a critical internal host; the guard reset the priority to P1, because the model lowered it without citing a control |
| 7 | `cve CVE-2025-57740` | P1 on `fw-ot-01`: the rule said P2, raised by the model; names the `explain` command |

