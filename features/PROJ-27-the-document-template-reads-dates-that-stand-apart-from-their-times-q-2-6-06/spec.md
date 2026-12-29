# PROJ-27: The document template reads dates that stand apart from their times (Q-2.6-06)
Source: issue #97 (written with /grill-with-docs + /to-spec)

## Problem Statement

The document intake template reads a request, and a guard in code checks every fact against the document. On 12 unseen documents it missed its pass mark with 8.0 of 12. All 12 wrong steps were answers that the guard rejected, mostly although the facts were right: the date stood in one sentence and the time in another, or the date was written in a form that the guard does not know. A person then has to handle the document by hand. In one letter the model also took the plant that received it for the company that asks, and nothing noticed.

## Solution

For a time, the model gives two passages: one with the time of day and one with the full date. Code checks both, and the reviewer sees both. The guard knows more of the usual German and English forms of dates and times, also in the summary. The provider enforces the form of the answer. If the plant itself is named as the company that asks, the company counts as missing. A date or a time that is not in the document is still rejected. The 12 documents become a second regression set, and nobody claims an improvement before new unseen documents are scored.

## User Stories

**Reviewing a proposal**

1. As a reviewer, I want a request whose date and time stand in different sentences to be read, so that I don't have to handle it by hand.
2. As a reviewer, I want to see the passage with the date and the passage with the time, labelled, so that I can judge whether they belong together.
3. As a reviewer, I want one passage shown when both are the same, so that the page stays short.
4. As a reviewer, I want dates such as "20th March, 2027" or "20. Mrz. 2027" understood, so that a common way of writing does not cost me work.
5. As a reviewer, I want ranges such as "29./30. Mai 2027" and "1 to 4 pm" understood, so that work over two days or half a day is read correctly.
6. As a reviewer, I want an invented date or time rejected in every way it can be given, so that I can trust what the page shows.
7. As a reviewer, I want a date with two possible readings not to be read at all, so that nobody guesses for me.
8. As a reviewer, I want a summary not to be rejected because it writes a date or a time of the document in another form, so that a right answer is not lost.
9. As a reviewer, I want a date or a time in the summary that is not in the document still rejected, so that the summary stays reliable.
10. As a reviewer, I want our own plant never accepted as the company that asks, so that a confirmation is not addressed to ourselves.
11. As a reviewer, I want the value and passage that the model gave for the company still shown, so that I see why it counts as missing.
12. As a reviewer, I want an escalation to stay an escalation when the company is missing, so that a safety question is never pushed aside.
13. As a reviewer, I want proposals from before this change to open and be decided as before, so that an update costs me nothing.

**Asking the supplier**

14. As a supplier, I want the reply to say that the asking company is missing, so that I know what to add.
15. As a supplier, I want to write dates the way I usually do, so that my request is not delayed.

**Checking**

16. As an auditor, I want both passages in the history of a proposal, so that I can follow where a time comes from.
17. As an auditor, I want the date passage covered by the hash, so that it can't be changed after the approval.
18. As an auditor, I want the hash of older proposals unchanged, so that they still match their stored content.
19. As an auditor, I want the docs to say that code does not check whether two passages belong together, so that I know what the person has to check.
20. As an auditor, I want the results of all three runs left as they are, so that the record stays honest.
21. As an auditor, I want the docs to say since when and why the 12 documents count as seen, so that nobody takes them for a fresh proof.

**Running and changing the template**

22. As the maintainer, I want `eval --seen` to score the 12 documents, so that I notice when a change makes them worse.
23. As the maintainer, I want `eval --unseen` to stop before anything is sent while there is no unseen set, so that I don't pay for a mistake.
24. As the maintainer, I want the recording of the seen set in its own file, so that it never replaces another one.
25. As the maintainer, I want `eval` to say what it got at the wrong place, so that I can find a mistake of form without asking the model again.
26. As the maintainer, I want the content of the answer kept out of that line, so that no text of a document lands in a log.
27. As the maintainer, I want a new prompt version with every change of prompt or answer format, so that results are never mixed up.
28. As somebody who writes a pack, I want every field of kind `datetime` to get two passages without code of my own, so that my document type profits as well.
29. As somebody who writes a pack, I want a large pack to go on working without the strict format, so that the limit of the provider does not stop me.
30. As somebody who writes a pack, I want the rule about the own organisation to live in the pack, so that the engine stays free of it.

## Implementation Decisions

"Why", "Decisions", "What to build", "Tests", "Out of scope", "Acceptance" and the appendix are the maintainer's brief, word for word; only the heading levels differ. Paths, names and numbers are given on purpose: they are part of the decision. Everything is in `templates/document-intake/`, and paths are relative to it.

**Order of precedence:** the notes C1 to C8 and G1 to G14 in Further Notes, then the brief. **Read Further Notes before you start.** The notes come from a comparison of the brief with the code at `71531ab`.

### Why

On 12 unseen documents the template missed its pass mark with 8.0 of 12 (README, "Unseen documents (2026-12-29): missed"). All 12 wrong steps were answers that the guard rejected:

| Cause | Wrong | Example |
|---|---|---|
| Date and time stand in different sentences, the quote has only the time | 8 | u01, u03, u06 |
| A form of the date that the guard does not know | 3 | u07, "20th of March 2027" |
| The answer did not have the agreed form (`fields` was no object) | 1 | u08 |

In u06 the summary was rejected as well: it wrote the date as `2027-03-20`, and the document has no number 3. In u09 the model named the recipient, our own plant, as the company that asks. The guard could not see it.

**The guard must not get weaker:** a date or a time that is not in the document is still rejected.

### Decisions

- **Two quotes for a time (maintainer's choice):** `quote` has the time of day, the new `date_quote` has the full date. Both word for word from the document, both shown to the reviewer. Code never looks for a date by itself.
- **Our own organisation as the asking company counts as missing (maintainer's choice):** rule A1, so the step is `ask`; an escalation stays an escalation. The answer is not rejected.
- **The list of date and time forms stays closed,** but gets the common forms below, not only the one from u07. They are fixed now, before the next unseen documents exist.
- **The provider enforces the form of the answer** (`strict` on the one tool).
- **The 12 documents count as seen from now on.** They become a second regression set. New unseen documents come in a separate pull request by the maintainer after this one, so **write no new documents here**.
- Texts, labels and pass marks of all 28 documents stay exactly as they are.

### What to build

#### 1. Two quotes for a time

- `FieldAnswer` and `Value` get `date_quote: str | None = None`. An answer without it stays valid, so all stored answers keep working.
- Answer format: a `datetime` field has `value`, `quote` and `date_quote`, all three required strings. Other kinds don't have `date_quote`.
- Guard, kind `datetime`:

| `date_quote` | Check |
|---|---|
| missing | As today: date and time are both in `quote` |
| given | It is in the document, at most 400 characters, and has the date of the value. The time is in `quote`. If `quote` itself has a full date, the date of the value must be one of them |

  Reasons, in the wording of the others: `start: date quote is not in the document`, `start: date is not in its date quote`, `start: the quote has another date`, `start: date quote over 400 characters`. A `date_quote` on a field of another kind is rejected.
- Prompt, rule for `datetime`: `quote` is the passage with the time of day, `date_quote` the passage with the full date; they may be the same, and two fields may share them. A date without a time is still not enough, and nothing is calculated.
- **The page and `audit` show both quotes** if they differ, labelled (`date:` and `time:`); if they are equal, one. `date_quote` is part of the stored facts, so the hash covers it. Proposals that are already stored have no such key: page, audit and approval must still work for them, and their hash must not change.
- SPEC.md: guard table, and one sentence under Limits in the README: code checks that both passages are in the document, not that they belong together. A date of the letter paired with a time of the work is possible, and the reviewer sees both passages.

#### 2. Date and time forms (`dates.py`)

All of today's forms stay. New, German and English:

| Text | Found |
|---|---|
| `20th of March 2027`, `20th March, 2027`, `20 of March 2027`, `March 20th, 2027`, `March 20 2027` | 2027-03-20 |
| Short months with or without a dot: `20 Mar 2027`, `Mar. 20, 2027`, `20. Mrz. 2027`, `20. Dez. 2027`, `Sept` and `Sep` | the date |
| `20.März 2027`, `20. 3. 2027`, `20.03.27` | 2027-03-20 |
| `29./30. Mai 2027`, `29. bis 30. Mai 2027`, `vom 29. bis zum 30. Mai 2027`, `29 and 30 May 2027`, `29–30 May 2027`, `29th to 30th of May 2027`, `May 29-30, 2027`, `29.05. bis 30.05.2027`, `29 May to 30 May 2027` | both dates |
| `9:00 pm`, `1:30 pm`, `1.30pm`, `1pm`, `1 p.m.` | 21:00, 13:30, 13:30, 13:00, 13:00 |
| `12:30 am`, `12 am`, `12:30 pm` | 00:30, 00:00, 12:30 |
| `1 to 4 pm`, `9-11 am`, `1:30 to 4 pm` | both times; the last one 13:30 and 16:00, **not 01:30** |
| `8 bis 12 Uhr`, `8-12 Uhr`, `8.30 bis 12.30 Uhr`, `10 Uhr 30` | 08:00 + 12:00, the same, 08:30 + 12:30, 10:30 |
| `14 Uhr 20.03.2027` | 14:00 and the date |
| `noon` | 12:00 |

Still not found, each with a test: a date without a year; `20/03/2027` and `03/20/2027` (two readings); `31.02.2027`; a range whose first date would lie after the second (`31 to 30 May`, `30 December to 2 January 2028`: only the second date); `11 to 4 pm`: only 16:00; `25:00`; `morning`, `afternoon`, `after noon`, `Mittag`, `midnight`, `half past nine`; `Version 6.11.718.0`; `10.0.3.27` (no date in an IP address); `12 bis 18 Stück`.

`test_time_formats` has `("9:00 pm", set())` today. That one line changes to 21:00 on purpose.

#### 3. Dates in the summary

A date in the summary that is also a date of the document, in whatever form, adds no numbers to the number check. A date that is not in the document does, as today. Use the same recognition as the guard (`dates.py`), no second one. The check for CVE ids and links does not change.

#### 4. The form of the answer

- `strict: true` on the tool. `quote` allows null only for a field with `unquoted_choice`. That keeps the example at 10 parts with more than one type; the provider allows 16 for this model ([docs](https://platform.claude.com/docs/en/build-with-claude/structured-outputs/earlier-models)). A larger pack gets the tool without `strict`; a test covers both sides of the limit.
- The guard and the accepted slips of form stay as they are. `strict` helps, it is not trusted.
- `eval` names what it got at the wrong place: `fields: dict_type, got a text` instead of `fields: dict_type`. The type only, never the content.
- Every change of prompt or answer format gives a new prompt version by itself, as today. `strict` is part of it.

#### 5. The company that asks

- `reference.yaml`: `own_name: Musterwerk`. A company that contains it as a whole word, for example `Musterwerk GmbH, Maintenance Planning`, is our own organisation.
- `A1` then says: `Missing: the company that asks for the change; Musterwerk GmbH is the recipient`. The drafts use "supplier" as if the company were missing. The page still shows the value and its quote.
- Description of the field for the model: the company that asks for the work, not the plant that gets the document.
- This is a rule of the pack. The engine learns no new word.

#### 6. The 12 documents become `seen`

- Rename `packs/change_request/unseen/` to `seen/` (pure rename: texts, labels and answers byte for byte), `Pack.unseen` gets a sibling `Pack.seen`, same type. The dataset name in LangSmith stays `document-intake-unseen-v1`.
- `./intake.sh eval --seen [--model [--record]]` scores them; the recording goes to `.intake/recorded-answers-seen.jsonl`. `--seen` and `--unseen` together are wrong use.
- `--unseen` and `Pack.unseen` stay in engine and script. Until the new set is there, the example has none, and `--unseen` ends with the existing message, exit code not 0, **before** anything is sent to the provider.
- The comment at the top of `seen/cases.yaml` says since when and why the set counts as seen. That comment is the only change in the folder.
  The `step` stored with the answer to u07 in `seen/answers.jsonl` (`by_hand`) is a record of that run and stays, although the guard now accepts the answer.
- `tests/test_unseen.py` becomes the test of the seen set. **All 12 hand-read answers now give their label, u07 included.** `tests/check_demo.sh` and `tests/test_intake_sh.sh` follow.
- README and SPEC: the numbers of all three runs stay as they are. New sentence: the run of 2026-12-29 led to this change, so the set is seen, and the next proof needs new documents. Don't claim an improvement: nobody has measured it yet.

## Testing Decisions

A good test here checks what somebody outside a module sees: the verdict and reasons of the guard, the dates and times found in a text, the text of page and audit, the request that goes to the provider, the output of `eval`. Never how it was computed.

There is no new seam. The existing ones, with their prior art:

| What | Seam | Prior art |
|---|---|---|
| Guard, summary | The guard's check of one answer against one text | `tests/test_guard.py` |
| Forms of date and time | The two search functions of `dates.py` | `tests/test_guard.py` |
| Company rule, drafts | Guard, facts and rules for one document | `tests/test_rules.py` |
| Prompt, schema | The tool and the prompt built from a pack | `tests/test_prompt.py` |
| The call to the provider | The real SDK and LangChain with a made transport | `tests/test_model.py`, `tests/fake_provider.py` |
| Page, audit, hash | The page in a test client, the rendered audit | `tests/test_page.py`, `tests/test_answers.py` |
| Second pack | From intake to release | `tests/test_second_pack.py` |
| `eval`, the sets | The program and its output | `tests/test_eval.py`, `tests/test_unseen.py` |
| The script | A fake `docker`, and the real demo | `tests/test_intake_sh.sh`, `tests/check_demo.sh` |

### Tests

Failing test first. All data made up; no text of the 28 documents in a new test, except where a test reads the documents themselves.

- Guard, each its own case: date quote not in the document; date quote with another date; right date quote and wrong time; quote with another date next to a right date quote; both quotes equal; two fields sharing one date quote; no `date_quote`; `date_quote` on a text field; 400 and 401 characters.
- **An invented date is rejected in every way:** in `value` only, in `value` and `date_quote`, with a date quote from the document that has no date.
- Every row of the table in 2, and every line of "still not found".
- Summary: a date of the document in ISO form passes, another date fails, a date plus an invented number fails.
- Schema: `strict`, the count of the parts with more than one type for both packs, no `strict` above 16; the call that LangChain builds contains `strict` (offline, no key).
- Company: own organisation in a complete request gives `ask` with A1; on an asset with high safety impact it stays `escalate` with the open point; a company with a similar name (`Musterwerkzeug AG`) is not our own; the draft says "supplier".
- Page, audit and hash with two different quotes, with equal ones, and with a proposal stored before this change.
- The second pack (`tests/visit_pack`) has two times: its test runs with a `date_quote` too.
- The rule of five words between prompt and documents still holds for all 28 documents.
- The 16 stored answers and their steps do not change.

### Acceptance

In the pull request: CI green with no skipped Postgres test; the 16 stored and the 12 hand-read answers all give their label.

**Before the merge, by the maintainer,** on the branch and with the real model: `eval --model` on the 16 and `eval --seen --model` on the 12. Neither may be worse than before (48 of 48; 24 of 36), with no wrong `schedule` and no missed `escalate`. This is also the first real test that the provider accepts the strict schema. If it refuses it (status 400), `strict` comes out again in this pull request.

After the merge, by the maintainer: 12 new unseen documents with confirmed labels in their own pull request, then one run with 3 repetitions, pass mark 11 of 12, the result into the README also if it misses.

## Out of Scope

- New documents, a new recording, a run with the real model, new numbers in README or SPEC. The factory has no key.
- The local model (a later quest). PDF. Slashed dates. Database, roles, approval, `.github/`, `.factory/`.

## Further Notes

### Where the brief and the code differ

**C1. Three existing expectations change, not two.** Besides `("9:00 pm", set())` and the test that expects u07 to fail, `test_a_missed_mark_is_a_result_and_no_error` in `tests/test_eval.py` compares the exact text `(answer: model_type)`. With section 4 it becomes `(answer: model_type, got a text)`. The appendix counts only two. Tests that merely follow the rename are not counted here.

**C2. `31 to 30 May` has no year, so nothing is found.** "Only the second date" is right for `31 to 30 May 2027`: 2027-05-30. Test both.

**C3. `12:30 am` can be German.** In `von 08:00 bis 12:30 am 20.03.2027`, "am" means "on". Today the guard finds no 12:30 there, on purpose. With the new form it would find 00:30, a time that is not in the document. So the new form does not apply if a day with a dot (`20.03.`, `20. März`) or a German weekday follows "am". Then nothing is found for this time, as today. Test it.

**C4. "All of today's forms stay" has a second exception.** `1:30 to 4 pm` gives 01:30 and 16:00 today, and 01:30 goes away on purpose. The rule for a range where only the second time has am or pm: the first one takes the same half of the day if it then lies before the second. If not, a time with minutes is read as written, as today, and an hour alone is not found.

| Text | Found |
|---|---|
| `1:30 to 4 pm` | 13:30, 16:00 |
| `11:30 to 4 pm` | 11:30, 16:00 (as today) |
| `9:00 to 1:30 pm` | 09:00, 13:30 |
| `11 to 4 pm` | 16:00 |

**C5. `eval --seen` without `--model` will show 9 of 12, the README says 8.** The recorded answers stay, but the guard now accepts the one to u07 (tried with that one form added). The README has to say that this is a replay of old answers through the changed guard and no result of a run. The numbers of the run stay.

**C6. The next unseen set needs a new dataset name.** `document-intake-unseen-v1` stays with the seen set, and the eval does not store a run whose documents differ from the dataset. Say in a comment at the scoring of the seen set that the next one is `document-intake-unseen-v2`.

**C7. Status 400 does not say that the schema was refused.** The program prints its fixed sentence, "for example because a spend limit is reached", and never the text of the provider. 16 is also not the only limit: the provider has internal ones that also end in 400. Code and sentence stay. If the maintainer's run stops with 400, they take `strict` out and repeat it: if it then works, it was the schema.

**C8. The limit of 16 holds for models up to version 5.5,** and `INTAKE_MODEL` can name a later one. The limit is applied to every model all the same. For a later one it is only stricter than needed.

### What the brief leaves open

**G1. "Missing" means null or not there.** An empty `date_quote` is given, so it is rejected as not in the document, like an empty `quote`.

**G2. Reasons.** A `date_quote` on a field of another kind: `change has a date quote but is not a time`. If several checks fail, every reason is listed, as today.

**G3. The key `date_quote` is in the stored facts only if it was given.** So the facts and the hash of an answer without it are what they are today, and old and new proposals take the same path. Page and audit read the key as optional.

**G4. "Equal" ignores line breaks and spaces,** like the search for a quote. In the audit, two different quotes stand in one line: `start: 2027-03-20T08:00 <- date: "…", time: "…"`. The drafts quote no times and don't change.

**G5. The general sentences of the prompt have to stay true.** Two of them say that a field has "a value and a quote". A pack without a `datetime` field must not read anything about `date_quote`. "Never add a time such as 00:00, and never calculate an end" stays.

**G6. Dates and times in the summary.** `dates.py` also has to say where in the text a date or a time stands, so that the guard can take exactly that passage out before it counts numbers. Put a space in its place, or its neighbours could join into one number. A range is taken out only if all its dates or times are in the document. Times follow the same rule: a time of day in the summary that is also a time in the document, in whatever form, adds no numbers to the number check. Example: 13:00 for 1 pm, 08:00 for 8 Uhr. A time that is not in the document does, as today. Dates are taken out first, then times, both with the recognition of dates.py. This goes beyond the brief on purpose (maintainer's decision). Tests: 13:00 passes for 1 pm; 08:00 passes for 8 Uhr; 14:00 for 1 pm fails; 2027-03-20T13:00 passes if the document has 20 March 2027 and 1 pm.

**G7. The test with `10.0.3.27` proves little,** because month 0 is never a date. Add `10.3.27.5`: nothing may be found there either.

**G8. Two misreadings come with the new forms:** `Version 2.4.27` is read as a date and `8 Uhr 30 Kartons` as 08:30. The text does not tell them apart from `20.03.27` and `10 Uhr 30`. They matter only if the model gives the same wrong value. Name them in the docstring of `dates.py` and add no exceptions.

**G9. The lists, closed.**

- Short months, English: Jan, Feb, Mar, Apr, May, Jun, Jul, Aug, Sep, Sept, Oct, Nov, Dec. German: Jan, Feb, Mär, Mrz, Apr, Mai, Jun, Jul, Aug, Sep, Sept, Okt, Nov, Dez.
- Words and signs between two dates or times: only those in the table of the brief. `1 until 4 pm` gives 16:00, as today.
- `22 bis 6 Uhr` gives both times: work at night, and 24-hour times have one reading. The rule about the wrong order is for dates and for am and pm.

**G10. What `eval` got** is one of: a text, a number, yes or no, a list, an object, nothing. Leave it out for a missing key: there the library reports the object around it, not a value at that place.

**G11. Names.** `tests/test_unseen.py` becomes `tests/test_seen.py`, and `tests/data/unseen-answers.jsonl` becomes `tests/data/seen-answers.jsonl`. In that file, unlike in `seen/answers.jsonl`, the `step` of u07 changes to `ask`: it is no record of a run. The test for a pack without unseen documents now covers the example too.

**G12. Traps in `intake.sh`.** The key is loaded by a pattern on the command, so `eval --seen --model` needs its own entry there, or it runs without a key. `--seen` and `--unseen` together, in any order, and either of them twice are wrong use (exit code 2). For `--unseen --model` the key is still asked for first; then the program stops before the first call. `tests/check_demo.sh` runs `eval --unseen` today and expects 12 documents: it now runs `--seen`, and expects `--unseen` to fail with the message.

**G13. The company rule.** Compare with the existing search for a whole word. Rule A1 and the drafts use one function, so they can't disagree. The name in the sentence comes from `organisation`. The comment at the top of `reference.yaml` explains `own_name`. SPEC.md follows in the table of fields and in A1.

**G14. Sentences in the docs that are no longer true.** In the README: the commands, "nobody has used for a change", the paragraph on u07 ("the guard does not know this form"), "Nothing was changed because of this run", the Limits. In SPEC.md: the commands, step 2 of the path of a document, the folder of the pack, the section on the unseen documents, what leaves the computer. In `dates.py`: the comment on `9:00 pm`. Keep the headings of the results, because other places link to them. `eval --seen --model` still prints "pass mark: passed" or "missed": say that on a seen set this is a regression check and no proof.

### Appendix: tried on 2026-12-29 in a throwaway copy

About 200 changed lines, without page, audit and rename. Of the existing suite only the two tests named above failed (`9:00 pm`, and the one that expects u07 to fail). Replaying the recorded answers of the unseen run: u07 is right without any change to its answer; u01, u03 and u06 are right once the passage with the date is added by hand as `date_quote`. All 16 stored answers of the demo keep their step. LangChain passes `strict` on. **Not tried: the real model and the strict schema at the provider.**

