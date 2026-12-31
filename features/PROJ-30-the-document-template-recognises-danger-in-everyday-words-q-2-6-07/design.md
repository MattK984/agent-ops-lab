# Design: PROJ-30 The document template recognises danger in everyday words

**Spec:** [spec.md](spec.md) · **Issue:** #110

## A) Component structure

```
Document intake template
+-- Pack "change requests"
|   +-- question about safety: yes, unclear, not stated; marked "always answer"
|   +-- word list for danger in everyday words, next to the list of safety devices
|   +-- rule E2: up to five kinds of reasons, all listed
|   +-- seen documents: 24 (u01 to u12, n01 to n12); no unseen set until the next one arrives
+-- Engine (knows no word of the pack)
|   +-- prompt and answer format: a marked field has no null
|   +-- guard: first letter of a quote, unclear times, marked fields on another document type
|   +-- facts: a missing marked field stays missing; passages take their first letter from the document
|   +-- dates and times: one reader for times in words, with a part of the day, with half or quarter
|   +-- eval: judgement per document, file of wrong answers
+-- Page, audit, draft: "not answered" for a missing marked field; passages as in the document
+-- intake.sh: writes the second file, never replaces either
```

## B) Data model

No change to the database. A stored proposal keeps its form: a missing answer about safety is simply not among the facts.
The raw answer of the model is stored as it came. The hash covers the passage that is shown, as before, so old proposals keep
theirs. `eval --record` writes one more file in `.intake/`, one line per wrong or rejected answer.

## C) Technical decisions

- **Two checks that don't know each other.** The model answers a question, and the word list reads the document. Neither sees the
  result of the other, so one can fail without the other.
- **Silence is a reason.** A missing answer is not turned into "not stated" any more. The rule sees that it is missing.
- **Times are read phrase by phrase.** Whether "4" is 04:00, 16:00 or no hour depends on the words before and behind it. So a small
  reader goes over the text first and marks what it has read and what nobody may read. The forms of today then read the rest.
- **Unclear times are a list of their own.** The check of the summary only ever gets the clear ones.
- **Both files are written at the very end,** after the last line of the recording has arrived. A run that stops leaves neither.

## D) Dependencies

None.

## E) Backend needed?

No new service, table, role or login. The change is in the engine, the pack and the script.

## Decision Log

- **A reader in front of today's forms** | **Alternative:** more patterns in the same list | **Trade-off:** more code, but a time that
  may not be read is blocked once, and the forms of today stay untouched (2026-12-31)
- **The five new hand-written answers of the demo stand in the file that a recording replaces** | **Alternative:** the file for answers
  that stay by hand | **Trade-off:** none; a new recording removes them without a change of code, as C7 wants (2026-12-31)
- **`eval` without a model shows the judgement as well** | **Alternative:** only with `--model` | **Trade-off:** a few more lines, but the
  recorded answers can be looked at without a key (2026-12-31)

## Umsetzung

Built as planned. Details that came up on the way:

- The reader of times is `src/intake/phrases.py`; `src/intake/forms.py` holds what it shares with `dates.py`. On 60,000 made-up texts
  without time words, old and new code found exactly the same times.
- `nine am` and `in the afternoon at four` are read as well. They follow from "hours as digits or words" and from `nachmittags um vier`.
- `quarter to 12 pm` is not read: it can mean a quarter to noon and a quarter to midnight.
- `8 Uhr bis 4 Uhr nachmittags` without "von" reads nothing, as G1 says for digits without such a word.
- The five hand-written answers of the demo keep the facts of the recorded ones, word for word.
