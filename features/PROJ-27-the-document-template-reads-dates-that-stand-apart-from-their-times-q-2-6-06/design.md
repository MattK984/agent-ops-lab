# Design: PROJ-27 The document template reads dates that stand apart from their times

**Spec:** [spec.md](spec.md) · **Issue:** #98

Everything is in `templates/document-intake/`.

## A) Component structure

```
One document
+-- Read: the model gives a time with two passages, one with the time of day and one with the date
|   +-- the provider enforces the form of the answer (up to 16 parts with more than one type)
+-- Guard: both passages are in the document, the date is in one, the time in the other
|   +-- summary: a date or a time of the document adds no numbers, in whatever form it is written
|   +-- one list of date and time forms for both
+-- Rules of the pack: the own organisation as the asking company counts as missing (A1)
+-- Store: the second passage is part of the facts, only if it was given
Page and audit: "date:" and "time:" if the passages differ, otherwise one
Eval: 16 examples | --seen: the 12 documents of the last run | --unseen: none until new ones exist
```

## B) Data model

No table changes. The facts of a proposal get one more optional entry per time, the passage with the date. It is stored only
if the answer had one, so the hash of older proposals, and of new answers without it, is the same as today.

The folder of the 12 documents gets the name `seen`. Only the comment at the top of its labels changes.

## C) Technical decisions

- **The search returns where a date or a time stands, not only which one it is.** The guard needs the place to take exactly that passage
  out of the summary, and a second recognition could disagree with the first.
- **A longer form wins over a shorter one inside it.** Otherwise "1:30 to 4 pm" would give 13:30 and also 01:30, a time that is not in the document.
- **A range is read as a whole or not at all.** If its first part can't be read, only the second counts, and the first stays a plain number for the check of the summary.
- **Dates are looked for before times.** So the 20 in "14 Uhr 20.03.2027" is a day and not a minute.
- **Page and audit share the decision which passages to show,** so they can't differ.
- **Rule A1 and the drafts ask one function who the asking company is.** It is in the pack; the engine knows nothing about it.
- **The number of parts with more than one type is counted from the finished schema,** not from the fields. It stays right if the schema changes.

## D) Dependencies

None.

## E) Backend needed?

No new service, table, role or setting.

## Decision Log

- **Only the forms in the table of the brief** | **Alternative:** also close relatives such as "29. Mai bis 30. Mai 2027" or "between 1 and 4 pm" |
  **Trade-off:** the list stays closed as agreed; of such a range only the second part is found (2026-12-29)
- **"12 am 20.03.2027" is no longer read as 00:00** | **Alternative:** apply note C3 to times with minutes only | **Trade-off:** it is the same German
  "am", and the guard gets stricter, not weaker. "8 am 20.03.2027" stays 08:00, it is the same in both languages (2026-12-29)

## Umsetzung

Built as planned. Found on the way:

- The old and the new search were compared on 120,000 random texts. Two forms of today were lost at first ("8 am 20.03." and "20.03.08:00") and are back, each with a test.
- On a wide screen the second passage stood below the label. The style sheet now keeps it below the first one.
