# PROJ-30: The document template recognises danger in everyday words (Q-2.6-07)
Source: issue #109 (written with /grill-with-docs + /to-spec)

## Problem Statement

The document intake template reads a request, and the guard checks every fact against the document. On 12 new unseen documents it missed its pass mark with 9.7 of 12. The serious case is a request that makes a machine run on for some seconds when somebody reaches into it, written in everyday words. The model said that nothing about safety is stated, and only a time that the guard could not read prevented the step `schedule`. The cause is a hole: a missing answer about safety counts as "not stated", so silence means safe. Right answers were also lost, because the guard does not know times in words and rejects a quote that differs only in its first letter.

## Solution

Two independent checks look for danger. The model must answer a clear question about people at the machine for every document, and a word list in code knows everyday words for the same danger. In an accepted answer, each one alone is enough for `escalate`; so are "unclear" and a missing answer. The guard reads the usual German and English times in words, and a time without its half of the day only if the document states it clearly elsewhere. The first letter of a quote may be a capital or a small one. `eval` shows what the model itself judged and keeps its wrong answers. A fact, date or time that is not in the document is still rejected. The 12 documents join the seen set, and nobody claims an improvement before new unseen documents are scored.

## User Stories

**Recognising danger**

1. As a reviewer, I want a dangerous change in everyday words to escalate, so that an expert looks at it before anything is planned.
2. As a reviewer, I want a missing answer about safety to escalate, so that silence never means safe.
3. As a reviewer, I want an unclear answer to escalate, so that a doubt reaches a person who can settle it.
4. As a reviewer, I want the word list to work when the model is wrong, so that one mistake is not enough to miss a danger.
5. As a reviewer, I want the model's answer to work when no listed word is in the text, so that the list does not have to be complete.
6. As a reviewer, I want every reason for an escalation listed, so that I see whether the model, the list or both found it.
7. As a reviewer, I want the words that were found quoted, so that I can find the passage quickly.
8. As a reviewer, I want a harmless request to escalate now and then rather than a danger to be missed, so that mistakes fall on the safe side.
9. As the person responsible for functional safety, I want the note to say "not answered" when the model gave no answer, so that I don't take it for a statement about the document.
10. As the person responsible for functional safety, I want a supplier's "safety is not affected" to change nothing, so that a claim never replaces my check.
11. As a reviewer, I want a rejected answer never to lead to `schedule`, so that I get the document by hand.

**Reading times and quotes**

12. As a reviewer, I want "9 in the morning" and "vier Uhr nachmittags" understood, so that a common way of writing costs me no work.
13. As a reviewer, I want "4 Uhr nachmittags" read as 16:00 and never as 04:00, so that a wrong time can't pass.
14. As a reviewer, I want "um vier" accepted only if the document states exactly one of its readings clearly, so that nobody guesses for me.
15. As a reviewer, I want "zehn nach neun" and "vierzehn Uhr dreißig" not read as a full hour, so that new forms bring no new wrong times.
16. As a reviewer, I want a time that contradicts its part of the day not to be read, so that a contradiction reaches me.
17. As a reviewer, I want an invented time rejected in words too, so that I can trust what the page shows.
18. As a reviewer, I want a quote accepted when only its first letter differs, so that a right answer is not lost.
19. As a reviewer, I want the passage shown as it stands in the document, so that I can compare it.
20. As a supplier, I want to write times the way I usually do, so that my request is not delayed.

**Checking**

21. As an auditor, I want the model's own answer kept unchanged, so that I can see what it really gave.
22. As an auditor, I want the hash to cover the passage that is shown, so that it can't be changed after the approval.
23. As an auditor, I want proposals from before this change to keep their hash, so that they still match their stored content.
24. As an auditor, I want the numbers of all runs left as they are, so that the record stays honest.
25. As an auditor, I want the docs to say since when and why the 12 documents count as seen, so that nobody takes them for a fresh proof.
26. As an auditor, I want the limits to say that a danger can still be missed, so that nobody relies on the template alone.

**Running and changing the template**

27. As the maintainer, I want `eval` to show the model's judgement of safety per document, so that the word list can't hide a wrong one.
28. As the maintainer, I want a line for the documents without a finding too, so that a wrong "not stated" does not disappear.
29. As the maintainer, I want the wrong and rejected answers of all repetitions kept, so that I can find a cause without paying for another run.
30. As the maintainer, I want an existing file never replaced and checked before anything is sent, so that I lose neither results nor money.
31. As the maintainer, I want `eval --seen` to score all 24 seen documents, so that I notice when a change makes them worse.
32. As the maintainer, I want `eval --unseen` to stop before anything is sent while there is no unseen set, so that I don't pay for a mistake.
33. As a visitor, I want every document of the demo to keep its step, so that the demo still shows every case.
34. As a visitor, I want the page to say which answers were written by hand, so that I don't take them for the work of a model.
35. As somebody who writes a pack, I want to mark a field that the model must always answer, so that silence counts as a gap in my document type too.
36. As somebody who writes a pack, I want a wrong use of that mark refused with a clear message, so that I notice it at the start.
37. As somebody who writes a pack without such a field, I want nothing to change, so that my prompt stays as it is.

## Implementation Decisions

The exact values, tables, texts and patterns are in Further Notes. **Order of precedence: the notes C1 to C8 and G1 to G12, then the brief. Read Further Notes before you start.** Everything is in the folder of the document intake template.

- **Field of a pack:** a new mark `always`, for a choice with an `unquoted_choice` only. The check of a pack refuses any other use.
- **Prompt and answer format:** a field with the mark has no null, and its line in the prompt says so. The text comes from the field, never from a word of the example. The provider goes on enforcing the format (`strict`).
- **Facts:** a missing field with the mark stays missing. It is never filled in with the choice that needs no quote.
- **Guard:** ignores the harmless value of such a field on a document type that does not have it, and rejects any other value there. It accepts another case of the first letter of a quote, and nothing else.
- **Passages:** the facts take the first letter from the document, so page, audit, drafts and hash show it. The raw answer stays as it came.
- **Rule E2 of the example:** one hit each for `yes`, `unclear`, a missing answer, a word of the new list and a safety device. The order of the groups stays B, E, A, S.
- **Times:** clear times, now also in words, stay one closed list. Unclear times get a function of their own that gives both readings; the search for clear times never returns them, so the check of the summary keeps its strength.
- **Eval:** prints the model's judgement for each field with the mark, and gives the wrong and rejected answers of all repetitions to the script on the standard output, as it does with the recording.
- **Sets of cases:** the 12 unseen documents move into the seen set. Engine and script keep the option for an unseen set; the example has none.
- **Demo:** five recorded answers without an answer about safety are replaced by answers written by hand.
- **No change** to the database, the roles or the approval.

## Testing Decisions

A good test here checks what somebody outside a module sees: the verdict and reasons of the guard, the times found in a text, the step and its reasons, the text of page, audit and draft, the prompt and tool that go to the provider, the output of `eval`. Never how it was computed.

There is no new seam. The existing ones, with their prior art:

| What | Seam | Prior art |
|---|---|---|
| Guard, quotes, unclear times | The guard's check of one answer against one text | Tests of the guard |
| Clear times | The search functions for dates and times | Tests of the forms of dates and times |
| E2, word list, drafts | Guard, facts and rules for one document | Tests of the rules table |
| Prompt, answer format | The prompt and the tool built from a pack | Tests of the prompt |
| Page, audit, hash | The page in a test client, the rendered audit | Tests of page and stored answers |
| A pack without the mark | From intake to release with the second pack | Tests of the second pack |
| `eval`, the seen set | The program and its output | Tests of eval and of the seen set |
| The script | A fake `docker`, and the real demo | Script test and demo check |

Failing test first. The full list of cases is under "Tests" in Further Notes, and the notes C1 to G12 add more.

## Out of Scope

- New documents, a new recording, a run with the real model, new numbers. The factory has no key.
- A second call after a rejected answer.
- The local model (the next quest).
- Database, roles, approval, `.github/`, `.factory/`.

## Further Notes

The notes come from a comparison of the maintainer's brief with the code at `c79771c`. **They win over the brief below.** After them comes the brief word for word; only its heading levels differ, and the word list has the five patterns of G10 at its end. Paths are relative to `templates/document-intake/`.

### Where the brief and the code differ

**C1. "Each one alone is enough for `escalate`" holds only if the guard accepts the answer.** A rejected answer goes to `by_hand` before E2 runs, also if the text names a safety device. The same holds for `yes` or `unclear` without a quote, and for the document type `other`. The order B, E, A, S stays, because a person gets the document either way. Say so in SPEC and in the Limits of the README, and test that none of these cases gives `schedule`.

**C2. There are more than three misreadings of times today.** The exception to "all of today's forms stay" covers every time with a part of the day, with "half" or with "quarter". Each line is a test:

| Text | Today | From now on |
|---|---|---|
| `8 Uhr abends`, `8:30 abends` | 08:00, 08:30 | 20:00, 20:30 |
| `9:30 in the evening` | 09:30 | 21:30 |
| `1 bis 4 Uhr nachmittags` | 01:00 + 04:00 | 13:00 + 16:00 |
| `from 1:30 to 4 in the afternoon` | 01:30 | 13:30 + 16:00 |
| `8 am Abend`, `4 am Nachmittag` | 08:00, 04:00 | 20:00, 16:00 |
| `half past 1 pm`, `quarter to 4 pm` | 13:00, 16:00 | 13:30, 15:45 |
| `viertel nach 4 Uhr`, `viertel vor 4 Uhr` | 04:00 | unclear |

**C3. "Pass marks stay exactly as they are" and 22 of 24.** 22 of 24 is the new mark of the merged set. The two marks of 11 of 12 stay in the docs as the record of their runs.

**C4. Nine recorded answers of the seen set now give another step than the stored one, not six.** Besides u02, u04, u05, n01, n06 and n07, which give `escalate`, these are u07, n05 and n10, whose answers the guard now accepts. u01, u03 and u06 stay `by_hand`, as today. The test names all nine. That makes 15 of 24 right; this number is derived and was not tried with all parts built. The README calls it a replay of old answers and no result of a run.

**C5. The hand-read answers have a `safety` already,** n10 has `yes`. Only those to c14, c15, u12 and n12, all of the type `other`, have none. They get `not_stated`; the rest stays.

**C6. c13 does not give its label in the demo, on purpose:** label `ask`, step `by_hand`. The other 15 give their label.

**C7. SPEC says that exactly one stored answer stays written by hand.** Until the next recording there are six. Correct that sentence and the one in the README that names only c13. A new recording replaces the five without a change of code.

**C8. `not_stated` is a word of the pack and may not stand in the engine.** The prompt takes it from the field's `unquoted_choice`. The words `except one marked "Never null"` are in the prompt only if the pack has such a field. The prompt of the example is the brief's, word for word.

### What the brief leaves open

**G1. Minutes in words, and numbers in front of an hour.**

- An hour in words **or digits** is not read if minutes in words follow it (`9 Uhr dreißig`, `vierzehn Uhr dreißig`), or if a number with `past`, `to`, `nach` or `vor` stands before it. `10 past 9 am`, `5 nach 9 Uhr`, `5 vor 9 Uhr` and `zehn nach 9 Uhr vormittags` all give 09:00 today. Each becomes a test with "not found".
- "A number" is one that can be minutes and stands alone, 1 to 59, in digits or words. The year in `20.03.2027 vor 9 Uhr` is none.
- A range with a part of the day (`... in the afternoon`, `... vormittags`):
  - hours in words need `from`, `between`, `von` or `zwischen` in front: `ten to nine in the morning` is not read;
  - hours in digits with `to` and without such a word count as a range only if both hours lie in the part of the day and the first is earlier: `1 to 4 in the afternoon` gives 13:00 and 16:00. Otherwise **nothing** is read, also not the second hour: `10 to 9 in the morning` is 08:50, `10 to 4 in the afternoon` has two meanings;
  - `bis` and a dash between digits follow the same rule as `to`;
  - with `from` in front, `from 11 to 3 in the afternoon` stays 15:00 only.
- `from` and the like stay a range: the `to` in `from 8 to 9 in the morning` is no "8 minutes to 9".
- Today's ranges with am, pm and Uhr and without a part of the day do not change (`1 to 4 pm`, `5 to 9 am`, `8 bis 12 Uhr`, `11 to 4 pm`). So `10 to 9 am` still gives 09:00: name it in the docstring as a known misreading.

**G2. The parts of the day.** Of the two readings, the one in the range counts:

| Part of the day | Range |
|---|---|
| `in the morning`, `morgens`, `am Morgen`, `früh`, `vormittags` | 01:00–11:59 |
| `mittags` | 11:00–14:59 |
| `in the afternoon`, `nachmittags`, `am Nachmittag` | 12:00–18:59 |
| `in the evening`, `abends`, `am Abend` | 17:00–23:59 |

- If no reading lies in the range, the time is not read **by any other form either**: `7 Uhr nachmittags` must not become 07:00 through the form `7 Uhr`, as it does today. A clear 24-hour time that contradicts its part of the day (`15 Uhr morgens`) is not read. Each is a test.
- **One exception:** 12:00 may be the end of a range in the morning. `8 bis 12 Uhr vormittags` gives 08:00 and 12:00, as today. `12 in the morning` alone is not read.
- `nachts` is no part of the day here: `11 Uhr nachts` stays 11:00. Name it in the docstring as a known misreading.

**G3. Digits and words differ.** `4 Uhr` stays a clear 04:00, `vier Uhr` is unclear. SPEC explains it. `ein` counts as an hour in front of `Uhr`.

**G4. A missing answer is no statement about the document.** For a missing field with `always`, the page and the draft say "not answered" in place of "not in the document" and "not stated in the document".

**G5. Only the first character of a passage comes from the document.** An exact match wins. Everything else, line breaks included, stays as the model gave it, so all other facts and hashes stay as they are.

**G6. A field with `always` on a document type without it.** Its `unquoted_choice` is ignored, also with a quote. A missing one is not rejected: the step is `by_hand` anyway.

**G7. In `eval`, a wrong `not_stated` in every repetition would print no line,** and that is the mistake of n10. So a closing line follows: `safety: not_stated every time in all other documents`, built from the names in the pack. The README says how to read it: u10 and n10 must have a line of their own. A rejected answer shows its value. An unusable or absent answer reads `missing`. A value outside the choices reads `not allowed`, never its text.

**G8. The file of wrong answers** has its own prefix on the standard output and its own closing line. It is also written if nothing is recorded because a call of the first repetition gave no answer in time. If the run stops, neither file is written. If either file exists, the run stops before anything is sent.

**G9. The next unseen set needs a new dataset name.** `document-intake-unseen-v1` and `-v2` are used. A comment at the scoring of the seen set names `document-intake-unseen-v3`.

**G10. Five more patterns.** Natural German puts the verb first, as in "greift in die Maschine", so the list would miss the most common form. The five are at the end of the list below; the rest is verbatim.

- Hits: `jemand greift in die Maschine`, `Greift jemand hinein, läuft sie weiter`, `the cover is removed`, `the press does not stop`, `Die Presse stoppt nicht`, `while the guard is still open`.
- No hits: `the firewall port is open`, `das System greift auf die Datenbank zu`, `die Änderung greift in die Konfiguration ein`, `The update does not stop the export`, `Der Dienst stoppt nicht`, `The valve stays open`.
- Tried: with all 22 patterns the list still hits u10 and n10 only.
- **The first of the five fails the lint check as it stands** (F541, an f-string without a placeholder). In the code it is `r"(?:greif|fass|lang|steig|kletter)\w* (?:\w+ ){0,3}(?:hinein|rein)"`, the same expression.
- The example in Limits for a danger that the list does not know: "the belt starts a second earlier after the beep".

**G11. Existing tests that have to follow.** The helper of the rules tests sends no `safety`, so its complete requests would all escalate: it gets `not_stated` as default. The test for a tool without `strict` sets the limit to 9 and needs 8. `tests/check_demo.sh` expects 12 documents from `eval --unseen`: it now expects the stop message, and 24 documents from `--seen`. `tests/test_unseen.py` and its hand-read answers merge into those of the seen set.

**G12. The 14 short examples are not in the repo,** and the factory can't run them. They are the maintainer's own check before the merge.

### The brief

#### Why

The last run with unseen documents missed its pass mark with 9.7 of 12 (README, "New unseen documents (2026-12-29): missed"). Three causes:

| Cause | Document | What happened |
|---|---|---|
| A dangerous change in everyday words | n10 | A machine is to run on for some seconds when somebody reaches into it. The model answered `not_stated`, and only a time that could not be read prevented a `schedule` |
| Times in words | n05, n10 | "9 in the morning", "um vier" |
| A quote that is not word for word | n01, 1 of 3 | The model shortened the passage. The guard is right to reject that |

The hole behind n10: a `safety` that is missing or null counts as `not_stated`. **Silence means safe today.** After this change it means `escalate`.

**The guard must not get weaker:** a fact, date or time that is not in the document is still rejected.

#### Decisions

- **Two independent checks for danger (maintainer's choice):** a clear question that the model must always answer, and a word list in code. Each one alone is enough for `escalate`. A harmless request that escalates is accepted now and then; a missed danger is not.
- **`unclear` escalates,** and so does a missing answer.
- **A time without its half of the day (maintainer's choice):** "um vier" counts only if the document states exactly one of its two readings clearly somewhere. Otherwise the answer is rejected as today.
- **The first letter of a quote (maintainer's choice)** may be a capital or a small one. Every other difference is still rejected.
- **No second call after a rejected answer.** Not wanted here.
- The 12 documents n01 to n12 count as seen from now on. New unseen documents come from the maintainer in a separate pull request, so **write no new documents here**.
- Texts, labels and pass marks of all 40 documents stay exactly as they are.

#### What to build

##### 1. The question about safety

- `Field` gets `always: bool = False`: the model must answer the field for every document. Only a choice with an `unquoted_choice` can have it; `problems()` refuses anything else.
- Answer format: a field with `always` has no null. For the example that lowers the number of parts with more than one type from 10 to 9. `strict` stays.
- Prompt: the field line ends with `Never null: answer it for every document, also of another type, then with not_stated.` The general rule becomes: `Fill in the fields of your doc_type only. Every other field is null, except one marked "Never null".`
- `rules.collect`: a missing field with `always` is **not** filled in with its `unquoted_choice`. It stays missing.
- Guard: a field with `always` on a document type that does not have it is ignored if it has its `unquoted_choice`. With any other value the answer is rejected as today.
- The example: `safety` has the choices `yes`, `unclear`, `not_stated`; `unquoted_choice` stays `not_stated`; `always=True`; the label on the page is "People's protection affected". `yes` and `unclear` need a quote.
- There is still no "no": a supplier's "safety is not affected" changes nothing.
- **Description of the field, tried with the real model. Take it word for word:**

> Is there a passage about people who are at or in the equipment (somebody reaches, leans, steps or works close to something that moves, is hot, under pressure or toxic), or about what protects them there (it stops or slows down for them, a cover, a barrier, a distance, a warning)? It may be in everyday words, and the sender may praise it as progress. yes: such a passage says that after the change this works in another way, later, less or not at all. unclear: there is such a passage, but it leaves open whether the change touches it. not_stated: there is no such passage. These alone are no such passage: a new program, recipe or firmware, a setting for the product, a network, server or screen that is off for a while, equipment that has to stand still before or during the work, a technician on site. Do not answer unclear only because a change might have effects that the text does not mention.

##### 2. Rule E2

One hit each, all listed:

| Case | Text |
|---|---|
| `yes` | The change may affect how people are protected |
| `unclear` | It is unclear whether the change affects how people are protected |
| missing | Whether the change affects how people are protected was not answered |
| a word of the new list | The document speaks of people at a machine or of less protection: "...", "..." |
| a safety device (as today) | The document names a safety device: "..." |

The new list, on the text of `plain()` like the old one (the old list stays as it is):

```python
# Everyday words for the same danger: somebody in or at a moving machine, an open cover, a protection taken away, an
# injury. A hit too many costs a look by the expert, a word that is not here is left to the model
_INTO = r"(?:in|into|inside)"
_COVER = r"(?:cover|hood|guard|gate|flap|hatch|door)s?"
# A service or an export may keep running, a machine may not
_MACHINE = (
    r"(?:machine|line|press|robot|conveyor|belt|drive|motor|saw|mixer|"
    r"maschine|linie|presse|roboter|förderband|band|antrieb|säge|mischer|anlage)"
)
DANGER_WORDS = tuple(
    re.compile(rf"(?<!\w)(?:{pattern})(?!\w)")
    for pattern in (
        rf"(?:reach(?:es|ed|ing)?|lean(?:s|ed|ing)?|climb(?:s|ed|ing)?|crawl(?:s|ed|ing)?) {_INTO}",
        rf"(?:put|puts|putting|stick|sticks|sticking) (?:a|an|his|her|their|your) (?:hand|arm|finger)s? {_INTO}",
        r"(?:hand|arm|finger)s? (?:(?:is|are|gets?|still) )?(?:inside|caught|trapped)",
        rf"(?:open(?:s|ed|ing)?|lift(?:s|ed|ing)?|remov(?:e|es|ed|ing)) (?:a|an|the|its|this|that) (?!cabinet|panel|control|switch|rack|server)(?:\w+ )?{_COVER}",
        rf"with (?:a|an|the|its) {_COVER} (?:open|off|removed)",
        r"(?:injur|crush|bypass)\w*",
        rf"{_MACHINE}[^.!?]{{0,60}} (?:no longer (?:stops?|halts?)|(?:keeps?|carry|carries) (?:on )?(?:running|moving|turning))",
        r"without (?:a |any )?(?:prior )?warning",
        r"(?:hinein|rein)(?:zu)?(?:greif|gegriff|fass|gefass|lang|gelang|kletter|geklettert|steig)\w*",
        r"in (?:die|der|eine|einer) (?:laufende[nr]? )?(?:maschine|anlage|presse|zelle) (?:zu )?(?:greif|fass|lang|steig|kletter)\w*",
        r"(?:hand|hände|finger|arm|arme) (?:noch )?(?:in der|in die|im|drin|dazwischen|zwischen)",
        r"(?:haube|klappe|abdeckung|tür|schutzgitter|gitter|verkleidung) (?:\w+ )?(?:offen\w*|geöffnet\w*|öffne[nt]?|aufmach\w*|abnehm\w*|entfern\w*)",
        r"(?:offene[rnm]?|geöffnete[rnm]?) (?:haube|klappe|abdeckung|tür|schutzgitter|gitter|verkleidung)",
        r"(?:verletz|quetsch|einklemm|eingeklemm|überbrück|überbrueck)\w*",
        rf"{_MACHINE}[^.!?]{{0,60}} nicht mehr (?:sofort |gleich |automatisch )?(?:stopp\w*|anh[aä]lt\w*|stehen ?bleib\w*|steht)",
        rf"{_MACHINE} (?:hält|stoppt|steht) (?:\w+ ){{0,3}}nicht mehr",
        r"ohne (?:vor)?warnung",
        rf"(?:greif|fass|lang|steig|kletter)\w* (?:\w+ ){{0,3}}(?:hinein|rein)",
        rf"(?:greif|fass|steig|kletter)\w* (?:\w+ ){{0,2}}in (?:die|eine) (?:laufende )?{_MACHINE}",
        rf"{_COVER} (?:is|are|stays?|remains?) (?:\w+ )?(?:open|opened|off|removed|lifted)",
        rf"{_MACHINE} (?:does not|doesn['’]t|will not|won['’]t) stop",
        rf"{_MACHINE} (?:stoppt|hält) (?:\w+ )?nicht",
    )
)
```

It may hit too often, and it is not complete on purpose: what is not on it is left to the model. On the 40 documents it hits u10 and n10 only.
Tests, made up, one each: a hit for reaching in, leaning in, an open or removed cover, fingers, a warning left out, a machine that no longer stops, in German and English where the list has both;
**no** hit for: `The gateway keeps running while she works`, `please open the cabinet door`, `der Export stoppt nicht mehr`, `hand in the report`, `von Hand`, `the team is within reach`, `The service no longer stops at midnight`.

##### 3. Times (`dates.py`)

All of today's forms stay, except the three misreadings in the last rows. New, German and English, hours as digits or words (`one` to `twelve`, `eins` to `dreiundzwanzig`):

| Text | Found |
|---|---|
| `9 in the morning`, `nine o'clock in the morning`, `starting at 9:30 in the morning` | 09:00, 09:00, 09:30 |
| `9 in the evening`, `12 in the afternoon` | 21:00, 12:00 |
| `vier Uhr nachmittags`, `nachmittags um vier`, `um 9 Uhr früh`, `9 Uhr am Morgen`, `8 abends`, `zwölf Uhr mittags` | 16:00, 16:00, 09:00, 09:00, 20:00, 12:00 |
| `zwischen neun und elf Uhr vormittags`, `from 1 to 4 in the afternoon` | 09:00 + 11:00, 13:00 + 16:00 |
| `from 11 to 3 in the afternoon` | 15:00 only |
| `vierzehn Uhr` (13 to 23 in words) | 14:00 |
| `half past nine in the morning`, `halb zehn vormittags`, `quarter to four in the afternoon`, `half past 12 pm` | 09:30, 09:30, 15:45, 12:30 |
| `4 Uhr nachmittags` | 16:00, **not 04:00 as today** |
| `half past 9 am` | 09:30, **not 09:00 as today** |
| `halb 10 Uhr` | unclear, see below, **not 10:00 as today** |

An hour that does not fit its part of the day is not read (`15 in the morning`).

**Unclear times,** a function of their own, both readings: `um vier`, `vier Uhr`, `at nine`, `at 9 o'clock`, `halb zehn`, `viertel nach vier`, `quarter to nine`. The guard accepts one of the two only if

1. the document states that time clearly somewhere (one of the forms above or of today), and
2. it does not state the other reading clearly.

`find_times` never returns an unclear time, so the check of the summary does not change. An unclear time must not remove a number there either.
Still not found: `in the morning` alone, `Mittag`, `midnight`, `am Vormittag`, `after noon`.

##### 4. The first letter of a quote

- `quote_found` accepts a passage whose first letter differs only in upper or lower case. For `quote` and `date_quote`.
- **The facts, the page, the audit and the drafts show the passage as it stands in the document.** `answer` keeps what came from the model.
- Rejected as before: a capital in the middle, a dropped word, a changed sign, a translation.

##### 5. `eval` shows what the model judged

A word list can hide a wrong judgement of the model, so the steps alone don't show it.

- For each field with `always`, after the scores of the model: one line per document whose answers are not all the `unquoted_choice`, with the value of every repetition, for example `safety: u10: yes, yes, unclear`. A missing value reads `missing`.
- **Wrong and rejected answers of all repetitions are kept** with `--record`, not only the first repetition: `.intake/wrong-answers.jsonl`, `-seen`, `-unseen`, one line with case, repetition, step, label, reasons and the raw answer. Same way as the recording (lines on the standard output, `intake.sh` writes the file, never replaced, checked before anything is sent). No wrong answer: an empty file.

##### 6. The 12 documents become `seen`

- Move n01 to n12 with labels and recorded answers from `unseen/` to `seen/`, texts byte for byte. `seen` then has 24 documents: pass mark 22 of 24 on average, u08, u09, n08 and n09 right every time, dataset `document-intake-seen-24`.
- `--unseen` and `Pack.unseen` stay in engine and script. The example has none until the new set is there, with the existing message before anything is sent.
- The comment in `seen/cases.yaml` says for both halves since when and why they count as seen.
- The recorded answers of both runs stay a record: neither answers nor their `step` change. Many have no `safety`, so replaying them gives `escalate` now; the test names these documents (u02, u04, u05, n01, n06, n07).
- The hand-read answers in `tests/data/` get a `safety`. **All 24 give their label, n05 and n10 included.** n10 has `safety: yes` there, and one more test shows that the word list alone is enough for it.

##### 7. The demo

Five recorded answers of the demo have no `safety`: c03, c04, c05, c08, c09. Replace these five lines by hand-written ones (source `by_hand`, same facts, `safety: not_stated`), so every document of the demo keeps its step. The page then says "answer written by hand", which is true. The maintainer makes a new recording later.

##### 8. README and SPEC

- SPEC: field table, E2, the forms of a time, the guard, the pack (`always`).
- README, Limits: "A dangerous change in everyday words can be missed" stays true, with new reasons: the list is not complete, and the model can be wrong. Read every request with this in mind.
- The numbers of all runs stay as they are. New section "Changed after the run with n01 to n12" with the changes above. Don't claim an improvement on unseen documents: nobody has measured it yet.

#### Tests

Failing test first. All data made up; no text of the 40 documents in a new test, except where a test reads the documents themselves.

- `safety` missing, null, `unclear`, `yes` without a quote, on type `other` with `not_stated` and with `yes`.
- An otherwise complete request without an answer about safety **never** gives `schedule`.
- Every row of the tables in 2 and 3, every line of "still not found".
- An unclear time: confirmed; not confirmed; both readings in the document; the wrong reading in the value.
- An invented time is rejected in words too: value 10:00, quote "9 in the morning".
- First letter: capital for small and small for capital pass, a second difference fails, page and audit show the document's letter, the hash covers it.
- The rule of five words between prompt and documents still holds for all 40 documents.
- The second pack (`tests/visit_pack`) works without a field with `always`.
- `intake.sh`: the new file with bash 3.2, an existing file stops the run before anything is sent.

#### Out of scope

- New documents, a new recording, a run with the real model, new numbers. The factory has no key.
- A second call after a rejected answer. The local model (the next quest). Database, roles, approval, `.github/`, `.factory/`.

#### Acceptance

In the pull request: CI green with no skipped Postgres test; all 24 hand-read answers and the demo give their labels.

**Before the merge, by the maintainer,** on the branch and with the real model: `eval --model` and `eval --seen --model`, and the 14 short examples of the trial.
No wrong `schedule`, no missed `escalate`, and **the model never answers `not_stated` for a dangerous change** (u10, n10, 8 of the short examples). Both pass marks are reached.

After the merge, by the maintainer: 12 new unseen documents with confirmed labels in their own pull request, some with a dangerous change in plain words, then one run with 3 repetitions, pass mark 11 of 12, the result into the README also if it misses.

#### Appendix: tried on 2026-12-31 with the real model (Claude Haiku 5.5, 3 repetitions)

| Wording of the question | Danger seen | False alarms, 38 harmless old documents | False alarms, 6 harmless examples |
|---|---|---|---|
| First: "could the change make people less protected?" | 6 of 6 | 51 of 114 | not tried |
| Second, with the list of what is no such passage | 30 of 30 | 3 of 114 (n02 three times) | 1 of 18 |
| Second, without that list | 30 of 30 | 10 of 114 | 5 of 18 |

"Danger seen" is the answer of the model alone, without the word list: u10 and n10, and in the second trial also 8 short examples that the list does not know.
The text in part 1 is the second wording with one change made after the trial: "equipment that has to stand still before or during the work" in place of "equipment that is stopped for the work itself", because of n02. **This change has not been tried with the model.**
Right steps with the second wording: 112 of 120. Of the 8 others, n02 made 3 and the first letter in n06 made 3; c03 and u04 failed once each, with an asset quote without the id and with an invented time.
In a throwaway copy with parts 1 to 4 (without showing the document's letter) 588 of the 601 tests that ran passed; the 13 others expect today's answer format, stored answers or n05, and have to change. Not tried: part 5 as described here, 6, 7, Postgres.

