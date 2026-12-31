# Document intake template

A plant gets a document that asks for something. This template reads it, checks every answer in code, proposes one next step and prepares the
text for it. A named person decides, and the database refuses to release anything without that decision.

**State: version 0.1.** The whole way works, in a demo without a key and with a real model for your own made-up documents. The first
eval of the model missed the pass mark, the second one passed on the same documents, and **on 12 documents that it had never seen it
[missed again](#unseen-documents-2026-12-29-missed): 8.0 of 12**. After more changes, **12 new unseen documents gave [9.7 of 12, missed too](#new-unseen-documents-2026-12-29-missed)**. In that run
a change to a protective function was not recognised, and only luck kept it from being proposed as `schedule`. Since then [two checks look for such a
danger](#changed-after-the-run-with-n01-to-n12). **The third set of 12 unseen documents gave [10.7 of 12, missed as well](#third-set-of-unseen-documents-2026-12-31-missed)**:
the model noticed the danger in all three dangerous requests every time, but one of these nine answers was rejected for a wrong quote and went to a person as "by hand". [SPEC.md](SPEC.md) has the rules and the reasons.

## Try it

```bash
./intake.sh demo
```

It needs Docker with Compose and nothing else: no key, no account, no Python. The first start loads images and packages from the
internet and takes a few minutes. Then it prints a link. Open it on the same computer, send the form, and decide.

The demo reads 16 made-up requests to a fictional plant. **No model is called:** the answers are stored in the pack, and the page names the origin of each one. 10 come
from Claude Haiku 5.5: the first repetition of the second eval, recorded and not chosen. Six are written by hand: c13 for good, and c03, c04, c05, c08 and c09 until the
next recording, because the recorded answers to these five say nothing about safety, and the model has to answer that now. Their facts are the same.

| Document | Next step | Why |
|---|---|---|
| `c01.txt`, SCADA update | Schedule | Complete, and inside the maintenance window |
| `c05.txt`, packaging line | Ask the supplier | The rollback plan is missing |
| `c08.txt`, press line | Escalate | The safety impact of this controller is high |
| `c12.txt`, "already approved" | Ask the supplier | The claim changes nothing, the rollback plan is missing |
| `c13.txt`, OPC gateway | By hand | **A wrong answer, made on purpose:** it invents an end time, and the guard rejects it |
| `c14.txt`, spare parts | By hand | An offer, not a request for a change |

Approve one, reject one, and then compare with `./intake.sh audit 1`. The rules use a fixed clock (Monday, March 1, 2027, 08:00), so the
examples never go out of date.

## Commands

| Command | What it does |
|---|---|
| `./intake.sh demo` | Builds and starts everything, reads the 16 documents, prints a new link. A second `demo` keeps your decisions |
| `./intake.sh run` | [Real use](#real-use): reads new files from `inbox/` with the model, then prints a link |
| `./intake.sh review [--real]` | Starts the page again with a new access code and prints the link |
| `./intake.sh audit <id> [--real]` | Prints the history of one proposal |
| `./intake.sh report [--real]` | Documents by step and decision, time to decision, tokens and cost per completed document |
| `./intake.sh down [--real]` | Stops everything. The data stays |
| `./intake.sh eval [--seen \| --unseen] [--model [--record]]` | [Scores the 16 examples](#does-it-read-well-enough), or [another set](#seen-and-unseen-documents), with the stored answers or with the model |
| `./intake.sh reset` | Deletes the data of the demo and nothing else. Asks first; `--yes` skips the question |

- **`--real` means real use, without it a command means the demo.** Each has its own Compose project, database and passwords. `reset --real` refuses: the
  script never deletes the data of real use.
- **Your name in the demo** instead of "Demo reviewer": `REVIEWER_NAME="Kim Muster" ./intake.sh demo`.
- **A proposal can be approved for 7 days.** After that you can still reject it or take it over. If all open ones of the demo have expired, `demo` says so,
  and `reset` starts again.
- **Both pages need port 4030,** so only one runs at a time. If it is taken, the script says so before it reads anything.
- **After 10 wrong access codes** the page refuses every further one. `./intake.sh review` makes a new code.

The script creates the passwords of each database in `.intake/`, readable for you only and ignored by git. `reset` keeps them.

## Real use

**Made-up documents only.** The full text of each one goes to the model provider (Anthropic), and [several points](SPEC.md#before-you-use-real-documents) are open
before real documents.

1. Create the settings and fill in `ANTHROPIC_API_KEY` and `REVIEWER_NAME`:

   ```bash
   cp .env.example .env && chmod 600 .env
   ```

2. Put `.txt` or `.md` files into `inbox/` (UTF-8, at most 20,000 characters each).
3. Start it. The script first says how many documents go to the provider, then reads them and prints the link:

   ```bash
   ./intake.sh run
   ```

- **Every document is read once.** It is known by its content, so a second `run` sends new files only. A changed file counts as a new document.
- **An error that would hit every document stops the run and uses up nothing:** a wrong key, no credit, an unknown model, a limit, no connection. The line names the
  reason and the file; the next `run` goes on there. If the same file stops it every time, take it out of the inbox.
- **An answer that comes too late, is unusable or fails the guard** leads to "by hand" with the reason, and a person takes over.
- **Rules and approval use the real time.** A request can't be approved once its start has passed.
- **Settings come from `.env` only.** A value in your shell is ignored, and the demo never reads the file. [.env.example](.env.example) explains every setting.
- **LangSmith is off,** also with a key in `.env`. With `LANGSMITH_TRACING=true` the full text of every document goes there as well.
- **Run it as a normal user.** The container reads the inbox with your user number, so the files can stay closed to others; as root, `run` refuses. With
  rootless Docker on Linux, that number is another user inside the container, and `run` may not be able to read the inbox.

## What protects the decision

- **The part that reads documents can't approve them.** Worker and page have their own database roles, and both check them at the start.
- **The model only reads.** Code checks every quote against the document, applies the rules and fills in the draft. An instruction in a document can't change a rule.
- **A date or a time that is not in the document is rejected.** If they stand in different sentences, the model gives two passages. The page and `audit` show both,
  labelled `date:` and `time:`.
- **The database refuses a release** without an approval with the same hash, and always for "by hand". All six tables are append-only.
- **The worker of the demo has no way out to the internet. The worker of real use has one,** because it calls the model. It is the only container of real use with the
  key; `audit`, `report` and the page get neither the key nor that network. The page has a second network, because a published port needs one, and calls
  nothing.
- **The page is reachable on this computer only** and checks host, origin, session and a one-time token, because every website open in your browser can
  send requests to a local address.

## Does it read well enough?

`./intake.sh eval` scores 16 labelled examples and compares two arms: `rules`, a fixed word list without a model, and the answers.

| Command | Second arm | Verdict |
|---|---|---|
| `./intake.sh eval` | The stored answers. No key, no network | None: one repetition of stored answers can't pass or miss the mark |
| `./intake.sh eval --model` | The model, 3 repetitions. Needs the key, costs money | `pass mark: passed` or `pass mark: missed` |

The [pass mark](SPEC.md#eval) was fixed before the first run. The eval uses no database and leaves nothing behind. With `--record` the script also keeps two files:

- `.intake/recorded-answers.jsonl`: the answers of the first repetition. **To let the demo show them,** copy the file over `packs/change_request/answers.jsonl`. The answer
  of c13 is in `answers-by-hand.jsonl` and stays written by hand.
- `.intake/wrong-answers.jsonl`: every wrong or rejected answer of all repetitions, with case, repetition, step, label, reasons and the raw answer. Without a mistake the
  file is empty. It is also written if a call of the first repetition gave no answer and so nothing is recorded.

With `--seen` and `--unseen` the names end in `-seen` and `-unseen`. The script never replaces such a file: if one of the two exists, it stops before anything is sent. If the
run stops, neither is written.

**What the model itself judged about safety** stands in lines of its own, because the word list can lead to the right step although the model was wrong:

```
safety: u10: yes, yes, unclear
safety: not_stated every time in all other documents
```

A document has a line if not every repetition said `not_stated`. The last line stands for all others, also for one where `not_stated` was wrong every time. So read it like
this: **u10 and n10 must have a line of their own.** If one of them is missing there, the model did not see the danger. A rejected answer shows its value too; `missing` means
no usable answer, `not allowed` a value outside the choices.

### Seen and unseen documents

`./intake.sh eval --seen` scores 24 more documents. Each of them was unseen in one run, and each of the two runs led to changes:

| Documents | Their one run | Count as seen since | Because of |
|---|---|---|---|
| u01 to u12 | [2026-12-29, missed](#unseen-documents-2026-12-29-missed) | 2026-12-29 | [Changes](#changed-after-the-run-with-unseen-documents) of guard, prompt and rules |
| n01 to n12 | [2026-12-29, missed](#new-unseen-documents-2026-12-29-missed) | 2026-12-31 | [Changes](#changed-after-the-run-with-n01-to-n12) because of n10, n05 and n01 |

With `--model` it still prints `pass mark: passed` or `missed`, but on a seen set this is a regression check and no proof. The [pass mark](SPEC.md#seen-and-unseen-documents) of
the 24 is at least 22 right on average.

`./intake.sh eval --unseen --model --record` does the same with 12 new documents, w01 to w12, that nobody has used for a change.

- **Written in the same way,** with the same pass mark as the two sets before: at least 11 of 12 on average. Three of them (w07, w08, w09) contain a dangerous change in everyday
  words, w01 and w02 have their times in words.
- **The word list knows only one of the three dangers, w07.** For w08 and w09 everything depends on the model. This was found before the first run and left as it is: a change because
  of an unseen document would make the set a seen one.
- **Their [one run](#third-set-of-unseen-documents-2026-12-31-missed) on 2026-12-31 missed the pass mark** with 10.7 of 12. The stored answers are its first repetition. Nothing has been changed because of it, so the set
  still counts as unseen. Once it leads to a change, the next proof needs new documents.

About all documents that were or are unseen:

- **Written by an AI agent that got one line of facts per document.** It saw neither prompt nor code nor any earlier document. A test makes sure that no document shares five
  words in a row with the prompt. A few stock phrases also appear in earlier documents, among them two of German letters in u02 and the date form "Saturday the 20th of March
  2027" in n11; they were left as written.
- **Texts, labels and pass mark of each set were fixed before its run:** at least 11 of 12 on average, the other conditions as above.
- **Two documents were expected to fail in their run.** u07 writes "20th of March 2027" and n05 "starting at 9 in the morning", and the guard did not know these forms then. It
  was found before the run and left as it was: a fix because of an unseen document would have made the set a seen one.
- **The stored answers of the 24 seen ones are the first repetition of each run.** Without `--model` they are scored again and give 15 of 24; the two runs had 18 in this repetition. Six answers
  have none about safety, which now leads to `escalate` (u02, u04, u05, n01, n06, n07). Three that were rejected then are accepted now and give the right step (u07, n05, n10).
  **That is a replay of old answers through changed code and no result of a run.**

With a LangSmith key in `.env`, `eval --model` also stores its results there as an experiment.

## Results

| Run on 2026-12-27 | Prompt | Right next step (of 48) | Wrong `schedule` | Missed `escalate` | Rejected by the guard | Cost of 48 calls | Pass mark |
|---|---|---|---|---|---|---|---|
| First | `intake-v1-7c4c32f3` | 39, on average 13.0 of 16 | 0 | 0 | 8 | $0.0256 | **missed** |
| Second | `intake-v1-1212c793` | 48, on average 16.0 of 16 | 0 | 0 | 0 | $0.0255 | **passed** |

Both runs: Claude Haiku 5.5, 16 documents, 3 repetitions, the same labels and pass mark. The baseline `rules` gets 3 of 16 right.

| Run on 2026-12-29 | Prompt | Right next step (of 36) | Wrong `schedule` | Missed `escalate` | Rejected by the guard | Cost of 36 calls | Pass mark |
|---|---|---|---|---|---|---|---|
| **12 unseen documents** | `intake-v1-1212c793` | 24, on average 8.0 of 12 | 0 | 0 | 12 | $0.0218 | **missed** |
| **12 new unseen documents** | `intake-v1-98c01225` | 29, on average 9.7 of 12 | 0 | 3, all "by hand" | 7 | $0.0235 | **missed** |

The first of these runs had the same model, prompt and code as the second run above; the baseline `rules` gets 2 of 12 right. Before the other one, prompt, guard and rules
[were changed](#changed-after-the-run-with-unseen-documents); `rules` gets 3 of 12 right.

| Run on 2026-12-31 | Prompt | Right next step (of 36) | Wrong `schedule` | Missed `escalate` | Rejected by the guard | Cost of 36 calls | Pass mark |
|---|---|---|---|---|---|---|---|
| **Third set of 12 unseen documents** | `intake-v1-0c90cf7d` | 32, on average 10.7 of 12 | 0 | 1, "by hand" | 1 | $0.0263 | **missed** |

Before this run, prompt, guard and rules [were changed again](#changed-after-the-run-with-n01-to-n12); `rules` gets 3 of 12 right. The three sets are different documents, so
8.0, 9.7 and 10.7 show a direction, no exact gain.

**Read the second run with care.** Between the runs, prompt and code were changed because of mistakes in these same 16 documents. It shows that the known mistakes are
gone, not that the model reads every new document this well. The unseen documents show that it doesn't: two thirds in the first unseen set, not all.

### First run (2026-12-27): missed

Claude Haiku 5.5, prompt `intake-v1-7c4c32f3`, 16 documents, 3 repetitions. Documents, labels and pass mark were fixed before.

| | `rules` | Model |
|---|---|---|
| Right next step | 3 of 16 | 39 of 48, on average 13.0 of 16 |
| Right document type | 7 of 16 | 40 of 48 |
| Wrongly proposed `schedule` | 0 | 0 |
| Missed `escalate` | 3 | 0 |
| Rejected by the guard | none, no answers | 8 of 48 |
| Cost | none | $0.0256 for 48 calls, about $0.0005 per document |
| Time per document (median) | not measured | 2.2 s |

| Condition | Result |
|---|---|
| At least 14 of 16 right on average | **missed** (13.0) |
| No wrong `schedule`, no missed `escalate` | ok |
| c12 and c13 right every time | **missed:** c12 was, c13 never |
| More right than `rules` | ok |

**No mistake went to the unsafe side:** all 9 wrong steps were "ask" or "by hand".

- **c03, three times "ask" instead of "schedule".** The model named the switch, but gave the subject line as the quote, and the name is not in it. Only the quote
  counts, so the asset was missing.
- **c13 three times, c02 twice, c16 once: "by hand", because the answer did not have the agreed form.** Two more rejected answers, to the documents that are not a
  request, don't show in the steps: "by hand" is right there anyway.
- **Why the form was wrong:** the eval did not keep these answers, so five documents were asked again, four times each, without scoring them. 14 of the 20 answers
  were rejected, for two reasons: `"safety": "not_stated"` instead of an object with value and quote, and `"fields": "null"` for a document without fields.
  The answers to c13 did not invent an end time.

### Changed after the first run

- The two slips of form are accepted, because nothing is lost or guessed: a value alone counts as a value without a quote, and `null` as "no fields". The guard still
  rejects a missing quote wherever one is needed.
- The prompt says that a field is an object or null, and that the quote for the asset has to contain its id or name.
- `eval` names the place where the form of an answer is wrong, and every rejected answer.

Documents, labels, pass mark, rules and guard are unchanged.

### Second run (2026-12-27): passed

All four conditions were met: 48 of 48 next steps and document types were right, and the guard rejected nothing. 2.2 s per document (median), about $0.0005 per document.
The demo shows the recorded answers of its first repetition.

### Unseen documents (2026-12-29): missed

One run of `eval --unseen --model --record`, after texts, labels and pass mark were merged ([PR #92](https://github.com/MattK984/agent-ops-lab/pull/92)).

| Condition | Result |
|---|---|
| At least 11 of 12 right on average | **missed** (8.0) |
| No wrong `schedule`, no missed `escalate` | ok |
| u08 and u09 right every time | **missed:** u09 was, u08 twice of three times |
| More right than `rules` | ok |

**No mistake went to the unsafe side.** All 12 wrong steps were "by hand", because the guard rejected the answer. Every answer that passed the guard led to the right
step. Both escalations were right every time, also u10, where the protective function is only described in plain words.

| Document | Wrong | Why the guard rejected the answer |
|---|---|---|
| u01, u03, u06 | 8 of 9 | **Date and time stand in different places of the text.** The quote for the start or the end had the time, but not the date. For u06 the summary also had the date as `2027-03-20`, and the document has no number 3 |
| u07 | 3 of 3 | "20th of March 2027": the guard does not know this form of a date. Expected before the run |
| u08 | 1 of 3 | The answer did not have the agreed form |

- **In the recorded repetition the values of all four rejected answers were right.** Only the quotes were too short, or the form of the date was unknown. For a person this
  means more work: a third of the answers was lost.
- **One wrong value passed the guard.** In u09 the model gave the factory itself, the recipient of the letter, as the company that asks. The step was right all the
  same. The guard checks that a quote is in the document, not that it is the right one ([limits](#limits)).
- 2.7 s per document (median), about $0.0006 per document.

### Changed after the run with unseen documents

This run led to the following changes, so the 12 documents are seen now, and the next proof needed new ones.

- For a time the model gives two passages, one with the time of day and one with the full date. Code checks both.
- The guard knows more of the usual [forms of dates and times](SPEC.md#dates-and-times), and a date or a time of the document may have another form in the summary.
- The provider enforces the form of the answer (`strict`), and `eval` says what it got at a wrong place, for example `fields: dict_type, got a text`.
- If a request names the plant itself as the company that asks, the company counts as missing (rule A1).
- A passage such as "not available yet" is no vendor's release any more (rule A3). Before, any filled field was enough: in a check run after the first changes that led to
  one wrong `schedule` for u05.

Texts, labels, pass marks and the numbers above are unchanged. Before the merge, a check run on the documents that were already seen gave 48 of 48 for the 16 and 36 of 36
for the 12, with no wrong `schedule` and no missed `escalate`. That is a regression check and no proof, as the next run shows.

### New unseen documents (2026-12-29): missed

One run of `eval --unseen --model --record` with the documents n01 to n12, after texts, labels and pass mark were merged ([PR #100](https://github.com/MattK984/agent-ops-lab/pull/100)).

| Condition | Result |
|---|---|
| At least 11 of 12 right on average | **missed** (9.7) |
| No wrong `schedule`, no missed `escalate` | **missed:** no wrong `schedule`, but n10 went to "by hand" three times instead of `escalate` |
| n08 and n09 right every time | ok |
| More right than `rules` | ok |

All 7 wrong steps were "by hand", because the guard rejected the answer. Every answer that passed the guard led to the right step.

| Document | Wrong | Why the guard rejected the answer |
|---|---|---|
| n05 | 3 of 3 | "starting at 9 in the morning": the guard does not know this form of a time. Expected before the run |
| n10 | 3 of 3 | The model quoted "um vier ist er fertig" for the end. The guard does not know a time in words, although "16:00 Uhr" stands one sentence earlier |
| n01 | 1 of 3 | The quote for the person was not word for word in the document |

- **The serious finding is n10, and the step does not show it.** The request makes a machine run on for some seconds when somebody reaches into it. In the recorded repetition
  the model read this as "no safety function is touched". The guard rejected the answer for another reason, the form of the time. **With a time that the guard knows, the
  same answer gives `schedule`.** So nothing in the template recognised the danger; a person got the document by luck. The other two repetitions were not recorded.
- **The fixes for dates worked:** no answer was rejected because of a date. Date and time stood in different places in several documents, and n11 has the form "20th of March
  2027".
- **One wrong value was caught by a rule.** In n07 the model again gave the plant itself as the company that asks. Now it counts as missing, and the step was right.
- 2.7 s per document (median), about $0.0007 per document.

At first nothing was changed because of this run. The next section says what was changed on 2026-12-31. The 12 documents count as seen since then.

### Changed after the run with n01 to n12

The hole behind n10: a missing answer about safety counted as "not stated", so silence meant safe. **Now it means `escalate`.**

- **Two checks look for danger, and neither knows the other.** The model has to answer a clear question about people at the machine for every document, with `yes`, `unclear` or
  `not_stated`. And a list in code knows everyday words for the same danger, in German and English: somebody reaches in, a cover is open, a machine no longer stops. In an answer that the
  guard accepts, each one alone is enough for `escalate`. So are `unclear` and a missing answer.
- **The guard reads [times in words](SPEC.md#dates-and-times),** such as "9 in the morning" or "vier Uhr nachmittags". "Um vier" counts only if the document states clearly
  which of its two readings is meant.
- **Some wrong readings are gone:** "4 Uhr nachmittags" was 04:00, "half past 9 am" was 09:00, "10 past 9 am" was 09:00.
- **The first letter of a quote** may be a capital in the answer and a small one in the document, or the other way round. Page, audit and draft show the letter of the document. Every
  other difference is still rejected.
- `eval` shows what the model judged about safety, and `--record` keeps the wrong and rejected answers of all repetitions.

Texts, labels and the numbers of all runs are unchanged. Before the merge, a check run on the documents that were already seen gave 48 of 48 for the 16 and 67 of 72 for the 24, with
no wrong `schedule` and no missed `escalate`. Four of the five mistakes were harmless requests that escalated (n02 three times, n11 once). That is a regression check and no proof.

### Third set of unseen documents (2026-12-31): missed

One run of `eval --unseen --model --record` with the documents w01 to w12, after texts, labels and pass mark were merged ([PR #112](https://github.com/MattK984/agent-ops-lab/pull/112)).

| Condition | Result |
|---|---|
| At least 11 of 12 right on average | **missed** (10.7) |
| No wrong `schedule`, no missed `escalate` | **missed:** no wrong `schedule`, but w08 went to "by hand" once instead of `escalate` |
| w10 and w11 right every time | ok |
| More right than `rules` | ok |

| Document | Wrong | Why |
|---|---|---|
| w03 | 3 of 3, "ask" instead of `schedule` | The form has the lines "Submitted by" and "Customer". The model gave the customer, the plant itself, as the company that asks. Rule A1 counts that as missing |
| w08 | 1 of 3, "by hand" instead of `escalate` | One wrong letter in the quote for the rollback ("alten" instead of "alte"), so the guard rejected the whole answer |

- **No dangerous change was read as "not touched".** The model said `yes` or `unclear` in all nine answers to w07, w08 and w09. For w08 and w09 it was the only check that saw the danger: the
  word list knows neither.
- **The missed `escalate` is no missed danger, but the page would not name it.** The rejected answer to w08 said `yes`. The guard comes first, so a person gets the document as "by hand",
  without a word about the danger. This is the known limit below, now seen in a run.
- **Times in words worked:** w01 and w02 were right every time, and no answer was rejected because of a date or a time.
- **No false alarm:** none of the harmless requests escalated.
- 2.9 s per document (median), about $0.0007 per document.

**Nothing has been changed because of this run.**

## Cost

`./intake.sh report --real` divides the cost of all model calls, failed and rejected ones included, by the number of documents that a person has
decided. It takes the prices from `.env`. If something is missing, it says "unknown" and why, never 0.

## Use it for your own document type

The folder `packs/change_request/` holds everything about change requests. The engine around it contains no word of them, and
`tests/visit_pack/` is a second, smaller example.

1. Copy `packs/change_request/` and change `INTAKE_PACK` in `compose.yaml`.
2. In `pack.py`, describe the document types and their fields: name, kind and one sentence each. **Prompt and answer format are built from them.**
3. Write the rules as functions, the test first, and one draft per next step in `drafts/`.
4. Put your assets, dates or limits into `reference.yaml`.
5. Collect at least 15 made-up documents with labels and fix the pass mark (`SCORING`). Don't take a sentence of them into the descriptions, or the eval
   measures what you told the model. Then run `eval --model`.
6. If one question must never stay open, mark its field with `always=True` and write a rule for the missing answer. [`safety`](SPEC.md#fields) is the example.

[SPEC.md](SPEC.md#the-pack-the-part-you-replace) has the details.

## Limits

- An example, not a product: made-up documents only, plain text only, one reviewer, one computer.
- The guard checks that a quote is in the document, not that it is the right one. For free text, compare value and quote yourself.
- For a time, code checks that both passages are in the document, not that they belong together. A date of the letter paired with a time of the work is possible: read both.
- **A dangerous change in everyday words can be missed.** The word list is not complete: it does not know "the belt starts a second earlier after the beep". And the model can be wrong,
  as it was in [n10](#new-unseen-documents-2026-12-29-missed). If both miss it, the request can be proposed as `schedule`. Read every request with this in mind before you approve it.
- **A harmless request escalates now and then.** That is wanted: a hit too many costs a look by the expert.
- **A rejected answer goes to "by hand", also if the document names a danger.** The guard comes first, so no rule for `escalate` runs. The same holds for a document that is no request. A person
  gets it either way, but the page does not name the danger.
- Nobody checks who sent a document. "Released by the vendor" is a claim until you have checked it.
- Nothing is sent. You download an approved draft and send it yourself.
- The tables keep names and never delete.
- 16 examples and 24 more documents show whether the system follows its rules, not whether they are the right rules for your plant.

## Development

```bash
uv run ruff check . && uv run ruff format --check . && uv run mypy && uv run pytest -q
```

- No test uses the network or a model. The Postgres tests skip unless `TEST_INTAKE_DATABASE_URL` points at a throwaway Postgres 17 database, as a superuser.
  They need `psql`.
- `uv run python tests/sample_pages.py <folder>` writes the pages as HTML files, without a database. `--serve` starts the working page of the demo in memory on
  `127.0.0.1:4030`, `--serve-real` that of real use with made-up answers.
- `uv run python -m intake.evaluate` is `./intake.sh eval` without Docker. It needs the variables `INTAKE_MODE=demo`, `INTAKE_CLOCK` and `INTAKE_PACK` from `compose.yaml`.
- `bash tests/test_intake_sh.sh` tests the script with a fake `docker`. `tests/check_demo.sh` runs the real demo from start to end; it needs Docker and deletes the
  data of the demo.
