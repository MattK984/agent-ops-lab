# Document intake template

A plant gets a document that asks for something. This template reads it, checks every answer in code, proposes one next step and prepares the
text for it. A named person decides, and the database refuses to release anything without that decision.

**State: version 0.1.** The whole way works, in a demo without a key and with a real model for your own made-up documents. How well the model reads is
[not measured yet](#results). [SPEC.md](SPEC.md) has the rules and the reasons.

## Try it

```bash
./intake.sh demo
```

It needs Docker with Compose and nothing else: no key, no account, no Python. The first start loads images and packages from the
internet and takes a few minutes. Then it prints a link. Open it on the same computer, send the form, and decide.

The demo reads 16 made-up requests to a fictional plant. **No model is called:** the answers are stored in the pack, and the page names the origin of each one. Today
all of them are written by hand. They show how guard, rules and approval work and say nothing about a model.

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
| `./intake.sh eval [--model [--record]]` | [Scores the 16 examples](#does-it-read-well-enough), with the stored answers or with the model |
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

The [pass mark](SPEC.md#eval) was fixed before the first run. The eval uses no database and leaves nothing behind. With `--record` the script also keeps
the answers of the first repetition in `.intake/recorded-answers.jsonl`; it never replaces such a file. **To let the demo show them,** copy the file over
`packs/change_request/answers.jsonl`. The answer of c13 is in `answers-by-hand.jsonl` and stays written by hand.

With a LangSmith key in `.env`, `eval --model` also stores its results there as an experiment.

## Results

Not measured yet.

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

[SPEC.md](SPEC.md#the-pack-the-part-you-replace) has the details.

## Limits

- An example, not a product: made-up documents only, plain text only, one reviewer, one computer.
- The guard checks that a quote is in the document, not that it is the right one. For free text, compare value and quote yourself.
- Nobody checks who sent a document. "Released by the vendor" is a claim until you have checked it.
- Nothing is sent. You download an approved draft and send it yourself.
- The tables keep names and never delete.
- 16 examples show whether the system follows its rules, not whether they are the right rules for your plant.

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
