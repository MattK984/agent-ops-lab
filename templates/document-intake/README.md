# Document intake template

A plant gets a document that asks for something. This template reads it, checks every answer in code, proposes one next step and prepares the
text for it. A named person decides, and the database refuses to release anything without that decision.

**State: skeleton.** The whole way works, with three made-up change requests and answers written by hand. No model is called yet.
[SPEC.md](SPEC.md) describes the target and the reasons.

## Try it

```bash
./intake.sh demo
```

It needs Docker with Compose and nothing else: no key, no account, no Python. The first start loads images and packages from the
internet and takes a few minutes. Then it prints a link. Open it on the same computer, send the form, and decide.

| Command | What it does |
|---|---|
| `./intake.sh demo` | Builds and starts everything, reads the three documents, prints a new link. A second `demo` keeps your decisions |
| `./intake.sh review` | Starts the page again with a new access code and prints the link |
| `./intake.sh audit <id>` | Prints the history of one proposal |
| `./intake.sh down` | Stops everything. The data stays |
| `./intake.sh reset` | Deletes the data of the demo and nothing else. Asks first; `--yes` skips the question |

- **Your name** instead of "Demo reviewer": `REVIEWER_NAME="Kim Muster" ./intake.sh demo`.
- **A proposal can be approved for 7 days.** After that you can still reject it or take it over. If all open ones have expired, `demo` says so, and
  `reset` starts again.
- **The page needs port 4030.** If another program uses it, the script says so.
- **After 10 wrong access codes** the page refuses every further one. `./intake.sh review` makes a new code.

The script creates the passwords of the database in `.intake/demo.env`, readable for you only and ignored by git. `reset` keeps this file.

## What to look at

| Document | Next step | Why |
|---|---|---|
| `c01.txt`, SCADA update | Schedule | Complete, and inside the maintenance window |
| `c05.txt`, packaging line | Ask the supplier | The rollback plan is missing |
| `c08.txt`, press line | Escalate | The safety impact of this controller is high |

Approve one, reject one, and then compare with `./intake.sh audit 1`. The rules use a fixed clock (Monday, March 1, 2027, 08:00), so the
examples never go out of date.

## What protects the decision

- **The part that reads documents can't approve them.** Worker and page have their own database roles, and both check them at the start.
- **The database refuses a release** without an approval with the same hash, and always for "by hand". All six tables are append-only.
- **The worker has no way out to the internet.** The page does, because a published port needs a second network. It has no key and calls nothing.
- **The page is reachable on this computer only** and checks host, origin, session and a one-time token, because every website open in your browser can
  send requests to a local address.

## What is not there yet

- The real model, `run`, `report` and `eval`, an inbox for your own files, and the other 13 example documents. They come with version 0.1.
- Everything under [Before you use real documents](SPEC.md#before-you-use-real-documents). Use made-up data only.

## Development

```bash
uv run ruff check . && uv run ruff format --check . && uv run mypy && uv run pytest -q
```

- The Postgres tests skip unless `TEST_INTAKE_DATABASE_URL` points at a throwaway Postgres 17 database, as a superuser. They need `psql`.
- `uv run python tests/sample_pages.py <folder>` writes the pages as HTML files, without a database. With `--serve` it starts the working page in memory on
  `127.0.0.1:4030`.
- `tests/check_demo.sh` runs the real demo from start to end. It needs Docker and deletes the data of the demo.

To use your own document type, copy `packs/change_request/` and change `INTAKE_PACK` in `compose.yaml`. `tests/visit_pack/` is a second, smaller example.
