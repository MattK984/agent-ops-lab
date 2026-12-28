# News digest (automation #2, PROJ-14)

One Telegram message on Monday at 07:30 Europe/Berlin: at most 8 items on OT security and industrial AI,
in English, each with one sentence on what it means for a plant and a link to the source. The full digest
goes along as a markdown file. A quiet week gives a shorter message, never filler.

**State:** running on the server since 2026-12-23. The first scheduled message was delivered on 2026-12-28, with
8 of 26 items. The model passed the eval, just at the limit ([results](evals.md#results)).

## What it does

| Job | When | What |
|---|---|---|
| `news-collect-daily` | 06:45 | Reads the seven feeds, stores new items, resends a pending digest. No model |
| `news-digest-weekly` | Monday 07:30 | Reads the feeds once more, builds, stores and sends the digest |

```
collect → load → advisories → assess → guard → select → render → store → deliver
```

- **Window:** items first stored after the previous digest, up to now. The first digest takes the last 14 days.
- **One digest per ISO week** (Europe/Berlin). A second run in the week sends nothing new, it only resends
  what is pending.

### Sources

`agents/news_digest/sources.yaml` lists the only feeds that are read:

| Source | Kind | Language |
|---|---|---|
| `cisa-ics` (shown as CISA), `cert-vde` (shown as CERT@VDE) | advisory | en |
| `bsi-press` | news | de |
| `dragos-ai`, `securityweek-ot`, `industrial-cyber`, `iiot-world` | news | en |

The CISA KEV list is the only other address (`KEV_URL` in `sources.py`). Article pages are never fetched.

### Rules in code

- **Fetch:** `https` only, at most 3 redirects, 30 s, 6 MB. A feed that breaks a rule or can't be parsed is
  a failed source; the others go on. Every fetch is recorded.
- **Items:** known articles are never stored twice (same URL without `utm_*`, fragment and trailing slash).
  Items older than 14 days are skipped. An item without a readable date gets the fetch time.
- **Same story twice:** titles that share at least 60 % of their words of 4 letters or more. The earliest is
  kept, the others are named under "also".
- **Advisories:** listed only if one of their CVEs is in CISA KEV. All others are counted in one line. A CVE
  in three or more advisories is named there.
- **Selection:** KEV advisories, then importance (3, 2, 1), then newest. At most 8 items and 3 per source,
  KEV advisories included. What does not fit is in the file and counted in the last line.

### Model and guard

The model (`claude-haiku-5-5`) rates one news item per call: include or not, topic, importance, headline, one
sentence. Feed text is marked as untrusted in the prompt. The guard then rejects an answer if

- the item id differs, or a limit is exceeded (headline 110, sentence 220 characters, importance 1 to 3),
- headline or sentence contains a link. Bare domains, e-mail addresses and @names count, because Telegram
  turns them into links,
- it contains a CVE id or a number that is not in the input (digits only: "2,000" equals "2000"),
- the item is included with topic `none`, or without a headline or sentence.

A rejected or failed answer is never shown. The item is listed under "Not rated" with its original title:
3 in the message, all in the file. The raw answer is kept in `news.assessments` for audit only.

### What the message says about gaps

| Text | Meaning |
|---|---|
| `Quiet week: no item met the bar` | Nothing qualified |
| `Not rated: …` | No usable rating for these items |
| `2 more included items in the file` | Qualified, but did not fit |
| `3 items over the model limit` | More news than `NEWS_LLM_CAP`; titles in the file |
| `KEV check not available this week` | KEV could not be read, so no advisory is listed on its own |
| `not reached: iiot-world (3 days)` | The last three fetches failed; days since the last good one |
| `Not delivered after 2 attempts: digest of week …` | An earlier digest never arrived; it is in `news.digests` |

## Settings

In `.env` (see `.env.example`); Telegram, LangSmith, the Anthropic key and `TRIAGE_PRICE_*` are shared with
the CVE agent.

| Setting | Default | |
|---|---|---|
| `NEWS_AGENT_PASSWORD` | empty | While empty, both jobs skip with `reason=not-configured` |
| `NEWS_DB`, `NEWS_AGENT_USER` | `agent_ops_news`, `news_agent` | Own database and role |
| `NEWS_LLM` | `on` | `off`: no model call. KEV advisories and the newest titles, marked "not rated", 8 in total |
| `NEWS_LLM_MODEL` | `claude-haiku-5-5` | The cost line uses `TRIAGE_PRICE_*`: set prices that fit both models, or none |
| `NEWS_LLM_CAP` | `60` | Model calls per digest, newest items first |

## Setup on the server

```bash
cd /opt/agent-ops && git pull
# in .env: NEWS_AGENT_PASSWORD=<openssl rand -hex 24>
ops/create-news-db.sh                                  # database, schema, role; safe to run twice
docker compose build news-digest
docker compose run --rm -T news-digest python -m news_digest.collect    # first collection
docker compose run --rm -T news-digest                 # dry run: prints the message, sends nothing
sudo ops/install-timers.sh                             # adds the two timers
```

- `AGENT_OPS_SCHEDULE` switches these jobs on and off together with the others
  ([scheduling](../cve-triage/scheduling.md)). `--force` skips the switch, not the missing password.
- To change the password, edit `.env` and run `ops/create-news-db.sh` again.
- A dry run writes nothing (the database connection is read-only) and sends nothing to Telegram or
  LangSmith. It does read the feeds and, unless `NEWS_LLM=off`, calls the model. In a week that already has its
  digest, it shows that week again.

## Delivery

The digest and its message are stored in one step before anything is sent. If sending fails, the message stays
pending; the next daily job sends it again from the stored text, without a model call. After 2 failed attempts it
is given up and the next digest names it. If the text arrives and the file fails, both are sent again.

### Exit codes

| Code | Daily job | Weekly job |
|---|---|---|
| 0 | At least one source was read | Sent, or nothing new this week |
| 1 | Every source failed, or settings or role refused | Settings or role refused, or every model call failed: no digest is stored, run it again later in the week |
| 3 | – | Stored, but a message was not delivered |

Every code except 0 triggers the failure alert.

## Check its state

```bash
docker compose run --rm -T news-digest python -m news_digest.status
```

It prints the runs of the last 7 days (`--days N`: 1 to 31), the last good fetch of each feed, the last 4 digests
with their delivery, and what needs attention. A sample with `--days 2` and made-up values:

```
News digest status, 2027-01-05 09:00 Europe/Berlin

Runs, last 2 days
  2027-01-05 06:45  collect  ok  6 of 7 sources, 3 new items
  2027-01-04 07:30  weekly   ok  6 of 7 sources, 1 new items
  2027-01-04 06:45  collect  ok  6 of 7 sources, 5 new items

Sources
  cisa-ics          last ok 2027-01-05 06:45
  cert-vde          last ok 2027-01-05 06:45
  bsi-press         last ok 2027-01-05 06:45
  dragos-ai         last ok 2027-01-05 06:45
  securityweek-ot   last ok 2027-01-05 06:45
  industrial-cyber  last ok 2027-01-05 06:45
  iiot-world        last ok 2027-01-02 06:45, last 3 fetches failed (timeout)

Digests, last 4
  2027-W01  2027-01-04 07:30  sent  8 in message, 15 in file  $0.0062  trace 00000000-0000-0000-0000-000000000001
  2026-W53  2026-12-28 07:30  sent  5 in message, 9 in file   $0.0048  trace 00000000-0000-0000-0000-000000000002

Attention:
  source iiot-world failed three times in a row
```

| Exit code | Meaning |
|---|---|
| 0 | Nothing needs attention |
| 1 | Something does, or settings or role were refused |
| 2 | Bad argument |

The command is read-only (Postgres refuses every write on its connection) and shows no feed text.

## Database

`db/news/001_schema.sql` and `002_role.sql`, in their own database. They are not in `db/migrations/`, because every
file there is applied to each estate database.

- `news_agent` may read and append. It may update only run status, `delivered_at` and the delivery columns.
- `news.assessments` is append-only twice: by grants and by a trigger.
- The jobs check the role at the start and refuse the owner or a role with more rights.
- `PUBLIC` may not connect to this database. The other databases keep the Postgres default, by which every role
  may connect; the scripts grant `news_agent` nothing there, and the start check does not look at it.

To see why an item was shown:

```sql
SELECT i.title, di.reason, di.placement, a.guard_result, a.reasons, a.answer, d.trace_id
  FROM news.digests d JOIN news.digest_items di ON di.digest_id = d.id
  JOIN news.items i ON i.id = di.item_id LEFT JOIN news.assessments a ON a.id = di.assessment_id
 WHERE d.iso_year = 2026 AND d.iso_week = 53 ORDER BY di.position;
```

## What leaves the host

| Destination | What it receives |
|---|---|
| The seven sites and cisa.gov (KEV) | A plain request with the User-Agent `news-digest/0.1` |
| Anthropic | Per news item: id, source, language, date, title and excerpt (public feed text) |
| LangSmith, if tracing is on | The same, the answers, and the steps of the weekly run. Tag `news-digest`; `trace_id` in `news.digests` is the trace |
| Telegram | The message and its markdown file |

## Limits

- **CERT@VDE often names no CVE id** in its feed, so its advisories rarely match KEV. They are counted, not listed.
- The model sees only the feed's teaser, up to 1,500 characters, never the article.
- The guard checks numbers written as digits. "Ten plants" instead of "two" is not caught, nor is a wrong
  statement without a number.
- Links are found by pattern. An unusual top-level domain could pass; a harmless word such as "ASP.NET" is
  rejected, and the item is then "Not rated".
- Undated items of a source's first run are skipped, but stored in the next run if the feed still has them. All
  seven feeds had dates on 2026-12-23.
- A redirect may lead to another `https` host.
- Same story: only titles in the same language can match.

## Development

```bash
cd agents/news_digest
uv run ruff check . && uv run ruff format --check . && uv run mypy && uv run pytest -q
uv run python tests/sample_week.py               # dry run on made-up feeds, offline
uv run python tests/sample_week.py --model-off
```

The Postgres tests need `psql` and a throwaway database with both files applied:

```bash
createdb agent_ops_news
for f in ../../db/news/*.sql; do psql -v ON_ERROR_STOP=1 -v agent_user=news_agent -v agent_pw=test -f "$f" agent_ops_news; done
TEST_NEWS_DATABASE_URL=postgresql://postgres@localhost/agent_ops_news uv run pytest -q -rs
```

CI: `.github/workflows/news-digest.yml`.
