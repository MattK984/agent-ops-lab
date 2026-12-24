"""Postgres: the memory (schema `hive`, db/hive/), the read-only connections to the three source databases,
and the check of every role before anything else happens."""

from __future__ import annotations

import os
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from datetime import datetime
from typing import Any, ClassVar, Self, TypeVar

from hive.facts import (
    ASSESSED_ON,
    CVE,
    DOCS,
    FINDING_STATE,
    NEWS,
    SYSTEMS,
    Entity,
    Fact,
    Known,
)
from hive.memory import Finding, Pair, findings
from hive.sources.cve import PostgresPlant
from hive.times import FOREVER

CONNECT_SECONDS = 10
HIVE = "hive"
T = TypeVar("T")

PRIVILEGE_FLAGS = (
    "superuser",
    "createrole",
    "createdb",
    "bypassrls",
    "member_of_another_role",
    "owns_database",
    "owns_schema",
    "create_on_database",
    "create_on_schema",
)
PRIVILEGE_SQL = """
SELECT current_user::text, n.oid IS NOT NULL,
       r.rolsuper, r.rolcreaterole, r.rolcreatedb, r.rolbypassrls,
       EXISTS (SELECT 1 FROM pg_auth_members m WHERE m.member = r.oid),
       pg_has_role(current_user, d.datdba, 'MEMBER'),
       coalesce(pg_has_role(current_user, n.nspowner, 'MEMBER'), false),
       has_database_privilege(current_database(), 'CREATE'),
       coalesce(has_schema_privilege(n.oid, 'CREATE'), false)
  FROM pg_roles r
  JOIN pg_database d ON d.datname = current_database()
  LEFT JOIN pg_namespace n ON n.nspname = %s
 WHERE r.rolname = current_user
"""
TABLES_SQL = """
SELECT c.relname::text,
       pg_has_role(current_user, c.relowner, 'MEMBER'),
       has_any_column_privilege(c.oid, 'INSERT'),
       has_table_privilege(c.oid, 'DELETE'),
       has_table_privilege(c.oid, 'TRUNCATE'),
       has_table_privilege(c.oid, 'TRIGGER'),
       ARRAY(SELECT a.attname::text FROM pg_attribute a
              WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
                AND has_column_privilege(c.oid, a.attnum, 'UPDATE'))
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE n.nspname = %s AND c.relkind IN ('r', 'p', 'v')
 ORDER BY 1
"""
TRIGGER_SQL = """
SELECT t.tgname::text
  FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE n.nspname = 'hive' AND c.relname = 'facts' AND t.tgenabled IN ('O', 'A') AND NOT t.tgisinternal
"""
TRIGGERS = {"append_only", "no_truncate"}
WRITER_INSERTS = {"runs", "entities", "facts"}
WRITER_UPDATES = {"status", "finished_at", "sources", "consistency", "error"}
MAX_FLAWS_SHOWN = 8


def _connect(user: str, password: str, **settings: Any) -> Any:
    import psycopg

    return psycopg.connect(
        user=user,
        password=password,
        autocommit=True,
        connect_timeout=CONNECT_SECONDS,
        **settings,
    )


def _login(program: str) -> tuple[str, str]:
    user, password = (os.getenv("PGUSER") or "").strip(), os.getenv("PGPASSWORD") or ""
    if not user or not password:
        raise SystemExit(
            f"refusing to start: no database credentials. Set HIVE_{program}_USER and "
            f"HIVE_{program}_PASSWORD in .env and run ops/create-hive-db.sh"
        )
    return user, password


@contextmanager
def connect_writer(read_only: bool = False) -> Iterator[Any]:
    """The sync's own role. `read_only` (dry run): Postgres refuses every write."""
    with _connect(*_login("WRITER")) as conn:
        if read_only:
            conn.execute("SET default_transaction_read_only = on")
        require_role(conn, HIVE, "HIVE_WRITER_USER", writer=True)
        yield conn


@contextmanager
def connect_reader() -> Iterator[Any]:
    """The role of the questions: one read-only snapshot for the whole answer."""
    options = "-c default_transaction_read_only=on -c statement_timeout=5000"
    with _connect(*_login("READER"), options=options) as conn:
        require_role(conn, HIVE, "HIVE_READER_USER")
        with snapshot(conn):
            yield conn


@contextmanager
def snapshot(conn: Any) -> Iterator[Any]:
    from psycopg import IsolationLevel

    conn.isolation_level = IsolationLevel.REPEATABLE_READ
    conn.read_only = True
    with conn.transaction():
        yield conn


def require_role(conn: Any, schema: str, setting: str, writer: bool = False) -> None:
    """Refuse the owner and any role with a right that this program must not have. Only the writer may
    write, and only in the memory."""
    user, has_schema, *flags = conn.execute(PRIVILEGE_SQL, (schema,)).fetchone()
    if not has_schema:
        raise SystemExit(
            f"refusing to start: schema {schema} is missing for {setting}. Run ops/create-hive-db.sh"
        )
    inserts = WRITER_INSERTS if writer else set()
    bad = [name for name, on in zip(PRIVILEGE_FLAGS, flags) if on]
    for table, owns, insert, delete, truncate, trigger, columns in conn.execute(
        TABLES_SQL, (schema,)
    ).fetchall():
        bad += [
            f"{name} on {schema}.{table}"
            for name, on in (
                ("ownership", owns),
                ("INSERT", insert and table not in inserts),
                ("DELETE", delete),
                ("TRUNCATE", truncate),
                ("TRIGGER", trigger),
            )
            if on
        ]
        allowed = WRITER_UPDATES if writer and table == "runs" else set()
        if extra := sorted(set(columns) - allowed):
            bad.append(f"UPDATE on {schema}.{table} ({', '.join(extra)})")
    if writer:
        enabled = {name for (name,) in conn.execute(TRIGGER_SQL).fetchall()}
        bad += [
            f"trigger hive.facts.{t} missing or disabled"
            for t in sorted(TRIGGERS - enabled)
        ]
    if bad:
        if len(bad) > MAX_FLAWS_SHOWN:
            bad = [*bad[:MAX_FLAWS_SHOWN], f"and {len(bad) - MAX_FLAWS_SHOWN} more"]
        raise SystemExit(
            f"refusing to start: role {user!r} breaks least privilege ({'; '.join(bad)}). "
            f"{setting} must be the role from ops/create-hive-db.sh, never the owner"
        )


class SourceReader:
    """The connections to the three source databases, all as HIVE_SOURCE_USER. Every role is checked before
    the first fact is stored. A database that does not answer fails later, in its own step."""

    DATABASES: ClassVar = {
        CVE: "HIVE_CVE_DB",
        DOCS: "HIVE_DOCS_DB",
        NEWS: "HIVE_NEWS_DB",
    }

    def __init__(self) -> None:
        self.connections: dict[str, Any] = {}
        self.down: dict[str, Exception] = {}

    def __enter__(self) -> Self:
        import psycopg

        user = (os.getenv("HIVE_SOURCE_USER") or "").strip()
        password = os.getenv("HIVE_SOURCE_PASSWORD") or ""
        missing = [
            name
            for name in ("HIVE_SOURCE_USER", "HIVE_SOURCE_PASSWORD")
            + tuple(self.DATABASES.values())
            if not os.getenv(name)
        ]
        if missing:
            raise SystemExit(f"refusing to start: not set: {', '.join(missing)}")
        for system, setting in self.DATABASES.items():
            try:
                conn = _connect(
                    user,
                    password,
                    dbname=os.environ[setting],
                    options="-c default_transaction_read_only=on",
                )
                self.connections[system] = conn
                require_role(conn, system, "HIVE_SOURCE_USER")
            except psycopg.Error as exc:
                self.down[system] = exc
            except SystemExit:
                self.close()
                raise
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def close(self) -> None:
        for conn in self.connections.values():
            conn.close()

    @contextmanager
    def _snapshot(self, system: str) -> Iterator[Any]:
        if system in self.down:
            raise self.down[system]
        with snapshot(self.connections[system]) as conn:
            yield conn

    def rows(self, system: str, read: Callable[[Any], T]) -> T:
        with self._snapshot(system) as conn:
            return read(conn)

    @contextmanager
    def plant(self) -> Iterator[PostgresPlant]:
        """Open until the consistency check is done."""
        with self._snapshot(CVE) as conn:
            yield PostgresPlant(conn)


COLUMNS = (
    "id, subject_kind, subject_key, predicate, object_kind, object_key, value, origin, valid_from, "
    "valid_until, known_at, source_system, source_ref"
)


def _fact(row: Any) -> Fact:
    _, kind, key, predicate, object_kind, object_key, value, origin = row[:8]
    valid_from, valid_until, known_at, system, ref = row[8:13]
    return Fact(
        Entity(kind, key),
        predicate,
        Entity(object_kind, object_key) if object_kind else None,
        origin,
        known_at,
        system,
        ref,
        value,
        valid_from,
        valid_until,
    )


def _known(rows: Iterable[Any]) -> list[Known]:
    return [Known(r[0], _fact(r), r[13]) for r in rows]


class PostgresMemory:
    """What a question reads, as hive_reader."""

    def __init__(self, conn: Any):
        self.conn = conn

    def about(self, entities: Iterable[Entity], as_of: datetime) -> list[Known]:
        wanted = list(entities)
        if not wanted:
            return []
        return _known(
            self.conn.execute(
                f"""WITH wanted AS (SELECT * FROM unnest(%(kinds)s::text[], %(keys)s::text[]) w(kind, key))
                    SELECT {COLUMNS}, tier FROM hive.facts_as_of(%(as_of)s) f
                     WHERE (f.subject_kind, f.subject_key) IN (SELECT kind, key FROM wanted)
                        OR (f.object_kind, f.object_key) IN (SELECT kind, key FROM wanted)
                     ORDER BY id""",
                {
                    "kinds": [e.kind for e in wanted],
                    "keys": [e.key for e in wanted],
                    "as_of": as_of,
                },
            ).fetchall()
        )

    def newest_of(self, predicates: Iterable[str], as_of: datetime) -> list[Known]:
        return _known(
            self.conn.execute(
                f"SELECT {COLUMNS}, tier FROM hive.facts_as_of(%s) WHERE predicate = ANY(%s) ORDER BY id",
                (as_of, list(predicates)),
            ).fetchall()
        )

    def between(self, since: datetime, until: datetime) -> list[Known]:
        return _known(
            self.conn.execute(
                f"SELECT {COLUMNS}, tier FROM hive.facts_known(%s) WHERE known_at > %s "
                "ORDER BY known_at, id",
                (until, since),
            ).fetchall()
        )

    def names(self, entities: Iterable[Entity]) -> dict[Entity, str]:
        wanted = list(entities)
        rows = self.conn.execute(
            "SELECT e.kind, e.key, e.name FROM hive.entities e "
            "JOIN unnest(%s::text[], %s::text[]) w(kind, key) USING (kind, key)",
            ([e.kind for e in wanted], [e.key for e in wanted]),
        ).fetchall()
        return {Entity(kind, key): name for kind, key, name in rows}

    def last_syncs(self) -> dict[str, datetime | None]:
        rows = self.conn.execute(
            "SELECT s.key, max(r.started_at) FROM hive.runs r, jsonb_each(r.sources) s "
            "WHERE (s.value->>'ok')::boolean GROUP BY s.key"
        ).fetchall()
        return dict.fromkeys(SYSTEMS) | dict(rows)


class PostgresStore:
    """What the sync does, as hive_writer."""

    def __init__(self, conn: Any):
        self.conn = conn

    def start_run(self, now: datetime) -> int:
        return self.conn.execute(
            "INSERT INTO hive.runs (started_at) VALUES (%s) RETURNING id", (now,)
        ).fetchone()[0]

    def finish_run(
        self,
        run_id: int,
        now: datetime,
        status: str,
        sources: dict[str, dict[str, Any]],
        consistency: str,
        error: str | None,
    ) -> None:
        from psycopg.types.json import Jsonb

        self.conn.execute(
            "UPDATE hive.runs SET finished_at = %s, status = %s, sources = %s, consistency = %s, "
            "error = %s WHERE id = %s",
            (now, status, Jsonb(sources), consistency, error, run_id),
        )

    def newest_rows(self, refs: list[str]) -> dict[str, Fact]:
        rows = self.conn.execute(
            f"SELECT DISTINCT ON (source_ref) {COLUMNS} FROM hive.facts WHERE source_ref = ANY(%s) "
            "ORDER BY source_ref, known_at DESC, id DESC",
            (refs,),
        ).fetchall()
        return {f.source_ref: f for f in map(_fact, rows)}

    def save(
        self, facts: list[Fact], names: dict[Entity, str], now: datetime
    ) -> list[Fact]:
        from psycopg.types.json import Jsonb

        with self.conn.transaction():
            stored = set(
                self.conn.execute(
                    "SELECT source_system, source_ref, content_hash FROM hive.facts "
                    "WHERE source_system = ANY(%s)",
                    (sorted({f.source_system for f in facts}),),
                ).fetchall()
            )
            new = {
                key: f
                for f in facts
                if (key := (f.source_system, f.source_ref, f.content_hash))
                not in stored
            }
            entities = {e for f in new.values() for e in (f.subject, f.object) if e}
            with self.conn.cursor() as cur:
                cur.executemany(
                    "INSERT INTO hive.entities (kind, key, name, first_seen_at) "
                    "VALUES (%s, %s, %s, %s) ON CONFLICT DO NOTHING",
                    [
                        (e.kind, e.key, names.get(e, e.key), now)
                        for e in sorted(entities, key=lambda e: (e.kind, e.key))
                    ],
                )
                cur.executemany(
                    "INSERT INTO hive.facts (subject_kind, subject_key, predicate, object_kind, "
                    "object_key, value, origin, valid_from, valid_until, known_at, loaded_at, "
                    "source_system, source_ref, content_hash) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                    [
                        (
                            f.subject.kind,
                            f.subject.key,
                            f.predicate,
                            f.object.kind if f.object else None,
                            f.object.key if f.object else None,
                            Jsonb(f.value),
                            f.origin,
                            f.valid_from,
                            f.valid_until,
                            f.known_at,
                            now,
                            *key,
                        )
                        for key, f in new.items()
                    ],
                )
        return list(new.values())

    def known_cves(self) -> set[str]:
        rows = self.conn.execute("SELECT key FROM hive.entities WHERE kind = 'cve'")
        return {key for (key,) in rows.fetchall()}

    def findings(self) -> dict[Pair, Finding]:
        rows = self.conn.execute(
            f"SELECT {COLUMNS}, tier FROM hive.facts_as_of(%s) WHERE predicate = ANY(%s)",
            (FOREVER, [ASSESSED_ON, FINDING_STATE]),
        ).fetchall()
        return findings(_known(rows))

    def all_facts(self) -> list[tuple[int, Fact]]:
        """For the dry run, which works on a copy."""
        rows = self.conn.execute(f"SELECT {COLUMNS} FROM hive.facts ORDER BY id")
        return [(r[0], _fact(r)) for r in rows.fetchall()]
