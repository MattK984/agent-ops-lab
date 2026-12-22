"""PROJ-11: baseline scan through httpx.MockTransport (no network, no real pauses)."""

from datetime import timedelta

import fixtures as fx
import httpx
import pytest
from test_checkpoint_b import NOW, FakeAssessor, embed

from cve_triage import nvd, triage
from cve_triage.baseline import (
    BaselineError,
    BaselineFetcher,
    parse_baseline,
    products,
)
from cve_triage.db import MemoryStore
from cve_triage.matcher import Inventory

WIN = "cpe:2.3:o:microsoft:windows_server_2022"
SWITCH = "cpe:2.3:o:siemens:scalance_xc208_firmware"
VEEAM = r"cpe:2.3:a:veeam:veeam_backup_\&_replication"
INVENTORY = f"""
organisation: Test plant (synthetic)
sector: ot
hosts:
  - id: sw-1
    zone: restricted
    software:
      - cpe: '{SWITCH}:4.3:*:*:*:*:*:*:*'
      - cpe: 'cpe:2.3:h:siemens:scalance_xc208:-:*:*:*:*:*:*:*'
  - id: srv-1
    zone: internal
    software:
      - cpe: '{WIN}:10.0.20348.5870:*:*:*:*:*:*:*'
        patch_bundle: Monthly update
      - cpe: '{VEEAM}:12.1:*:*:*:*:*:*:*'
  - id: srv-2
    zone: internal
    software:
      - cpe: '{WIN}:10.0.20348.5870:*:*:*:*:*:*:*'
        patch_bundle: Monthly update
"""


def one(cve_id, criterion, **kw):
    return fx.cve(cve_id, fx.conf(fx.node(fx.m(criterion, **kw))), score=7.5)


SW_HIT = one("CVE-2026-5001", f"{SWITCH}:4.3:*:*:*:*:*:*:*")
SW_UNSURE = one("CVE-2026-5002", f"{SWITCH}:-:*:*:*:*:*:*:*")
SW_FIXED = one("CVE-2026-5003", f"{SWITCH}:4.0:*:*:*:*:*:*:*")
WIN_HIT = one("CVE-2026-5004", f"{WIN}:*:*:*:*:*:*:x64:*", ee="10.0.20348.6000")
WIN_UNSURE = one("CVE-2026-5005", f"{WIN}:-:*:*:*:*:*:*:*")
VEEAM_HIT = one("CVE-2026-5006", f"{VEEAM}:12.1:*:*:*:*:*:*:*")


class Nvd:
    """Answers the time window and each product; pages like NVD does."""

    def __init__(self, window=(), status=None, **products):
        self.window, self.products = list(window), products
        self.status = status or {}
        self.log = []  # requests and pauses, in order

    def __call__(self, request):
        q = dict(request.url.params)
        self.log.append(q)
        cpe = q.get("virtualMatchString")
        if cpe in self.status:
            return httpx.Response(self.status[cpe], json={})
        name = {SWITCH: "switch", WIN: "win", VEEAM: "veeam"}.get(cpe or "")
        records = self.products[name] if name else self.window
        i, n = int(q["startIndex"]), int(q["resultsPerPage"])
        part = records[i : i + n]
        return httpx.Response(
            200,
            json={
                "resultsPerPage": len(part),
                "totalResults": len(records),
                "vulnerabilities": [{"cve": r} for r in part],
            },
        )

    @property
    def queries(self):
        return [q for q in self.log if q != "pause"]


def server(**kw):
    records = {
        "switch": [SW_HIT, SW_UNSURE, SW_FIXED],
        "win": [WIN_HIT, WIN_UNSURE],
        "veeam": [VEEAM_HIT],
    }
    return Nvd(**{**records, **kw})


@pytest.fixture
def inv(tmp_path):
    p = tmp_path / "inv.yaml"
    p.write_text(INVENTORY)
    return Inventory.load(p)


def fetcher(inv, api, monkeypatch):
    monkeypatch.setattr(nvd.time, "sleep", lambda s: api.log.append("pause"))
    client = httpx.Client(transport=httpx.MockTransport(api))
    return BaselineFetcher(inv, client=client, api_key="k")


def scan(inv, api, monkeypatch):
    pages = fetcher(inv, api, monkeypatch)(NOW - timedelta(days=7), NOW)
    return [[r["id"] for r in p] for p in pages]


def test_parse_baseline():
    assert [parse_baseline(v) for v in (None, "", " ", "off", "ON", "on")] == [
        False,
        False,
        False,
        False,
        True,
        True,
    ]
    for bad in ("yes", "1", "true"):
        with pytest.raises(ValueError, match="TRIAGE_BASELINE must be on or off"):
            parse_baseline(bad)


def test_products_are_distinct_without_hardware_and_keep_escapes(inv):
    assert [(p.match_string, p.bundled) for p in products(inv)] == [
        (SWITCH, False),
        (WIN, True),
        (VEEAM, False),
    ]
    plant = Inventory.load(fx.INVENTORY.with_name("plant-estate.yaml"))
    assert len(products(plant)) == 19


def test_window_first_then_one_query_per_product_with_its_page_size(inv, monkeypatch):
    api = server()
    scan(inv, api, monkeypatch)
    window, *rest = api.queries
    assert "lastModStartDate" in window and "virtualMatchString" not in window
    assert [(q["virtualMatchString"], q["resultsPerPage"]) for q in rest] == [
        (SWITCH, "100"),
        (WIN, "500"),
        (VEEAM, "100"),
    ]


def test_keeps_relevant_records_and_only_affected_ones_of_a_bundle(inv, monkeypatch):
    assert scan(inv, server(), monkeypatch) == [
        [],
        ["CVE-2026-5001", "CVE-2026-5002"],  # affected and needs_review
        ["CVE-2026-5004"],  # bundled product: affected only
        ["CVE-2026-5006"],
    ]


def test_records_are_filtered_page_by_page(inv, monkeypatch):
    filler = [
        one(f"CVE-2026-6{i:03}", f"{SWITCH}:4.0:*:*:*:*:*:*:*") for i in range(149)
    ]
    api = server(switch=[*filler, SW_HIT])
    pages = scan(inv, api, monkeypatch)
    assert pages[1:3] == [[], ["CVE-2026-5001"]]
    starts = [
        q["startIndex"] for q in api.queries if q.get("virtualMatchString") == SWITCH
    ]
    assert starts == ["0", "100"]


def test_no_duplicates_across_window_and_products(inv, monkeypatch):
    api = server(window=[SW_HIT, fx.UNRELATED], veeam=[VEEAM_HIT, WIN_HIT, SW_HIT])
    ids = [i for page in scan(inv, api, monkeypatch) for i in page]
    assert ids[:2] == [
        "CVE-2026-5001",
        "CVE-2026-1012",
    ]  # the window is not filtered here
    assert len(ids) == len(set(ids)) == 5


def test_the_pause_holds_between_queries(inv, monkeypatch):
    api = server()
    scan(inv, api, monkeypatch)
    kinds = ["pause" if x == "pause" else "get" for x in api.log]
    assert kinds == ["get"] + ["pause", "get"] * 3


@pytest.mark.parametrize("cpe", [SWITCH, WIN])
def test_an_unknown_product_stops_the_scan_and_is_named(inv, monkeypatch, cpe):
    with pytest.raises(BaselineError) as err:
        scan(inv, server(status={cpe: 404}), monkeypatch)
    assert f"{cpe}: NVD does not know this product (HTTP 404)" in str(err.value)
    empty = {"switch": []} if cpe == SWITCH else {"win": []}
    with pytest.raises(BaselineError) as err:
        scan(inv, server(**empty), monkeypatch)
    assert f"{cpe}: NVD has no CVE for this product" in str(err.value)


def run(inv, fetch, store, now=NOW):
    return triage.run(
        store, inv, fetch, now=now, assessor=FakeAssessor(), embedder=embed
    )


def test_baseline_run_keeps_the_window_and_the_next_run_continues(inv, monkeypatch):
    store = MemoryStore()
    s = run(inv, fetcher(inv, server(), monkeypatch), store)
    assert s["baseline"] is True
    assert "Baseline scan: all known CVEs of the inventory's products\n" in s["digest"]
    assert s["assessment"]["affected_pairs"] == 4  # the Windows flaw on two servers
    assert (store.runs[1]["window_start"], store.runs[1]["window_end"]) == (
        NOW - timedelta(days=7),
        NOW,
    )
    seen = []

    def daily(start, end):
        seen.append((start, end))
        yield []

    s = run(inv, daily, store, now=NOW + timedelta(days=1))
    assert seen == [(NOW - triage.OVERLAP, NOW + timedelta(days=1))]
    assert "Baseline scan" not in s["digest"] and "baseline" not in s


def test_a_failed_baseline_stores_nothing_and_does_not_move_the_window(
    inv, monkeypatch
):
    store = MemoryStore()
    with pytest.raises(BaselineError):
        run(inv, fetcher(inv, server(veeam=[]), monkeypatch), store)
    assert store.runs[1]["status"] == "failed" and VEEAM in store.runs[1]["error"]
    assert not store.cves and not store.analyses
    assert store.last_ok_window_end() is None


def test_job_refuses_another_value_before_anything_else(monkeypatch):
    for var in ("DATABASE_URL", "PGUSER", "PGPASSWORD"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("TRIAGE_BASELINE", "yes")
    with pytest.raises(SystemExit, match="TRIAGE_BASELINE must be on or off"):
        triage.main()


@pytest.mark.parametrize(("value", "is_baseline"), [("on", True), ("", False)])
def test_job_picks_the_page_fetcher(monkeypatch, value, is_baseline):
    import cve_triage.db
    import cve_triage.memory

    seen = {}

    def fake_run(store, inventory, **kw):
        seen.update(kw)
        return {"digest": ""}

    class FakePg:
        conn = None

        def close(self):
            pass

    monkeypatch.setenv("TRIAGE_BASELINE", value)
    monkeypatch.setenv("TRIAGE_LLM", "off")
    monkeypatch.setenv("TRIAGE_NOTIFY", "off")
    monkeypatch.setenv("TRIAGE_PRINT_DIGEST", "false")
    monkeypatch.setenv("CVE_INVENTORY", str(fx.INVENTORY))
    monkeypatch.setattr(cve_triage.db, "require_agent_credentials", lambda: None)
    monkeypatch.setattr(cve_triage.db, "require_least_privilege", lambda conn: None)
    monkeypatch.setattr(cve_triage.db, "PostgresStore", FakePg)
    monkeypatch.setattr(cve_triage.memory, "FastEmbedder", lambda: None)
    monkeypatch.setattr(triage, "run", fake_run)
    triage.main()
    assert isinstance(seen["fetch_pages"], BaselineFetcher) is is_baseline
    assert is_baseline or seen["fetch_pages"] is nvd.iter_modified
