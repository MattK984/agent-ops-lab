"""Baseline scan (PROJ-11): the known CVEs of the inventory's products, read once.

TRIAGE_BASELINE=on runs one normal graph run whose page fetcher is a `BaselineFetcher`. It yields,
without duplicates by CVE id:

1. the normal time window, unfiltered, like nvd.iter_modified;
2. for every distinct product (part a or o): the CVEs NVD returns for its virtualMatchString.
   These are matched page by page and only records with an `affected` or `needs_review` host are
   kept; for a product with a patch bundle only records with an `affected` host. So memory and the
   CVE cache stay small.

All queries share one NVD session, so the pause also holds between them. A product NVD does not
know (HTTP 404, or an answer without any record) stops the run and is named: no partial baseline.
The run row keeps the normal window, so the next daily run continues from its end.
See docs/cve-triage/plant-estate.md.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from typing import Any

import httpx

from cve_triage import nvd
from cve_triage.matcher import AFFECTED, HARDWARE, NEEDS_REVIEW, Inventory, match_cve
from cve_triage.normalize import normalize

PRODUCT_PAGE_SIZE = 100  # some records are very large
BUNDLE_PAGE_SIZE = 500  # thousands of records per product, few of them kept
BASELINE_ENV = "TRIAGE_BASELINE"


class BaselineError(RuntimeError):
    """A product query failed; the message names the CPE."""


def parse_baseline(value: str | None) -> bool:
    """TRIAGE_BASELINE: on | off, empty or unset means off. Anything else raises ValueError."""
    name = (value or "").strip().lower()
    if name not in ("", "on", "off"):
        raise ValueError(f"{BASELINE_ENV} must be on or off (empty = off), not {name}")
    return name == "on"


@dataclass(frozen=True)
class Product:
    match_string: str  # cpe:2.3:<part>:<vendor>:<product>, escapes kept
    bundled: bool


def products(inventory: Inventory) -> list[Product]:
    """Distinct software products in inventory order. Bundled only if every entry of it is."""
    found: dict[tuple[str, str, str], Product] = {}
    for host in inventory.hosts:
        for sw in host.software:
            if sw.cpe.part == HARDWARE:
                continue
            old = found.get(sw.cpe.key)
            bundled = bool(sw.patch_bundle) and (old is None or old.bundled)
            found[sw.cpe.key] = Product(
                old.match_string if old else sw.cpe.raw_prefix(3), bundled
            )
    return list(found.values())


class BaselineFetcher:
    """A page fetcher for the graph's `fetch_pages` seam."""

    def __init__(
        self,
        inventory: Inventory,
        *,
        client: httpx.Client | None = None,
        api_key: str | None = None,
        max_retries: int = 3,
    ):
        self.inventory = inventory
        self._client, self._api_key, self._max_retries = client, api_key, max_retries

    def __call__(
        self, start: datetime, end: datetime
    ) -> Iterator[list[dict[str, Any]]]:
        session = nvd._Session(self._client, self._api_key, self._max_retries)
        seen: set[str] = set()
        try:
            for page in nvd.iter_modified(start, end, session=session):
                yield self._new(page, seen)
            for product in products(self.inventory):
                for page in self._product_pages(product, session):
                    keep = [r for r in page if self._relevant(r, product.bundled)]
                    yield self._new(keep, seen)
        finally:
            session.close()

    @staticmethod
    def _new(page: list[dict[str, Any]], seen: set[str]) -> list[dict[str, Any]]:
        out = []
        for r in page:
            if r["id"] not in seen:
                seen.add(r["id"])
                out.append(r)
        return out

    def _relevant(self, raw: dict[str, Any], bundled: bool) -> bool:
        wanted = {AFFECTED} if bundled else {AFFECTED, NEEDS_REVIEW}
        return any(
            m.result in wanted for m in match_cve(normalize(raw), self.inventory)
        )

    @staticmethod
    def _product_pages(
        product: Product, session: nvd._Session
    ) -> Iterator[list[dict[str, Any]]]:
        cpe, records = product.match_string, 0
        try:
            for page in nvd.iter_cve_pages(
                {"virtualMatchString": cpe},
                page_size=BUNDLE_PAGE_SIZE if product.bundled else PRODUCT_PAGE_SIZE,
                session=session,
            ):
                records += len(page)
                yield page
        except httpx.HTTPStatusError as exc:
            status = exc.response.status_code
            why = "NVD does not know this product" if status == 404 else "NVD error"
            raise BaselineError(
                f"baseline stopped at {cpe}: {why} (HTTP {status})"
            ) from exc
        except httpx.HTTPError as exc:
            raise BaselineError(
                f"baseline stopped at {cpe}: {type(exc).__name__}"
            ) from exc
        if not records:
            raise BaselineError(
                f"baseline stopped at {cpe}: NVD has no CVE for this product, check the CPE"
            )
