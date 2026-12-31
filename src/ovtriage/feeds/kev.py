"""Catalogue KEV (Known Exploited Vulnerabilities) de la CISA."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

from ..models import KevEntry
from .cache import fetch_cached

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CACHE_NAME = "kev.json"


@dataclass
class KevCatalog:
    version: str = ""
    released: str = ""
    entries: dict[str, KevEntry] = field(default_factory=dict)

    def get(self, cve: str) -> KevEntry | None:
        return self.entries.get(cve.upper())

    def __len__(self) -> int:
        return len(self.entries)


def _date(value: str | None) -> date | None:
    if not value:
        return None
    try:
        return date.fromisoformat(value[:10])
    except ValueError:
        return None


def parse_kev(data: dict) -> KevCatalog:
    vulns = data.get("vulnerabilities")
    if not isinstance(vulns, list):
        raise ValueError("flux KEV invalide : champ « vulnerabilities » absent")
    catalog = KevCatalog(version=str(data.get("catalogVersion", "")), released=str(data.get("dateReleased", "")))
    for item in vulns:
        cve = str(item.get("cveID", "")).strip().upper()
        if not cve:
            continue
        catalog.entries[cve] = KevEntry(
            cve=cve,
            vendor=item.get("vendorProject", ""),
            product=item.get("product", ""),
            name=item.get("vulnerabilityName", ""),
            date_added=_date(item.get("dateAdded")),
            due_date=_date(item.get("dueDate")),
            ransomware=str(item.get("knownRansomwareCampaignUse", "")).strip().lower() == "known",
            required_action=item.get("requiredAction", ""),
        )
    return catalog


def load_kev(path: str | Path) -> KevCatalog:
    with Path(path).open(encoding="utf-8") as fh:
        return parse_kev(json.load(fh))


def get_kev(offline: bool = False, local_file: str | Path | None = None, max_age_hours: float = 24) -> KevCatalog:
    if local_file:
        return load_kev(local_file)
    return load_kev(fetch_cached(KEV_URL, CACHE_NAME, max_age_hours, offline))
