"""Mise en forme du plan de remédiation (Markdown, HTML, CSV, JSON)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, datetime

from ..models import Assessment, RemediationAction, ScanReport
from ..policy import Policy
from ..remediation import HostSummary, count_by_priority, host_summaries

MONTHS = (
    "janvier",
    "février",
    "mars",
    "avril",
    "mai",
    "juin",
    "juillet",
    "août",
    "septembre",
    "octobre",
    "novembre",
    "décembre",
)

SOLUTION_TYPES = {
    "vendorfix": "Correctif éditeur",
    "workaround": "Contournement",
    "mitigation": "Atténuation",
    "nonavailable": "Pas de correctif",
    "willnotfix": "Pas de correctif prévu",
}


@dataclass
class PlanContext:
    report: ScanReport
    policy: Policy
    reference: date
    assessments: list[Assessment]
    actions: list[RemediationAction]
    kev_version: str = ""
    kev_released: str = ""
    kev_size: int = 0
    epss_date: str = ""
    inventory_size: int = 0
    generated: datetime = field(default_factory=lambda: datetime.now().astimezone())

    @property
    def hosts(self) -> list[HostSummary]:
        return host_summaries(self.actions)

    @property
    def finding_counts(self) -> dict[str, int]:
        return count_by_priority(self.assessments)

    @property
    def action_counts(self) -> dict[str, int]:
        return count_by_priority(self.actions)

    @property
    def unknown_hosts(self) -> list[str]:
        return sorted({a.finding.host for a in self.assessments if not a.asset_known})

    @property
    def to_check(self) -> list[Assessment]:
        return [a for a in self.assessments if a.low_confidence]


def plural(count: int, singular: str, plural_form: str | None = None) -> str:
    """« 1 hôte », « 3 hôtes ». Le pluriel par défaut ajoute un s à chaque mot."""
    if count in (0, 1):
        return f"{count} {singular}"
    return f"{count} {plural_form or ' '.join(w + 's' for w in singular.split(' '))}"


def fr_date(value: date | None) -> str:
    if value is None:
        return "inconnue"
    day = "1er" if value.day == 1 else str(value.day)
    return f"{day} {MONTHS[value.month - 1]} {value.year}"


def pct(value: float | None) -> str:
    if value is None:
        return "n/d"
    if value >= 0.1:
        return f"{value:.0%}".replace("%", " %")
    return f"{value:.1%}".replace(".", ",").replace("%", " %")


def cvss_txt(value: float) -> str:
    return f"{value:.1f}".replace(".", ",")


def solution_type(value: str) -> str:
    return SOLUTION_TYPES.get(value.strip().lower(), value or "Non précisé")
