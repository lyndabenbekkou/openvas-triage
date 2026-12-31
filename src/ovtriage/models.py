"""Structures de données partagées par les différentes étapes du traitement."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, datetime

PRIORITIES = ("P1", "P2", "P3", "P4")
PRIORITY_LABELS = {
    "P1": "Immédiate",
    "P2": "Prioritaire",
    "P3": "Planifiée",
    "P4": "Opportuniste",
}


@dataclass
class Finding:
    """Un résultat de scan, tel que rapporté par Greenbone."""

    host: str
    port: str
    nvt_oid: str
    name: str
    severity: float
    threat: str
    qod: int = 0
    hostname: str = ""
    family: str = ""
    cvss_vector: str | None = None
    cves: list[str] = field(default_factory=list)
    solution_type: str = ""
    solution: str = ""
    summary: str = ""
    result_id: str = ""


@dataclass
class ScanReport:
    findings: list[Finding]
    source: str
    scan_start: datetime | None = None
    scan_end: datetime | None = None
    task_name: str = ""
    skipped_log: int = 0
    skipped_false_positive: int = 0


@dataclass
class Asset:
    ip: str
    name: str
    role: str
    exposure: str
    criticality: str
    owner: str


@dataclass
class KevEntry:
    cve: str
    vendor: str
    product: str
    name: str
    date_added: date | None
    due_date: date | None
    ransomware: bool
    required_action: str = ""


@dataclass
class EpssScore:
    cve: str
    score: float
    percentile: float
    score_date: str = ""


@dataclass
class Assessment:
    """Un résultat de scan enrichi et classé."""

    finding: Finding
    asset: Asset
    asset_known: bool
    kev: list[KevEntry]
    epss: EpssScore | None
    cvss: float
    priority: str
    reasons: list[str]
    low_confidence: bool = False

    @property
    def ransomware(self) -> bool:
        return any(k.ransomware for k in self.kev)


@dataclass
class RemediationAction:
    """Une action corrective, qui peut couvrir plusieurs résultats et plusieurs hôtes."""

    action_id: str
    priority: str
    due: date
    title: str
    solution: str
    solution_type: str
    assessments: list[Assessment]

    @property
    def hosts(self) -> list[str]:
        return sorted({a.finding.host for a in self.assessments}, key=_ip_key)

    @property
    def cves(self) -> list[str]:
        return sorted({c for a in self.assessments for c in a.finding.cves})

    @property
    def owners(self) -> list[str]:
        return sorted({a.asset.owner for a in self.assessments if a.asset.owner})

    @property
    def kev(self) -> bool:
        return any(a.kev for a in self.assessments)

    @property
    def ransomware(self) -> bool:
        return any(a.ransomware for a in self.assessments)

    @property
    def epss_max(self) -> float | None:
        scores = [a.epss.score for a in self.assessments if a.epss]
        return max(scores) if scores else None

    @property
    def cvss_max(self) -> float:
        return max(a.cvss for a in self.assessments)

    @property
    def needs_check(self) -> bool:
        return any(a.low_confidence for a in self.assessments)


def _ip_key(value: str) -> tuple:
    parts = value.split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        return (0, *map(int, parts))
    return (1, value)
