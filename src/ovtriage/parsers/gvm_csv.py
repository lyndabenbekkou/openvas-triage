"""Lecture de l'export « CSV Results » de Greenbone.

Ce format est plus pauvre que le XML : il ne contient ni la famille du test ni le
vecteur CVSS, et la date de fin de scan doit être déduite des horodatages.
"""

from __future__ import annotations

import csv
from pathlib import Path

from ..models import Finding, ScanReport
from .common import extract_cves, is_skipped, parse_float, parse_qod, parse_timestamp

# Les intitulés de colonnes varient légèrement selon les versions de Greenbone
COLUMNS = {
    "ip": ("ip", "host"),
    "hostname": ("hostname",),
    "port": ("port",),
    "protocol": ("port protocol", "protocol"),
    "cvss": ("cvss", "severity score"),
    "threat": ("severity", "threat"),
    "qod": ("qod",),
    "solution_type": ("solution type",),
    "name": ("nvt name", "vulnerability", "name"),
    "summary": ("summary",),
    "oid": ("nvt oid", "oid"),
    "cves": ("cves", "cve"),
    "solution": ("solution",),
    "timestamp": ("timestamp",),
    "result_id": ("result id",),
    "task": ("task name",),
}


def _resolve(header: list[str]) -> dict[str, str]:
    lowered = {h.strip().lower(): h for h in header}
    mapping = {}
    for key, aliases in COLUMNS.items():
        for alias in aliases:
            if alias in lowered:
                mapping[key] = lowered[alias]
                break
    missing = {"ip", "name"} - mapping.keys()
    if missing:
        raise ValueError(f"colonnes obligatoires absentes du CSV : {', '.join(sorted(missing))}")
    return mapping


def parse_csv(path: str | Path, keep_log: bool = False) -> ScanReport:
    path = Path(path)
    findings: list[Finding] = []
    skipped_log = skipped_fp = 0
    timestamps = []
    task_name = ""

    with path.open(encoding="utf-8-sig", newline="") as fh:
        reader = csv.DictReader(fh)
        cols = _resolve(reader.fieldnames or [])

        def get(row: dict, key: str) -> str:
            column = cols.get(key)
            return (row.get(column) or "").strip() if column else ""

        for row in reader:
            threat = get(row, "threat")
            severity = parse_float(get(row, "cvss"))
            if not keep_log and is_skipped(threat, severity):
                if threat.lower() == "false positive" or severity < 0:
                    skipped_fp += 1
                else:
                    skipped_log += 1
                continue
            port = get(row, "port")
            protocol = get(row, "protocol")
            if port and protocol and "/" not in port:
                port = f"{port}/{protocol}"
            elif not port:
                port = f"general/{protocol}" if protocol else "general"
            stamp = parse_timestamp(get(row, "timestamp"))
            if stamp:
                timestamps.append(stamp)
            task_name = task_name or get(row, "task")
            findings.append(
                Finding(
                    host=get(row, "ip"),
                    hostname=get(row, "hostname"),
                    port=port,
                    nvt_oid=get(row, "oid"),
                    name=get(row, "name"),
                    severity=severity,
                    threat=threat,
                    qod=parse_qod(get(row, "qod")),
                    cves=extract_cves(get(row, "cves")),
                    solution_type=get(row, "solution_type"),
                    solution=get(row, "solution"),
                    summary=get(row, "summary"),
                    result_id=get(row, "result_id"),
                )
            )

    return ScanReport(
        findings=findings,
        source=path.name,
        scan_start=min(timestamps) if timestamps else None,
        scan_end=max(timestamps) if timestamps else None,
        task_name=task_name,
        skipped_log=skipped_log,
        skipped_false_positive=skipped_fp,
    )
