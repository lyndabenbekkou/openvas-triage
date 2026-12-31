"""Lecture du format XML natif de Greenbone (export « XML » de GSA ou réponse GMP get_reports)."""

from __future__ import annotations

from pathlib import Path
from xml.etree.ElementTree import Element

from ..models import Finding, ScanReport
from .common import extract_cves, is_skipped, parse_float, parse_qod, parse_tags, parse_timestamp

try:
    # Un rapport XML peut venir d'un scanner compromis ou d'un tiers : defusedxml
    # refuse les entités externes et les expansions d'entités abusives.
    from defusedxml.ElementTree import parse as _parse
except ImportError:  # pragma: no cover - dépendance déclarée, repli prudent
    from xml.etree.ElementTree import parse as _parse


def _text(element: Element | None, path: str = "") -> str:
    if element is None:
        return ""
    node = element.find(path) if path else element
    if node is None or node.text is None:
        return ""
    return node.text.strip()


def _host(result: Element) -> tuple[str, str]:
    host = result.find("host")
    if host is None:
        return "", ""
    # L'adresse est le texte direct de <host>, avant les éléments enfants
    address = (host.text or "").strip()
    return address, _text(host, "hostname")


def _cvss_vector(nvt: Element, tags: dict[str, str]) -> str | None:
    for severity in nvt.findall("severities/severity"):
        value = _text(severity, "value")
        if value:
            return value
    return tags.get("cvss_base_vector") or None


def _cves(nvt: Element) -> list[str]:
    refs = [ref.get("id", "") for ref in nvt.findall("refs/ref") if ref.get("type", "").lower() == "cve"]
    if refs:
        return extract_cves(" ".join(refs))
    # Anciennes versions d'OpenVAS : <cve>CVE-xxxx, CVE-yyyy</cve> ou « NOCVE »
    return extract_cves(_text(nvt, "cve"))


def _iter_results(root: Element):
    # On ne parcourt que les enfants directs de <results> : les notes et les
    # dérogations contiennent elles aussi des éléments <result> qu'il faut ignorer.
    for results in root.iter("results"):
        yield from results.findall("result")


def _find_report(root: Element) -> Element:
    """Descend jusqu'au <report> qui contient réellement les résultats."""
    candidates = [r for r in root.iter("report") if r.find("results") is not None]
    return candidates[0] if candidates else root


def parse_xml(path: str | Path, keep_log: bool = False) -> ScanReport:
    path = Path(path)
    root = _parse(path).getroot()
    report = _find_report(root)

    findings: list[Finding] = []
    skipped_log = skipped_fp = 0
    for result in _iter_results(report):
        nvt = result.find("nvt")
        if nvt is None:
            continue
        threat = _text(result, "threat")
        severity = parse_float(_text(result, "severity"), parse_float(_text(nvt, "cvss_base")))
        if not keep_log and is_skipped(threat, severity):
            if threat.lower() == "false positive" or severity < 0:
                skipped_fp += 1
            else:
                skipped_log += 1
            continue

        tags = parse_tags(_text(nvt, "tags"))
        solution_node = nvt.find("solution")
        solution_type = (solution_node.get("type", "") if solution_node is not None else "") or tags.get(
            "solution_type", ""
        )
        solution = _text(solution_node) or tags.get("solution", "")
        address, hostname = _host(result)

        findings.append(
            Finding(
                host=address,
                hostname=hostname,
                port=_text(result, "port"),
                nvt_oid=nvt.get("oid", ""),
                name=_text(nvt, "name") or _text(result, "name"),
                family=_text(nvt, "family"),
                severity=severity,
                threat=threat,
                qod=parse_qod(_text(result, "qod/value")),
                cvss_vector=_cvss_vector(nvt, tags),
                cves=_cves(nvt),
                solution_type=solution_type,
                solution=solution,
                summary=tags.get("summary", ""),
                result_id=result.get("id", ""),
            )
        )

    task_name = _text(report, "task/name")
    return ScanReport(
        findings=findings,
        source=path.name,
        scan_start=parse_timestamp(_text(report, "scan_start")),
        scan_end=parse_timestamp(_text(report, "scan_end")),
        task_name=task_name,
        skipped_log=skipped_log,
        skipped_false_positive=skipped_fp,
    )
