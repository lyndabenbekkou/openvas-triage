"""Lecture des rapports Greenbone (OpenVAS), au format XML ou CSV."""

from __future__ import annotations

from pathlib import Path

from ..models import ScanReport
from .common import CVE_PATTERN
from .gvm_csv import parse_csv
from .gvm_xml import parse_xml


class UnsupportedFormat(ValueError):
    pass


def load_report(path: str | Path, keep_log: bool = False) -> ScanReport:
    """Choisit le parseur d'après le contenu du fichier, pas seulement son extension."""
    path = Path(path)
    with path.open("rb") as fh:
        head = fh.read(512).lstrip()
    if head.startswith(b"\xef\xbb\xbf"):
        head = head[3:]
    if head.startswith(b"<"):
        return parse_xml(path, keep_log=keep_log)
    if b"NVT OID" in head or b"IP," in head:
        return parse_csv(path, keep_log=keep_log)
    raise UnsupportedFormat(
        f"{path.name} : format non reconnu. Exportez le rapport depuis Greenbone au format XML ou « CSV Results »."
    )


__all__ = ["CVE_PATTERN", "UnsupportedFormat", "load_report", "parse_csv", "parse_xml"]
