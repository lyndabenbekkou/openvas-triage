from __future__ import annotations

import re
from datetime import datetime

CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,}")

# Greenbone classe le niveau « Log » à 0 ; les faux positifs marqués dans l'interface
# remontent avec une sévérité négative.
SKIPPED_THREATS = {"log", "false positive", "debug"}


def extract_cves(text: str | None) -> list[str]:
    if not text:
        return []
    seen: dict[str, None] = {}
    for match in CVE_PATTERN.findall(text.upper()):
        seen.setdefault(match, None)
    return list(seen)


def parse_float(text: str | None, default: float = 0.0) -> float:
    if text is None:
        return default
    text = text.strip().replace(",", ".")
    if not text:
        return default
    try:
        return float(text)
    except ValueError:
        return default


def parse_qod(text: str | None) -> int:
    if not text:
        return 0
    digits = re.match(r"\s*(\d{1,3})", text)
    return int(digits.group(1)) if digits else 0


def parse_timestamp(text: str | None) -> datetime | None:
    if not text:
        return None
    text = text.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        return None


def parse_tags(text: str | None) -> dict[str, str]:
    """Les tags d'un test Greenbone sont une chaîne « clé=valeur|clé=valeur »."""
    tags: dict[str, str] = {}
    if not text:
        return tags
    for chunk in text.split("|"):
        key, sep, value = chunk.partition("=")
        if sep:
            tags[key.strip()] = value.strip()
    return tags


def is_skipped(threat: str, severity: float) -> bool:
    return threat.strip().lower() in SKIPPED_THREATS or severity < 0
