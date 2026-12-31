"""Scores EPSS publiés par FIRST.

Deux sources possibles :
* l'API publique, interrogée par lots de CVE, avec un cache local par CVE ;
* le fichier quotidien complet (CSV, éventuellement compressé en gzip), utile hors ligne.
"""

from __future__ import annotations

import csv
import gzip
import io
import json
import logging
import time
from pathlib import Path
from urllib.parse import urlencode

from ..models import EpssScore
from .cache import FeedUnavailable, cache_dir, http_get, write_atomic

log = logging.getLogger(__name__)

EPSS_API = "https://api.first.org/data/v1/epss"
BATCH_SIZE = 100
CACHE_NAME = "epss-api.json"


def _score(cve: str, epss: str | float, percentile: str | float, score_date: str = "") -> EpssScore:
    return EpssScore(cve=cve.upper(), score=float(epss), percentile=float(percentile), score_date=score_date)


def load_epss_csv(path: str | Path) -> dict[str, EpssScore]:
    """Lit le fichier complet publié chaque jour par FIRST.

    La première ligne est un commentaire du type
    « #model_version:v2025.03.14,score_date:2025-06-01T00:00:00+0000 », suivie de
    l'en-tête cve,epss,percentile.
    """
    path = Path(path)
    raw = path.read_bytes()
    if raw[:2] == b"\x1f\x8b":
        raw = gzip.decompress(raw)
    text = raw.decode("utf-8-sig")

    score_date = ""
    lines = []
    for line in text.splitlines():
        if line.startswith("#"):
            for part in line[1:].split(","):
                key, _, value = part.partition(":")
                if key.strip() == "score_date":
                    score_date = value.strip()[:10]
            continue
        lines.append(line)

    scores = {}
    for row in csv.DictReader(io.StringIO("\n".join(lines))):
        cve = (row.get("cve") or "").strip()
        if cve:
            scores[cve.upper()] = _score(cve, row["epss"], row["percentile"], score_date)
    return scores


def _read_cache() -> dict:
    path = cache_dir() / CACHE_NAME
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        log.warning("cache EPSS illisible, il sera reconstruit")
        return {}


def _write_cache(cache: dict) -> None:
    write_atomic(cache_dir() / CACHE_NAME, json.dumps(cache, indent=1, sort_keys=True).encode("utf-8"))


def query_api(cves: list[str]) -> dict[str, EpssScore]:
    scores = {}
    for start in range(0, len(cves), BATCH_SIZE):
        batch = cves[start : start + BATCH_SIZE]
        url = f"{EPSS_API}?{urlencode({'cve': ','.join(batch)})}"
        payload = json.loads(http_get(url))
        if str(payload.get("status", "")).upper() != "OK":
            raise FeedUnavailable(f"réponse inattendue de l'API EPSS : {payload.get('status')}")
        for item in payload.get("data", []):
            scores[item["cve"].upper()] = _score(item["cve"], item["epss"], item["percentile"], item.get("date", ""))
    return scores


def get_epss(
    cves: list[str],
    offline: bool = False,
    local_file: str | Path | None = None,
    max_age_hours: float = 24,
) -> dict[str, EpssScore]:
    """Renvoie les scores EPSS connus pour les CVE demandées.

    Une CVE absente du résultat n'a pas de score EPSS : c'est le cas des CVE trop
    récentes ou rejetées. Ce n'est pas une erreur.
    """
    wanted = sorted({c.upper() for c in cves})
    if not wanted:
        return {}
    if local_file:
        everything = load_epss_csv(local_file)
        return {c: everything[c] for c in wanted if c in everything}

    cache = _read_cache()
    now = time.time()
    fresh = {c for c in wanted if c in cache and now - cache[c].get("fetched", 0) < max_age_hours * 3600}
    missing = [c for c in wanted if c not in fresh]

    if missing and not offline:
        try:
            fetched = query_api(missing)
        except FeedUnavailable as exc:
            log.warning("%s ; les scores EPSS en cache seront utilisés", exc)
        else:
            for cve in missing:
                score = fetched.get(cve)
                cache[cve] = {
                    "epss": score.score if score else None,
                    "percentile": score.percentile if score else None,
                    "date": score.score_date if score else "",
                    "fetched": now,
                }
            _write_cache(cache)

    result = {}
    for cve in wanted:
        entry = cache.get(cve)
        if entry and entry.get("epss") is not None:
            result[cve] = _score(cve, entry["epss"], entry["percentile"], entry.get("date", ""))
    return result
