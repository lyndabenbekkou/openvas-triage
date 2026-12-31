"""Téléchargement des flux publics avec un cache local.

Le cache évite de solliciter les serveurs de la CISA et de FIRST à chaque analyse et
permet de travailler hors ligne, par exemple sur un poste d'audit sans accès internet.
"""

from __future__ import annotations

import logging
import os
import time
import urllib.error
import urllib.request
from pathlib import Path

from .. import __version__

log = logging.getLogger(__name__)

USER_AGENT = f"ovtriage/{__version__}"
DEFAULT_TIMEOUT = 30


class FeedUnavailable(RuntimeError):
    pass


def cache_dir() -> Path:
    """$OVTRIAGE_CACHE si défini, sinon $XDG_CACHE_HOME/ovtriage, sinon ~/.cache/ovtriage."""
    explicit = os.environ.get("OVTRIAGE_CACHE")
    default = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "ovtriage"
    path = Path(explicit) if explicit else default
    path.mkdir(parents=True, exist_ok=True)
    return path


def is_fresh(path: Path, max_age_hours: float) -> bool:
    if not path.exists():
        return False
    age = time.time() - path.stat().st_mtime
    return age < max_age_hours * 3600


def http_get(url: str, timeout: int = DEFAULT_TIMEOUT) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310 - URL fixe en https
            return response.read()
    except (urllib.error.URLError, TimeoutError) as exc:
        raise FeedUnavailable(f"impossible de joindre {url} : {exc}") from exc


def write_atomic(path: Path, data: bytes) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_bytes(data)
    tmp.replace(path)


def fetch_cached(url: str, name: str, max_age_hours: float, offline: bool) -> Path:
    """Renvoie le chemin d'une copie locale du flux, en la mettant à jour si besoin."""
    path = cache_dir() / name
    if is_fresh(path, max_age_hours):
        return path
    if offline:
        if path.exists():
            log.warning("%s date de plus de %s h, utilisé quand même (mode hors ligne)", name, max_age_hours)
            return path
        raise FeedUnavailable(f"{name} absent du cache et mode hors ligne actif")
    try:
        write_atomic(path, http_get(url))
    except FeedUnavailable:
        if path.exists():
            log.warning("échec de la mise à jour de %s, utilisation de la copie en cache", name)
            return path
        raise
    return path
