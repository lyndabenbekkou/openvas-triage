"""Inventaire des actifs : exposition et criticité de chaque hôte.

C'est ce fichier qui donne du contexte au scan. Sans lui, une faille sur un serveur
exposé sur internet et la même faille sur une machine de test isolée pèsent pareil.
"""

from __future__ import annotations

import csv
import unicodedata
from pathlib import Path

from .models import Asset

EXPOSURES = ("internet", "interne", "isole")
CRITICALITIES = ("critique", "haute", "moyenne", "basse")

DEFAULT_EXPOSURE = "interne"
DEFAULT_CRITICALITY = "moyenne"

EXPOSURE_LABELS = {"internet": "exposé sur internet", "interne": "réseau interne", "isole": "isolé"}


class InventoryError(ValueError):
    pass


def _normalize(value: str) -> str:
    value = unicodedata.normalize("NFKD", value.strip().lower())
    return "".join(c for c in value if not unicodedata.combining(c))


def unknown_asset(ip: str, hostname: str = "") -> Asset:
    return Asset(
        ip=ip,
        name=hostname,
        role="",
        exposure=DEFAULT_EXPOSURE,
        criticality=DEFAULT_CRITICALITY,
        owner="",
    )


def load_inventory(path: str | Path) -> dict[str, Asset]:
    path = Path(path)
    assets: dict[str, Asset] = {}
    with path.open(encoding="utf-8-sig", newline="") as fh:
        reader = csv.DictReader(fh)
        header = {_normalize(h): h for h in reader.fieldnames or []}
        if "ip" not in header:
            raise InventoryError(f"{path.name} : la colonne « ip » est obligatoire")

        def col(row: dict, name: str) -> str:
            key = header.get(name)
            return (row.get(key) or "").strip() if key else ""

        for line, row in enumerate(reader, start=2):
            ip = col(row, "ip")
            if not ip or ip.startswith("#"):
                continue
            exposure = _normalize(col(row, "exposition")) or DEFAULT_EXPOSURE
            criticality = _normalize(col(row, "criticite")) or DEFAULT_CRITICALITY
            if exposure not in EXPOSURES:
                raise InventoryError(
                    f"{path.name}, ligne {line} : exposition « {exposure} » inconnue "
                    f"(valeurs possibles : {', '.join(EXPOSURES)})"
                )
            if criticality not in CRITICALITIES:
                raise InventoryError(
                    f"{path.name}, ligne {line} : criticité « {criticality} » inconnue "
                    f"(valeurs possibles : {', '.join(CRITICALITIES)})"
                )
            if ip in assets:
                raise InventoryError(f"{path.name}, ligne {line} : l'adresse {ip} est déjà déclarée")
            assets[ip] = Asset(
                ip=ip,
                name=col(row, "nom"),
                role=col(row, "role"),
                exposure=exposure,
                criticality=criticality,
                owner=col(row, "proprietaire"),
            )
    return assets
