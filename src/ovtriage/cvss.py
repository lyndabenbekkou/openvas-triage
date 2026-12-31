"""Calcul du score de base CVSS 3.0 et 3.1 à partir d'un vecteur.

Greenbone fournit en général le score, mais pas toujours : certains exports ne
contiennent que le vecteur, et il est utile de pouvoir vérifier un score douteux.
Les vecteurs CVSS 2 et 4 ne sont pas recalculés, le score du scanner est alors conservé.
"""

from __future__ import annotations

import math

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_AC = {"L": 0.77, "H": 0.44}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.50}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
_REQUIRED = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")


class CvssError(ValueError):
    pass


def parse_vector(vector: str) -> dict[str, str]:
    """Découpe un vecteur CVSS 3.x en dictionnaire de métriques."""
    parts = vector.strip().split("/")
    if not parts or not parts[0].startswith("CVSS:3."):
        raise CvssError(f"vecteur CVSS 3.x attendu : {vector!r}")
    metrics = {}
    for part in parts[1:]:
        key, sep, value = part.partition(":")
        if not sep:
            raise CvssError(f"métrique mal formée {part!r} dans {vector!r}")
        metrics[key] = value
    missing = [m for m in _REQUIRED if m not in metrics]
    if missing:
        raise CvssError(f"métriques manquantes {', '.join(missing)} dans {vector!r}")
    return metrics


def _roundup(value: float) -> float:
    """Arrondi supérieur à une décimale, tel que défini par la spécification 3.1.

    La spécification passe par un entier pour éviter les erreurs de virgule
    flottante, par exemple 4.000000001 qui deviendrait 4.1 avec un ceil naïf.
    """
    integer = round(value * 100_000)
    if integer % 10_000 == 0:
        return integer / 100_000
    return (math.floor(integer / 10_000) + 1) / 10.0


def base_score(vector: str) -> float:
    m = parse_vector(vector)
    try:
        scope_changed = m["S"] == "C"
        iss = 1 - (1 - _CIA[m["C"]]) * (1 - _CIA[m["I"]]) * (1 - _CIA[m["A"]])
        if scope_changed:
            impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
            pr = _PR_CHANGED[m["PR"]]
        else:
            impact = 6.42 * iss
            pr = _PR_UNCHANGED[m["PR"]]
        exploitability = 8.22 * _AV[m["AV"]] * _AC[m["AC"]] * pr * _UI[m["UI"]]
    except KeyError as exc:
        raise CvssError(f"valeur inconnue {exc} dans {vector!r}") from None

    if impact <= 0:
        return 0.0
    if scope_changed:
        return _roundup(min(1.08 * (impact + exploitability), 10))
    return _roundup(min(impact + exploitability, 10))


def is_v3(vector: str | None) -> bool:
    return bool(vector) and vector.startswith("CVSS:3.")


def rating(score: float) -> str:
    if score == 0:
        return "Aucune"
    if score < 4.0:
        return "Faible"
    if score < 7.0:
        return "Moyenne"
    if score < 9.0:
        return "Haute"
    return "Critique"
