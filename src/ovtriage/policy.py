"""Chargement et validation de la politique de priorisation (fichier TOML)."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path

from .models import PRIORITIES


class PolicyError(ValueError):
    pass


@dataclass
class Policy:
    epss_high: float = 0.5
    epss_medium: float = 0.1
    cvss_critical: float = 9.0
    cvss_high: float = 7.0
    cvss_medium: float = 4.0
    qod_minimum: int = 70
    sla_days: dict[str, int] = field(default_factory=lambda: {"P1": 7, "P2": 30, "P3": 90, "P4": 180})
    use_kev_due_date: bool = False
    source: str = "politique par défaut"

    def validate(self) -> None:
        if not 0 <= self.epss_medium <= self.epss_high <= 1:
            raise PolicyError("il faut 0 <= epss_moyen <= epss_eleve <= 1")
        if not 0 <= self.cvss_medium <= self.cvss_high <= self.cvss_critical <= 10:
            raise PolicyError("il faut 0 <= cvss_moyen <= cvss_haut <= cvss_critique <= 10")
        if not 0 <= self.qod_minimum <= 100:
            raise PolicyError("qod_minimum doit être compris entre 0 et 100")
        missing = [p for p in PRIORITIES if p not in self.sla_days]
        if missing:
            raise PolicyError(f"délai manquant pour {', '.join(missing)}")
        days = [self.sla_days[p] for p in PRIORITIES]
        if any(d <= 0 for d in days) or days != sorted(days):
            raise PolicyError("les délais doivent être positifs et croissants de P1 à P4")


def _from_dict(data: dict, source: str) -> Policy:
    seuils = data.get("seuils", {})
    delais = data.get("delais", {})
    options = data.get("options", {})
    base = Policy()
    policy = Policy(
        epss_high=float(seuils.get("epss_eleve", base.epss_high)),
        epss_medium=float(seuils.get("epss_moyen", base.epss_medium)),
        cvss_critical=float(seuils.get("cvss_critique", base.cvss_critical)),
        cvss_high=float(seuils.get("cvss_haut", base.cvss_high)),
        cvss_medium=float(seuils.get("cvss_moyen", base.cvss_medium)),
        qod_minimum=int(seuils.get("qod_minimum", base.qod_minimum)),
        sla_days={p: int(delais.get(p, base.sla_days[p])) for p in PRIORITIES},
        use_kev_due_date=bool(options.get("echeance_kev", base.use_kev_due_date)),
        source=source,
    )
    policy.validate()
    return policy


def load_policy(path: str | Path | None = None) -> Policy:
    if path is None:
        text = resources.files("ovtriage").joinpath("politique_defaut.toml").read_text(encoding="utf-8")
        return _from_dict(tomllib.loads(text), "politique par défaut")
    path = Path(path)
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise PolicyError(f"{path.name} : {exc}") from exc
    return _from_dict(data, path.name)
