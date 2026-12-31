"""Règles de priorisation.

L'ordre des questions suit une idée simple : ce qui est déjà exploité passe avant ce
qui pourrait l'être, qui passe avant ce qui est seulement grave sur le papier. Le CVSS
mesure la gravité technique d'une faille, pas la probabilité qu'elle soit utilisée.

1. La vulnérabilité figure-t-elle au catalogue KEV de la CISA ?
2. Sinon, quelle est sa probabilité d'exploitation selon EPSS ?
3. Sinon, que dit le CVSS ?

À chaque étape, l'exposition et la criticité de l'hôte font monter ou descendre la
priorité. Chaque décision est accompagnée de ses raisons, pour pouvoir la discuter.
"""

from __future__ import annotations

from .cvss import CvssError, base_score, is_v3
from .feeds.kev import KevCatalog
from .inventory import EXPOSURE_LABELS, unknown_asset
from .models import Assessment, Asset, EpssScore, Finding, KevEntry
from .policy import Policy

IMPORTANT = ("critique", "haute")


def _cvss(finding: Finding) -> float:
    """Score retenu : celui du scanner, recalculé depuis le vecteur 3.x quand il manque."""
    if finding.severity > 0 or not is_v3(finding.cvss_vector):
        return finding.severity
    try:
        return base_score(finding.cvss_vector)
    except CvssError:
        return finding.severity


def _best_epss(cves: list[str], scores: dict[str, EpssScore]) -> EpssScore | None:
    known = [scores[c] for c in cves if c in scores]
    return max(known, key=lambda s: s.score) if known else None


def _host_context(asset: Asset) -> str:
    return f"hôte {EXPOSURE_LABELS[asset.exposure]}, criticité {asset.criticality}"


def decide(
    kev: list[KevEntry],
    epss: EpssScore | None,
    cvss: float,
    asset: Asset,
    policy: Policy,
) -> tuple[str, list[str]]:
    exposed = asset.exposure == "internet"
    isolated = asset.exposure == "isole"
    context = _host_context(asset)
    reasons: list[str] = []

    if kev:
        ids = ", ".join(k.cve for k in kev)
        reasons.append(f"{ids} figure au catalogue KEV : la faille est exploitée en conditions réelles")
        if any(k.ransomware for k in kev):
            reasons.append("utilisée dans des campagnes de rançongiciel selon la CISA")
        if isolated and asset.criticality not in IMPORTANT:
            reasons.append(f"ramenée en P2 car {context}")
            return "P2", reasons
        reasons.append(context)
        return "P1", reasons

    if epss is not None and epss.score >= policy.epss_high:
        reasons.append(f"EPSS de {epss.score:.0%} pour {epss.cve} : exploitation très probable dans les 30 jours")
        if exposed or asset.criticality == "critique":
            reasons.append(context)
            return "P1", reasons
        reasons.append(f"P2 car {context}")
        return "P2", reasons

    if epss is not None and epss.score >= policy.epss_medium:
        reasons.append(f"EPSS de {epss.score:.0%} pour {epss.cve} : exploitation possible")
        if exposed or asset.criticality in IMPORTANT:
            reasons.append(context)
            return "P2", reasons
        reasons.append(f"P3 car {context}")
        return "P3", reasons

    if epss is None:
        reasons.append("aucun signal d'exploitation disponible (pas de CVE ou pas de score EPSS)")
    else:
        reasons.append(f"EPSS faible ({epss.score:.1%}), aucun signal d'exploitation")

    if cvss >= policy.cvss_critical:
        reasons.append(f"CVSS critique ({cvss:.1f})")
        if exposed or asset.criticality in IMPORTANT:
            reasons.append(context)
            return "P2", reasons
        reasons.append(f"P3 car {context}")
        return "P3", reasons

    if cvss >= policy.cvss_high:
        reasons.append(f"CVSS haut ({cvss:.1f})")
        return "P3", reasons

    if cvss >= policy.cvss_medium:
        reasons.append(f"CVSS moyen ({cvss:.1f})")
        if exposed:
            reasons.append("P3 car l'hôte est exposé sur internet")
            return "P3", reasons
        return "P4", reasons

    reasons.append(f"CVSS faible ({cvss:.1f})")
    return "P4", reasons


def assess(
    finding: Finding,
    inventory: dict[str, Asset],
    kev: KevCatalog,
    epss: dict[str, EpssScore],
    policy: Policy,
) -> Assessment:
    asset = inventory.get(finding.host)
    known = asset is not None
    if asset is None:
        asset = unknown_asset(finding.host, finding.hostname)

    kev_entries = [entry for cve in finding.cves if (entry := kev.get(cve))]
    best_epss = _best_epss(finding.cves, epss)
    cvss = _cvss(finding)
    priority, reasons = decide(kev_entries, best_epss, cvss, asset, policy)

    if not known:
        reasons.append("hôte absent de l'inventaire, exposition et criticité supposées par défaut")
    low_confidence = finding.qod < policy.qod_minimum
    if low_confidence:
        reasons.append(
            f"qualité de détection de {finding.qod} %, sous le seuil de {policy.qod_minimum} % : "
            "à confirmer avant correction"
        )

    return Assessment(
        finding=finding,
        asset=asset,
        asset_known=known,
        kev=kev_entries,
        epss=best_epss,
        cvss=cvss,
        priority=priority,
        reasons=reasons,
        low_confidence=low_confidence,
    )


def assess_all(findings, inventory, kev, epss, policy) -> list[Assessment]:
    return [assess(f, inventory, kev, epss, policy) for f in findings]
