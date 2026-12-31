"""Construction du plan de remédiation à partir des résultats classés.

Un plan utile ne liste pas 300 lignes de scan : il dit quoi faire, sur quelles
machines, avant quelle date. Les résultats qui se corrigent par la même opération
sont donc regroupés en une seule action.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import date, timedelta

from .inventory import CRITICALITIES
from .models import PRIORITIES, Assessment, RemediationAction
from .policy import Policy

_SPACES = re.compile(r"\s+")


def _group_key(a: Assessment) -> tuple:
    """Deux résultats vont dans la même action s'ils partagent la même solution
    dans la même famille de tests, par exemple deux failles d'Apache corrigées par la
    même mise à jour. Sans texte de solution, on regroupe par test (OID)."""
    solution = _SPACES.sub(" ", a.finding.solution.strip().lower())
    if solution:
        return ("solution", a.finding.family.lower(), solution)
    return ("oid", a.finding.nvt_oid or a.finding.name)


def _rank(a: Assessment) -> tuple:
    return (
        PRIORITIES.index(a.priority),
        not a.ransomware,
        not a.kev,
        -(a.epss.score if a.epss else 0.0),
        -a.cvss,
        CRITICALITIES.index(a.asset.criticality),
    )


def _action_rank(action: RemediationAction) -> tuple:
    return (
        PRIORITIES.index(action.priority),
        not action.ransomware,
        not action.kev,
        -(action.epss_max or 0.0),
        -action.cvss_max,
        min(CRITICALITIES.index(a.asset.criticality) for a in action.assessments),
        -len(action.hosts),
    )


def _title(items: list[Assessment]) -> str:
    names = list(dict.fromkeys(a.finding.name for a in items))
    if len(names) == 1:
        return names[0]
    others = len(names) - 1
    suffix = "autre vulnérabilité" if others == 1 else "autres vulnérabilités"
    return f"{names[0]} (et {others} {suffix})"


def _due(items: list[Assessment], priority: str, reference: date, policy: Policy) -> date:
    due = reference + timedelta(days=policy.sla_days[priority])
    if policy.use_kev_due_date:
        kev_dates = [k.due_date for a in items for k in a.kev if k.due_date]
        if kev_dates:
            due = min(due, min(kev_dates))
    return due


def build_actions(assessments: list[Assessment], policy: Policy, reference: date) -> list[RemediationAction]:
    groups: dict[tuple, list[Assessment]] = defaultdict(list)
    for a in assessments:
        groups[_group_key(a)].append(a)

    actions = []
    for items in groups.values():
        items.sort(key=_rank)
        priority = items[0].priority
        first = items[0].finding
        actions.append(
            RemediationAction(
                action_id="",
                priority=priority,
                due=_due(items, priority, reference, policy),
                title=_title(items),
                solution=first.solution or "Aucune solution fournie par le scanner : analyser le résultat.",
                solution_type=first.solution_type,
                assessments=items,
            )
        )

    actions.sort(key=_action_rank)
    width = max(2, len(str(len(actions))))
    for index, action in enumerate(actions, start=1):
        action.action_id = f"A{index:0{width}d}"
    return actions


@dataclass
class HostSummary:
    ip: str
    name: str
    exposure: str
    criticality: str
    owner: str
    known: bool
    counts: dict[str, int] = field(default_factory=lambda: dict.fromkeys(PRIORITIES, 0))
    actions: list[str] = field(default_factory=list)

    @property
    def worst(self) -> str:
        return next((p for p in PRIORITIES if self.counts[p]), "P4")


def host_summaries(actions: list[RemediationAction]) -> list[HostSummary]:
    hosts: dict[str, HostSummary] = {}
    for action in actions:
        for a in action.assessments:
            h = hosts.get(a.finding.host)
            if h is None:
                h = hosts[a.finding.host] = HostSummary(
                    ip=a.finding.host,
                    name=a.asset.name or a.finding.hostname,
                    exposure=a.asset.exposure,
                    criticality=a.asset.criticality,
                    owner=a.asset.owner,
                    known=a.asset_known,
                )
            h.counts[a.priority] += 1
            if action.action_id not in h.actions:
                h.actions.append(action.action_id)
    return sorted(
        hosts.values(),
        key=lambda h: (PRIORITIES.index(h.worst), -h.counts["P1"], -h.counts["P2"], h.ip),
    )


def count_by_priority(items) -> dict[str, int]:
    counts = dict.fromkeys(PRIORITIES, 0)
    for item in items:
        counts[item.priority] += 1
    return counts
