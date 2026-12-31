"""Exports CSV (une ligne par action, prêt pour un outil de tickets) et JSON (complet)."""

from __future__ import annotations

import csv
import io
import json

from .. import __version__
from . import PlanContext, solution_type

CSV_COLUMNS = (
    "action",
    "priorite",
    "echeance",
    "titre",
    "type_correctif",
    "correctif",
    "hotes",
    "ports",
    "cve",
    "kev",
    "rançongiciel",
    "epss_max",
    "cvss_max",
    "responsables",
    "a_confirmer",
)


def render_csv(ctx: PlanContext) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(CSV_COLUMNS)
    for action in ctx.actions:
        ports = sorted({f"{a.finding.host}:{a.finding.port}" for a in action.assessments})
        writer.writerow(
            [
                action.action_id,
                action.priority,
                action.due.isoformat(),
                action.title,
                solution_type(action.solution_type),
                action.solution,
                " ".join(action.hosts),
                " ".join(ports),
                " ".join(action.cves),
                "oui" if action.kev else "non",
                "oui" if action.ransomware else "non",
                "" if action.epss_max is None else f"{action.epss_max:.5f}",
                f"{action.cvss_max:.1f}",
                "; ".join(action.owners),
                "oui" if action.needs_check else "non",
            ]
        )
    return buffer.getvalue()


def _assessment(a) -> dict:
    f = a.finding
    return {
        "hote": f.host,
        "nom_hote": a.asset.name or f.hostname,
        "port": f.port,
        "oid": f.nvt_oid,
        "vulnerabilite": f.name,
        "famille": f.family,
        "cve": f.cves,
        "cvss": a.cvss,
        "vecteur_cvss": f.cvss_vector,
        "qod": f.qod,
        "kev": [
            {
                "cve": k.cve,
                "ajout": k.date_added.isoformat() if k.date_added else None,
                "echeance_cisa": k.due_date.isoformat() if k.due_date else None,
                "rançongiciel": k.ransomware,
            }
            for k in a.kev
        ],
        "epss": None
        if a.epss is None
        else {"cve": a.epss.cve, "score": a.epss.score, "centile": a.epss.percentile, "date": a.epss.score_date},
        "exposition": a.asset.exposure,
        "criticite": a.asset.criticality,
        "hote_inventorie": a.asset_known,
        "priorite": a.priority,
        "raisons": a.reasons,
        "a_confirmer": a.low_confidence,
    }


def render_json(ctx: PlanContext) -> str:
    data = {
        "outil": {"nom": "ovtriage", "version": __version__},
        "genere_le": ctx.generated.isoformat(timespec="seconds"),
        "scan": {
            "source": ctx.report.source,
            "tache": ctx.report.task_name,
            "debut": ctx.report.scan_start.isoformat() if ctx.report.scan_start else None,
            "fin": ctx.report.scan_end.isoformat() if ctx.report.scan_end else None,
            "resultats_log_ecartes": ctx.report.skipped_log,
            "faux_positifs_ecartes": ctx.report.skipped_false_positive,
        },
        "sources": {
            "kev_version": ctx.kev_version,
            "kev_entrees": ctx.kev_size,
            "epss_date": ctx.epss_date,
            "politique": ctx.policy.source,
        },
        "date_reference": ctx.reference.isoformat(),
        "synthese": {"actions": ctx.action_counts, "vulnerabilites": ctx.finding_counts},
        "actions": [
            {
                "id": action.action_id,
                "priorite": action.priority,
                "echeance": action.due.isoformat(),
                "titre": action.title,
                "type_correctif": action.solution_type,
                "correctif": action.solution,
                "hotes": action.hosts,
                "cve": action.cves,
                "responsables": action.owners,
                "resultats": [_assessment(a) for a in action.assessments],
            }
            for action in ctx.actions
        ],
    }
    return json.dumps(data, ensure_ascii=False, indent=2) + "\n"
