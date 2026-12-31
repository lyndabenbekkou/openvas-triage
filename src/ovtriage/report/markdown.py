"""Plan de remédiation au format Markdown, lisible directement sur GitHub ou GitLab."""

from __future__ import annotations

from ..inventory import EXPOSURE_LABELS
from ..models import PRIORITIES, PRIORITY_LABELS
from . import PlanContext, cvss_txt, fr_date, pct, plural, solution_type


def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def render(ctx: PlanContext) -> str:
    out: list[str] = []
    add = out.append
    report = ctx.report
    findings = ctx.finding_counts
    actions = ctx.action_counts

    add("# Plan de remédiation des vulnérabilités\n")
    add(f"Scan : **{report.task_name or report.source}**, terminé le {fr_date(ctx.reference)}.  ")
    add(f"Rapport source : `{report.source}`. Plan généré le {fr_date(ctx.generated.date())}.\n")

    add("## Synthèse\n")
    total = len(ctx.assessments)
    add(
        f"{plural(total, 'vulnérabilité retenue', 'vulnérabilités retenues')} sur {plural(len(ctx.hosts), 'hôte')}, "
        f"regroupées en {plural(len(ctx.actions), 'action')}.\n"
    )
    add("| Priorité | Délai | Actions | Vulnérabilités |")
    add("|---|---|---|---|")
    for p in PRIORITIES:
        add(f"| {p} {PRIORITY_LABELS[p]} | {ctx.policy.sla_days[p]} jours | {actions[p]} | {findings[p]} |")
    add("")

    kev_count = sum(1 for a in ctx.assessments if a.kev)
    ransom = sum(1 for a in ctx.assessments if a.ransomware)
    if kev_count:
        verb = "figure" if kev_count == 1 else "figurent"
        line = f"{plural(kev_count, 'vulnérabilité')} {verb} au catalogue KEV de la CISA"
        if ransom:
            line += f", dont {ransom} {'utilisée' if ransom == 1 else 'utilisées'} dans des campagnes de rançongiciel"
        add(line + ". Elles passent avant tout le reste.\n")
    if ctx.unknown_hosts:
        n = len(ctx.unknown_hosts)
        add(
            f"{plural(n, 'hôte absent', 'hôtes absents')} de l'inventaire : {', '.join(ctx.unknown_hosts)}. "
            "L'exposition et la criticité ont été supposées par défaut.\n"
        )
    if ctx.to_check:
        add(f"{plural(len(ctx.to_check), 'résultat')} à confirmer, la qualité de détection étant faible.\n")
    skipped = report.skipped_log + report.skipped_false_positive
    if skipped:
        parts = []
        if report.skipped_log:
            parts.append(f"{plural(report.skipped_log, 'résultat')} de niveau « Log »")
        if report.skipped_false_positive:
            parts.append(plural(report.skipped_false_positive, "faux positif déclaré", "faux positifs déclarés"))
        add(f"Écartés : {' et '.join(parts)}.\n")

    add("## Actions à mener\n")
    add("| Action | Priorité | Échéance | Correctif | Hôtes | KEV | EPSS max | CVSS max |")
    add("|---|---|---|---|---|---|---|---|")
    for action in ctx.actions:
        kev = "oui, rançongiciel" if action.ransomware else ("oui" if action.kev else "non")
        add(
            f"| [{action.action_id}](#{action.action_id.lower()}) | {action.priority} | {action.due.isoformat()} "
            f"| {_cell(action.title)} | {len(action.hosts)} | {kev} | {pct(action.epss_max)} "
            f"| {cvss_txt(action.cvss_max)} |"
        )
    add("")

    add("## Détail des actions\n")
    for action in ctx.actions:
        add(f"### {action.action_id}\n")
        add(f"**{action.title}**\n")
        label = PRIORITY_LABELS[action.priority].lower()
        add(f"* Priorité : {action.priority} {label}, à traiter avant le {fr_date(action.due)}")
        add(f"* Type de correctif : {solution_type(action.solution_type)}")
        add(f"* Correctif proposé par le scanner : {action.solution}")
        if action.cves:
            add(f"* CVE : {', '.join(action.cves)}")
        if action.owners:
            label = "Responsable" if len(action.owners) == 1 else "Responsables"
            add(f"* {label} : {', '.join(action.owners)}")
        if action.needs_check:
            add("* À confirmer : au moins un résultat a une qualité de détection faible")
        add("")
        add("| Hôte | Port | Vulnérabilité | Priorité | Justification |")
        add("|---|---|---|---|---|")
        for a in action.assessments:
            host = a.finding.host + (f" ({a.asset.name})" if a.asset.name else "")
            add(
                f"| {_cell(host)} | {_cell(a.finding.port)} | {_cell(a.finding.name)} | {a.priority} "
                f"| {_cell('. '.join(r[0].upper() + r[1:] for r in a.reasons))}. |"
            )
        add("")

    add("## Vue par hôte\n")
    add("| Hôte | Nom | Exposition | Criticité | P1 | P2 | P3 | P4 | Actions |")
    add("|---|---|---|---|---|---|---|---|---|")
    for h in ctx.hosts:
        name = h.name + ("" if h.known else " (hors inventaire)")
        add(
            f"| {h.ip} | {_cell(name)} | {EXPOSURE_LABELS[h.exposure]} | {h.criticality} "
            f"| {h.counts['P1']} | {h.counts['P2']} | {h.counts['P3']} | {h.counts['P4']} | {', '.join(h.actions)} |"
        )
    add("")

    add("## Sources et paramètres\n")
    add(f"* Catalogue KEV : version {ctx.kev_version or 'inconnue'}, {ctx.kev_size} entrées")
    add(f"* Scores EPSS : {('données du ' + ctx.epss_date) if ctx.epss_date else 'date inconnue'}")
    add(f"* Inventaire : {ctx.inventory_size} hôtes déclarés")
    p = ctx.policy
    add(
        f"* Politique : {p.source}. Seuils EPSS {pct(p.epss_medium)} et {pct(p.epss_high)}, "
        f"seuils CVSS {cvss_txt(p.cvss_medium)}, {cvss_txt(p.cvss_high)} et {cvss_txt(p.cvss_critical)}, "
        f"QoD minimale {p.qod_minimum} %"
    )
    add("")
    add(
        "Les échéances sont calculées à partir de la date de fin du scan. "
        "Le correctif indiqué est celui que propose Greenbone : il doit être validé par l'équipe "
        "qui exploite le système avant d'être appliqué."
    )
    return "\n".join(out) + "\n"
