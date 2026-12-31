"""Plan de remédiation en HTML autonome : un seul fichier, sans dépendance externe,
que l'on peut ouvrir dans un navigateur ou joindre à un courriel."""

from __future__ import annotations

from html import escape

from ..inventory import EXPOSURE_LABELS
from ..models import PRIORITIES, PRIORITY_LABELS
from . import PlanContext, cvss_txt, fr_date, pct, plural, solution_type

CSS = """
:root{--ink:#1f2430;--muted:#5b6475;--line:#dde1e8;--bg:#f6f7f9;
--p1:#b42318;--p2:#c4570a;--p3:#1d5fa8;--p4:#5b6475}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 "Segoe UI",Roboto,Helvetica,Arial,sans-serif}
main{max-width:1180px;margin:0 auto;padding:32px 20px 60px}
h1{font-size:28px;margin:0 0 6px}
h2{font-size:20px;margin:40px 0 12px;padding-bottom:6px;border-bottom:2px solid var(--line)}
h3{font-size:16px;margin:0}
.meta{color:var(--muted);margin:0}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;margin-top:22px}
.card{background:#fff;border:1px solid var(--line);border-left:6px solid var(--c);border-radius:8px;padding:14px 16px}
.card b{display:block;font-size:30px;line-height:1.1;color:var(--c)}
.card span{color:var(--muted);font-size:13px}
.notes{background:#fff;border:1px solid var(--line);border-radius:8px;padding:12px 18px;margin-top:16px}
.notes li{margin:4px 0}
.scroll{overflow-x:auto;background:#fff;border:1px solid var(--line);border-radius:8px}
table{border-collapse:collapse;width:100%;font-size:14px}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{background:#eef0f4;font-weight:600;white-space:nowrap}
tr:last-child td{border-bottom:0}
.tag{display:inline-block;padding:1px 8px;border-radius:10px;font-size:12px;font-weight:700;color:#fff;background:var(--c)}
.kev{display:inline-block;padding:1px 7px;border-radius:4px;font-size:12px;font-weight:600;background:#fde7e5;color:#8a1c12}
.check{display:inline-block;padding:1px 7px;border-radius:4px;font-size:12px;background:#fff4d6;color:#7a5200}
.action{background:#fff;border:1px solid var(--line);border-left:6px solid var(--c);border-radius:8px;margin:14px 0;padding:14px 16px}
.action header{display:flex;gap:10px;align-items:baseline;flex-wrap:wrap}
.action dl{display:grid;grid-template-columns:max-content 1fr;gap:4px 14px;margin:12px 0}
.action dt{color:var(--muted)}
.action dd{margin:0}
.action table{font-size:13px;margin-top:6px}
ul.reasons{margin:0;padding-left:18px}
footer{margin-top:40px;color:var(--muted);font-size:13px}
.nowrap{white-space:nowrap}
@media print{body{background:#fff}.action,.card{break-inside:avoid}}
"""

COLORS = {"P1": "var(--p1)", "P2": "var(--p2)", "P3": "var(--p3)", "P4": "var(--p4)"}


def _tag(priority: str) -> str:
    return f'<span class="tag" style="--c:{COLORS[priority]}">{priority}</span>'


def render(ctx: PlanContext) -> str:
    e = escape
    r = ctx.report
    parts: list[str] = []
    add = parts.append

    add("<!DOCTYPE html><html lang='fr'><head><meta charset='utf-8'>")
    add("<meta name='viewport' content='width=device-width, initial-scale=1'>")
    add(f"<title>Plan de remédiation, {e(r.task_name or r.source)}</title><style>{CSS}</style></head><body><main>")
    add("<h1>Plan de remédiation des vulnérabilités</h1>")
    add(
        f"<p class='meta'>Scan <b>{e(r.task_name or r.source)}</b>, terminé le {fr_date(ctx.reference)}. "
        f"{plural(len(ctx.assessments), 'vulnérabilité')} sur {plural(len(ctx.hosts), 'hôte')}, "
        f"{plural(len(ctx.actions), 'action')}.</p>"
    )

    actions = ctx.action_counts
    findings = ctx.finding_counts
    add("<div class='cards'>")
    for p in PRIORITIES:
        add(
            f"<div class='card' style='--c:{COLORS[p]}'><b>{actions[p]}</b>"
            f"<span>{'action' if actions[p] < 2 else 'actions'} {p} {PRIORITY_LABELS[p].lower()}, "
            f"{plural(findings[p], 'vulnérabilité')}, délai {ctx.policy.sla_days[p]} jours</span></div>"
        )
    add("</div>")

    notes = []
    kev_count = sum(1 for a in ctx.assessments if a.kev)
    if kev_count:
        ransom = sum(1 for a in ctx.assessments if a.ransomware)
        line = f"{plural(kev_count, 'vulnérabilité')} du catalogue KEV de la CISA"
        if ransom:
            line += f", dont {ransom} {'utilisée' if ransom == 1 else 'utilisées'} par des rançongiciels"
        notes.append(line + ".")
    if ctx.unknown_hosts:
        notes.append(f"Hôtes hors inventaire, classés avec des valeurs par défaut : {e(', '.join(ctx.unknown_hosts))}.")
    if ctx.to_check:
        notes.append(f"{plural(len(ctx.to_check), 'résultat')} à confirmer, la qualité de détection étant faible.")
    if r.skipped_log or r.skipped_false_positive:
        skipped = []
        if r.skipped_log:
            skipped.append(f"{plural(r.skipped_log, 'résultat')} « Log »")
        if r.skipped_false_positive:
            skipped.append(plural(r.skipped_false_positive, "faux positif"))
        notes.append(f"Écartés : {' et '.join(skipped)}.")
    if notes:
        add("<div class='notes'><ul>" + "".join(f"<li>{n}</li>" for n in notes) + "</ul></div>")

    add("<h2>Actions à mener</h2><div class='scroll'><table><thead><tr>")
    add(
        "<th>Action</th><th>Priorité</th><th>Échéance</th><th>Correctif</th><th>Hôtes</th>"
        "<th>KEV</th><th>EPSS max</th><th>CVSS max</th></tr></thead><tbody>"
    )
    for a in ctx.actions:
        kev = (
            "<span class='kev'>rançongiciel</span>"
            if a.ransomware
            else ("<span class='kev'>KEV</span>" if a.kev else "")
        )
        add(
            f"<tr><td><a href='#{a.action_id}'>{a.action_id}</a></td><td>{_tag(a.priority)}</td>"
            f"<td class='nowrap'>{a.due.isoformat()}</td><td>{e(a.title)}</td><td>{len(a.hosts)}</td><td>{kev}</td>"
            f"<td>{pct(a.epss_max)}</td><td>{cvss_txt(a.cvss_max)}</td></tr>"
        )
    add("</tbody></table></div>")

    add("<h2>Détail des actions</h2>")
    for a in ctx.actions:
        add(f"<section class='action' id='{a.action_id}' style='--c:{COLORS[a.priority]}'><header>")
        add(f"{_tag(a.priority)}<h3>{a.action_id}. {e(a.title)}</h3>")
        if a.needs_check:
            add("<span class='check'>à confirmer</span>")
        add("</header><dl>")
        add(f"<dt>Échéance</dt><dd>{fr_date(a.due)}</dd>")
        add(f"<dt>Correctif</dt><dd>{e(solution_type(a.solution_type))} : {e(a.solution)}</dd>")
        if a.cves:
            add(f"<dt>CVE</dt><dd>{e(', '.join(a.cves))}</dd>")
        if a.owners:
            add(f"<dt>Responsable</dt><dd>{e(', '.join(a.owners))}</dd>")
        add(
            "</dl><div class='scroll'><table><thead><tr><th>Hôte</th><th>Port</th><th>Vulnérabilité</th>"
            "<th>Priorité</th><th>Pourquoi</th></tr></thead><tbody>"
        )
        for item in a.assessments:
            host = item.finding.host + (f" ({item.asset.name})" if item.asset.name else "")
            reasons = "".join(f"<li>{e(reason[0].upper() + reason[1:])}</li>" for reason in item.reasons)
            add(
                f"<tr><td>{e(host)}</td><td>{e(item.finding.port)}</td><td>{e(item.finding.name)}</td>"
                f"<td>{_tag(item.priority)}</td><td><ul class='reasons'>{reasons}</ul></td></tr>"
            )
        add("</tbody></table></div></section>")

    add(
        "<h2>Vue par hôte</h2><div class='scroll'><table><thead><tr><th>Hôte</th><th>Nom</th>"
        "<th>Exposition</th><th>Criticité</th><th>P1</th><th>P2</th><th>P3</th><th>P4</th>"
        "<th>Actions</th></tr></thead><tbody>"
    )
    for h in ctx.hosts:
        name = e(h.name) + ("" if h.known else " <span class='check'>hors inventaire</span>")
        add(
            f"<tr><td>{e(h.ip)}</td><td>{name}</td><td>{EXPOSURE_LABELS[h.exposure]}</td>"
            f"<td>{e(h.criticality)}</td><td>{h.counts['P1']}</td><td>{h.counts['P2']}</td>"
            f"<td>{h.counts['P3']}</td><td>{h.counts['P4']}</td><td>{e(', '.join(h.actions))}</td></tr>"
        )
    add("</tbody></table></div>")

    p = ctx.policy
    add(
        "<footer>"
        f"Catalogue KEV version {e(ctx.kev_version or 'inconnue')} ({ctx.kev_size} entrées). "
        f"Scores EPSS {('du ' + e(ctx.epss_date)) if ctx.epss_date else 'de date inconnue'}. "
        f"Inventaire de {ctx.inventory_size} hôtes. Politique : {e(p.source)}. "
        f"Généré le {fr_date(ctx.generated.date())} par ovtriage à partir de {e(r.source)}. "
        "Les correctifs indiqués sont ceux du scanner et doivent être validés avant application."
        "</footer></main></body></html>"
    )
    return "".join(parts) + "\n"
