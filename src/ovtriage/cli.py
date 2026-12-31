"""Interface en ligne de commande.

ovtriage analyser rapport.xml --inventaire inventaire.csv --sortie plan/
ovtriage flux
ovtriage cvss "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
"""

from __future__ import annotations

import argparse
import logging
import sys
from datetime import date
from pathlib import Path

from . import __version__
from .cvss import CvssError, base_score, rating
from .feeds import FeedUnavailable, cache_dir, get_epss, get_kev
from .inventory import InventoryError, load_inventory
from .models import PRIORITIES
from .parsers import UnsupportedFormat, load_report
from .policy import PolicyError, load_policy
from .prioritize import assess_all
from .remediation import build_actions
from .report import PlanContext
from .report import html as html_report
from .report import markdown as md_report
from .report.exports import render_csv, render_json

log = logging.getLogger("ovtriage")

FORMATS = {
    "md": ("plan-remediation.md", md_report.render),
    "html": ("plan-remediation.html", html_report.render),
    "csv": ("actions.csv", render_csv),
    "json": ("plan-remediation.json", render_json),
}

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_THRESHOLD = 3


def _formats(value: str) -> list[str]:
    chosen = [v.strip().lower() for v in value.split(",") if v.strip()]
    unknown = [v for v in chosen if v not in FORMATS]
    if unknown:
        raise argparse.ArgumentTypeError(
            f"format inconnu : {', '.join(unknown)} (choix possibles : md, html, csv, json)"
        )
    return chosen


def _reference_date(args, report) -> date:
    if args.date_reference:
        return args.date_reference
    if report.scan_end:
        return report.scan_end.date()
    if report.scan_start:
        return report.scan_start.date()
    log.warning("date de fin de scan absente du rapport, les échéances partent d'aujourd'hui")
    return date.today()


def cmd_analyser(args) -> int:
    policy = load_policy(args.politique)
    report = load_report(args.rapport, keep_log=args.garder_log)
    inventory = load_inventory(args.inventaire) if args.inventaire else {}
    if not args.inventaire:
        log.warning("aucun inventaire fourni : tous les hôtes sont considérés internes, de criticité moyenne")

    kev = get_kev(offline=args.hors_ligne, local_file=args.kev)
    cves = sorted({c for f in report.findings for c in f.cves})
    epss = get_epss(cves, offline=args.hors_ligne, local_file=args.epss)
    if cves and not epss:
        log.warning("aucun score EPSS disponible, la priorisation s'appuiera sur KEV et CVSS")

    assessments = assess_all(report.findings, inventory, kev, epss, policy)
    reference = _reference_date(args, report)
    actions = build_actions(assessments, policy, reference)
    epss_dates = sorted({s.score_date for s in epss.values() if s.score_date})

    ctx = PlanContext(
        report=report,
        policy=policy,
        reference=reference,
        assessments=assessments,
        actions=actions,
        kev_version=kev.version,
        kev_released=kev.released,
        kev_size=len(kev),
        epss_date=epss_dates[-1] if epss_dates else "",
        inventory_size=len(inventory),
    )

    out_dir = Path(args.sortie)
    out_dir.mkdir(parents=True, exist_ok=True)
    for fmt in args.formats:
        filename, renderer = FORMATS[fmt]
        (out_dir / filename).write_text(renderer(ctx), encoding="utf-8")

    counts = ctx.action_counts
    print(
        f"{len(assessments)} vulnérabilités, {len(actions)} actions "
        f"({', '.join(f'{p} : {counts[p]}' for p in PRIORITIES)}). Plan écrit dans {out_dir}/"
    )

    if args.echec_si:
        limit = PRIORITIES.index(args.echec_si)
        blocking = [a for a in actions if PRIORITIES.index(a.priority) <= limit]
        if blocking:
            label = "action" if len(blocking) == 1 else "actions"
            print(
                f"{len(blocking)} {label} de priorité {args.echec_si} ou plus urgente, sortie en échec comme demandé."
            )
            return EXIT_THRESHOLD
    return EXIT_OK


def cmd_flux(args) -> int:
    kev = get_kev(offline=False, max_age_hours=0 if args.forcer else 24)
    print(f"Catalogue KEV : version {kev.version}, {len(kev)} entrées")
    print(f"Cache : {cache_dir()}")
    print("Les scores EPSS sont téléchargés à la demande, pour les seules CVE présentes dans le rapport.")
    return EXIT_OK


def cmd_cvss(args) -> int:
    score = base_score(args.vecteur)
    print(f"{score:.1f} ({rating(score)})")
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ovtriage",
        description="Priorise les résultats d'un scan OpenVAS avec le catalogue KEV, EPSS et CVSS.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("-v", "--verbeux", action="store_true", help="afficher les messages de débogage")
    sub = parser.add_subparsers(dest="commande", required=True)

    a = sub.add_parser("analyser", help="construire le plan de remédiation à partir d'un rapport")
    a.add_argument("rapport", help="rapport Greenbone au format XML ou CSV")
    a.add_argument("-i", "--inventaire", help="fichier CSV décrivant l'exposition et la criticité des hôtes")
    a.add_argument("-p", "--politique", help="politique de priorisation au format TOML")
    a.add_argument("-o", "--sortie", default="plan", help="dossier de sortie (par défaut : plan)")
    a.add_argument(
        "-f",
        "--formats",
        type=_formats,
        default=list(FORMATS),
        help="formats à produire parmi md, html, csv, json (par défaut : tous)",
    )
    a.add_argument("--hors-ligne", action="store_true", help="n'utiliser que le cache local, sans accès réseau")
    a.add_argument("--kev", help="utiliser ce fichier JSON du catalogue KEV au lieu du flux en ligne")
    a.add_argument("--epss", help="utiliser ce fichier CSV EPSS (éventuellement .gz) au lieu de l'API")
    a.add_argument(
        "--date-reference",
        type=date.fromisoformat,
        help="date de départ des échéances (AAAA-MM-JJ), par défaut la fin du scan",
    )
    a.add_argument("--garder-log", action="store_true", help="conserver les résultats de niveau Log")
    a.add_argument(
        "--echec-si",
        choices=PRIORITIES,
        help="code de retour 3 s'il existe une action de cette priorité ou plus urgente (usage en CI)",
    )
    a.set_defaults(func=cmd_analyser)

    f = sub.add_parser("flux", help="mettre à jour le catalogue KEV en cache")
    f.add_argument("--forcer", action="store_true", help="télécharger même si le cache est récent")
    f.set_defaults(func=cmd_flux)

    c = sub.add_parser("cvss", help="calculer le score de base d'un vecteur CVSS 3.x")
    c.add_argument("vecteur")
    c.set_defaults(func=cmd_cvss)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbeux else logging.INFO,
        format="%(levelname)s %(message)s",
        stream=sys.stderr,
    )
    try:
        return args.func(args)
    except (UnsupportedFormat, InventoryError, PolicyError, CvssError, FeedUnavailable, ValueError) as exc:
        log.error("%s", exc)
        return EXIT_ERROR
    except FileNotFoundError as exc:
        log.error("fichier introuvable : %s", exc.filename)
        return EXIT_ERROR
