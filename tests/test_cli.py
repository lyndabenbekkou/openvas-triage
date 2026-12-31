import csv
import json

from ovtriage.cli import main


def run(examples, tmp_path, *extra):
    out = tmp_path / "plan"
    args = [
        "analyser",
        str(examples / "rapport-openvas.xml"),
        "-i",
        str(examples / "inventaire.csv"),
        "--kev",
        str(examples / "kev-extrait.json"),
        "--epss",
        str(examples / "epss-extrait.csv"),
        "-o",
        str(out),
        *extra,
    ]
    return main(args), out


def test_full_run_writes_every_format(examples, tmp_path, capsys):
    code, out = run(examples, tmp_path)
    assert code == 0
    assert {p.name for p in out.iterdir()} == {
        "plan-remediation.md",
        "plan-remediation.html",
        "plan-remediation.json",
        "actions.csv",
    }
    assert "12 actions" in capsys.readouterr().out


def test_csv_export_is_ticket_ready(examples, tmp_path):
    _, out = run(examples, tmp_path, "-f", "csv")
    rows = list(csv.DictReader((out / "actions.csv").open(encoding="utf-8")))
    assert len(rows) == 12
    assert rows[0]["action"] == "A01"
    assert rows[0]["rançongiciel"] == "oui"
    assert rows[0]["echeance"] == "2026-12-25"


def test_json_export_keeps_reasons(examples, tmp_path):
    _, out = run(examples, tmp_path, "-f", "json")
    data = json.loads((out / "plan-remediation.json").read_text(encoding="utf-8"))
    assert data["synthese"]["actions"]["P1"] == 4
    first = data["actions"][0]["resultats"][0]
    assert first["priorite"] == "P1"
    assert first["raisons"]


def test_html_escapes_scanner_text(examples, tmp_path):
    _, out = run(examples, tmp_path, "-f", "html")
    page = (out / "plan-remediation.html").read_text(encoding="utf-8")
    assert "Apache HTTP Server &lt; 2.4.52" in page
    assert "<script" not in page


def test_fail_threshold_for_pipelines(examples, tmp_path):
    code, _ = run(examples, tmp_path, "-f", "csv", "--echec-si", "P1")
    assert code == 3


def test_reference_date_override(examples, tmp_path):
    _, out = run(examples, tmp_path, "-f", "csv", "--date-reference", "2027-01-01")
    rows = list(csv.DictReader((out / "actions.csv").open(encoding="utf-8")))
    assert rows[0]["echeance"] == "2027-01-08"


def test_missing_file_returns_error(tmp_path):
    assert main(["analyser", str(tmp_path / "absent.xml"), "--kev", "x", "--epss", "y"]) == 1


def test_cvss_command(capsys):
    assert main(["cvss", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"]) == 0
    assert capsys.readouterr().out.strip() == "9.8 (Critique)"


def test_unknown_format_is_rejected(examples, tmp_path, capsys):
    try:
        run(examples, tmp_path, "-f", "pdf")
    except SystemExit as exc:
        assert exc.code == 2
    assert "format inconnu" in capsys.readouterr().err
