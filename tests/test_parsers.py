from datetime import UTC, datetime

import pytest

from ovtriage.parsers import UnsupportedFormat, load_report, parse_csv, parse_xml


def test_xml_keeps_real_results_and_skips_log_and_false_positives(fixtures):
    report = parse_xml(fixtures / "rapport-minimal.xml")
    assert [f.result_id for f in report.findings] == ["res-1", "res-2", "res-5"]
    assert report.skipped_log == 1
    assert report.skipped_false_positive == 1
    assert report.task_name == "Test unitaire"
    assert report.scan_end == datetime(2026, 3, 2, 11, 30, tzinfo=UTC)


def test_xml_reads_host_port_and_solution(fixtures):
    first = parse_xml(fixtures / "rapport-minimal.xml").findings[0]
    assert first.host == "10.0.0.5"
    assert first.hostname == "srv-test"
    assert first.port == "443/tcp"
    assert first.nvt_oid == "1.2.3.1"
    assert first.severity == 9.8
    assert first.qod == 95
    assert first.solution_type == "VendorFix"
    assert first.solution == "Update to version 2.0 or later."
    assert first.summary == "Résumé de test"
    assert first.cvss_vector.startswith("CVSS:3.1/")


def test_xml_reads_cves_from_refs_and_normalizes_case(fixtures):
    first = parse_xml(fixtures / "rapport-minimal.xml").findings[0]
    assert first.cves == ["CVE-2021-44228", "CVE-2021-45046"]


def test_xml_reads_legacy_cve_element(fixtures):
    second = parse_xml(fixtures / "rapport-minimal.xml").findings[1]
    assert second.cves == ["CVE-2018-15473", "CVE-2016-6210"]
    assert second.cvss_vector == "AV:N/AC:L/Au:N/C:P/I:N/A:N"


def test_xml_ignores_result_elements_nested_in_notes(fixtures):
    report = parse_xml(fixtures / "rapport-minimal.xml")
    assert len([f for f in report.findings if f.result_id == "res-1"]) == 1


def test_xml_keep_log_option(fixtures):
    report = parse_xml(fixtures / "rapport-minimal.xml", keep_log=True)
    assert len(report.findings) == 5


def test_xml_rejects_entity_expansion(tmp_path):
    bomb = tmp_path / "bombe.xml"
    bomb.write_text(
        '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;">]>'
        "<report><results><result><nvt><name>&b;</name></nvt></result></results></report>",
        encoding="utf-8",
    )
    with pytest.raises(Exception, match="(?i)entit"):
        parse_xml(bomb)


def test_csv_export(fixtures):
    report = parse_csv(fixtures / "rapport-minimal.csv")
    assert len(report.findings) == 2
    assert report.skipped_log == 1
    first = report.findings[0]
    assert first.port == "443/tcp"
    assert first.qod == 95
    assert first.cves == ["CVE-2021-44228", "CVE-2021-45046"]
    assert first.summary == "Résumé, avec une virgule"
    assert report.task_name == "Test CSV"
    assert report.scan_end == datetime(2026, 3, 2, 10, 45, tzinfo=UTC)


def test_load_report_detects_format_from_content(fixtures, tmp_path):
    copy = tmp_path / "export.txt"
    copy.write_bytes((fixtures / "rapport-minimal.csv").read_bytes())
    assert len(load_report(copy).findings) == 2
    assert len(load_report(fixtures / "rapport-minimal.xml").findings) == 3


def test_load_report_rejects_unknown_format(tmp_path):
    other = tmp_path / "rapport.pdf"
    other.write_bytes(b"%PDF-1.7 ...")
    with pytest.raises(UnsupportedFormat):
        load_report(other)


def test_sample_lab_report(examples):
    report = load_report(examples / "rapport-openvas.xml")
    assert len(report.findings) == 13
    assert report.skipped_log == 3
    hosts = {f.host for f in report.findings}
    assert "192.168.56.30" in hosts
