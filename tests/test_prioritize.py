import pytest

from ovtriage.feeds.kev import KevCatalog
from ovtriage.models import Asset, EpssScore, Finding, KevEntry
from ovtriage.policy import Policy
from ovtriage.prioritize import assess, decide

POLICY = Policy()


def asset(exposure="interne", criticality="moyenne"):
    return Asset(ip="10.0.0.1", name="srv", role="", exposure=exposure, criticality=criticality, owner="")


def kev(ransomware=False):
    return [KevEntry("CVE-2021-44228", "Apache", "Log4j2", "Log4Shell", None, None, ransomware)]


def epss(score):
    return EpssScore("CVE-2024-0001", score, 0.9)


@pytest.mark.parametrize(
    ("kev_entries", "epss_score", "cvss", "exposure", "criticality", "expected"),
    [
        # Catalogue KEV : P1, sauf sur un hôte isolé et peu critique
        (kev(), None, 5.0, "interne", "basse", "P1"),
        (kev(), None, 9.8, "isole", "basse", "P2"),
        (kev(), None, 9.8, "isole", "critique", "P1"),
        # EPSS élevé : P1 si exposé ou critique, sinon P2
        ([], epss(0.7), 6.0, "internet", "basse", "P1"),
        ([], epss(0.7), 6.0, "interne", "critique", "P1"),
        ([], epss(0.7), 6.0, "interne", "haute", "P2"),
        # EPSS moyen : P2 si exposé ou important, sinon P3
        ([], epss(0.2), 5.0, "interne", "haute", "P2"),
        ([], epss(0.2), 5.0, "interne", "moyenne", "P3"),
        # Sans signal d'exploitation, le CVSS décide
        ([], epss(0.01), 9.8, "internet", "basse", "P2"),
        ([], None, 9.8, "interne", "moyenne", "P3"),
        ([], None, 7.5, "internet", "critique", "P3"),
        ([], None, 5.0, "internet", "basse", "P3"),
        ([], None, 5.0, "interne", "critique", "P4"),
        ([], None, 2.0, "internet", "critique", "P4"),
    ],
)
def test_decision_table(kev_entries, epss_score, cvss, exposure, criticality, expected):
    priority, reasons = decide(kev_entries, epss_score, cvss, asset(exposure, criticality), POLICY)
    assert priority == expected
    assert reasons


def test_kev_beats_a_low_cvss():
    """Une faille exploitée avec un CVSS moyen passe devant une faille théorique critique."""
    exploited, _ = decide(kev(), None, 5.3, asset(), POLICY)
    theoretical, _ = decide([], None, 10.0, asset(), POLICY)
    assert exploited == "P1"
    assert theoretical == "P3"


def test_ransomware_is_mentioned():
    _, reasons = decide(kev(ransomware=True), None, 9.8, asset(), POLICY)
    assert any("rançongiciel" in r for r in reasons)


def test_epss_thresholds_come_from_policy():
    strict = Policy(epss_high=0.9, epss_medium=0.5)
    priority, _ = decide([], epss(0.6), 5.0, asset("interne", "haute"), strict)
    assert priority == "P2"
    priority, _ = decide([], epss(0.6), 5.0, asset("interne", "haute"), POLICY)
    assert priority == "P2"
    priority, _ = decide([], epss(0.3), 5.0, asset("interne", "haute"), strict)
    assert priority == "P4"


def _finding(**kwargs):
    base = dict(host="10.0.0.9", port="80/tcp", nvt_oid="1.1", name="Test", severity=7.5, threat="High", qod=90)
    base.update(kwargs)
    return Finding(**base)


def test_assess_uses_highest_epss_and_any_kev():
    catalog = KevCatalog(entries={"CVE-2021-44228": kev()[0]})
    scores = {
        "CVE-2020-0001": EpssScore("CVE-2020-0001", 0.02, 0.5),
        "CVE-2021-44228": EpssScore("CVE-2021-44228", 0.94, 0.99),
    }
    result = assess(_finding(cves=["CVE-2020-0001", "CVE-2021-44228"]), {}, catalog, scores, POLICY)
    assert result.epss.cve == "CVE-2021-44228"
    assert [k.cve for k in result.kev] == ["CVE-2021-44228"]
    assert result.priority == "P1"


def test_assess_unknown_host_uses_defaults_and_says_so():
    result = assess(_finding(), {}, KevCatalog(), {}, POLICY)
    assert result.asset_known is False
    assert result.asset.exposure == "interne"
    assert any("inventaire" in r for r in result.reasons)


def test_assess_flags_low_quality_detection():
    result = assess(_finding(qod=30), {}, KevCatalog(), {}, POLICY)
    assert result.low_confidence is True
    assert result.priority == "P3"


def test_assess_recomputes_missing_score_from_v3_vector():
    finding = _finding(severity=0.0, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")
    assert assess(finding, {}, KevCatalog(), {}, POLICY).cvss == 7.5
