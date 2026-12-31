from datetime import date

from ovtriage.feeds import load_epss_csv, load_kev
from ovtriage.inventory import load_inventory
from ovtriage.parsers import load_report
from ovtriage.policy import Policy
from ovtriage.prioritize import assess_all
from ovtriage.remediation import build_actions, host_summaries

REFERENCE = date(2026, 12, 18)


def lab_actions(examples, policy=None):
    policy = policy or Policy()
    report = load_report(examples / "rapport-openvas.xml")
    inventory = load_inventory(examples / "inventaire.csv")
    kev = load_kev(examples / "kev-extrait.json")
    epss = load_epss_csv(examples / "epss-extrait.csv")
    assessments = assess_all(report.findings, inventory, kev, epss, policy)
    return build_actions(assessments, policy, REFERENCE)


def test_findings_sharing_a_fix_become_one_action(examples):
    actions = lab_actions(examples)
    apache = [a for a in actions if "CVE-2021-41773" in a.cves]
    assert len(apache) == 1
    assert apache[0].cves == ["CVE-2021-41773", "CVE-2021-42013"]
    assert len(apache[0].assessments) == 2


def test_different_target_versions_stay_separate(examples):
    actions = lab_actions(examples)
    assert not any({"CVE-2021-41773", "CVE-2021-44224"} <= set(a.cves) for a in actions)


def test_ordering_puts_ransomware_first_then_priority(examples):
    actions = lab_actions(examples)
    assert actions[0].ransomware is True
    assert actions[0].action_id == "A01"
    order = [a.priority for a in actions]
    assert order == sorted(order)


def test_lab_priority_distribution(examples):
    actions = lab_actions(examples)
    counts = {p: sum(1 for a in actions if a.priority == p) for p in ("P1", "P2", "P3", "P4")}
    assert counts == {"P1": 4, "P2": 3, "P3": 4, "P4": 1}


def test_due_dates_follow_policy(examples):
    actions = lab_actions(examples)
    first_p1 = next(a for a in actions if a.priority == "P1")
    first_p4 = next(a for a in actions if a.priority == "P4")
    assert first_p1.due == date(2026, 12, 25)
    assert first_p4.due == date(2027, 6, 16)


def test_kev_due_date_option(examples):
    policy = Policy(use_kev_due_date=True)
    actions = lab_actions(examples, policy)
    log4j = next(a for a in actions if "CVE-2021-44228" in a.cves)
    assert log4j.due == date(2021, 12, 24)


def test_host_summary(examples):
    hosts = host_summaries(lab_actions(examples))
    web = next(h for h in hosts if h.ip == "192.168.56.10")
    assert web.counts["P1"] == 2
    assert web.worst == "P1"
    printer = next(h for h in hosts if h.ip == "192.168.56.30")
    assert printer.known is False
    assert hosts[-1].worst in ("P3", "P4")
