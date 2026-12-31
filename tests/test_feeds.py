import gzip
import json

import pytest

from ovtriage.feeds import FeedUnavailable, get_epss, get_kev, load_epss_csv, load_kev
from ovtriage.feeds import epss as epss_module


def test_kev_catalog(fixtures):
    catalog = load_kev(fixtures / "kev-minimal.json")
    assert catalog.version == "2026.03.01"
    assert len(catalog) == 2
    log4j = catalog.get("cve-2021-44228")
    assert log4j.ransomware is True
    assert log4j.due_date.isoformat() == "2021-12-24"
    assert catalog.get("CVE-2014-6271").ransomware is False
    assert catalog.get("CVE-1999-0001") is None


def test_kev_rejects_unexpected_document(tmp_path):
    path = tmp_path / "kev.json"
    path.write_text(json.dumps({"title": "autre chose"}), encoding="utf-8")
    with pytest.raises(ValueError):
        load_kev(path)


def test_kev_offline_without_cache_fails():
    with pytest.raises(FeedUnavailable):
        get_kev(offline=True)


def test_kev_download_is_cached(fixtures, monkeypatch):
    calls = []
    payload = (fixtures / "kev-minimal.json").read_bytes()

    def fake_get(url, timeout=30):
        calls.append(url)
        return payload

    monkeypatch.setattr("ovtriage.feeds.cache.http_get", fake_get)
    assert len(get_kev()) == 2
    assert len(get_kev()) == 2
    assert len(calls) == 1
    assert len(get_kev(offline=True)) == 2


def test_epss_csv_plain_and_gzip(fixtures, tmp_path):
    plain = load_epss_csv(fixtures / "epss-minimal.csv")
    assert plain["CVE-2021-44228"].score == pytest.approx(0.9436)
    assert plain["CVE-2021-44228"].score_date == "2026-03-01"

    packed = tmp_path / "epss.csv.gz"
    packed.write_bytes(gzip.compress((fixtures / "epss-minimal.csv").read_bytes()))
    assert load_epss_csv(packed) == plain


def test_epss_local_file_filters_requested_cves(fixtures):
    scores = get_epss(["CVE-2018-15473", "CVE-2099-0001"], local_file=fixtures / "epss-minimal.csv")
    assert set(scores) == {"CVE-2018-15473"}


def test_epss_api_batches_and_cache(monkeypatch):
    requested = []

    def fake_get(url, timeout=30):
        requested.append(url)
        cves = url.split("cve=")[1].replace("%2C", ",").split(",")
        data = [
            {"cve": c, "epss": "0.5", "percentile": "0.9", "date": "2026-03-01"} for c in cves if c != "CVE-2026-0002"
        ]
        return json.dumps({"status": "OK", "status-code": 200, "data": data}).encode()

    monkeypatch.setattr(epss_module, "http_get", fake_get)
    cves = [f"CVE-2026-{i:04d}" for i in range(1, 251)]
    scores = get_epss(cves)
    assert len(requested) == 3
    assert len(scores) == 249
    assert "CVE-2026-0002" not in scores

    requested.clear()
    again = get_epss(cves[:10])
    assert requested == []
    assert len(again) == 9


def test_epss_api_failure_falls_back_to_cache(monkeypatch):
    def failing(url, timeout=30):
        raise FeedUnavailable("réseau coupé")

    monkeypatch.setattr(epss_module, "http_get", failing)
    assert get_epss(["CVE-2021-44228"]) == {}
