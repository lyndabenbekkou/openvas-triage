import pytest

from ovtriage.inventory import InventoryError, load_inventory
from ovtriage.policy import PolicyError, load_policy


def test_inventory_accepts_accents_and_case(fixtures):
    assets = load_inventory(fixtures / "inventaire-minimal.csv")
    assert assets["10.0.0.5"].exposure == "internet"
    assert assets["10.0.0.5"].criticality == "haute"
    assert assets["10.0.0.6"].exposure == "isole"
    assert assets["10.0.0.6"].owner == "Équipe infra"


def test_inventory_rejects_unknown_values(tmp_path):
    path = tmp_path / "inv.csv"
    path.write_text("ip,exposition,criticite\n10.0.0.1,dmz,haute\n", encoding="utf-8")
    with pytest.raises(InventoryError, match="ligne 2"):
        load_inventory(path)


def test_inventory_rejects_duplicates(tmp_path):
    path = tmp_path / "inv.csv"
    path.write_text("ip,exposition,criticite\n10.0.0.1,interne,haute\n10.0.0.1,interne,basse\n", encoding="utf-8")
    with pytest.raises(InventoryError, match="déjà déclarée"):
        load_inventory(path)


def test_inventory_requires_ip_column(tmp_path):
    path = tmp_path / "inv.csv"
    path.write_text("adresse,exposition\n10.0.0.1,interne\n", encoding="utf-8")
    with pytest.raises(InventoryError):
        load_inventory(path)


def test_default_policy():
    policy = load_policy()
    assert policy.sla_days == {"P1": 7, "P2": 30, "P3": 90, "P4": 180}
    assert policy.epss_high == 0.5
    assert policy.use_kev_due_date is False


def test_custom_policy(tmp_path):
    path = tmp_path / "politique.toml"
    path.write_text("[seuils]\nepss_eleve = 0.3\n[delais]\nP1 = 3\n", encoding="utf-8")
    policy = load_policy(path)
    assert policy.epss_high == 0.3
    assert policy.sla_days["P1"] == 3
    assert policy.sla_days["P2"] == 30


@pytest.mark.parametrize(
    "content",
    [
        "[seuils]\nepss_eleve = 0.05\nepss_moyen = 0.1\n",
        "[delais]\nP1 = 60\nP2 = 30\n",
        "[seuils]\nqod_minimum = 150\n",
        "[seuils\n",
    ],
)
def test_invalid_policies(tmp_path, content):
    path = tmp_path / "politique.toml"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(PolicyError):
        load_policy(path)
