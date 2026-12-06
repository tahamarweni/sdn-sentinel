import copy
from pathlib import Path

import pytest
import yaml

from sentinel.config.schema import LabConfig, load_lab_config

CONFIG = Path(__file__).resolve().parents[2] / "config" / "lab.yaml"


@pytest.fixture(scope="module")
def raw() -> dict:
    return yaml.safe_load(CONFIG.read_text())


def mutate(raw: dict, fn) -> dict:
    data = copy.deepcopy(raw)
    fn(data)
    return data


def test_repository_config_is_valid():
    cfg = load_lab_config(CONFIG)
    assert len(cfg.switches) == 7
    assert {s.name for s in cfg.switches} == {f"s{i}" for i in range(7)}
    assert len([h for h in cfg.hosts if not cfg.zone_by_name[h.zone].diagnostic]) == 12


def test_deterministic_macs():
    cfg = load_lab_config(CONFIG)
    assert cfg.host_by_name["u1"].mac_address == "02:00:0a:0a:0a:0b"
    assert cfg.host_by_name["ext1"].mac_address == "02:00:ac:10:32:0a"


def test_neighbour_lookup():
    cfg = load_lab_config(CONFIG)
    assert cfg.neighbour("s1", 1) == ("s0", 1)
    assert cfg.neighbour("s6", 3) == ("s3", 2)
    assert cfg.neighbour("s1", 11) is None


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda d: d["switches"][1].update(dpid="0000000000000001"), "duplicate dpid"),
        (lambda d: d["hosts"][0].update(ip="10.10.20.99"), "not in zone USERS"),
        (lambda d: d["hosts"][1].update(port=11), "already used"),
        (lambda d: d["hosts"][1].update(ip="10.10.10.11"), "duplicate host ip"),
        (lambda d: d["hosts"][0].update(switch="s2", port=40), "lives on s1"),
        (lambda d: d["zones"][1].update(subnet="10.10.10.0/24", gateway="10.10.10.1"), "overlap"),
        (lambda d: d["links"].pop(5), "dual-homed"),
        (lambda d: d["router"].update(trunk_vlans=[10, 20]), "router trunk"),
        (lambda d: d["management"]["soc"].update(bind="0.0.0.0"), "loopback"),  # noqa: S104
        (lambda d: d["hosts"][0].update(color="red"), "Extra inputs"),
        (lambda d: d["switches"][0].update(dpid="1"), "String should match"),
    ],
)
def test_invalid_configs_are_rejected(raw, change, message):
    with pytest.raises(ValueError, match=message):
        LabConfig.model_validate(mutate(raw, change))
