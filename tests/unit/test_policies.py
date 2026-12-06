import copy
from pathlib import Path

import pytest
import yaml

from sentinel.config import load_all
from sentinel.config.policies import PolicyConfig
from sentinel.config.scenarios import ScenarioCatalogue

ROOT = Path(__file__).resolve().parents[2] / "config"


@pytest.fixture(scope="module")
def cfg():
    return load_all()


@pytest.fixture(scope="module")
def raw_policy() -> dict:
    return yaml.safe_load((ROOT / "policies.yaml").read_text())


@pytest.fixture(scope="module")
def raw_scenarios() -> dict:
    return yaml.safe_load((ROOT / "scenarios.yaml").read_text())


def mutate(raw, fn):
    data = copy.deepcopy(raw)
    fn(data)
    return data


def test_repository_configs_are_consistent(cfg):
    assert len(cfg.scenarios.scenarios) == 15
    assert len(cfg.policy.firewall.rules) == 11


@pytest.mark.parametrize(
    ("src", "dst", "proto", "port", "verdict"),
    [
        ("u1", "web1", "tcp", 443, "allow"),
        ("u1", "db1", "tcp", 5432, "deny"),
        ("ext1", "app1", "icmp", None, "deny"),
        ("ext1", "dns1", "udp", 53, "allow"),
        ("admin1", "db1", "tcp", 22, "allow"),
        ("admin1", "u1", "tcp", 22, "deny"),
        ("u1", "u2", "icmp", None, "allow"),  # intrazone: switched, not routed
        ("web1", "app1", "tcp", 80, "deny"),  # DMZ cannot reach servers
    ],
)
def test_policy_matrix(cfg, src, dst, proto, port, verdict):
    assert cfg.policy.evaluate(cfg.lab, src, dst, proto, port)[0] == verdict


def test_cookies_round_trip(cfg):
    cookies = cfg.policy.openflow.cookies
    c = cookies.cookie("mitigation", 42)
    assert cookies.owner(c) == "mitigation"
    assert c & ~cookies.mask() == 42
    assert cookies.owner(cookies.cookie("forwarding", 7)) == "forwarding"


def test_critical_targets_cover_gateways_and_management(cfg):
    ips = {str(i) for i in cfg.policy.critical_ips(cfg.lab)}
    assert {"10.10.30.53", "10.10.20.1", "192.168.56.20", "192.168.56.10"} <= ips
    assert "10.10.20.10" not in ips  # app1 may be protected by a mitigation


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda d: d["firewall"]["rules"][0].update(ports=[8080]), "does not listen"),
        (lambda d: d["firewall"]["rules"][0].update(priority=250), "outside security band"),
        (lambda d: d["firewall"]["rules"][0].update(dst=["nope"]), "unknown zone or host"),
        (lambda d: d["firewall"]["rules"][-1].update(enabled=True), "disabled at rest"),
        (lambda d: d["firewall"]["probes"].__delitem__(slice(0, 2)), "FW-010: no conformance"),
        (lambda d: d["firewall"]["probes"][4].update(expect="allow"), "expected allow"),
        (lambda d: d["openflow"]["priorities"]["security"].update(min=90), "disjoint"),
        (lambda d: d["openflow"]["cookies"]["subsystems"].update(arp=0x10), "unique"),
        (lambda d: d["mitigation"].update(max_timeout_s=600), "less than or equal"),
        (lambda d: d["firewall"]["rules"][1].update(ports=[1]), "take no ports"),
    ],
)
def test_invalid_policies_are_rejected(cfg, raw_policy, change, message):
    with pytest.raises(ValueError, match=message):
        PolicyConfig.model_validate(mutate(raw_policy, change)).check_against(cfg.lab)


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda d: d["scenarios"].pop(), "exactly the 15"),
        (lambda d: d["scenarios"][0]["flows"][0].update(dst="8.8.8.8"), "unknown host"),
        (lambda d: d["scenarios"][3]["bounds"].update(rate_pps=50_000), "pps limit"),
        (lambda d: d["scenarios"][1]["flows"][0].update(dst="web1", port=80), "expects deny"),
        (lambda d: d["scenarios"][11]["fault"].update(link="s0-s9"), "unknown link"),
        (lambda d: d["scenarios"][5]["expected"].update(action="RATE_LIMIT"), "not enabled"),
        (lambda d: d["scenarios"][11].pop("fault"), "declare a fault"),
    ],
)
def test_invalid_scenarios_are_rejected(cfg, raw_scenarios, change, message):
    with pytest.raises(ValueError, match=message):
        ScenarioCatalogue.model_validate(mutate(raw_scenarios, change)).check_against(
            cfg.lab, cfg.policy
        )
