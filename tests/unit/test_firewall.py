import pytest

from sentinel.config import load_all
from sentinel.lab.firewall import parse_counters, render_ruleset, router_commands, router_interfaces


@pytest.fixture(scope="module")
def cfg():
    return load_all()


def test_router_interfaces_match_routed_zones(cfg):
    subs = router_interfaces(cfg.lab)
    assert [s.name for s in subs] == [f"r1-eth0.{v}" for v in (10, 20, 30, 40, 50)]
    assert subs[0].address == "10.10.10.1/24"
    cmds = router_commands(cfg.lab)
    assert "sysctl -qw net.ipv4.ip_forward=1" in cmds
    assert "ip link add link r1-eth0 name r1-eth0.30 type vlan id 30" in cmds


def test_ruleset_order_and_content(cfg):
    text = render_ruleset(cfg.lab, cfg.policy)
    fwd = text[text.index("chain forward") :]
    assert "policy drop" in fwd
    # descending priority: FW-041 (190) before FW-030 (180) before FW-010 (150) before FW-060 (140)
    order = [
        fwd.index(f'comment "{r}"') for r in ("FW-041", "FW-030", "FW-010", "FW-060", "default")
    ]
    assert order == sorted(order)
    assert fwd.index("established") < order[0]
    assert "FW-900" not in text  # temporary exception is disabled at rest
    line = next(ln for ln in fwd.splitlines() if 'comment "FW-010"' in ln)
    assert "ip saddr { 10.10.10.11, 10.10.10.12, 10.10.10.13 }" in line
    assert "ip daddr { 10.10.30.10 }" in line and "tcp dport { 80, 443 } counter accept" in line
    deny = next(ln for ln in fwd.splitlines() if 'comment "FW-030"' in ln)
    assert deny.rstrip().endswith('counter drop comment "FW-030"')
    log = next(ln for ln in fwd.splitlines() if 'comment "FW-030-log"' in ln)
    assert "limit rate" in log and 'log prefix "SENTINEL FW-030 DROP "' in log
    assert " drop" not in log and " accept" not in log  # log rule has no verdict
    assert fwd.index('"FW-030-log"') < fwd.index('comment "FW-030"')
    assert 'iifname "r1-eth0.10" ip saddr != 10.10.10.0/24' in fwd
    assert "10.10.99" not in text  # diagnostic zone is never routed


def test_parse_counters():
    data = {
        "nftables": [
            {"metainfo": {}},
            {
                "rule": {
                    "comment": "FW-010",
                    "expr": [{"match": {}}, {"counter": {"packets": 3, "bytes": 180}}],
                }
            },
            {"rule": {"comment": "default", "expr": [{"counter": {"packets": 1, "bytes": 60}}]}},
        ]
    }
    assert parse_counters(data) == {
        "FW-010": {"packets": 3, "bytes": 180},
        "default": {"packets": 1, "bytes": 60},
    }
