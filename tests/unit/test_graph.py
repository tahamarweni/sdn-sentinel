import pytest

from sentinel.config import load_lab_config
from sentinel.controller.graph import TopologyModel


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


@pytest.fixture
def lab():
    return load_lab_config()


@pytest.fixture
def model(lab):
    clock = Clock()
    m = TopologyModel(lab, hold_down_s=3.0, clock=clock)
    m.test_clock = clock
    for s in lab.switches:
        m.switch_connected(s.name, {p: True for p in m.expected_ports(s.name)})
    return m


def names(hops):
    return [h.switch for h in hops]


def test_preferred_path_uses_core_a(model):
    hops = model.path("t1", "t2")
    assert names(hops) == ["s1", "s0", "s5"]
    assert [(h.in_port, h.out_port) for h in hops] == [(20, 1), (1, 5), (1, 20)]


def test_tables_are_loop_free(model, lab):
    tables = model.forwarding_tables()
    for ep in model.endpoints():
        for start in tables:
            sw, seen = start, set()
            while True:
                assert sw not in seen, f"loop towards {ep.name} vlan {ep.vlan} at {sw}"
                seen.add(sw)
                port, pop = tables[sw][(ep.vlan, ep.mac)]
                if (sw, port) == (ep.switch, ep.port):
                    assert pop is not ep.tagged  # tag popped only towards access ports
                    break
                assert not pop
                sw, _ = lab.neighbour(sw, port)


def test_forwarding_is_scoped_by_vlan(model, lab):
    tables = model.forwarding_tables()
    web1 = lab.host_by_name["web1"]
    keys = {k for k in tables["s1"] if k[1] == web1.mac_address}
    assert keys == {(30, web1.mac_address)}  # a USERS frame (VLAN 10) cannot reach web1
    router_keys = {k for k in tables["s1"] if k[1] == lab.router.mac}
    assert router_keys == {(v, lab.router.mac) for v in lab.router.trunk_vlans}
    assert tables["s2"][(10, lab.router.mac)] == (3, False)  # trunk keeps the tag


def test_routed_path_goes_through_r1(model):
    hops = model.routed_path("u1", "web1")
    assert [h.switch for h in hops] == ["s1", "s0", "s2", "s2", "s0", "s3"]
    assert hops[2].out_port == 3 and hops[3].in_port == 3


def test_link_failure_reroutes_via_core_b(model):
    assert model.port_changed("s1", 1, up=False)
    assert names(model.path("t1", "t2")) == ["s1", "s6", "s5"]
    assert "s0-s1" not in model.links_in_use()


def test_core_switch_failure(model, lab):
    model.switch_disconnected("s0")
    assert names(model.path("t1", "t2")) == ["s1", "s6", "s5"]
    tables = model.forwarding_tables()
    assert "s0" not in tables
    # every access switch now sends remote traffic to s6 (port 2)
    assert tables["s1"][(99, lab.host_by_name["t2"].mac_address)] == (2, False)


def test_recovery_waits_for_hold_down(model):
    model.port_changed("s1", 1, up=False)
    model.test_clock.t += 10
    model.port_changed("s1", 1, up=True)
    assert model.link_state(next(lk for lk in model.lab.links if lk.id == "s0-s1")) == "settling"
    assert names(model.path("t1", "t2")) == ["s1", "s6", "s5"]
    assert model.next_settle_deadline() == pytest.approx(model.test_clock.t + 3)
    model.test_clock.t += 3.1
    assert names(model.path("t1", "t2")) == ["s1", "s0", "s5"]


def test_disabled_core_interconnect_is_never_used(model):
    assert "s0-s6" not in model.links_in_use()


def test_backup_core_is_standby_while_core_a_is_healthy(model):
    used = model.links_in_use()
    assert {f"s0-s{i}" for i in range(1, 6)} <= used
    assert not any(link.startswith("s6-") for link in used)


def test_unreachable_when_both_uplinks_fail(model):
    model.port_changed("s1", 1, up=False)
    model.port_changed("s1", 2, up=False)
    assert model.path("t1", "t2") is None


def test_port_audit(model):
    assert model.port_audit("s2", [1, 2, 3, 11, 12, 13]) == {"missing": [], "unexpected": []}
    assert model.port_audit("s1", [1, 11, 12, 13, 20, 99]) == {"missing": [2], "unexpected": [99]}
