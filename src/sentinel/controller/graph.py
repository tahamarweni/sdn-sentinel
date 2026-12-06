"""Topology model and path computation (pure Python, no OpenFlow imports).

The graph is built from the validated lab inventory and then corrected by
what the switches report: a switch is usable only while connected, a link only
while both of its ports are up *and* have been up for the hold-down period
(hysteresis against flapping). Forwarding is a shortest-path tree rooted at
each destination's switch, scoped by VLAN, so every installed rule set is
loop-free by construction and needs no flooding over the redundant graph.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

import networkx as nx

from sentinel.config.schema import Host, LabConfig, Link

Clock = Callable[[], float]


@dataclass
class PortState:
    up: bool = False
    since: float = 0.0
    seen: bool = False  # reported by the switch (PortDesc / PortStatus)


@dataclass
class SwitchState:
    connected: bool = False
    since: float = 0.0
    ports: dict[int, PortState] = field(default_factory=dict)


@dataclass(frozen=True)
class Endpoint:
    name: str
    vlan: int
    mac: str
    switch: str
    port: int
    tagged: bool  # True on a trunk (router): the VLAN tag is kept on delivery


@dataclass(frozen=True)
class Hop:
    switch: str
    in_port: int | None
    out_port: int


class TopologyModel:
    """Live view of the fabric; every mutation returns whether paths changed."""

    def __init__(self, lab: LabConfig, hold_down_s: float = 3.0, clock: Clock = time.monotonic):
        self.lab = lab
        self.hold_down_s = hold_down_s
        self.clock = clock
        self.switches: dict[str, SwitchState] = {s.name: SwitchState() for s in lab.switches}
        self.hosts = [h for h in lab.hosts]

    # ------------------------------------------------------------------ events
    def switch_connected(self, name: str, ports: dict[int, bool]) -> None:
        now = self.clock()
        st = self.switches[name]
        st.connected, st.since = True, now
        st.ports = {no: PortState(up=up, since=now, seen=True) for no, up in ports.items()}

    def switch_disconnected(self, name: str) -> None:
        st = self.switches[name]
        st.connected, st.since = False, self.clock()
        for p in st.ports.values():
            p.up = False

    def port_changed(self, name: str, port: int, up: bool) -> bool:
        """Record a PortStatus; returns True if the state actually changed."""
        st = self.switches[name]
        p = st.ports.setdefault(port, PortState())
        p.seen = True
        if p.up == up:
            return False
        p.up, p.since = up, self.clock()
        return True

    # ------------------------------------------------------------------ queries
    def port_usable(self, switch: str, port: int, now: float | None = None) -> bool:
        st = self.switches[switch]
        p = st.ports.get(port)
        if not st.connected or p is None or not p.up:
            return False
        now = self.clock() if now is None else now
        # A port that came up after the switch connected must stay up for the
        # hold-down period before traffic is moved back onto it.
        return not (p.since > st.since and now - p.since < self.hold_down_s)

    def link_state(self, link: Link, now: float | None = None) -> str:
        """up | down | disabled | settling (up, inside hold-down)."""
        if not link.enabled:
            return "disabled"
        a, b = link.a, link.b
        sa, sb = self.switches[a.switch], self.switches[b.switch]
        pa, pb = sa.ports.get(a.port), sb.ports.get(b.port)
        if not (sa.connected and sb.connected and pa and pb and pa.up and pb.up):
            return "down"
        if self.port_usable(a.switch, a.port, now) and self.port_usable(b.switch, b.port, now):
            return "up"
        return "settling"

    def next_settle_deadline(self) -> float | None:
        """When the earliest settling port becomes usable (to schedule a recompute)."""
        now = self.clock()
        deadlines = [
            p.since + self.hold_down_s
            for st in self.switches.values()
            if st.connected
            for p in st.ports.values()
            if p.up and p.since > st.since and p.since + self.hold_down_s > now
        ]
        return min(deadlines) if deadlines else None

    def graph(self) -> nx.Graph:
        now = self.clock()
        g = nx.Graph()
        g.add_nodes_from(n for n, st in self.switches.items() if st.connected)
        for link in self.lab.links:
            if self.link_state(link, now) == "up":
                g.add_edge(
                    link.a.switch,
                    link.b.switch,
                    weight=link.cost,
                    ports={link.a.switch: link.a.port, link.b.switch: link.b.port},
                    id=link.id,
                )
        return g

    def host_attached(self, host: Host) -> bool:
        return self.port_usable(host.switch, host.port)

    # ------------------------------------------------------------------ endpoints
    def endpoints(self) -> list[Endpoint]:
        """Every (VLAN, MAC) the fabric delivers to.

        Hosts sit on untagged access ports (the tag is pushed on ingress and
        popped on delivery). The router sits on an 802.1Q trunk and is reached
        with the tag kept, once per routed VLAN, with one MAC for all of them.
        """
        out = [
            Endpoint(
                h.name, self.lab.zone_by_name[h.zone].vlan, h.mac_address, h.switch, h.port, False
            )
            for h in self.hosts
        ]
        r = self.lab.router
        out += [Endpoint(r.name, v, r.mac, r.switch, r.port, True) for v in r.trunk_vlans]
        return out

    def _location(self, name: str) -> tuple[str, int]:
        if name == self.lab.router.name:
            return self.lab.router.switch, self.lab.router.port
        h = self.lab.host_by_name[name]
        return h.switch, h.port

    # ------------------------------------------------------------------ forwarding
    def forwarding_tables(self) -> dict[str, dict[tuple[int, str], tuple[int, bool]]]:
        """switch -> {(VLAN, destination MAC) -> (output port, pop VLAN tag)}.

        Each destination gets a shortest-path tree rooted at its switch
        (Dijkstra on link costs, deterministic tie-break on switch name).
        Forwarding is scoped by VLAN: a frame can only reach a MAC inside its
        own VLAN, so crossing zones requires going through the router.
        """
        g = self.graph()
        tables: dict[str, dict[tuple[int, str], tuple[int, bool]]] = {n: {} for n in g.nodes}
        trees: dict[str, dict[str, list[str]]] = {}
        for ep in self.endpoints():
            root = ep.switch
            if root not in g or not self.port_usable(root, ep.port):
                continue
            key = (ep.vlan, ep.mac)
            tables[root][key] = (ep.port, not ep.tagged)
            tree = trees.setdefault(root, self._paths_to(g, root))
            for sw, path in tree.items():
                if sw == root:
                    continue
                nxt = path[-2]  # path is root ... sw; traffic flows sw -> nxt
                tables[sw][key] = (g.edges[sw, nxt]["ports"][sw], False)
        return tables

    @staticmethod
    def _paths_to(g: nx.Graph, root: str) -> dict[str, list[str]]:
        # Sorting adjacency makes equal-cost choices reproducible.
        h = nx.Graph()
        h.add_nodes_from(sorted(g.nodes))
        h.add_edges_from(sorted((min(u, v), max(u, v), d) for u, v, d in g.edges(data=True)))
        return nx.single_source_dijkstra_path(h, root, weight="weight")

    def path(self, src: str, dst: str) -> list[Hop] | None:
        """The hop-by-hop L2 path the installed rules give between two endpoints."""
        (a_sw, a_port), (b_sw, b_port) = self._location(src), self._location(dst)
        if not (self.port_usable(a_sw, a_port) and self.port_usable(b_sw, b_port)):
            return None
        g = self.graph()
        if a_sw not in g or b_sw not in g:
            return None
        paths = self._paths_to(g, b_sw)
        if a_sw not in paths:
            return None
        switches = list(reversed(paths[a_sw]))  # a_sw ... b_sw
        hops: list[Hop] = []
        in_port: int | None = a_port
        for i, sw in enumerate(switches):
            if i == len(switches) - 1:
                hops.append(Hop(sw, in_port, b_port))
            else:
                ports = g.edges[sw, switches[i + 1]]["ports"]
                hops.append(Hop(sw, in_port, ports[sw]))
                in_port = ports[switches[i + 1]]
        return hops

    def routed_path(self, src: str, dst: str) -> list[Hop] | None:
        """End-to-end path between hosts of different zones: src -> r1 -> dst."""
        first, second = self.path(src, self.lab.router.name), self.path(self.lab.router.name, dst)
        if first is None or second is None:
            return None
        return first + second

    def links_in_use(self) -> set[str]:
        """Link ids carried by at least one installed shortest-path tree."""
        g = self.graph()
        used: set[str] = set()
        # Only host-to-host paths count: trees also reach transit-only switches
        # (e.g. the backup core) that no traffic actually enters.
        roots = {
            ep.switch
            for ep in self.endpoints()
            if ep.switch in g and self.port_usable(ep.switch, ep.port)
        }
        for root in roots:
            for dst, path in self._paths_to(g, root).items():
                if dst not in roots:
                    continue
                for u, v in zip(path, path[1:], strict=False):
                    used.add(g.edges[u, v]["id"])
        return used

    def expected_ports(self, switch: str) -> set[int]:
        """Ports the inventory says must exist on a switch."""
        ports = {h.port for h in self.hosts if h.switch == switch}
        if self.lab.router.switch == switch:
            ports.add(self.lab.router.port)
        if self.lab.collection.tunnel_for(switch):
            ports.add(self.lab.collection.mirror_port)
        for link in self.lab.links:
            for end in (link.a, link.b):
                if end.switch == switch:
                    ports.add(end.port)
        return ports

    def port_audit(self, switch: str, reported: Iterable[int]) -> dict[str, list[int]]:
        """Compare the switch's PortDesc with the inventory (spec 3.4)."""
        expected = self.expected_ports(switch)
        reported = set(reported)
        return {
            "missing": sorted(expected - reported),
            "unexpected": sorted(reported - expected),
        }
