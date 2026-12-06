"""Multi-window behavioural features per source IP (spec 7.1).

Packets from both GRE sensors are deduplicated (a routed packet is mirrored
once per VLAN leg, and during a switchover both cores may copy it), then
counted into one-second bins per source. Every `window_s` seconds each source
that sent something gets one feature vector: the last 5 s, plus 30 s and
120 s lookbacks for slow behaviours (slow scans, lateral movement), plus the
load on the destinations it talks to (several sources hitting one server).

The policy verdict of each initiation (TCP SYN, UDP datagram, ICMP echo
request) comes from config/policies.yaml, the same matrix r1 enforces, so a
denied attempt is counted even though r1 drops it after the sensor saw it.
"""

from __future__ import annotations

import ipaddress
import math
from collections import Counter, OrderedDict, defaultdict
from dataclasses import dataclass, field
from typing import Any

from sentinel.config.policies import PolicyConfig
from sentinel.config.schema import LabConfig
from sentinel.detect.packets import ICMP, TCP, UDP, Packet

# Feature catalogue, in model column order. Suffix = lookback in seconds.
FEATURES: list[str] = [
    "pps_5",
    "bps_5",
    "mean_size_5",
    "pps_std_5",
    "tcp_share_5",
    "udp_share_5",
    "icmp_share_5",
    "syn_rate_5",
    "syn_ports_5",
    "synack_ratio_5",
    "rst_in_ratio_5",
    "rst_out_ratio_5",
    "payload_ratio_5",
    "icmp_req_rate_5",
    "icmp_reply_ratio_5",
    "udp_pps_5",
    "udp_bps_5",
    "n_dsts_5",
    "denied_5",
    "denied_dsts_5",
    "ssh_syn_5",
    "dst_syn_rate_5",
    "dst_syn_sources_5",
    "pps_30",
    "syn_rate_30",
    "syn_ports_30",
    "synack_ratio_30",
    "n_dsts_30",
    "denied_30",
    "denied_dsts_30",
    "ssh_syn_30",
    "icmp_req_rate_30",
    "udp_pps_30",
    "syn_120",
    "syn_ports_120",
    "n_dsts_120",
    "denied_dsts_120",
]

SSH_PORT = 22


@dataclass(slots=True)
class Bin:
    """One source, one second."""

    pkts: int = 0
    bytes: int = 0
    tcp: int = 0
    udp: int = 0
    icmp: int = 0
    syn: int = 0
    payload_pkts: int = 0
    rst_out: int = 0
    synack_in: int = 0
    rst_in: int = 0
    icmp_req: int = 0
    icmp_rep_in: int = 0
    udp_bytes: int = 0
    ssh_syn: int = 0
    denied: int = 0
    dsts: set[str] = field(default_factory=set)
    syn_ports: set[tuple[str, int]] = field(default_factory=set)
    syn_dsts: set[str] = field(default_factory=set)
    denied_dsts: set[str] = field(default_factory=set)
    dst_pkts: Counter = field(default_factory=Counter)
    dport_pkts: Counter = field(default_factory=Counter)
    ifaces: set[str] = field(default_factory=set)


@dataclass(slots=True)
class DstBin:
    """One destination, one second: SYNs received and from whom."""

    syn: int = 0
    sources: set[str] = field(default_factory=set)


@dataclass(slots=True)
class Denied:
    ts: float
    src: str
    dst: str
    proto: str
    port: int | None
    rule: str
    iface: str


class Aggregator:
    def __init__(
        self,
        lab: LabConfig,
        policy: PolicyConfig,
        window_s: int = 5,
        dedup_s: float = 1.0,
        horizon_s: int = 120,
    ) -> None:
        self.lab, self.policy = lab, policy
        self.window_s, self.dedup_s, self.horizon_s = window_s, dedup_s, horizon_s
        routed = [h for h in lab.hosts if not lab.zone_by_name[h.zone].diagnostic]
        self.ip_host = {str(h.ip): h.name for h in routed}
        self.zones = [(z.subnet, z.name) for z in lab.zones if not z.diagnostic]
        self.seen: OrderedDict[tuple, float] = OrderedDict()
        self.src_bins: dict[str, dict[int, Bin]] = defaultdict(dict)
        self.dst_bins: dict[str, dict[int, DstBin]] = defaultdict(dict)
        self.verdicts: dict[tuple, tuple[str, str]] = {}
        self.denied_events: list[Denied] = []
        self.stats = Counter()

    # ------------------------------------------------------------------ helpers
    def zone(self, ip: str | None) -> str | None:
        if not ip:
            return None
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        return next((name for net, name in self.zones if addr in net), None)

    def _verdict(self, src: str, dst: str, proto: str, port: int | None) -> tuple[str, str]:
        key = (src, dst, proto, port)
        if key not in self.verdicts:
            s, d = self.ip_host.get(src), self.ip_host.get(dst)
            if s is None or d is None:
                self.verdicts[key] = ("allow", "not-routed")
            else:
                self.verdicts[key] = self.policy.evaluate(self.lab, s, d, proto, port)
        return self.verdicts[key]

    def _bin(self, ip: str, sec: int) -> Bin:
        b = self.src_bins[ip].get(sec)
        if b is None:
            b = self.src_bins[ip][sec] = Bin()
        return b

    # ------------------------------------------------------------------ ingest
    def add(self, p: Packet) -> bool:
        """Count one mirrored packet; False when it is a copy already counted."""
        key = p.dedup_key()
        while self.seen:
            k, t = next(iter(self.seen.items()))
            if t >= p.ts - self.dedup_s:
                break
            self.seen.popitem(last=False)
        if key in self.seen:
            self.stats["copies"] += 1
            return False
        self.seen[key] = p.ts
        if p.src not in self.ip_host:
            self.stats["ignored"] += 1  # probes (TEST zone), gateways, management
            return True
        self.stats["packets"] += 1
        sec = int(p.ts)
        b = self._bin(p.src, sec)
        b.pkts += 1
        b.bytes += p.length
        b.dsts.add(p.dst)
        b.dst_pkts[p.dst] += 1
        b.ifaces.add(p.iface)
        initiation: tuple[str, int | None] | None = None
        if p.proto == TCP:
            b.tcp += 1
            b.dport_pkts[p.dport] += 1
            if p.payload:
                b.payload_pkts += 1
            if p.syn:
                b.syn += 1
                b.syn_ports.add((p.dst, p.dport))
                b.syn_dsts.add(p.dst)
                if p.dport == SSH_PORT:
                    b.ssh_syn += 1
                d = self.dst_bins[p.dst].setdefault(sec, DstBin())
                d.syn += 1
                d.sources.add(p.src)
                initiation = ("tcp", p.dport)
            elif p.synack and p.dst in self.ip_host:
                self._bin(p.dst, sec).synack_in += 1
            if p.rst:
                b.rst_out += 1
                if p.dst in self.ip_host:
                    self._bin(p.dst, sec).rst_in += 1
        elif p.proto == UDP:
            b.udp += 1
            b.udp_bytes += p.length
            b.dport_pkts[p.dport] += 1
            if not p.sport < 1024 <= p.dport:  # a service answering is not an initiation
                initiation = ("udp", p.dport)
        elif p.proto == ICMP:
            b.icmp += 1
            if p.icmp_type == 8:
                b.icmp_req += 1
                initiation = ("icmp", None)
            elif p.icmp_type == 0 and p.dst in self.ip_host:
                self._bin(p.dst, sec).icmp_rep_in += 1
        if initiation and p.dst in self.ip_host:
            verdict, rule = self._verdict(p.src, p.dst, *initiation)
            if verdict == "deny":
                b.denied += 1
                b.denied_dsts.add(p.dst)
                self.denied_events.append(Denied(p.ts, p.src, p.dst, *initiation, rule, p.iface))
        return True

    # ------------------------------------------------------------------ windows
    def windows(self, t_end: int) -> list[dict[str, Any]]:
        """Feature vectors for the window [t_end - window_s, t_end), then prune."""
        out = []
        w = self.window_s
        for src, bins in list(self.src_bins.items()):
            recent = [bins.get(s) for s in range(t_end - w, t_end)]
            if not any(b and b.pkts for b in recent):
                continue
            out.append(self._features(src, bins, t_end))
        self.prune(t_end - self.horizon_s)
        return out

    def prune(self, before: int) -> None:
        for table in (self.src_bins, self.dst_bins):
            for ip in list(table):
                for sec in [s for s in table[ip] if s < before]:
                    del table[ip][sec]
                if not table[ip]:
                    del table[ip]
        if len(self.verdicts) > 100_000:
            self.verdicts.clear()

    def _features(self, src: str, bins: dict[int, Bin], t: int) -> dict[str, Any]:
        def span(seconds: int) -> list[Bin]:
            return [b for s in range(t - seconds, t) if (b := bins.get(s)) is not None]

        def total(bs: list[Bin], attr: str) -> int:
            return sum(getattr(b, attr) for b in bs)

        def union(bs: list[Bin], attr: str) -> set:
            out: set = set()
            for b in bs:
                out |= getattr(b, attr)
            return out

        def ratio(num: float, den: float, empty: float) -> float:
            return round(num / den, 4) if den else empty

        b5, b30, b120 = span(5), span(30), span(120)
        pkts5 = total(b5, "pkts")
        syn5, syn30 = total(b5, "syn"), total(b30, "syn")
        per_sec = [bins[s].pkts if s in bins else 0 for s in range(t - 5, t)]
        mean = pkts5 / 5
        # Load on the servers this source opens connections to (all sources).
        dst_rate, dst_sources = 0.0, 0
        for dst in union(b5, "syn_dsts"):
            dbins = [d for s in range(t - 5, t) if (d := self.dst_bins.get(dst, {}).get(s))]
            rate = sum(d.syn for d in dbins) / 5
            if rate > dst_rate:
                dst_rate = rate
                dst_sources = len(set().union(*(d.sources for d in dbins)))
        feats = {
            "pps_5": pkts5 / 5,
            "bps_5": total(b5, "bytes") * 8 / 5,
            "mean_size_5": ratio(total(b5, "bytes"), pkts5, 0.0),
            "pps_std_5": round(math.sqrt(sum((x - mean) ** 2 for x in per_sec) / 5), 4),
            "tcp_share_5": ratio(total(b5, "tcp"), pkts5, 0.0),
            "udp_share_5": ratio(total(b5, "udp"), pkts5, 0.0),
            "icmp_share_5": ratio(total(b5, "icmp"), pkts5, 0.0),
            "syn_rate_5": syn5 / 5,
            "syn_ports_5": len(union(b5, "syn_ports")),
            "synack_ratio_5": ratio(total(b5, "synack_in"), syn5, 1.0),
            "rst_in_ratio_5": min(ratio(total(b5, "rst_in"), syn5, 0.0), 10.0),
            "rst_out_ratio_5": min(ratio(total(b5, "rst_out"), syn5, 0.0), 10.0),
            "payload_ratio_5": min(ratio(total(b5, "payload_pkts"), syn5, 1.0), 10.0),
            "icmp_req_rate_5": total(b5, "icmp_req") / 5,
            "icmp_reply_ratio_5": ratio(total(b5, "icmp_rep_in"), total(b5, "icmp_req"), 1.0),
            "udp_pps_5": total(b5, "udp") / 5,
            "udp_bps_5": total(b5, "udp_bytes") * 8 / 5,
            "n_dsts_5": len(union(b5, "dsts")),
            "denied_5": total(b5, "denied"),
            "denied_dsts_5": len(union(b5, "denied_dsts")),
            "ssh_syn_5": total(b5, "ssh_syn"),
            "dst_syn_rate_5": dst_rate,
            "dst_syn_sources_5": dst_sources,
            "pps_30": total(b30, "pkts") / 30,
            "syn_rate_30": syn30 / 30,
            "syn_ports_30": len(union(b30, "syn_ports")),
            "synack_ratio_30": ratio(total(b30, "synack_in"), syn30, 1.0),
            "n_dsts_30": len(union(b30, "dsts")),
            "denied_30": total(b30, "denied"),
            "denied_dsts_30": len(union(b30, "denied_dsts")),
            "ssh_syn_30": total(b30, "ssh_syn"),
            "icmp_req_rate_30": total(b30, "icmp_req") / 30,
            "udp_pps_30": total(b30, "udp") / 30,
            "syn_120": total(b120, "syn"),
            "syn_ports_120": len(union(b120, "syn_ports")),
            "n_dsts_120": len(union(b120, "dsts")),
            "denied_dsts_120": len(union(b120, "denied_dsts")),
        }
        dst_counts: Counter = Counter()
        port_counts: Counter = Counter()
        for b in b5:
            dst_counts.update(b.dst_pkts)
            port_counts.update(b.dport_pkts)
        top_dst = dst_counts.most_common(1)[0][0] if dst_counts else None
        return {
            "ts_end": t,
            "src_ip": src,
            "src_host": self.ip_host.get(src),
            "src_zone": self.zone(src),
            "top_dst": top_dst,
            "top_dst_zone": self.zone(top_dst),
            "top_dport": port_counts.most_common(1)[0][0] if port_counts else None,
            "sensors": sorted(union(b5, "ifaces")),
            "features": {k: round(float(v), 4) for k, v in feats.items()},
        }
