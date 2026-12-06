"""OS-Ken application: proactive, loop-free forwarding over the redundant core.

Pipeline (table numbers and priority bands come from config/policies.yaml):

  table ingress   host port:   ARP from the host's own MAC -> controller
                               IPv4 from its own MAC and IP -> push zone VLAN, goto transport
                               anything else -> drop (spoofing, counted)
                  router port: per trunk VLAN, ARP -> controller, IPv4 from r1 -> goto transport
                  core links:  tagged frames -> goto transport
                  table-miss: drop
  table transport (VLAN, eth_dst) -> [pop VLAN on the access port] output:<port on the tree>
                  table-miss: drop

Forwarding is scoped by VLAN, so a host can only reach MACs in its own zone;
every interzone flow has to go through r1 and its nftables policy.

Every rule carries a cookie whose top byte names the owning subsystem, so the
controller only ever modifies or deletes its own flows. The live state is
published atomically to $SENTINEL_STATE_DIR/topology.json for the SOC API.
"""

from __future__ import annotations

import json
import logging
import os
import threading
import time
from collections import deque
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from os_ken.base import app_manager
from os_ken.controller import ofp_event
from os_ken.controller.handler import (
    CONFIG_DISPATCHER,
    DEAD_DISPATCHER,
    MAIN_DISPATCHER,
    set_ev_cls,
)
from os_ken.lib import hub
from os_ken.lib.packet import arp, ether_types, ethernet, packet, vlan
from os_ken.ofproto import ofproto_v1_3

from sentinel.config import load_all
from sentinel.controller.graph import TopologyModel
from sentinel.controller.mitigation import POLL_S, MitigationWorker

LOG = logging.getLogger("sentinel.controller")
STATE_DIR = Path(os.environ.get("SENTINEL_STATE_DIR", "/var/lib/sentinel/state"))
PORT_AUDIT_GRACE_S = 10.0
EVENTS_LOG = Path(os.environ.get("SENTINEL_EVENTS_DIR", "/var/lib/sentinel/events"))
HOLD_DOWN_S = float(os.environ.get("SENTINEL_HOLD_DOWN_S", "3"))
# key -> (source, destination, routed through r1)
WATCHED_PATHS = {
    "t1->t2": ("t1", "t2", False),
    "t2->t1": ("t2", "t1", False),
    "u1->web1": ("u1", "web1", True),
    "ext1->web1": ("ext1", "web1", True),
}
SPOOF_EVENT_INTERVAL_S = 10.0


def _known(counter: int) -> int:
    """OpenFlow sets unsupported counters to all-ones (2**64 - 1): treat them as 0."""
    return 0 if counter >= 2**64 - 1 else counter


def utcnow() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class SentinelController(app_manager.OSKenApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        cfg = load_all()
        self.lab, self.policy = cfg.lab, cfg.policy
        self.of = self.policy.openflow
        self.model = TopologyModel(self.lab, hold_down_s=HOLD_DOWN_S)
        self.state_lock = threading.RLock()
        self.datapaths: dict[str, Any] = {}
        self.installed: dict[str, dict[tuple[int, str], tuple[int, bool]]] = {}
        self.port_audit: dict[str, dict[str, list[int]]] = {}
        self.port_stats: dict[str, dict[int, dict[str, float]]] = {}
        self.flow_counts: dict[str, dict[str, int]] = {}
        self.stats_at: dict[str, float] = {}
        self.flow_detail: dict[str, dict[str, dict[str, int]]] = {}
        self.stats_observed: dict[str, str] = {}
        self.event_log: deque[dict[str, Any]] = deque(maxlen=300)
        self.paths: dict[str, list[dict[str, Any]] | None] = {}
        self.pending_failure: dict[str, Any] | None = None
        self.counters = {
            "flow_mods": 0,
            "arp_replies": 0,
            "arp_refused": 0,
            "recomputes": 0,
            "errors": 0,
        }
        self.started_at = utcnow()
        self.settle_timer: Any = None
        self.barrier_batches: list[dict[str, Any]] = []
        STATE_DIR.mkdir(parents=True, exist_ok=True)
        EVENTS_LOG.mkdir(parents=True, exist_ok=True)
        self.host_at = {(h.switch, h.port): h for h in self.lab.hosts}
        self.host_by_ip = {str(h.ip): h for h in self.lab.hosts}
        self.spoof_seen: dict[tuple[str, int], float] = {}
        self.by_dpid = {s.dpid_int: s.name for s in self.lab.switches}
        self.emit("CONTROLLER_START", "info", message="controller started")
        self.mitigation = MitigationWorker(self)
        hub.spawn(self._stats_loop)
        hub.spawn(self._publish_loop)
        hub.spawn(self._mitigation_loop)

    # ================================================================== events out
    def emit(self, kind: str, severity: str, **fields: Any) -> dict[str, Any]:
        event = {"ts": utcnow(), "source": "controller", "kind": kind, "severity": severity}
        event.update(fields)
        with self.state_lock:
            self.event_log.append(event)
        try:
            with (EVENTS_LOG / "controller.jsonl").open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(event, sort_keys=True) + "\n")
        except OSError:
            LOG.exception("cannot append event log")
        LOG.info("%s %s", kind, {k: v for k, v in fields.items() if k != "message"})
        return event

    # ================================================================== flow helpers
    def cookie(self, subsystem: str, ident: int = 0) -> int:
        return self.of.cookies.cookie(subsystem, ident)

    def _flow(
        self, dp: Any, table: int, priority: int, match: Any, inst: list, cookie: int
    ) -> None:
        parser = dp.ofproto_parser
        dp.send_msg(
            parser.OFPFlowMod(
                datapath=dp,
                cookie=cookie,
                table_id=table,
                priority=priority,
                match=match,
                instructions=inst,
            )
        )
        self.counters["flow_mods"] += 1

    def _install_pipeline(self, dp: Any, name: str) -> None:
        ofp, parser = dp.ofproto, dp.ofproto_parser
        t, pr = self.of.tables, self.of.priorities
        fwd = pr.forwarding
        present = ofp.OFPVID_PRESENT
        # Start clean: remove every flow this controller could have left behind.
        dp.send_msg(
            parser.OFPFlowMod(
                datapath=dp,
                command=ofp.OFPFC_DELETE,
                table_id=ofp.OFPTT_ALL,
                out_port=ofp.OFPP_ANY,
                out_group=ofp.OFPG_ANY,
                match=parser.OFPMatch(),
            )
        )
        for table in (t.ingress, t.transport):
            self._flow(dp, table, pr.table_miss, parser.OFPMatch(), [], self.cookie("table_miss"))
        to_ctrl = [
            parser.OFPInstructionActions(
                ofp.OFPIT_APPLY_ACTIONS,
                [parser.OFPActionOutput(ofp.OFPP_CONTROLLER, ofp.OFPCML_NO_BUFFER)],
            )
        ]
        goto = parser.OFPInstructionGotoTable(t.transport)

        # Access ports: admit only the inventory host (MAC and IP), then tag it.
        for h in self.lab.hosts:
            if h.switch != name:
                continue
            vid = self.lab.zone_by_name[h.zone].vlan
            arp_match = parser.OFPMatch(
                in_port=h.port, eth_src=h.mac_address, eth_type=ether_types.ETH_TYPE_ARP
            )
            self._flow(dp, t.ingress, fwd.max, arp_match, to_ctrl, self.cookie("arp", h.port))
            ip_match = parser.OFPMatch(
                in_port=h.port,
                eth_src=h.mac_address,
                eth_type=ether_types.ETH_TYPE_IP,
                ipv4_src=str(h.ip),
            )
            tag = parser.OFPInstructionActions(
                ofp.OFPIT_APPLY_ACTIONS,
                [
                    parser.OFPActionPushVlan(ether_types.ETH_TYPE_8021Q),
                    parser.OFPActionSetField(vlan_vid=vid | present),
                ],
            )
            self._flow(
                dp, t.ingress, fwd.max - 1, ip_match, [tag, goto], self.cookie("forwarding", h.port)
            )
            # Anything else from this port is spoofed or unexpected: drop, counted.
            self._flow(
                dp,
                t.ingress,
                fwd.max - 2,
                parser.OFPMatch(in_port=h.port),
                [],
                self.cookie("security", h.port),
            )

        # Router trunk: r1's own MAC, routed VLANs only.
        r = self.lab.router
        if r.switch == name:
            for vid in r.trunk_vlans:
                base = {"in_port": r.port, "eth_src": r.mac, "vlan_vid": vid | present}
                self._flow(
                    dp,
                    t.ingress,
                    fwd.max,
                    parser.OFPMatch(eth_type=ether_types.ETH_TYPE_ARP, **base),
                    to_ctrl,
                    self.cookie("arp", r.port),
                )
                self._flow(
                    dp,
                    t.ingress,
                    fwd.max - 1,
                    parser.OFPMatch(eth_type=ether_types.ETH_TYPE_IP, **base),
                    [goto],
                    self.cookie("forwarding", r.port),
                )
            self._flow(
                dp,
                t.ingress,
                fwd.max - 2,
                parser.OFPMatch(in_port=r.port),
                [],
                self.cookie("security", r.port),
            )

        # Inter-switch links carry tagged frames only.
        for link in self.lab.links:
            for end in (link.a, link.b):
                if end.switch == name:
                    self._flow(
                        dp,
                        t.ingress,
                        fwd.min,
                        parser.OFPMatch(in_port=end.port, vlan_vid=(present, present)),
                        [goto],
                        self.cookie("forwarding", end.port),
                    )

    def _mac_flow(self, dp: Any, key: tuple[int, str], out: tuple[int, bool] | None) -> None:
        ofp, parser = dp.ofproto, dp.ofproto_parser
        t, pr = self.of.tables, self.of.priorities
        vid, mac = key
        ident = (vid << 40) | (int(mac.replace(":", ""), 16) & (2**40 - 1))
        match = parser.OFPMatch(vlan_vid=vid | ofp.OFPVID_PRESENT, eth_dst=mac)
        priority = (pr.forwarding.min + pr.forwarding.max) // 2
        if out is None:
            dp.send_msg(
                parser.OFPFlowMod(
                    datapath=dp,
                    command=ofp.OFPFC_DELETE_STRICT,
                    table_id=t.transport,
                    priority=priority,
                    out_port=ofp.OFPP_ANY,
                    out_group=ofp.OFPG_ANY,
                    match=match,
                )
            )
            self.counters["flow_mods"] += 1
            return
        port, pop = out
        actions = ([parser.OFPActionPopVlan()] if pop else []) + [parser.OFPActionOutput(port)]
        inst = [parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions)]
        self._flow(dp, t.transport, priority, match, inst, self.cookie("forwarding", ident))

    # ================================================================== reconcile
    def recompute(self, reason: str) -> None:
        """Bring every connected switch to the desired forwarding state (diff only)."""
        with self.state_lock:
            started = time.monotonic()
            desired = self.model.forwarding_tables()
            changes = 0
            waiting: dict[str, int] = {}
            for name, dp in self.datapaths.items():
                want = desired.get(name, {})
                have = self.installed.setdefault(name, {})
                before_count = changes
                for key, out in want.items():
                    if have.get(key) != out:
                        self._mac_flow(dp, key, out)
                        have[key] = out
                        changes += 1
                for key in [k for k in have if k not in want]:
                    self._mac_flow(dp, key, None)
                    del have[key]
                    changes += 1
                if changes > before_count:
                    # The barrier reply proves the switch processed every FlowMod before it.
                    barrier = dp.ofproto_parser.OFPBarrierRequest(dp)
                    dp.send_msg(barrier)
                    waiting[name] = barrier.xid
            if waiting:
                self.barrier_batches.append(
                    {
                        "reason": reason,
                        "sent_mono": time.monotonic(),
                        "detect_mono": self.pending_failure["mono"]
                        if self.pending_failure
                        else None,
                        "trigger": self.pending_failure["kind"] if self.pending_failure else None,
                        "waiting": waiting,
                        "switches": sorted(waiting),
                    }
                )
            self.counters["recomputes"] += 1
            before = self.paths
            self.paths = {k: self._path_json(*v) for k, v in WATCHED_PATHS.items()}
            elapsed_ms = round((time.monotonic() - started) * 1000, 2)
            if changes:
                fields: dict[str, Any] = {
                    "reason": reason,
                    "flow_changes": changes,
                    "compute_ms": elapsed_ms,
                }
                if self.pending_failure:
                    fields["since_detect_ms"] = round(
                        (time.monotonic() - self.pending_failure["mono"]) * 1000, 1
                    )
                    fields["trigger"] = self.pending_failure["kind"]
                    self.pending_failure = None
                for key, path in self.paths.items():
                    if before.get(key) != path:
                        fields.setdefault("paths", {})[key] = {
                            "before": [h["switch"] for h in before.get(key) or []],
                            "after": [h["switch"] for h in path or []],
                        }
                self.emit(
                    "PATHS_REPROGRAMMED",
                    "info",
                    message=f"{changes} forwarding rules updated ({reason})",
                    **fields,
                )
            # A failure is attributed only to the recompute it triggered.
            self.pending_failure = None
            self._schedule_settle()

    def _path_json(self, a: str, b: str, routed: bool) -> list[dict[str, Any]] | None:
        hops = self.model.routed_path(a, b) if routed else self.model.path(a, b)
        if hops is None:
            return None
        return [{"switch": h.switch, "in_port": h.in_port, "out_port": h.out_port} for h in hops]

    def _schedule_settle(self) -> None:
        deadline = self.model.next_settle_deadline()
        if deadline is None or self.settle_timer is not None:
            return
        delay = max(0.05, deadline - time.monotonic() + 0.05)

        def fire() -> None:
            with self.state_lock:
                self.settle_timer = None
            self.recompute("hold-down elapsed")

        self.settle_timer = hub.spawn_after(delay, fire)

    def _failure(self, kind: str) -> None:
        with self.state_lock:
            if self.pending_failure is None:
                self.pending_failure = {"kind": kind, "mono": time.monotonic()}

    # ================================================================== OpenFlow handlers
    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def on_features(self, ev: Any) -> None:
        dp = ev.msg.datapath
        name = self.by_dpid.get(dp.id)
        if name is None:
            self.emit(
                "UNKNOWN_DPID",
                "warning",
                dpid=f"{dp.id:016x}",
                message=f"switch {dp.id:016x} is not in the inventory; ignored",
            )
            return
        with self.state_lock:
            self.datapaths[name] = dp
            self.installed[name] = {}
        self._install_pipeline(dp, name)
        dp.send_msg(dp.ofproto_parser.OFPPortDescStatsRequest(dp, 0))

    @set_ev_cls(ofp_event.EventOFPPortDescStatsReply, MAIN_DISPATCHER)
    def on_port_desc(self, ev: Any) -> None:
        dp = ev.msg.datapath
        name = self.by_dpid.get(dp.id)
        if name is None:
            return
        ofp = dp.ofproto
        ports = {p.port_no: self._port_up(ofp, p) for p in ev.msg.body if p.port_no <= ofp.OFPP_MAX}
        with self.state_lock:
            self.model.switch_connected(name, ports)
            audit = self.model.port_audit(name, ports)
            self.port_audit[name] = audit
        self.emit(
            "SWITCH_UP",
            "info",
            switch=name,
            dpid=f"{dp.id:016x}",
            ports=len(ports),
            message=f"{name} connected with {len(ports)} ports",
        )
        if audit["missing"] or audit["unexpected"]:
            # Ports may still be appearing (e.g. the mirror tunnel is added right
            # after the bridge connects): only a mismatch that persists is reported.
            hub.spawn_after(PORT_AUDIT_GRACE_S, self._confirm_port_audit, name, dp)
        self.recompute(f"{name} connected")

    def _confirm_port_audit(self, name: str, dp: Any) -> None:
        with self.state_lock:
            if self.datapaths.get(name) is not dp:
                return  # switch reconnected or left meanwhile
            audit = self.port_audit.get(name) or {}
        if audit.get("missing") or audit.get("unexpected"):
            self.emit(
                "PORT_MISMATCH",
                "warning",
                switch=name,
                message=f"{name} ports differ from inventory",
                **audit,
            )

    def _port_kind(self, switch: str, port: int) -> str:
        """host | router | link | mirror | unknown, from the inventory."""
        if self.lab.neighbour(switch, port):
            return "link"
        if (self.lab.router.switch, self.lab.router.port) == (switch, port):
            return "router"
        if any((h.switch, h.port) == (switch, port) for h in self.lab.hosts):
            return "host"
        if port == self.lab.collection.mirror_port and self.lab.collection.tunnel_for(switch):
            return "mirror"
        return "unknown"

    @staticmethod
    def _port_up(ofp: Any, port: Any) -> bool:
        return not (port.state & ofp.OFPPS_LINK_DOWN) and not (port.config & ofp.OFPPC_PORT_DOWN)

    @set_ev_cls(ofp_event.EventOFPPortStatus, MAIN_DISPATCHER)
    def on_port_status(self, ev: Any) -> None:
        msg = ev.msg
        dp, ofp = msg.datapath, msg.datapath.ofproto
        name = self.by_dpid.get(dp.id)
        if name is None or msg.desc.port_no > ofp.OFPP_MAX:
            return
        port_no = msg.desc.port_no
        up = msg.reason != ofp.OFPPR_DELETE and self._port_up(ofp, msg.desc)
        with self.state_lock:
            changed = self.model.port_changed(name, port_no, up)
            if msg.reason == ofp.OFPPR_DELETE:
                self.model.switches[name].ports.pop(port_no, None)
            if msg.reason in (ofp.OFPPR_ADD, ofp.OFPPR_DELETE):
                # ports added after the handshake (e.g. the mirror tunnel) are re-audited
                self.port_audit[name] = self.model.port_audit(name, self.model.switches[name].ports)
        if not changed:
            return  # duplicate notification: dedup, no recompute
        if port_no == self.lab.collection.mirror_port and self.lab.collection.tunnel_for(name):
            # Output-only mirror tunnel: never part of forwarding, so no failure, no recompute.
            self.emit(
                "MIRROR_PORT_UP" if up else "MIRROR_PORT_DOWN",
                "info" if up else "warning",
                switch=name,
                port=port_no,
                message=f"{name} mirror tunnel port {'up' if up else 'down'}",
            )
            return
        peer = self.lab.neighbour(name, msg.desc.port_no)
        link = next(
            (
                lk.id
                for lk in self.lab.links
                if (name, msg.desc.port_no) in ((lk.a.switch, lk.a.port), (lk.b.switch, lk.b.port))
            ),
            None,
        )
        if not up:
            self._failure("PORT_DOWN")
        self.emit(
            "PORT_UP" if up else "PORT_DOWN",
            "info" if up else "warning",
            switch=name,
            port=msg.desc.port_no,
            link=link,
            peer=f"{peer[0]}:{peer[1]}" if peer else None,
            message=f"{name} port {msg.desc.port_no} {'up' if up else 'down'}"
            + (f" (link {link})" if link else ""),
        )
        self.recompute(f"{name}:{msg.desc.port_no} {'up' if up else 'down'}")

    @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, DEAD_DISPATCHER])
    def on_state_change(self, ev: Any) -> None:
        dp = ev.datapath
        if ev.state != DEAD_DISPATCHER or dp.id is None:
            return
        name = self.by_dpid.get(dp.id)
        with self.state_lock:
            if name is None or self.datapaths.get(name) is not dp:
                return  # stale connection of a switch that already reconnected
            del self.datapaths[name]
            self.installed.pop(name, None)
            self.model.switch_disconnected(name)
        self._release_barriers(name)
        self._failure("SWITCH_DOWN")
        self.emit(
            "SWITCH_DOWN",
            "critical",
            switch=name,
            dpid=f"{dp.id:016x}",
            message=f"{name} disconnected; removed from the graph",
        )
        self.recompute(f"{name} down")

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def on_packet_in(self, ev: Any) -> None:
        msg = ev.msg
        dp = msg.datapath
        name = self.by_dpid.get(dp.id)
        pkt = packet.Packet(msg.data)
        a = pkt.get_protocol(arp.arp)
        if name is None or a is None or a.opcode != arp.ARP_REQUEST:
            return
        in_port = msg.match["in_port"]
        tag = pkt.get_protocol(vlan.vlan)
        vid = tag.vid if tag else None
        target_mac = self._arp_answer(name, in_port, vid, a)
        if target_mac is None:
            with self.state_lock:
                self.counters["arp_refused"] += 1
            return
        eth = pkt.get_protocol(ethernet.ethernet)
        reply = packet.Packet()
        if vid is None:
            reply.add_protocol(
                ethernet.ethernet(ethertype=ether_types.ETH_TYPE_ARP, dst=eth.src, src=target_mac)
            )
        else:  # reply on the router trunk, in the VLAN of the request
            reply.add_protocol(
                ethernet.ethernet(ethertype=ether_types.ETH_TYPE_8021Q, dst=eth.src, src=target_mac)
            )
            reply.add_protocol(vlan.vlan(vid=vid, ethertype=ether_types.ETH_TYPE_ARP))
        reply.add_protocol(
            arp.arp(
                opcode=arp.ARP_REPLY,
                src_mac=target_mac,
                src_ip=a.dst_ip,
                dst_mac=a.src_mac,
                dst_ip=a.src_ip,
            )
        )
        reply.serialize()
        parser, ofp = dp.ofproto_parser, dp.ofproto
        dp.send_msg(
            parser.OFPPacketOut(
                datapath=dp,
                buffer_id=ofp.OFP_NO_BUFFER,
                in_port=ofp.OFPP_CONTROLLER,
                actions=[parser.OFPActionOutput(in_port)],
                data=reply.data,
            )
        )
        with self.state_lock:
            self.counters["arp_replies"] += 1

    def _arp_answer(self, switch: str, in_port: int, vid: int | None, a: Any) -> str | None:
        """Proxy ARP from the inventory, scoped to the asker's VLAN.

        A host learns the MACs of its own zone and of its gateway (r1); r1
        learns the hosts of the VLAN it asks on. Nothing else is answered, so
        no host can even address a machine of another zone directly.
        """
        r = self.lab.router
        host = self.host_at.get((switch, in_port))
        if host is not None:
            if a.src_mac != host.mac_address or a.src_ip != str(host.ip):
                self._spoof(switch, in_port, a)
                return None
            zone = self.lab.zone_by_name[host.zone]
            if zone.gateway is not None and a.dst_ip == str(zone.gateway):
                return r.mac
            target = self.host_by_ip.get(a.dst_ip)
            return target.mac_address if target and target.zone == host.zone else None
        if (switch, in_port) == (r.switch, r.port) and vid in r.trunk_vlans:
            zone = self.lab.zone_by_vlan[vid]
            if a.src_ip != str(zone.gateway):
                self._spoof(switch, in_port, a)
                return None
            target = self.host_by_ip.get(a.dst_ip)
            return target.mac_address if target and target.zone == zone.name else None
        return None

    def _spoof(self, switch: str, port: int, a: Any) -> None:
        now = time.monotonic()
        with self.state_lock:
            last = self.spoof_seen.get((switch, port), 0.0)
            if now - last < SPOOF_EVENT_INTERVAL_S:
                return
            self.spoof_seen[(switch, port)] = now
        self.emit(
            "ARP_SPOOF",
            "warning",
            switch=switch,
            port=port,
            claimed_mac=a.src_mac,
            claimed_ip=a.src_ip,
            message=f"ARP from {switch}:{port} claims {a.src_ip}/{a.src_mac} (not the host)",
        )

    @set_ev_cls(ofp_event.EventOFPBarrierReply, MAIN_DISPATCHER)
    def on_barrier(self, ev: Any) -> None:
        name = self.by_dpid.get(ev.msg.datapath.id)
        done = []
        with self.state_lock:
            for batch in self.barrier_batches:
                if batch["waiting"].get(name) == ev.msg.xid:
                    del batch["waiting"][name]
                    batch.setdefault("replied", {})[name] = round(
                        (time.monotonic() - batch["sent_mono"]) * 1000, 2
                    )
                    if not batch["waiting"]:
                        done.append(batch)
            for batch in done:
                self.barrier_batches.remove(batch)
            # Batches whose switch vanished mid-way can never complete.
            now = time.monotonic()
            self.barrier_batches = [b for b in self.barrier_batches if now - b["sent_mono"] < 10]
        self._confirmed(done)

    def _release_barriers(self, name: str) -> None:
        """A switch that disconnects will never answer: stop waiting for it."""
        done = []
        with self.state_lock:
            for batch in self.barrier_batches:
                if batch["waiting"].pop(name, None) is not None:
                    batch.setdefault("unconfirmed", []).append(name)
                    if not batch["waiting"]:
                        done.append(batch)
            for batch in done:
                self.barrier_batches.remove(batch)
        self._confirmed(done)

    def _confirmed(self, done: list[dict[str, Any]]) -> None:
        for batch in done:
            now = time.monotonic()
            lost = batch.get("unconfirmed", [])
            confirmed = [s for s in batch["switches"] if s not in lost]
            if not confirmed:
                continue
            fields: dict[str, Any] = {
                "reason": batch["reason"],
                "switches": confirmed,
                "confirm_ms": round((now - batch["sent_mono"]) * 1000, 2),
                "per_switch_ms": batch.get("replied", {}),
            }
            if lost:
                fields["disconnected"] = lost
            if batch["detect_mono"] is not None:
                fields["since_detect_ms"] = round((now - batch["detect_mono"]) * 1000, 1)
                fields["trigger"] = batch["trigger"]
            self.emit(
                "FLOWS_CONFIRMED",
                "info",
                message=f"{len(confirmed)} switches confirmed rules ({batch['reason']})",
                **fields,
            )

    @set_ev_cls(ofp_event.EventOFPErrorMsg, MAIN_DISPATCHER)
    def on_error(self, ev: Any) -> None:
        msg = ev.msg
        name = self.by_dpid.get(msg.datapath.id, f"{msg.datapath.id:016x}")
        with self.state_lock:
            self.counters["errors"] += 1
        self.mitigation.on_error(msg.xid, f"type={msg.type} code={msg.code}")
        self.emit(
            "OPENFLOW_ERROR",
            "warning",
            switch=name,
            message=f"OpenFlow error type={msg.type} code={msg.code}",
        )

    # ================================================================== telemetry
    def _stats_loop(self) -> None:
        interval = self.lab.openflow.stats_interval_s
        while True:
            hub.sleep(interval)
            with self.state_lock:
                dps = list(self.datapaths.values())
            for dp in dps:
                parser, ofp = dp.ofproto_parser, dp.ofproto
                dp.send_msg(parser.OFPPortStatsRequest(dp, 0, ofp.OFPP_ANY))
                dp.send_msg(
                    parser.OFPFlowStatsRequest(
                        dp, table_id=ofp.OFPTT_ALL, out_port=ofp.OFPP_ANY, out_group=ofp.OFPG_ANY
                    )
                )

    @set_ev_cls(ofp_event.EventOFPPortStatsReply, MAIN_DISPATCHER)
    def on_port_stats(self, ev: Any) -> None:
        name = self.by_dpid.get(ev.msg.datapath.id)
        if name is None:
            return
        now = time.monotonic()
        with self.state_lock:
            table = self.port_stats.setdefault(name, {})
            for s in ev.msg.body:
                if s.port_no > ev.msg.datapath.ofproto.OFPP_MAX:
                    continue
                prev = table.get(s.port_no)
                rx_bps = tx_bps = 0.0
                if prev:
                    dt = now - prev["t"]
                    if dt > 0:
                        # Counters going backwards mean a reset: clamp to zero.
                        rx_bps = max(0.0, (_known(s.rx_bytes) - prev["rx_bytes"]) * 8 / dt)
                        tx_bps = max(0.0, (_known(s.tx_bytes) - prev["tx_bytes"]) * 8 / dt)
                table[s.port_no] = {
                    "t": now,
                    "rx_errors": _known(s.rx_errors),
                    "tx_errors": _known(s.tx_errors),
                    "rx_bytes": _known(s.rx_bytes),
                    "tx_bytes": _known(s.tx_bytes),
                    "rx_packets": _known(s.rx_packets),
                    "tx_packets": _known(s.tx_packets),
                    "rx_dropped": _known(s.rx_dropped),
                    "tx_dropped": _known(s.tx_dropped),
                    "rx_bps": round(rx_bps, 1),
                    "tx_bps": round(tx_bps, 1),
                }
            self.stats_at[name] = now
            self.stats_observed[name] = utcnow()

    # ================================================================== mitigation (phase 6)
    def _mitigation_loop(self) -> None:
        while True:
            hub.sleep(POLL_S)
            try:
                self.mitigation.tick()
            except Exception:  # the worker must never take the controller down
                LOG.exception("mitigation worker tick failed")

    @set_ev_cls(ofp_event.EventOFPFlowRemoved, MAIN_DISPATCHER)
    def on_flow_removed(self, ev: Any) -> None:
        self.mitigation.on_removed(ev.msg)

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def on_flow_stats(self, ev: Any) -> None:
        if self.mitigation.on_stats(ev.msg.xid, ev.msg.body):
            return  # a targeted verification query, not a full-table sample
        name = self.by_dpid.get(ev.msg.datapath.id)
        if name is None:
            return
        counts: dict[str, int] = {}
        detail: dict[str, dict[str, int]] = {}
        for f in ev.msg.body:
            owner = self.of.cookies.owner(f.cookie) or "foreign"
            counts[owner] = counts.get(owner, 0) + 1
            d = detail.setdefault(owner, {"flows": 0, "packets": 0, "bytes": 0})
            d["flows"] += 1
            d["packets"] += _known(f.packet_count)
            d["bytes"] += _known(f.byte_count)
            t = detail.setdefault(f"table:{f.table_id}", {"flows": 0, "packets": 0, "bytes": 0})
            t["flows"] += 1
            t["packets"] += _known(f.packet_count)
            t["bytes"] += _known(f.byte_count)
        with self.state_lock:
            self.flow_counts[name] = counts
            self.flow_detail[name] = detail
            expected = len(self.installed.get(name, {}))
        if counts.get("forwarding", 0) - 1 != expected:  # minus the goto-transport rule
            LOG.debug("%s forwarding flows %s != expected %s", name, counts, expected)

    # ================================================================== state publication
    def snapshot(self) -> dict[str, Any]:
        with self.state_lock:
            now = time.monotonic()
            interval = self.lab.openflow.stats_interval_s
            used = self.model.links_in_use()
            switches = []
            for s in self.lab.switches:
                st = self.model.switches[s.name]
                age = now - self.stats_at[s.name] if s.name in self.stats_at else None
                telemetry = (
                    "offline"
                    if not st.connected
                    else "fresh"
                    if age is not None and age <= 2.5 * interval
                    else "stale"
                )
                stats = self.port_stats.get(s.name, {})
                switches.append(
                    {
                        "name": s.name,
                        "dpid": s.dpid,
                        "role": s.role,
                        "description": s.description,
                        "connected": st.connected,
                        "telemetry": telemetry,
                        "ports": [
                            {
                                "no": no,
                                "up": p.up,
                                "kind": self._port_kind(s.name, no),
                                "rx_dropped": stats.get(no, {}).get("rx_dropped", 0),
                                "tx_dropped": stats.get(no, {}).get("tx_dropped", 0),
                                "rx_errors": stats.get(no, {}).get("rx_errors", 0),
                                "tx_errors": stats.get(no, {}).get("tx_errors", 0),
                                "rx_bps": stats.get(no, {}).get("rx_bps", 0.0),
                                "tx_bps": stats.get(no, {}).get("tx_bps", 0.0),
                                "rx_packets": stats.get(no, {}).get("rx_packets", 0),
                                "tx_packets": stats.get(no, {}).get("tx_packets", 0),
                            }
                            for no, p in sorted(st.ports.items())
                        ],
                        "flows": self.flow_counts.get(s.name, {}) if st.connected else {},
                        "flow_stats": self.flow_detail.get(s.name, {}) if st.connected else {},
                        "stats_observed_at": self.stats_observed.get(s.name),
                        "stats_age_s": round(age, 2) if age is not None else None,
                        "port_audit": self.port_audit.get(s.name),
                    }
                )
            links = []
            for lk in self.lab.links:
                sa = self.port_stats.get(lk.a.switch, {}).get(lk.a.port, {})
                sb = self.port_stats.get(lk.b.switch, {}).get(lk.b.port, {})
                links.append(
                    {
                        "id": lk.id,
                        "a": {"switch": lk.a.switch, "port": lk.a.port},
                        "b": {"switch": lk.b.switch, "port": lk.b.port},
                        "cost": lk.cost,
                        "state": self.model.link_state(lk),
                        "in_use": lk.id in used,
                        "bps": max(sa.get("tx_bps", 0.0), sb.get("tx_bps", 0.0)),
                    }
                )
            hosts = [
                {
                    "name": h.name,
                    "zone": h.zone,
                    "ip": str(h.ip),
                    "mac": h.mac_address,
                    "switch": h.switch,
                    "port": h.port,
                    "role": h.role,
                    "attached": self.model.host_attached(h),
                }
                for h in self.lab.hosts
            ]
            return {
                "schema": 1,
                "generated_at": utcnow(),
                "controller": {
                    "started_at": self.started_at,
                    "listen": f"{self.lab.management.controller.host}:"
                    f"{self.lab.management.controller.port}",
                    "openflow": self.lab.openflow.version,
                    "hold_down_s": self.model.hold_down_s,
                    "counters": dict(self.counters),
                },
                "switches": switches,
                "links": links,
                "hosts": hosts,
                "zones": [
                    {
                        "name": z.name,
                        "vlan": z.vlan,
                        "subnet": str(z.subnet),
                        "access_switch": z.access_switch,
                        "simulated": z.simulated,
                        "diagnostic": z.diagnostic,
                    }
                    for z in self.lab.zones
                ],
                "paths": self.paths,
                "events": list(self.event_log)[-100:],
            }

    def _publish_loop(self) -> None:
        target = STATE_DIR / "topology.json"
        while True:
            try:
                data = json.dumps(self.snapshot(), separators=(",", ":"))
                tmp = target.with_suffix(".tmp")
                tmp.write_text(data, encoding="utf-8")
                os.replace(tmp, target)
            except Exception:  # never let publication kill the controller
                LOG.exception("state publication failed")
            hub.sleep(1)
