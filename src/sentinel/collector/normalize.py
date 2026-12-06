"""Normalization of detection inputs into the internal event schema (spec 6.2).

Pure functions, no I/O. Every event carries its provenance: which sensor
captured it (capture_interface -> capture_source_switch), which VLAN leg it
was seen on, which zones are involved, and whether it belongs to a labelled
synthetic test run. `confidence` stays null for signatures and thresholds:
it is never invented.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import uuid
from datetime import UTC, datetime
from typing import Any

from sentinel.config.schema import LabConfig

SCHEMA_VERSION = 1
SEVERITY = {1: "high", 2: "medium", 3: "low", 4: "info"}
DEDUP_WINDOW_S = 2.0

# Controller events that are security-relevant, with their normalized meaning.
CONTROLLER_SECURITY = {
    "ARP_SPOOF": ("ARP_SPOOF", "SPOOFING", "high"),
    "PORT_MISMATCH": ("INVENTORY_DRIFT", "INTEGRITY", "low"),
    "UNKNOWN_DPID": ("ROGUE_SWITCH", "INTEGRITY", "high"),
    # Availability detector (spec 7.1): loss of a switch or of an inter-switch link.
    "SWITCH_DOWN": ("SWITCH_DOWN", "AVAILABILITY", "high"),
    "LINK_DOWN": ("LINK_DOWN", "AVAILABILITY", "medium"),
}

# Behavioural detector classes -> normalized event types (aligned with the
# `sentinel_event` metadata of the Suricata lab rules).
DETECTOR_EVENT = {
    "PORT_SCAN": "SCAN_SUSPECTED",
    "ICMP_FLOOD": "ICMP_RATE_ANOMALY",
    "SYN_ANOMALY": "SYN_RATE_ANOMALY",
    "UDP_ANOMALY": "UDP_RATE_ANOMALY",
    "LATERAL_MOVEMENT": "LATERAL_MOVEMENT_SUSPECTED",
    "BRUTE_FORCE": "SSH_BRUTE_FORCE_SUSPECTED",
    "DISTRIBUTED_LOAD": "DISTRIBUTED_LOAD",
    "POLICY_VIOLATION": "POLICY_DENIED",
}


def parse_ts(value: str) -> float:
    """Suricata writes +0000 offsets and microseconds; the controller writes Z."""
    v = value.replace("Z", "+00:00")
    if len(v) > 5 and v[-5] in "+-" and v[-3] != ":":
        v = v[:-2] + ":" + v[-2:]
    return datetime.fromisoformat(v).timestamp()


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class Attribution:
    """Inventory lookups: sensor -> switch, IP -> zone/host."""

    def __init__(self, lab: LabConfig) -> None:
        self.lab = lab
        self.iface_switch = {t.vm2_iface: t.switch for t in lab.collection.tunnels}
        self.dpid = {s.name: s.dpid for s in lab.switches}
        self.zones = [(z.subnet, z.name) for z in lab.zones]
        self.hosts = {str(h.ip): h.name for h in lab.hosts}

    def zone(self, ip: str | None) -> str | None:
        if not ip:
            return None
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        if addr == self.lab.management.vm2.mgmt_ip or addr == self.lab.management.vm1.mgmt_ip:
            return "MANAGEMENT"
        return next((name for net, name in self.zones if addr in net), None)


def fingerprint(*parts: Any) -> str:
    return hashlib.sha1("|".join(str(p) for p in parts).encode()).hexdigest()[:20]  # noqa: S324


def _meta(alert: dict[str, Any], key: str) -> str | None:
    values = (alert.get("metadata") or {}).get(key)
    return values[0] if values else None


def from_suricata(eve: dict[str, Any], attr: Attribution) -> dict[str, Any] | None:
    """EVE `alert` record -> normalized event (None for other record types)."""
    if eve.get("event_type") != "alert":
        return None
    a = eve["alert"]
    iface = eve.get("in_iface")
    switch = attr.iface_switch.get(iface)
    src, dst = eve.get("src_ip"), eve.get("dest_ip")
    src_zone, dst_zone = attr.zone(src), attr.zone(dst)
    vlans = eve.get("vlan") or []
    ts = parse_ts(eve["timestamp"])
    proto = eve.get("proto")
    sid = a.get("signature_id")
    return {
        "event_id": str(uuid.uuid4()),
        "timestamp": iso(ts),
        "ts": ts,
        "schema_version": SCHEMA_VERSION,
        "source": "suricata",
        "scenario_id": None,
        "test_run_id": None,
        "is_synthetic": False,
        "switch_id": switch,
        "dpid": attr.dpid.get(switch) if switch else None,
        "zone": dst_zone,
        "src_zone": src_zone,
        "dst_zone": dst_zone,
        "src_ip": src,
        "dst_ip": dst,
        "src_port": eve.get("src_port"),
        "dst_port": eve.get("dest_port"),
        "protocol": proto,
        "vlan": vlans[0] if vlans else None,
        "event_type": _meta(a, "sentinel_event") or "IDS_ALERT",
        "classification": _meta(a, "sentinel_class") or "SIGNATURE",
        "confidence": None,
        "severity": SEVERITY.get(a.get("severity", 3), "low"),
        "signature_id": sid,
        "signature": a.get("signature"),
        "capture_interface": iface,
        "capture_source_switch": switch,
        "community_id": eve.get("community_id"),
        # Same signature, same endpoints: copies of one frame seen on two VLAN
        # legs (routed hairpin through r1) or by both core sensors collapse here.
        "fingerprint": fingerprint("suricata", sid, src, dst, proto, eve.get("dest_port")),
        "evidence": {
            "category": a.get("category"),
            "gid": a.get("gid"),
            "rev": a.get("rev"),
            "suricata_action": a.get("action"),
            "flow_id": eve.get("flow_id"),
            "src_host": attr.hosts.get(src or ""),
            "dst_host": attr.hosts.get(dst or ""),
            "app_proto": eve.get("app_proto"),
            "captures": [{"iface": iface, "switch": switch, "vlan": vlans[0] if vlans else None}],
        },
        "action": "LOG_ONLY",
    }


def from_controller(event: dict[str, Any], attr: Attribution) -> dict[str, Any] | None:
    kind = event.get("kind", "")
    if kind == "PORT_DOWN":
        if not event.get("link"):
            return None  # host or router port: not an inter-switch link
        kind = "LINK_DOWN"
    mapped = CONTROLLER_SECURITY.get(kind)
    if mapped is None:
        return None
    event_type, classification, severity = mapped
    switch = event.get("switch")
    ts = parse_ts(event["ts"])
    src_ip = event.get("claimed_ip")
    evidence = {k: v for k, v in event.items() if k not in ("ts", "source", "kind", "severity")}
    return {
        "event_id": str(uuid.uuid4()),
        "timestamp": iso(ts),
        "ts": ts,
        "schema_version": SCHEMA_VERSION,
        "source": "controller",
        "scenario_id": None,
        "test_run_id": None,
        "is_synthetic": False,
        "switch_id": switch,
        "dpid": attr.dpid.get(switch) if switch else event.get("dpid"),
        "zone": attr.zone(src_ip),
        "src_zone": attr.zone(src_ip),
        "dst_zone": None,
        "src_ip": src_ip,
        "dst_ip": None,
        "src_port": None,
        "dst_port": None,
        "protocol": "ARP" if event_type == "ARP_SPOOF" else None,
        "vlan": None,
        "event_type": event_type,
        "classification": classification,
        "confidence": None,
        "severity": severity,
        "signature_id": None,
        "signature": event.get("message")
        or (f"link {event.get('link')} down" if kind == "LINK_DOWN" else None),
        "capture_interface": None,
        "capture_source_switch": switch,
        "community_id": None,
        "fingerprint": fingerprint("controller", event_type, switch, event.get("port"), src_ip),
        "evidence": evidence,
        "action": "LOG_ONLY",
    }


def _detector_text(event: dict[str, Any]) -> str:
    det = event.get("detector", "")
    if det.startswith("threshold:"):
        crossed = ", ".join(
            f"{k} {v.get('observed')}" for k, v in (event.get("thresholds") or {}).items()
        )
        return f"Threshold {det.split(':', 1)[1]}: {crossed}"
    if det.startswith("ml:"):
        return (
            f"Model {det.split(':', 1)[1]}: {event['classification']} (p={event.get('confidence')})"
        )
    if det == "policy":
        port = f"/{event.get('dst_port')}" if event.get("dst_port") else ""
        return f"Denied by policy ({event.get('rule')}): {event.get('protocol')}{port}"
    return det


def from_detector(event: dict[str, Any], attr: Attribution) -> dict[str, Any] | None:
    """Behavioural detector record (DETECTION / POLICY_DENIED) -> normalized event."""
    if event.get("kind") not in ("DETECTION", "POLICY_DENIED"):
        return None
    cls = event["classification"]
    ts = float(event["ts"])
    src, dst = event.get("src_ip"), event.get("dst_ip")
    sensors = event.get("sensors") or []
    iface = sensors[0] if sensors else None
    switch = attr.iface_switch.get(iface) if iface else None
    proto = event.get("protocol")
    evidence = {
        k: v
        for k, v in event.items()
        if k in ("detector", "window_end", "thresholds", "features", "rule", "sensors")
    }
    evidence["captures"] = [
        {"iface": i, "switch": attr.iface_switch.get(i), "vlan": None} for i in sensors
    ]
    evidence["src_host"] = attr.hosts.get(src or "")
    evidence["dst_host"] = attr.hosts.get(dst or "")
    return {
        "event_id": str(uuid.uuid4()),
        "timestamp": iso(ts),
        "ts": ts,
        "schema_version": SCHEMA_VERSION,
        "source": "detector",
        "scenario_id": None,
        "test_run_id": None,
        "is_synthetic": False,
        "switch_id": switch,
        "dpid": attr.dpid.get(switch) if switch else None,
        "zone": attr.zone(dst),
        "src_zone": attr.zone(src),
        "dst_zone": attr.zone(dst),
        "src_ip": src,
        "dst_ip": dst,
        "src_port": None,
        "dst_port": event.get("dst_port"),
        "protocol": proto.upper() if proto else None,
        "vlan": None,
        "event_type": DETECTOR_EVENT.get(cls, cls),
        "classification": cls,
        "confidence": event.get("confidence"),
        "severity": event.get("severity", "medium"),
        "signature_id": None,
        "signature": _detector_text(event),
        "capture_interface": iface,
        "capture_source_switch": switch,
        "community_id": None,
        "fingerprint": fingerprint(
            "detector", event.get("detector"), src, dst, cls, event.get("dst_port")
        ),
        "evidence": evidence,
        "action": "LOG_ONLY",
    }


def label(event: dict[str, Any], runs: list[dict[str, Any]], grace_s: float = 10.0) -> None:
    """Tag an event with the synthetic test run that explains it, if any.

    A run matches when the event's endpoints are one of the run's pairs (either
    direction) and its timestamp falls inside the run plus a grace period, for
    alerts emitted at the end of a threshold window. When several runs match
    (back-to-back tests between the same hosts), the most recent run that had
    started is the one that produced the traffic.
    """
    pair = frozenset((event.get("src_ip"), event.get("dst_ip")))
    best = None
    for r in runs:
        pairs = r.get("pairs") or [(r["src_ip"], r["dst_ip"])]
        if pair not in {frozenset(p) for p in pairs}:
            continue
        end = (r["ended_at"] or event["ts"]) + grace_s
        if not r["started_at"] - 1 <= event["ts"] <= end:
            continue
        if r["started_at"] > event["ts"] + 1:
            continue
        if best is None or r["started_at"] > best["started_at"]:
            best = r
    if best is not None:
        event["scenario_id"] = best["scenario_id"]
        event["test_run_id"] = best["test_run_id"]
        event["is_synthetic"] = True


def row(event: dict[str, Any]) -> dict[str, Any]:
    """Event -> SQLite row values."""
    out = dict(event)
    out["is_synthetic"] = int(bool(event["is_synthetic"]))
    out["evidence"] = json.dumps(event["evidence"], separators=(",", ":"), default=str)
    out["last_seen"] = event["ts"]
    out["copies"] = 1
    return out


def sensor_state(
    *,
    iface_up: bool,
    suricata_up: bool,
    mirror_attached: bool | None,
    switch_alive: bool | None,
    pps: float | None,
    seconds_since_packet: float | None,
    idle_after_s: float = 15.0,
    min_active_pps: float = 1.0,
) -> tuple[str, str]:
    """ACTIVE | STANDBY | OFFLINE, with the reason.

    OFFLINE means the sensor cannot see traffic (spec 6.1: distinguish "no
    traffic" from "sensor unavailable"): VM2 interface down, Suricata not
    running, or the mirror detached on VM1. STANDBY means the sensor works but
    the core is carrying nothing (e.g. the backup core in nominal state, or a
    failed core switch).
    """
    if not iface_up:
        return "OFFLINE", "VM2 capture interface down"
    if not suricata_up:
        return "OFFLINE", "Suricata not running"
    if mirror_attached is False:
        return "OFFLINE", "mirror detached on VM1"
    if mirror_attached is None:
        return "OFFLINE", "lab agent unreachable: mirror state unknown"
    if (
        seconds_since_packet is not None
        and seconds_since_packet <= idle_after_s
        and (pps or 0) >= min_active_pps
    ):
        return "ACTIVE", f"{pps:.0f} packets/s mirrored"
    if switch_alive is False:
        return "STANDBY", "core switch down: nothing to mirror"
    return "STANDBY", "no traffic on this core"
