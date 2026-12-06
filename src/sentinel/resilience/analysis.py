"""Pure analysis of a resilience experiment (no I/O, fully unit-tested).

Inputs: the lab agent's execution record (actual step timestamps, precision
probe samples, flow-table snapshots) and the controller events of the same
window. Outputs: per-repetition metrics (t0, t_detect, t_reprogrammed,
t_confirmed, t_recovery, packet loss, outage) and a verdict that is computed
from evidence, never assumed:

* the *installed* flow tables are walked hop by hop (not the controller's
  intent) to prove the fabric is loop-free and delivers every endpoint;
* the path actually taken by the probe traffic is read from the same tables.
"""

from __future__ import annotations

import statistics
from datetime import datetime
from typing import Any

from sentinel.config.schema import LabConfig

FAILURE_EVENTS = {"PORT_DOWN", "SWITCH_DOWN"}
RECOVERY_EVENTS = {"PORT_UP", "SWITCH_UP"}
WATCHED = "t1->t2"
MAX_OUTAGE_MS = 1000.0  # acceptance bound for a single reroute


def epoch(ts: str) -> float:
    return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()


# ============================================================ flow-table walker
def trace(
    lab: LabConfig,
    flows: dict[str, Any],
    src_switch: str,
    vlan: int,
    mac: str,
    links_down: set[str] | frozenset[str] = frozenset(),
) -> dict[str, Any]:
    """Follow the installed rules for (vlan, mac) from a switch to delivery.

    Returns status delivered | loop | blackhole and the switches traversed.
    """
    down_ports = set()
    for lk in lab.links:
        if lk.id in links_down or not lk.enabled:
            down_ports |= {(lk.a.switch, lk.a.port), (lk.b.switch, lk.b.port)}
    switches: list[str] = []
    sw = src_switch
    while True:
        if sw in switches:
            return {"status": "loop", "switches": [*switches, sw]}
        switches.append(sw)
        table = flows.get(sw)
        if not table or not table.get("alive", True):
            return {"status": "blackhole", "switches": switches, "at": sw, "why": "switch down"}
        rule = next(
            (r for r in table["rules"] if r["vlan"] == vlan and r["mac"] == mac),
            None,
        )
        if rule is None or rule["port"] is None:
            return {"status": "blackhole", "switches": switches, "at": sw, "why": "no rule"}
        if (sw, rule["port"]) in down_ports:
            return {"status": "blackhole", "switches": switches, "at": sw, "why": "link down"}
        peer = lab.neighbour(sw, rule["port"])
        if peer is None:  # edge port: the frame leaves the fabric here
            return {"status": "delivered", "switches": switches, "port": rule["port"]}
        sw = peer[0]


def endpoints(lab: LabConfig) -> list[tuple[str, int, str, str, int]]:
    """(name, vlan, mac, switch, port) for every host and router sub-interface."""
    out = [
        (h.name, lab.zone_by_name[h.zone].vlan, h.mac_address, h.switch, h.port) for h in lab.hosts
    ]
    r = lab.router
    out += [(r.name, v, r.mac, r.switch, r.port) for v in r.trunk_vlans]
    return out


def verify_snapshot(lab: LabConfig, snap: dict[str, Any]) -> dict[str, Any]:
    """Loop / black-hole audit of every (source switch, destination) pair.

    A pair is checked when both ends sit on live switches and share a VLAN,
    i.e. whenever the fabric *must* deliver, and from every live switch that
    holds a transit rule for the destination.
    """
    flows = snap["flows"]
    down = set(snap.get("links_down", []))
    eps = endpoints(lab)
    alive = {sw for sw, t in flows.items() if t.get("alive", True)}
    checked = loops = holes = 0
    problems: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str]] = set()
    for _name, vlan, mac, dst_sw, dst_port in eps:
        if dst_sw not in alive:
            continue
        # Every switch hosting a same-VLAN source, plus every live switch holding
        # a rule for this destination (transit rules must not loop either).
        sources = [e[3] for e in eps if e[1] == vlan] + [
            sw
            for sw in alive
            if any(r["vlan"] == vlan and r["mac"] == mac for r in flows[sw]["rules"])
        ]
        for src_sw in sources:
            if src_sw not in alive or (src_sw, vlan, mac) in seen:
                continue
            seen.add((src_sw, vlan, mac))
            checked += 1
            t = trace(lab, flows, src_sw, vlan, mac, down)
            ok = t["status"] == "delivered" and t["switches"][-1] == dst_sw
            ok = ok and t.get("port") == dst_port
            if t["status"] == "loop":
                loops += 1
            elif not ok:
                holes += 1
            if not ok and len(problems) < 10:
                problems.append({"from": src_sw, "vlan": vlan, "mac": mac, **t})
    rules = sum(len(t["rules"]) for t in flows.values())
    return {
        "checked": checked,
        "loops": loops,
        "blackholes": holes,
        "rules": rules,
        "problems": problems,
    }


def probe_path(lab: LabConfig, snap: dict[str, Any], src: str, dst: str) -> list[str] | None:
    hs, hd = lab.host_by_name[src], lab.host_by_name[dst]
    vlan = lab.zone_by_name[hd.zone].vlan
    t = trace(lab, snap["flows"], hs.switch, vlan, hd.mac_address, set(snap.get("links_down", [])))
    return t["switches"] if t["status"] == "delivered" else None


# ============================================================ probes
def probe_metrics(
    samples: list[list[Any]], interval_ms: float, window: tuple[float, float] | None = None
) -> dict[str, Any]:
    """Loss and the longest outage from [seq, ts, rtt|None] samples.

    Sequence numbers never printed by ping count as lost.
    """
    if not samples:
        return {
            "sent": 0,
            "received": 0,
            "lost": 0,
            "loss_pct": None,
            "max_outage_ms": None,
            "outage_start": None,
            "outage_end": None,
            "rtt_p50_ms": None,
            "rtt_p99_ms": None,
        }
    by_seq = {int(s[0]): (float(s[1]), s[2]) for s in samples}
    first, last = min(by_seq), max(by_seq)
    t_first = by_seq[first][0]
    step = interval_ms / 1000
    span = by_seq[last][0] - t_first
    pace = span / (last - first) if last > first and span > 0 else step
    rows = []
    for seq in range(first, last + 1):
        # An unprinted sequence is placed at the *measured* pace. ping -O prints
        # "no answer yet for N" when it sends N+1, so a miss was sent one pace earlier.
        ts, rtt = by_seq.get(seq, (t_first + (seq - first) * pace + pace, None))
        if rtt is None:
            ts -= pace
        if window and not (window[0] <= ts <= window[1]):
            continue
        rows.append((seq, ts, rtt))
    received = [r for r in rows if r[2] is not None]
    # Outage = from the first lost probe's send time to the next answered one's,
    # measured on timestamps (ping's real pace), not lost x nominal interval.
    best: tuple[float, float | None, float | None] = (0.0, None, None)
    start = None
    for _seq, ts, rtt in rows:
        if rtt is None:
            start = start if start is not None else ts
        elif start is not None:
            if ts - start > best[0]:
                best = (ts - start, start, ts)
            start = None
    if start is not None and rows and rows[-1][1] - start > best[0]:
        best = (rows[-1][1] - start + pace, start, rows[-1][1])
    rtts = sorted(r[2] for r in received)
    return {
        "sent": len(rows),
        "received": len(received),
        "lost": len(rows) - len(received),
        "loss_pct": round(100 * (len(rows) - len(received)) / len(rows), 3) if rows else None,
        "max_outage_ms": round(best[0] * 1000, 1),
        "outage_start": best[1],
        "outage_end": best[2],
        "rtt_p50_ms": round(rtts[len(rtts) // 2], 3) if rtts else None,
        "rtt_p99_ms": round(rtts[min(len(rtts) - 1, int(len(rtts) * 0.99))], 3) if rtts else None,
    }


# ============================================================ one repetition
def _first(events: list[dict], kinds: set[str], after: float, pred=lambda e: True) -> dict | None:
    for e in events:
        if e["kind"] in kinds and e["_t"] >= after and pred(e):
            return e
    return None


def _ms(a: float | None, b: float | None) -> float | None:
    return round((b - a) * 1000, 1) if a is not None and b is not None else None


def analyse(
    lab: LabConfig,
    scenario: dict[str, Any],
    execution: dict[str, Any],
    events: list[dict[str, Any]],
) -> dict[str, Any]:
    """Metrics and verdict for one executed repetition."""
    evs = sorted(({**e, "_t": epoch(e["ts"])} for e in events), key=lambda e: e["_t"])
    t_start, t_end = execution["started_at"], execution["ended_at"]
    evs = [e for e in evs if t_start - 0.5 <= e["_t"] <= t_end + 1]
    faults = [s for s in execution["steps"] if s["kind"] in ("link", "switch")]
    downs = [s for s in faults if s["state"] == "down"]
    ups = [s for s in faults if s["state"] == "up"]
    t0 = downs[0]["ts"] if downs else None
    t_restore = ups[-1]["ts"] if ups else None
    slack = 0.05  # controller and lab clocks are both disciplined by Amazon Time Sync

    detect = _first(evs, FAILURE_EVENTS, t0 - slack) if t0 else None
    t_detect = detect["_t"] if detect else None
    reprog = (
        _first(evs, {"PATHS_REPROGRAMMED"}, t_detect, lambda e: WATCHED in (e.get("paths") or {}))
        if t_detect
        else None
    )
    confirmed = None
    t_confirmed = None
    if reprog:
        # the barrier batch sent by *this* reprogramming (same reason)
        confirmed = _first(
            evs,
            {"FLOWS_CONFIRMED"},
            reprog["_t"] - slack,
            lambda e: e.get("reason") == reprog.get("reason"),
        ) or _first(evs, {"FLOWS_CONFIRMED"}, reprog["_t"])
    if confirmed:
        t_confirmed = confirmed["_t"]
        # A failing switch may still be acked (or time out) late: only the
        # switches that keep carrying traffic count for the failover time.
        failed = (scenario.get("fault") or {}).get("switch")
        per = {k: v for k, v in (confirmed.get("per_switch_ms") or {}).items() if k != failed}
        if per and confirmed.get("confirm_ms") is not None:
            t_sent = confirmed["_t"] - confirmed["confirm_ms"] / 1000
            t_confirmed = t_sent + max(per.values()) / 1000
    back = (
        _first(
            evs,
            {"PATHS_REPROGRAMMED"},
            t_restore - slack,
            lambda e: (
                WATCHED in (e.get("paths") or {})
                and scenario["preferred_core"] in e["paths"][WATCHED]["after"]
            ),
        )
        if t_restore
        else None
    )
    path_changes = [
        {
            "t": round(e["_t"], 4),
            "offset_s": round(e["_t"] - t_start, 3),
            "before": e["paths"][WATCHED]["before"],
            "after": e["paths"][WATCHED]["after"],
            "reason": e.get("reason"),
        }
        for e in evs
        if e["kind"] == "PATHS_REPROGRAMMED" and WATCHED in (e.get("paths") or {})
    ]

    probes = {}
    for name, p in execution.get("probes", {}).items():
        m = probe_metrics(p["samples"], p["interval_ms"])
        m["route"] = f"{p['src']} -> {p['dst']}"
        m["interval_ms"] = p["interval_ms"]
        # compact series for the timeline: [ms since start, rtt | None]
        m["series"] = [[round((s[1] - t_start) * 1000), s[2]] for s in p["samples"]]
        probes[name] = m

    snaps = []
    for s in execution.get("snapshots", []):
        v = verify_snapshot(lab, s)
        snaps.append(
            {
                "label": s["label"],
                "offset_s": round(s["ts"] - t_start, 3),
                "links_down": s.get("links_down", []),
                "switches_down": sorted(
                    k for k, t in s["flows"].items() if not t.get("alive", True)
                ),
                "path_t1_t2": probe_path(lab, s, "t1", "t2"),
                **v,
            }
        )

    m = {
        "t0": t0,
        "t_detect": t_detect,
        "t_reprogrammed": reprog["_t"] if reprog else None,
        "t_confirmed": t_confirmed,
        "confirmed_switches": sorted(k for k in (confirmed.get("per_switch_ms") or {}) if confirmed)
        if confirmed
        else [],
        "t_restore": t_restore,
        "t_recovery": back["_t"] if back else None,
        "detect_ms": _ms(t0, t_detect),
        "reprogram_ms": _ms(t_detect, reprog["_t"] if reprog else None),
        "confirm_ms": _ms(t_detect, t_confirmed),
        "failover_ms": _ms(t0, t_confirmed),
        "recovery_ms": _ms(t_restore, back["_t"] if back else None),
        "detected_by": detect["kind"] if detect else None,
        "path_changes": path_changes,
    }
    checks = _checks(scenario, execution, m, probes, snaps)
    return {
        "started_at": t_start,
        "ended_at": t_end,
        "metrics": m,
        "probes": probes,
        "snapshots": snaps,
        "steps": execution["steps"],
        "rollback": execution.get("rollback", []),
        "checks": checks,
        "verdict": "PASS" if all(c["ok"] for c in checks) else "FAIL",
        "error": execution.get("error"),
    }


def _checks(scenario, execution, m, probes, snaps) -> list[dict[str, Any]]:
    pref, backup = scenario["preferred_core"], scenario["backup_core"]
    checks: list[dict[str, Any]] = []

    def check(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})

    check(
        "steps applied",
        all(s.get("ok") for s in execution["steps"]) and not execution.get("error"),
        f"{len(execution['steps'])} steps"
        + (f"; {execution['error']}" if execution.get("error") else ""),
    )
    check(
        "failure detected",
        m["t_detect"] is not None,
        f"{m['detected_by']} after {m['detect_ms']} ms" if m["t_detect"] else "no failure event",
    )
    check(
        "rules confirmed by barrier",
        m["t_confirmed"] is not None,
        f"{m['confirm_ms']} ms after detection" if m["t_confirmed"] else "no FLOWS_CONFIRMED",
    )
    check(
        "no forwarding loop",
        all(s["loops"] == 0 for s in snaps),
        ", ".join(f"{s['label']}: {s['loops']} loops / {s['checked']} paths" for s in snaps),
    )
    check(
        "no black hole",
        all(s["blackholes"] == 0 for s in snaps),
        ", ".join(f"{s['label']}: {s['blackholes']}" for s in snaps),
    )
    during = [s for s in snaps if s["label"].startswith("during")]
    check(
        f"traffic rerouted via {backup}",
        bool(during) and all(s["path_t1_t2"] and backup in s["path_t1_t2"] for s in during),
        "; ".join(f"{s['label']}: {' > '.join(s['path_t1_t2'] or ['none'])}" for s in during),
    )
    after = [s for s in snaps if s["label"] == "after"]
    check(
        f"traffic back on {pref}",
        bool(after) and bool(after[0]["path_t1_t2"]) and pref in after[0]["path_t1_t2"],
        " > ".join((after[0]["path_t1_t2"] or ["none"]) if after else ["no snapshot"]),
    )
    expected = scenario.get("expected_path_changes")
    if expected is not None:
        check(
            "hysteresis (path changes)",
            len(m["path_changes"]) == expected,
            f"{len(m['path_changes'])} changes for {scenario['flaps']} flaps (expected {expected})",
        )
    for name, p in probes.items():
        check(
            f"probe {name} outage",
            p["max_outage_ms"] is not None and p["max_outage_ms"] <= MAX_OUTAGE_MS,
            f"{p['lost']}/{p['sent']} lost, longest outage {p['max_outage_ms']} ms",
        )
    check(
        "rollback to nominal",
        execution.get("error") is None,
        ", ".join(execution.get("rollback") or []) or "nothing left to restore",
    )
    return checks


# ============================================================ campaign
def aggregate(reps: list[dict[str, Any]]) -> dict[str, Any]:
    def stats(values: list[float | None]) -> dict[str, float | None]:
        vals = [v for v in values if v is not None]
        if not vals:
            return {"n": 0, "min": None, "mean": None, "max": None, "stdev": None}
        return {
            "n": len(vals),
            "min": round(min(vals), 1),
            "mean": round(statistics.fmean(vals), 1),
            "max": round(max(vals), 1),
            "stdev": round(statistics.stdev(vals), 1) if len(vals) > 1 else 0.0,
        }

    keys = ["detect_ms", "reprogram_ms", "confirm_ms", "failover_ms", "recovery_ms"]
    out: dict[str, Any] = {k: stats([r["metrics"][k] for r in reps]) for k in keys}
    probe_names = sorted({n for r in reps for n in r["probes"]})
    out["probes"] = {
        n: {
            "lost": stats([r["probes"][n]["lost"] for r in reps if n in r["probes"]]),
            "max_outage_ms": stats(
                [r["probes"][n]["max_outage_ms"] for r in reps if n in r["probes"]]
            ),
        }
        for n in probe_names
    }
    out["passed"] = sum(r["verdict"] == "PASS" for r in reps)
    out["repetitions"] = len(reps)
    return out
