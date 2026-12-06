"""sentinel-collector (VM2): the single service that normalizes and stores.

Inputs, each with its own cadence:
  * Suricata EVE (alerts + 10 s stats heartbeat)      every second
  * controller event log (security-relevant kinds)    every 2 s
  * capture interfaces (sysfs) + mirror state (VM1)   every 5 s -> sensor health
  * controller telemetry (topology.json)              every 5 s -> observations
Outputs go to SQLite (WAL); file cursors are committed in the same
transaction as the rows they produced, so a restart neither loses nor
duplicates events.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import signal
import sqlite3
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any

from sentinel import __version__
from sentinel.collector import db, normalize, sensors
from sentinel.config import load_all
from sentinel.config.detection import load_detection_config
from sentinel.config.schema import LabConfig
from sentinel.response.correlate import Correlator

LOG = logging.getLogger("sentinel.collector")
EVE = Path(os.environ.get("SENTINEL_EVE", "/var/log/sentinel/suricata/eve.json"))
EVENTS_DIR = Path(os.environ.get("SENTINEL_EVENTS_DIR", "/var/lib/sentinel/events"))
EVENTS = EVENTS_DIR / "controller.jsonl"
DETECTOR = EVENTS_DIR / "detector.jsonl"
DETECTOR_STALE_S = 20  # 4 missed 5 s heartbeats
STATE = Path(os.environ.get("SENTINEL_STATE_DIR", "/var/lib/sentinel/state"))
TOKEN_FILE = Path(os.environ.get("SENTINEL_AGENT_TOKEN_FILE", "/etc/sdn-sentinel/lab-agent.token"))
RETENTION_TELEMETRY_S = 24 * 3600
RETENTION_ALERTS_S = 30 * 24 * 3600
SURICATA_STALE_S = 35  # 3 missed 10 s stats heartbeats + slack
STARTUP_GRACE_S = 40  # the first Suricata stats arrive within one 10 s interval


INT64_MAX = 2**63 - 1


def counter(v: Any) -> int | None:
    """OpenFlow reports an unsupported counter as all-ones: store it as unknown."""
    if not isinstance(v, int) or v < 0 or v > INT64_MAX:
        return None
    return v


class JsonlTail:
    """Incremental reader of an append-only JSONL file with a persisted cursor."""

    def __init__(self, conn: sqlite3.Connection, name: str, path: Path, from_end: bool) -> None:
        self.conn, self.name, self.path = conn, name, path
        row = conn.execute(
            "SELECT inode, offset FROM ingest_cursor WHERE name=?", (name,)
        ).fetchone()
        self.inode, self.offset = (row["inode"], row["offset"]) if row else (None, None)
        self.from_end = from_end

    def read(self, limit: int = 5000) -> list[dict[str, Any]]:
        try:
            st = self.path.stat()
        except OSError:
            return []
        if self.offset is None:  # first run
            self.inode, self.offset = st.st_ino, st.st_size if self.from_end else 0
        if st.st_ino != self.inode or st.st_size < self.offset:  # rotated or truncated
            LOG.info("%s rotated, reading from the start", self.path)
            self.inode, self.offset = st.st_ino, 0
        if st.st_size == self.offset:
            return []
        out = []
        with self.path.open("rb") as fh:
            fh.seek(self.offset)
            for _ in range(limit):
                line = fh.readline()
                if not line or not line.endswith(b"\n"):
                    break  # partial line: wait for the writer to finish it
                self.offset += len(line)
                try:
                    out.append(json.loads(line))
                except ValueError:
                    continue
        return out

    def save(self) -> None:
        """Call inside the transaction that stored what was read."""
        self.conn.execute(
            "INSERT INTO ingest_cursor(name, inode, offset) VALUES (?,?,?) "
            "ON CONFLICT(name) DO UPDATE SET inode=excluded.inode, offset=excluded.offset",
            (self.name, self.inode, self.offset),
        )


class Collector:
    def __init__(
        self, lab: LabConfig, conn: sqlite3.Connection, correlator: Correlator | None = None
    ) -> None:
        self.lab, self.conn = lab, conn
        self.correlator = correlator
        self.attr = normalize.Attribution(lab)
        self.eve = JsonlTail(conn, "eve", EVE, from_end=False)
        self.ctl = JsonlTail(conn, "controller", EVENTS, from_end=True)
        self.det = JsonlTail(conn, "detector", DETECTOR, from_end=False)
        self.detector_hb: dict[str, Any] | None = None
        self.tunnels = [t for t in lab.collection.tunnels if t.enabled]
        self.iface_prev: dict[str, tuple[float, int]] = {}
        self.last_packet: dict[str, float] = {}
        self.sensor_states: dict[str, str] = {}
        self.suricata_stats: dict[str, Any] | None = None
        self.suricata_seen = 0.0
        self.runs: list[dict[str, Any]] = []
        self.runs_at = 0.0
        self.topo_generated: str | None = None
        self.errors = 0
        self.started = time.monotonic()
        self.conformance_runs: set[str] = {
            r[0] for r in conn.execute("SELECT test_run_id FROM test_runs WHERE kind='conformance'")
        }
        self.counts = {
            "alerts": 0,
            "duplicates": 0,
            "controller": 0,
            "sensor_events": 0,
            "malformed": 0,
            "detector": 0,
        }
        a = lab.management.lab_agent
        self.agent = f"http://{a.host}:{a.port}"

    # ------------------------------------------------------------------ events
    def _test_runs(self) -> list[dict[str, Any]]:
        if time.time() - self.runs_at > 2:
            rows = self.conn.execute(
                "SELECT * FROM test_runs WHERE started_at > ?", (time.time() - 3600,)
            ).fetchall()
            runs = []
            for r in rows:
                d = dict(r)
                with contextlib.suppress(ValueError, TypeError, AttributeError):
                    # conformance runs and multi-target dataset sessions carry their pairs
                    d["pairs"] = [
                        tuple(p) for p in json.loads(d["result"] or "{}").get("pairs", [])
                    ]
                runs.append(d)
            self.runs, self.runs_at = runs, time.time()
        return self.runs

    def store(self, event: dict[str, Any]) -> bool:
        """Insert, or merge into a copy seen within the dedup window. True if new."""
        normalize.label(event, self._test_runs())
        dup = self.conn.execute(
            "SELECT event_id, copies, evidence, last_seen FROM alerts "
            "WHERE fingerprint=? AND last_seen>=? ORDER BY last_seen DESC LIMIT 1",
            (event["fingerprint"], event["ts"] - normalize.DEDUP_WINDOW_S),
        ).fetchone()
        if dup:
            ev = json.loads(dup["evidence"])
            caps = ev.setdefault("captures", [])
            for c in event["evidence"].get("captures", []):
                if len(caps) < 10:
                    caps.append(c)
            self.conn.execute(
                "UPDATE alerts SET copies=copies+1, last_seen=max(last_seen, ?), evidence=? "
                "WHERE event_id=?",
                (event["ts"], json.dumps(ev, separators=(",", ":")), dup["event_id"]),
            )
            self.counts["duplicates"] += 1
            return False
        r = normalize.row(event)
        cols = ",".join(r)
        self.conn.execute(
            f"INSERT INTO alerts({cols}) VALUES ({','.join('?' * len(r))})",  # noqa: S608
            tuple(r.values()),
        )
        return True

    def ingest_eve(self) -> None:
        records = self.eve.read()
        if not records:
            return
        with self.conn:
            for rec in records:
                kind = rec.get("event_type")
                if kind == "stats":
                    self.suricata_stats = rec.get("stats", {})
                    self.suricata_seen = time.time()
                elif kind == "alert":
                    try:
                        ev = normalize.from_suricata(rec, self.attr)
                    except (KeyError, ValueError, TypeError, AttributeError):
                        # A malformed record must never stall the stream behind it.
                        self.counts["malformed"] += 1
                        continue
                    if ev and self.store(ev):
                        self.counts["alerts"] += 1
            self.eve.save()

    def ingest_controller(self) -> None:
        records = self.ctl.read()
        if not records:
            return
        with self.conn:
            for rec in records:
                try:
                    ev = normalize.from_controller(rec, self.attr)
                except (KeyError, ValueError, TypeError, AttributeError):
                    self.counts["malformed"] += 1
                    continue
                if ev and self.store(ev):
                    self.counts["controller"] += 1
            self.ctl.save()

    def ingest_detector(self) -> None:
        records = self.det.read()
        if not records:
            return
        with self.conn:
            for rec in records:
                if rec.get("kind") == "HEARTBEAT":
                    self.detector_hb = rec
                    continue
                try:
                    ev = normalize.from_detector(rec, self.attr)
                except (KeyError, ValueError, TypeError, AttributeError):
                    self.counts["malformed"] += 1
                    continue
                if ev and self.store(ev):
                    self.counts["detector"] += 1
            self.det.save()

    def sync_conformance(self) -> None:
        """Register the lab's policy self-test as a synthetic run (spec 6.2).

        The conformance probes (e.g. external -> database, denied by design)
        trip real IDS signatures. They are lab traffic, so their alerts are
        labelled, retroactively, because the report only exists once the run
        has finished.
        """
        data = self._agent_get("/v1/conformance")
        if not data or "started_at" not in data:
            return
        run_id = f"conformance-{int(data['started_at'] * 1000)}"
        if run_id in self.conformance_runs:
            return
        hosts = {h.name: str(h.ip) for h in self.lab.hosts}
        pairs = sorted(
            {
                (hosts[r["src"]], hosts[r["dst"]])
                for r in data.get("results", [])
                if r.get("src") in hosts and r.get("dst") in hosts
            }
        )
        run = {
            "test_run_id": run_id,
            "scenario_id": "CONFORMANCE",
            "kind": "conformance",
            "src_ip": "*",
            "dst_ip": "*",
            "started_at": data["started_at"],
            "ended_at": data.get("finished_at") or data["started_at"],
            "pairs": pairs,
        }
        with self.conn:
            self.conn.execute(
                "INSERT OR IGNORE INTO test_runs VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    run_id,
                    "CONFORMANCE",
                    "conformance",
                    "*",
                    "*",
                    "*",
                    "*",
                    data.get("actor") or "system",
                    run["started_at"],
                    run["ended_at"],
                    "done",
                    json.dumps(
                        {"pairs": pairs, "passed": data.get("passed"), "total": data.get("total")}
                    ),
                ),
            )
            rows = self.conn.execute(
                "SELECT event_id, ts, src_ip, dst_ip FROM alerts WHERE is_synthetic=0 "
                "AND ts BETWEEN ? AND ?",
                (run["started_at"] - 1, run["ended_at"] + 10),
            ).fetchall()
            n = 0
            for r in rows:
                ev = dict(r)
                normalize.label(ev, [run])
                if ev.get("test_run_id"):
                    self.conn.execute(
                        "UPDATE alerts SET scenario_id=?, test_run_id=?, is_synthetic=1 "
                        "WHERE event_id=?",
                        ("CONFORMANCE", run_id, r["event_id"]),
                    )
                    n += 1
        self.conformance_runs.add(run_id)
        self.runs_at = 0.0  # refresh the cache: later alerts are labelled at insert
        LOG.info("conformance run %s registered, %d alerts labelled", run_id, n)

    # ------------------------------------------------------------------ sensors
    def _agent_get(self, path: str) -> Any:
        try:
            req = urllib.request.Request(  # noqa: S310
                self.agent + path,
                headers={"Authorization": f"Bearer {TOKEN_FILE.read_text().strip()}"},
            )
            with urllib.request.urlopen(req, timeout=3) as resp:  # noqa: S310
                return json.loads(resp.read())
        except (OSError, ValueError):
            return None

    def _agent_sensors(self) -> dict[str, dict[str, Any]] | None:
        data = self._agent_get("/v1/sensors")
        try:
            return {s["vm2_iface"]: s for s in data["sensors"]} if data else None
        except (KeyError, TypeError):
            return None

    def check_sensors(self) -> None:
        now = time.time()
        remote = self._agent_sensors()
        suricata_up = now - self.suricata_seen <= SURICATA_STALE_S
        self._health("lab-agent", "ok" if remote is not None else "down", None, {})
        with self.conn:
            for t in self.tunnels:
                local = sensors.read(t.vm2_iface)
                pps = None
                rx = local["rx_packets"]
                prev = self.iface_prev.get(t.vm2_iface)
                if rx is not None:
                    if prev and now > prev[0]:
                        delta = max(0, rx - prev[1])
                        pps = delta / (now - prev[0])
                        if delta > 0:
                            self.last_packet[t.vm2_iface] = now
                    self.iface_prev[t.vm2_iface] = (now, rx)
                r = (remote or {}).get(t.vm2_iface)
                last = self.last_packet.get(t.vm2_iface)
                state, reason = normalize.sensor_state(
                    iface_up=local["up"],
                    suricata_up=suricata_up,
                    mirror_attached=None if remote is None else bool(r and r.get("mirror")),
                    switch_alive=r.get("switch_alive") if r else None,
                    pps=pps,
                    seconds_since_packet=now - last if last else None,
                )
                detail = {
                    "reason": reason,
                    "iface_up": local["up"],
                    "rx_dropped": local["rx_dropped"],
                    "mirror": r.get("mirror") if r else None,
                    "mirror_tx_packets": r.get("tx_packets") if r else None,
                    "tunnel_link_state": r.get("link_state") if r else None,
                    "switch_alive": r.get("switch_alive") if r else None,
                    "last_packet_at": last,
                    "transport": self.lab.collection.transport,
                    "key": t.key,
                }
                self.conn.execute(
                    "INSERT INTO sensor_samples VALUES (?,?,?,?,?,?,?,?)",
                    (
                        now,
                        t.vm2_iface,
                        t.switch,
                        state,
                        rx,
                        local["rx_bytes"],
                        pps,
                        json.dumps(detail, separators=(",", ":")),
                    ),
                )
                if self.suricata_seen == 0 and time.monotonic() - self.started < STARTUP_GRACE_S:
                    # No Suricata heartbeat yet since the collector started: the
                    # state is unknown, not OFFLINE. Record it, raise no event.
                    detail["startup"] = True
                    self.conn.execute(
                        "UPDATE sensor_samples SET detail=? WHERE ts=? AND iface=?",
                        (json.dumps(detail, separators=(",", ":")), now, t.vm2_iface),
                    )
                    continue
                before = self.sensor_states.get(t.vm2_iface)
                self.sensor_states[t.vm2_iface] = state
                if before is not None and before != state:
                    self._sensor_event(t, before, state, reason, now)

    def _sensor_event(self, t: Any, before: str, state: str, reason: str, now: float) -> None:
        kind = {"OFFLINE": "SENSOR_OFFLINE", "ACTIVE": "SENSOR_ACTIVE"}.get(state, "SENSOR_STANDBY")
        severity = "medium" if state == "OFFLINE" else "info"
        if before == "OFFLINE" and state != "OFFLINE":
            kind, severity = "SENSOR_RECOVERED", "info"
        ev = {
            "event_id": str(normalize.uuid.uuid4()),
            "timestamp": normalize.iso(now),
            "ts": now,
            "schema_version": normalize.SCHEMA_VERSION,
            "source": "sensor",
            "scenario_id": None,
            "test_run_id": None,
            "is_synthetic": False,
            "switch_id": t.switch,
            "dpid": self.attr.dpid.get(t.switch),
            "zone": None,
            "src_zone": None,
            "dst_zone": None,
            "src_ip": None,
            "dst_ip": None,
            "src_port": None,
            "dst_port": None,
            "protocol": None,
            "vlan": None,
            "event_type": kind,
            "classification": "AVAILABILITY",
            "confidence": None,
            "severity": severity,
            "signature_id": None,
            "signature": f"sensor {t.vm2_iface} ({t.switch}) {before} -> {state}: {reason}",
            "capture_interface": t.vm2_iface,
            "capture_source_switch": t.switch,
            "community_id": None,
            "fingerprint": normalize.fingerprint("sensor", t.vm2_iface, state, int(now)),
            "evidence": {"before": before, "after": state, "reason": reason},
            "action": "LOG_ONLY",
        }
        self.store(ev)
        self.counts["sensor_events"] += 1
        LOG.info("sensor %s %s -> %s (%s)", t.vm2_iface, before, state, reason)

    # ------------------------------------------------------------------ telemetry
    def sample_telemetry(self) -> None:
        try:
            path = STATE / "topology.json"
            topo = json.loads(path.read_text())
            age = time.time() - path.stat().st_mtime
        except (OSError, ValueError):
            self._health("controller", "down", None, {"reason": "no state published"})
            return
        self._health(
            "controller", "ok" if age < 10 else "stale", None, {"state_age_s": round(age, 1)}
        )
        if topo.get("generated_at") == self.topo_generated:
            return
        self.topo_generated = topo.get("generated_at")
        now = time.time()
        with self.conn:
            for sw in topo.get("switches", []):
                if not sw.get("connected") or sw.get("telemetry") != "fresh":
                    continue
                self.conn.executemany(
                    "INSERT INTO observations VALUES (?,?,?,?,?,?,?,?,?,?)",
                    [
                        (
                            now,
                            sw["name"],
                            p["no"],
                            p.get("kind"),
                            p["rx_bps"],
                            p["tx_bps"],
                            counter(p["rx_packets"]),
                            counter(p["tx_packets"]),
                            counter(p.get("rx_dropped")),
                            counter(p.get("tx_dropped")),
                        )
                        for p in sw.get("ports", [])
                    ],
                )
                self.conn.executemany(
                    "INSERT INTO flow_observations VALUES (?,?,?,?,?,?)",
                    [
                        (
                            now,
                            sw["name"],
                            owner,
                            counter(d["flows"]),
                            counter(d["packets"]),
                            counter(d["bytes"]),
                        )
                        for owner, d in (sw.get("flow_stats") or {}).items()
                    ],
                )

    # ------------------------------------------------------------------ health / retention
    def _health(self, service: str, status: str, last_event: float | None, detail: dict) -> None:
        self.conn.execute(
            "INSERT INTO service_health(service_id,status,last_heartbeat,last_event,error_count,"
            "version,detail) VALUES (?,?,?,?,?,?,?) ON CONFLICT(service_id) DO UPDATE SET "
            "status=excluded.status, last_heartbeat=excluded.last_heartbeat, "
            "last_event=coalesce(excluded.last_event, last_event), "
            "error_count=excluded.error_count, version=excluded.version, detail=excluded.detail",
            (
                service,
                status,
                time.time(),
                last_event,
                self.errors if service == "collector" else 0,
                __version__,
                json.dumps(detail, separators=(",", ":")),
            ),
        )

    def heartbeat(self) -> None:
        s = self.suricata_stats or {}
        engines = (s.get("detect") or {}).get("engines") or [{}]
        with self.conn:
            self._health(
                "suricata",
                "ok" if time.time() - self.suricata_seen <= SURICATA_STALE_S else "down",
                self.suricata_seen or None,
                {
                    "uptime_s": s.get("uptime"),
                    "kernel_packets": (s.get("capture") or {}).get("kernel_packets"),
                    "kernel_drops": (s.get("capture") or {}).get("kernel_drops"),
                    "decoder_packets": (s.get("decoder") or {}).get("pkts"),
                    "alerts": (s.get("detect") or {}).get("alert"),
                    "rules_loaded": engines[-1].get("rules_loaded"),
                    "rules_failed": engines[-1].get("rules_failed"),
                },
            )
            hb = self.detector_hb or {}
            self._health(
                "detector",
                "ok" if time.time() - float(hb.get("ts") or 0) <= DETECTOR_STALE_S else "down",
                hb.get("last_window_at"),
                {k: v for k, v in hb.items() if k not in ("kind", "ts")},
            )
            self._health("collector", "ok", time.time(), dict(self.counts))
            if self.correlator is not None:
                self._health("correlator", "ok", time.time(), dict(self.correlator.counts))

    def correlate(self) -> None:
        if self.correlator is not None:
            self.correlator.step()

    def retention(self) -> None:
        now = time.time()
        with self.conn:
            for table in ("observations", "flow_observations", "sensor_samples"):
                self.conn.execute(
                    f"DELETE FROM {table} WHERE ts < ?",  # noqa: S608
                    (now - RETENTION_TELEMETRY_S,),
                )
            self.conn.execute("DELETE FROM alerts WHERE ts < ?", (now - RETENTION_ALERTS_S,))

    # ------------------------------------------------------------------ loop
    def run(self, stop: list[bool]) -> None:
        due = {
            "ctl": 0.0,
            "det": 0.0,
            "sensors": 0.0,
            "telemetry": 0.0,
            "retention": 0.0,
            "hb": 0.0,
            "conf": 0.0,
            "corr": 0.0,
        }
        periods = {
            "ctl": 2,
            "det": 1,
            "sensors": 5,
            "telemetry": 5,
            "retention": 3600,
            "hb": 5,
            "conf": 15,
            "corr": 1,
        }
        tasks = {
            "ctl": self.ingest_controller,
            "det": self.ingest_detector,
            "sensors": self.check_sensors,
            "telemetry": self.sample_telemetry,
            "retention": self.retention,
            "hb": self.heartbeat,
            "conf": self.sync_conformance,
            "corr": self.correlate,
        }
        while not stop[0]:
            started = time.monotonic()
            for name, fn in [("eve", self.ingest_eve), *tasks.items()]:
                if name != "eve":
                    if started < due[name]:
                        continue
                    due[name] = started + periods[name]
                try:
                    fn()
                except Exception as exc:  # one failing input must not stop the others
                    self.errors += 1
                    LOG.exception("%s failed: %s", name, exc)
                    with contextlib.suppress(sqlite3.Error):
                        self.conn.rollback()
            time.sleep(max(0.0, 1.0 - (time.monotonic() - started)))


def main() -> None:
    logging.basicConfig(
        level=os.environ.get("SENTINEL_LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
        stream=sys.stdout,
    )
    conn = db.connect()
    version = db.migrate(conn)
    LOG.info("database %s at schema v%d", db.DB_PATH, version)
    stop = [False]

    def handle(*_: Any) -> None:
        stop[0] = True

    signal.signal(signal.SIGTERM, handle)
    signal.signal(signal.SIGINT, handle)
    cfg = load_all()
    correlator = Correlator(conn, cfg.lab, cfg.policy, load_detection_config())
    Collector(cfg.lab, conn, correlator).run(stop)
    conn.close()


if __name__ == "__main__":
    main()
