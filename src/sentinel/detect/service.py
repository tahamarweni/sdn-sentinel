"""sentinel-detector (VM2): behavioural detection on the GRE sensors.

  capture (AF_PACKET, headers only) on every mirror interface
    -> Aggregator (dedup of mirrored copies, 1 s bins per source)
    -> every 5 s: one feature window per active source
         * stored in features.db (the dataset is built from these rows)
         * threshold rules (config/detection.yaml)       -> detector events
         * trained model, when one is installed           -> detector events
    -> denied initiations (policy matrix)                 -> policy events
Events go to detector.jsonl (one JSON per line); the collector ingests, labels
and stores them like Suricata alerts. A heartbeat line every 5 s carries the
counters, so a stopped or blind detector is visible in the SOC.

Runs as the unprivileged `sentinel` user with CAP_NET_RAW only.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import resource
import select
import signal
import socket
import sqlite3
import struct
import sys
import time
from pathlib import Path
from typing import Any

from sentinel import __version__
from sentinel.config import load_lab_config, load_policy_config
from sentinel.config.detection import DetectionConfig, load_detection_config
from sentinel.detect import rules
from sentinel.detect.features import Aggregator, Denied
from sentinel.detect.model import MODEL_DIR, Model, load_current
from sentinel.detect.packets import parse

LOG = logging.getLogger("sentinel.detector")
DB_PATH = Path(os.environ.get("SENTINEL_FEATURES_DB", "/var/lib/sentinel/db/features.db"))
OUT = Path(os.environ.get("SENTINEL_EVENTS_DIR", "/var/lib/sentinel/events")) / "detector.jsonl"
ROTATE_BYTES = 64 * 1024 * 1024

ETH_P_ALL = 0x0003
SOL_PACKET = 263
PACKET_AUXDATA = 8
TP_STATUS_VLAN_VALID = 1 << 4
AUX = struct.Struct("IIIHHHH")
SNAP = 192  # headers only

SCHEMA = """
CREATE TABLE IF NOT EXISTS windows (
  ts_end INTEGER NOT NULL,
  src_ip TEXT NOT NULL,
  src_host TEXT, src_zone TEXT, top_dst TEXT, top_dst_zone TEXT, top_dport INTEGER,
  sensors TEXT NOT NULL,
  features TEXT NOT NULL,
  rule_class TEXT NOT NULL,
  rule_id TEXT,
  ml_class TEXT, ml_probability REAL, model_id TEXT,
  PRIMARY KEY (ts_end, src_ip)
);
CREATE INDEX IF NOT EXISTS windows_src ON windows(src_ip, ts_end);
"""


def open_db(path: Path = DB_PATH, readonly: bool = False) -> sqlite3.Connection:
    if readonly:
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=10)
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(path, timeout=10)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.executescript(SCHEMA)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=5000")
    return conn


class Capture:
    """Raw sockets on the mirror interfaces; VLAN tags come from PACKET_AUXDATA
    because the kernel strips them before a packet socket sees the frame."""

    def __init__(self, ifaces: list[str]) -> None:
        self.socks: dict[socket.socket, str] = {}
        for iface in ifaces:
            s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 * 1024 * 1024)
            s.setsockopt(SOL_PACKET, PACKET_AUXDATA, 1)
            s.bind((iface, 0))
            s.setblocking(False)
            self.socks[s] = iface

    def poll(self, timeout: float) -> list[tuple[bytes, float, str, int | None]]:
        ready, _, _ = select.select(list(self.socks), [], [], timeout)
        out = []
        for s in ready:
            iface = self.socks[s]
            for _ in range(4096):
                try:
                    data, anc, _flags, _addr = s.recvmsg(SNAP, socket.CMSG_SPACE(AUX.size))
                except BlockingIOError:
                    break
                vlan = None
                for level, kind, cdata in anc:
                    if level == SOL_PACKET and kind == PACKET_AUXDATA and len(cdata) >= AUX.size:
                        status, _l, _sl, _m, _n, tci, _tpid = AUX.unpack_from(cdata)
                        if status & TP_STATUS_VLAN_VALID:
                            vlan = tci & 0x0FFF
                out.append((data, time.time(), iface, vlan))
        return out

    def close(self) -> None:
        for s in self.socks:
            s.close()


class Detector:
    def __init__(self, cfg: DetectionConfig, agg: Aggregator, conn: sqlite3.Connection) -> None:
        self.cfg, self.agg, self.conn = cfg, agg, conn
        self.model: Model | None = None
        self.model_checked = 0.0
        self.cooldown: dict[tuple, float] = {}
        self.counts = {"windows": 0, "detections": 0, "ml_detections": 0, "policy": 0}
        self.suppressed = 0
        self.last_window_at: float | None = None
        self.model_error: str | None = None

    # ------------------------------------------------------------------ output
    def write(self, record: dict[str, Any]) -> None:
        with contextlib.suppress(FileNotFoundError):
            if OUT.stat().st_size > ROTATE_BYTES:
                OUT.replace(OUT.with_suffix(".jsonl.1"))
        with OUT.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, separators=(",", ":"), default=str) + "\n")

    def _cool(self, key: tuple, now: float, period: float) -> bool:
        if now - self.cooldown.get(key, 0.0) < period:
            self.suppressed += 1
            return False
        self.cooldown[key] = now
        return True

    # ------------------------------------------------------------------ model
    def refresh_model(self) -> None:
        if time.monotonic() - self.model_checked < 30:
            return
        self.model_checked = time.monotonic()
        target = MODEL_DIR / "current.joblib"
        try:
            if not target.exists():
                self.model = None
            elif self.model is None or target.resolve() != self.model.path:
                self.model = load_current()
                LOG.info("model %s loaded", self.model.id if self.model else None)
            self.model_error = None
        except Exception as exc:  # noqa: BLE001 - a bad model file must not stop detection
            self.model, self.model_error = None, f"{type(exc).__name__}: {exc}"[:300]
            LOG.exception("model load failed")

    # ------------------------------------------------------------------ windows
    def on_windows(self, t_end: int) -> None:
        wins = self.agg.windows(t_end)
        self.last_window_at = time.time()
        self.refresh_model()
        preds: list[tuple[str, float] | None] = [None] * len(wins)
        if self.model and wins:
            try:
                preds = list(self.model.predict([w["features"] for w in wins]))
            except Exception as exc:  # noqa: BLE001
                self.model_error = f"{type(exc).__name__}: {exc}"[:300]
                LOG.exception("prediction failed")
        rows = []
        for w, pred in zip(wins, preds, strict=True):
            rule = rules.match(w["features"], self.cfg)
            ml_class, ml_p = pred if pred else (None, None)
            rows.append(
                (
                    t_end,
                    w["src_ip"],
                    w["src_host"],
                    w["src_zone"],
                    w["top_dst"],
                    w["top_dst_zone"],
                    w["top_dport"],
                    json.dumps(w["sensors"]),
                    json.dumps(w["features"], separators=(",", ":")),
                    rule.class_ if rule else "NORMAL",
                    rule.id if rule else None,
                    ml_class,
                    ml_p,
                    self.model.id if self.model and pred else None,
                )
            )
            if rule and self._cool(
                ("rule", w["src_ip"], rule.class_), t_end, self.cfg.live.cooldown_s
            ):
                self.write(
                    self._event(
                        w,
                        f"threshold:{rule.id}",
                        rule.class_,
                        rule.severity,
                        None,
                        {"thresholds": rules.evidence(w["features"], rule)},
                    )
                )
                self.counts["detections"] += 1
            if (
                ml_class
                and ml_class != "NORMAL"
                and ml_p is not None
                and ml_p >= self.cfg.live.ml_min_probability
                and self._cool(("ml", w["src_ip"], ml_class), t_end, self.cfg.live.cooldown_s)
            ):
                self.write(self._event(w, f"ml:{self.model.id}", ml_class, "medium", ml_p, {}))  # type: ignore[union-attr]
                self.counts["ml_detections"] += 1
        with self.conn:
            self.conn.executemany(
                "INSERT OR REPLACE INTO windows VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)", rows
            )
        self.counts["windows"] += len(rows)
        self.on_denied(self.agg.denied_events)
        self.agg.denied_events = []

    def _event(
        self,
        w: dict[str, Any],
        detector: str,
        cls: str,
        severity: str,
        confidence: float | None,
        extra: dict[str, Any],
    ) -> dict[str, Any]:
        return {
            "kind": "DETECTION",
            "ts": time.time(),
            "window_end": w["ts_end"],
            "detector": detector,
            "classification": cls,
            "severity": severity,
            "confidence": round(confidence, 4) if confidence is not None else None,
            "src_ip": w["src_ip"],
            "dst_ip": w["top_dst"],
            "dst_port": w["top_dport"],
            "sensors": w["sensors"],
            "features": w["features"],
            **extra,
        }

    def on_denied(self, events: list[Denied]) -> None:
        period = self.cfg.policy_events.cooldown_s
        for d in events:
            if not self._cool(("policy", d.src, d.dst, d.proto, d.port), d.ts, period):
                continue
            self.write(
                {
                    "kind": "POLICY_DENIED",
                    "ts": d.ts,
                    "detector": "policy",
                    "classification": "POLICY_VIOLATION",
                    "severity": self.cfg.policy_events.severity,
                    "src_ip": d.src,
                    "dst_ip": d.dst,
                    "protocol": d.proto,
                    "dst_port": d.port,
                    "rule": d.rule,
                    "sensors": [d.iface],
                }
            )
            self.counts["policy"] += 1

    def heartbeat(self, capture_ifaces: list[str]) -> None:
        usage = resource.getrusage(resource.RUSAGE_SELF)
        self.write(
            {
                "kind": "HEARTBEAT",
                "ts": time.time(),
                "version": __version__,
                "interfaces": capture_ifaces,
                "packets": self.agg.stats["packets"],
                "copies_merged": self.agg.stats["copies"],
                "ignored": self.agg.stats["ignored"],
                **self.counts,
                "suppressed": self.suppressed,
                "last_window_at": self.last_window_at,
                "model_id": self.model.id if self.model else None,
                "model_error": self.model_error,
                "cpu_s": round(usage.ru_utime + usage.ru_stime, 2),
                "max_rss_mb": round(usage.ru_maxrss / 1024, 1),
            }
        )

    def retention(self) -> None:
        cutoff = time.time() - self.cfg.features.retention_days * 86400
        with self.conn:
            self.conn.execute("DELETE FROM windows WHERE ts_end < ?", (cutoff,))


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    lab = load_lab_config()
    policy = load_policy_config(lab)
    cfg = load_detection_config()
    ifaces = [t.vm2_iface for t in lab.collection.tunnels if t.enabled]
    agg = Aggregator(lab, policy, cfg.features.window_s, cfg.features.dedup_window_s)
    det = Detector(cfg, agg, open_db())
    stop: list[bool] = []

    def handle(*_: Any) -> None:
        stop.append(True)

    signal.signal(signal.SIGTERM, handle)
    signal.signal(signal.SIGINT, handle)
    capture: Capture | None = None
    w = cfg.features.window_s
    next_window = (int(time.time()) // w + 1) * w
    next_hb = time.monotonic()
    next_retention = time.monotonic() + 60
    LOG.info("detector %s on %s, %d rules", __version__, ifaces, len(cfg.rules))
    while not stop:
        if capture is None:
            try:
                capture = Capture(ifaces)
            except OSError as exc:  # interface not there yet (sentinel-sensors)
                LOG.warning("capture unavailable: %s", exc)
                time.sleep(5)
                det.heartbeat([])
                continue
        try:
            for frame, ts, iface, vlan in capture.poll(0.2):
                pkt = parse(frame, ts, iface, vlan)
                if pkt is not None:
                    agg.add(pkt)
        except OSError as exc:  # interface removed: reopen
            LOG.warning("capture error: %s", exc)
            capture.close()
            capture = None
            continue
        now = time.time()
        # Windows close 1 s late so that packets of the last second are in.
        if now >= next_window + 1:
            det.on_windows(next_window)
            next_window += w
        if time.monotonic() >= next_hb:
            det.heartbeat(ifaces)
            next_hb = time.monotonic() + 5
        if time.monotonic() >= next_retention:
            det.retention()
            next_retention = time.monotonic() + 3600
    if capture:
        capture.close()
    LOG.info("detector stopped")
    sys.exit(0)


if __name__ == "__main__":
    main()
