"""Dataset campaign runner (VM2): executes a plan, labels every session.

    python -m sentinel.dataset.campaign run --purpose development --seed 1

For each session, in order:
  1. the session is registered (dataset_sessions + test_runs, status running)
     *before* its first packet, so every alert and window it causes can be
     attributed to it (ground_truth_source = generator);
  2. its generators run on VM1 through the lab agent (bounded, concurrent for
     multi-source sessions);
  3. start/end, generator results and source/target pairs are stored.
A source that took part in an attack is not reused before COOLDOWN_S, so the
120 s lookback features of a session never contain another session's traffic.
Sessions under the s0-down condition run as one block: the core is stopped
through the lab agent (non-destructive, audited as a fault) and always
restored at the end, including on error or SIGTERM.

Both mirror interfaces are recorded to PCAP (headers only, 160 bytes) for the
whole campaign; the files are referenced in the campaign's artifacts.
"""

from __future__ import annotations

import argparse
import contextlib
import gzip
import hashlib
import json
import logging
import os
import shutil
import signal
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Any

from sentinel.collector import db
from sentinel.config import load_lab_config
from sentinel.config.schema import LabConfig
from sentinel.dataset.plan import SessionSpec, build_plan, is_attack

LOG = logging.getLogger("sentinel.dataset")
DATA_DIR = Path(os.environ.get("SENTINEL_DATASET_DIR", "/var/lib/sentinel/dataset"))
TOKEN_FILE = Path(os.environ.get("SENTINEL_AGENT_TOKEN_FILE", "/etc/sdn-sentinel/lab-agent.token"))
COOLDOWN_S = 125  # > the longest feature lookback (120 s)
GAP_S = 8  # quiet time between two sessions
SETTLE_S = 12  # after stopping or restoring the core


class Agent:
    def __init__(self, lab: LabConfig) -> None:
        a = lab.management.lab_agent
        self.base = f"http://{a.host}:{a.port}"

    def call(self, method: str, path: str, body: dict | None = None, timeout: float = 30) -> Any:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(  # noqa: S310 (fixed internal endpoint)
            self.base + path,
            data=data,
            method=method,
            headers={
                "Authorization": f"Bearer {TOKEN_FILE.read_text().strip()}",
                "Content-Type": "application/json",
            },
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
            return json.loads(resp.read())

    def call_retry(self, method: str, path: str, body: dict, timeout: float) -> Any:
        """Retry while the fabric is busy (another generator or an experiment)."""
        for attempt in range(30):
            try:
                return self.call(method, path, body, timeout)
            except urllib.error.HTTPError as exc:
                if exc.code != 409 or attempt == 29:
                    raise
                time.sleep(10)
        raise RuntimeError("unreachable")


class Runner:
    def __init__(self, lab: LabConfig, conn: sqlite3.Connection, actor: str) -> None:
        self.lab, self.conn, self.actor = lab, conn, actor
        self.agent = Agent(lab)
        self.ip = {h.name: str(h.ip) for h in lab.hosts}
        self.zone = {h.name: h.zone for h in lab.hosts}
        self.busy_until: dict[str, float] = {}
        self.stop = False
        self.s0_down = False
        self.pcaps: list[tuple[subprocess.Popen, Path]] = []

    # ------------------------------------------------------------------ fabric
    def set_core(self, down: bool) -> None:
        if down == self.s0_down:
            return
        state = "down" if down else "up"
        self.agent.call_retry(
            "POST", "/v1/switches/s0", {"state": state, "actor": f"{self.actor} (dataset)"}, 30
        )
        self.s0_down = down
        LOG.info("core s0 %s; settling %d s", state, SETTLE_S)
        time.sleep(SETTLE_S)

    # ------------------------------------------------------------------ pcap
    def start_pcaps(self, out: Path) -> None:
        for t in self.lab.collection.tunnels:
            if not t.enabled:
                continue
            path = out / f"{t.vm2_iface}.pcap"
            proc = subprocess.Popen(  # noqa: S603
                ["/usr/bin/tcpdump", "-i", t.vm2_iface, "-s", "160", "-U", "-n", "-w", str(path)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            self.pcaps.append((proc, path))

    def stop_pcaps(self) -> list[dict[str, Any]]:
        files = []
        for proc, path in self.pcaps:
            proc.send_signal(signal.SIGINT)
            with contextlib.suppress(subprocess.TimeoutExpired):
                proc.wait(timeout=10)
            if not path.exists():
                err = proc.stderr.read().decode(errors="replace")[-300:] if proc.stderr else ""
                files.append({"file": path.name, "error": err or "not written"})
                continue
            gz = path.with_suffix(".pcap.gz")
            with path.open("rb") as src, gzip.open(gz, "wb", compresslevel=6) as dst:
                shutil.copyfileobj(src, dst)
            path.unlink()
            digest = hashlib.sha256(gz.read_bytes()).hexdigest()
            files.append({"file": gz.name, "bytes": gz.stat().st_size, "sha256": digest})
        self.pcaps = []
        return files

    # ------------------------------------------------------------------ sessions
    def _pairs(self, s: SessionSpec) -> list[tuple[str, str]]:
        return sorted(
            {
                (self.ip[g["src"]], self.ip[d])
                for g in s.generators
                for d in [g["dst"], *g.get("dsts", [])]
            }
        )

    def _register(self, campaign_id: str, s: SessionSpec) -> str:
        sid = str(uuid.uuid4())
        now = time.time()
        pairs = self._pairs(s)
        zones = sorted({self.zone[t] for t in s.targets})
        with self.conn:
            self.conn.execute(
                "INSERT INTO test_runs VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    sid,
                    s.scenario_id,
                    f"dataset:{s.variant}",
                    ",".join(s.sources),
                    ",".join(s.targets),
                    pairs[0][0],
                    pairs[0][1],
                    f"{self.actor} (dataset {campaign_id})",
                    now,
                    None,
                    "running",
                    json.dumps({"pairs": pairs, "campaign_id": campaign_id}),
                ),
            )
            self.conn.execute(
                "INSERT INTO dataset_sessions VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    sid,
                    campaign_id,
                    s.seq,
                    s.scenario_id,
                    s.expected_class,
                    json.dumps([self.ip[h] for h in s.sources]),
                    json.dumps([self.ip[h] for h in s.targets]),
                    ",".join(zones),
                    s.intensity,
                    s.condition,
                    "generator",
                    now,
                    None,
                    "running",
                    json.dumps(s.as_dict()),
                    None,
                ),
            )
        return sid

    def _finish(self, sid: str, campaign_id: str, status: str, result: dict[str, Any]) -> None:
        ended = (
            max([r.get("ended_at", 0) for r in result.get("generators", [])] + [0]) or time.time()
        )
        with self.conn:
            row = self.conn.execute(
                "SELECT result FROM test_runs WHERE test_run_id=?", (sid,)
            ).fetchone()
            merged = {**json.loads(row[0] or "{}"), **result}
            self.conn.execute(
                "UPDATE test_runs SET ended_at=?, status=?, result=? WHERE test_run_id=?",
                (ended, status, json.dumps(merged), sid),
            )
            self.conn.execute(
                "UPDATE dataset_sessions SET ended_at=?, status=?, result=? WHERE session_id=?",
                (ended, status, json.dumps(result), sid),
            )
            self.conn.execute(
                "UPDATE dataset_campaigns SET sessions_done=sessions_done+1 WHERE campaign_id=?",
                (campaign_id,),
            )

    def run_session(self, campaign_id: str, s: SessionSpec) -> None:
        sid = self._register(campaign_id, s)
        label = f"{s.scenario_id}:{sid[:8]}"
        reqs = [{**g, "actor": f"{self.actor} (dataset)", "label": label} for g in s.generators]
        timeout = s.max_duration_s + 90
        LOG.info(
            "[%d] %s/%s %s %s -> %s (%s, %s)",
            s.seq, s.scenario_id, s.variant, s.expected_class, s.sources, s.targets,
            s.intensity, s.condition,
        )  # fmt: skip
        try:
            if len(reqs) == 1:
                results = [self.agent.call_retry("POST", "/v1/traffic", reqs[0], timeout)]
            else:
                results = self.agent.call_retry(
                    "POST", "/v1/traffic/batch", {"generators": reqs}, timeout
                )["results"]
            self._finish(sid, campaign_id, "done", {"generators": results})
        except Exception as exc:  # noqa: BLE001 - recorded on the session, campaign continues
            LOG.exception("session %s failed", sid)
            self._finish(sid, campaign_id, "failed", {"error": f"{type(exc).__name__}: {exc}"})
        end = time.time()
        if is_attack(s.expected_class):
            for h in s.sources + s.targets:
                self.busy_until[h] = end + COOLDOWN_S

    def _ready(self, s: SessionSpec, now: float) -> bool:
        return all(self.busy_until.get(h, 0) <= now for h in s.sources)

    # ------------------------------------------------------------------ campaign
    def run(self, purpose: str, seed: int) -> str:
        plan = build_plan(purpose, seed)  # type: ignore[arg-type]
        campaign_id = f"{purpose[:3]}-{seed}-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}"
        out = DATA_DIR / campaign_id
        out.mkdir(parents=True, exist_ok=True)
        with self.conn:
            self.conn.execute(
                "INSERT INTO dataset_campaigns(campaign_id,purpose,seed,actor,created_at,"
                "started_at,status,sessions_total,plan) VALUES (?,?,?,?,?,?,?,?,?)",
                (
                    campaign_id,
                    purpose,
                    seed,
                    self.actor,
                    time.time(),
                    time.time(),
                    "running",
                    len(plan),
                    json.dumps([s.as_dict() for s in plan]),
                ),
            )
        LOG.info("campaign %s: %d sessions", campaign_id, len(plan))
        error = None
        try:
            self.agent.call_retry("POST", "/v1/restore", {"actor": f"{self.actor} (dataset)"}, 60)
            time.sleep(SETTLE_S)
            self.start_pcaps(out)
            pending = list(plan)
            while pending and not self.stop:
                condition = pending[0].condition
                block = [s for s in pending if s.condition == condition]
                self.set_core(condition == "s0_down")
                now = time.time()
                nxt = next((s for s in block if self._ready(s, now)), None)
                if nxt is None:
                    wait = (
                        min(max(self.busy_until.get(h, 0) for h in s.sources) for s in block) - now
                    )
                    time.sleep(max(1.0, min(wait, 30)))
                    continue
                pending.remove(nxt)
                self.run_session(campaign_id, nxt)
                time.sleep(GAP_S)
        except Exception as exc:  # noqa: BLE001
            LOG.exception("campaign failed")
            error = f"{type(exc).__name__}: {exc}"
        finally:
            with contextlib.suppress(Exception):
                self.set_core(False)
            artifacts = {"pcaps": self.stop_pcaps(), "directory": str(out)}
            status = "failed" if error else "stopped" if self.stop else "done"
            with self.conn:
                self.conn.execute(
                    "UPDATE dataset_campaigns SET ended_at=?, status=?, artifacts=?, error=? "
                    "WHERE campaign_id=?",
                    (time.time(), status, json.dumps(artifacts), error, campaign_id),
                )
            LOG.info("campaign %s %s", campaign_id, status)
        return campaign_id


def main() -> None:
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s", stream=sys.stdout
    )
    p = argparse.ArgumentParser(prog="sentinel-dataset")
    sub = p.add_subparsers(dest="cmd", required=True)
    run = sub.add_parser("run", help="execute a campaign")
    run.add_argument("--purpose", choices=["development", "holdout"], required=True)
    run.add_argument("--seed", type=int, required=True)
    run.add_argument("--actor", default="operator")
    show = sub.add_parser("plan", help="print a plan without running it")
    show.add_argument("--purpose", choices=["development", "holdout"], required=True)
    show.add_argument("--seed", type=int, required=True)
    args = p.parse_args()
    if args.cmd == "plan":
        plan = build_plan(args.purpose, args.seed)
        for s in plan:
            print(json.dumps(s.as_dict()))
        total = sum(s.max_duration_s for s in plan)
        print(f"# {len(plan)} sessions, {total / 60:.0f} min of traffic", file=sys.stderr)
        return
    conn = db.connect()
    db.migrate(conn)
    runner = Runner(load_lab_config(), conn, args.actor)

    def handle(*_: Any) -> None:
        LOG.warning("stop requested: finishing the current session")
        runner.stop = True

    signal.signal(signal.SIGTERM, handle)
    signal.signal(signal.SIGINT, handle)
    print(runner.run(args.purpose, args.seed))


if __name__ == "__main__":
    main()
