"""Resilience campaigns: plans for F01-F03, execution through the lab agent,
analysis against controller events, and persistence (VM2).

A campaign is N repetitions of one scenario. Before each repetition the
fabric must be nominal (watched path on the preferred core); the lab agent
executes the timed plan and always rolls back. Runs are persisted as JSON so
they survive restarts and can be exported as evidence.
"""

from __future__ import annotations

import json
import logging
import os
import secrets
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sentinel.config import SentinelConfig
from sentinel.config.scenarios import Scenario
from sentinel.resilience import analysis

LOG = logging.getLogger("sentinel.resilience")
EXPERIMENTS_DIR = Path(os.environ.get("SENTINEL_EXPERIMENTS_DIR", "/var/lib/sentinel/experiments"))
EVENTS_FILE = Path(os.environ.get("SENTINEL_EVENTS_DIR", "/var/lib/sentinel/events")) / (
    "controller.jsonl"
)
SUPPORTED = ("F01", "F02", "F03")
PROBE_INTERVAL_MS = 10
SETTLE_TIMEOUT_S = 30
PAUSE_BETWEEN_S = 4


def cores(cfg: SentinelConfig) -> tuple[str, str]:
    """(preferred, backup) core, from link costs in the inventory."""
    cost: dict[str, int] = {}
    for s in cfg.lab.switches:
        if s.role == "core":
            links = [
                lk.cost
                for lk in cfg.lab.links
                if lk.enabled and s.name in (lk.a.switch, lk.b.switch)
            ]
            cost[s.name] = min(links) if links else 10**6
    ranked = sorted(cost, key=lambda n: (cost[n], n))
    return ranked[0], ranked[1]


def build_plan(cfg: SentinelConfig, sc: Scenario, actor: str, label: str) -> dict[str, Any]:
    """Timed steps. Hold-down is 3 s, so 'after' is taken well past recovery."""
    f = sc.fault
    if f is None or sc.id not in SUPPORTED:
        raise ValueError(f"{sc.id} is not a resilience scenario")
    kind, target = ("link", f.link) if f.kind == "link_down" else ("switch", f.switch)
    steps: list[dict[str, Any]] = [{"at_s": 2.0, "kind": "snapshot", "target": "before"}]
    if f.kind == "switch_flap":
        cycles = f.cycles or 3
        t = 3.0
        for i in range(cycles):
            # down 5 s, up 1.5 s: shorter than the 3 s hold-down, so the path must not flap back
            steps.append({"at_s": t, "kind": kind, "target": target, "state": "down"})
            steps.append({"at_s": t + 4.0, "kind": "snapshot", "target": f"during-{i + 1}"})
            steps.append({"at_s": t + 5.0, "kind": kind, "target": target, "state": "up"})
            t += 6.5
        last_up = t - 1.5
        steps.append({"at_s": last_up + 7.0, "kind": "snapshot", "target": "after"})
        duration = last_up + 9.0
    else:
        steps += [
            {"at_s": 3.0, "kind": kind, "target": target, "state": "down"},
            {"at_s": 7.0, "kind": "snapshot", "target": "during"},
            {"at_s": 13.0, "kind": kind, "target": target, "state": "up"},
            {"at_s": 20.0, "kind": "snapshot", "target": "after"},
        ]
        duration = 22.0
    probes = [
        {
            "name": "core",
            "src": sc.flows[0].src,
            "dst": sc.flows[0].dst,
            "interval_ms": PROBE_INTERVAL_MS,
        },
        {"name": "routed", "src": "u1", "dst": "app1", "interval_ms": PROBE_INTERVAL_MS},
    ]
    return {
        "duration_s": duration,
        "steps": steps,
        "probes": probes,
        "actor": actor,
        "label": label,
    }


def scenario_context(cfg: SentinelConfig, sc: Scenario) -> dict[str, Any]:
    pref, backup = cores(cfg)
    flaps = (sc.fault.cycles or 3) if sc.fault and sc.fault.kind == "switch_flap" else 1
    return {
        "id": sc.id,
        "title": sc.title,
        "fault": sc.fault.model_dump(exclude_none=True) if sc.fault else None,
        "preferred_core": pref,
        "backup_core": sc.expected.reroute_via or backup,
        "flaps": flaps,
        # away to the backup and back once, whatever the number of flaps (hysteresis)
        "expected_path_changes": 2,
    }


def read_events(since: float, until: float, path: Path = EVENTS_FILE) -> list[dict[str, Any]]:
    """Controller events in [since, until] from the tail of the JSONL log."""
    try:
        with path.open("rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            fh.seek(max(0, size - 4 * 1024 * 1024))
            lines = fh.read().decode("utf-8", errors="replace").splitlines()
    except OSError:
        return []
    out = []
    for line in lines:
        try:
            e = json.loads(line)
            t = analysis.epoch(e["ts"])
        except (ValueError, KeyError, TypeError):
            continue
        if since <= t <= until:
            out.append(e)
    return out


def now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


class CampaignStore:
    def __init__(self, root: Path = EXPERIMENTS_DIR) -> None:
        self.root = root
        self.lock = threading.Lock()

    def path(self, run_id: str) -> Path:
        return self.root / f"{run_id}.json"

    def save(self, run: dict[str, Any]) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        tmp = self.path(run["id"]).with_suffix(".tmp")
        tmp.write_text(json.dumps(run, separators=(",", ":")), encoding="utf-8")
        tmp.replace(self.path(run["id"]))

    def load(self, run_id: str) -> dict[str, Any] | None:
        if not run_id.replace("-", "").isalnum():
            return None
        try:
            return json.loads(self.path(run_id).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    def list(self) -> list[dict[str, Any]]:
        runs = []
        for p in sorted(self.root.glob("*.json"), reverse=True)[:100]:
            try:
                runs.append(json.loads(p.read_text(encoding="utf-8")))
            except (OSError, ValueError):
                continue
        return sorted(runs, key=lambda r: r["created_at"], reverse=True)

    def recover(self) -> None:
        """Runs interrupted by a restart are marked aborted, never left 'running'."""
        for run in self.list():
            if run["status"] in ("queued", "running"):
                run["status"] = "aborted"
                run["error"] = "interrupted by a service restart"
                run["finished_at"] = now_iso()
                self.save(run)


Executor = Callable[[dict[str, Any], float], dict[str, Any]]
TopologyReader = Callable[[], dict[str, Any]]


class CampaignRunner:
    """One campaign at a time, in a background thread."""

    def __init__(
        self,
        cfg: SentinelConfig,
        store: CampaignStore,
        execute: Executor,
        topology: TopologyReader,
        events: Callable[[float, float], list[dict[str, Any]]] = read_events,
    ) -> None:
        self.cfg, self.store = cfg, store
        self.execute, self.topology, self.events = execute, topology, events
        self.lock = threading.Lock()
        self.active: str | None = None

    def start(self, scenario_id: str, repetitions: int, actor: str) -> dict[str, Any]:
        sc = next((s for s in self.cfg.scenarios.scenarios if s.id == scenario_id), None)
        if sc is None or scenario_id not in SUPPORTED:
            raise KeyError(scenario_id)
        with self.lock:
            if self.active:
                raise RuntimeError(f"campaign {self.active} is already running")
            run_id = (
                f"{datetime.now(UTC):%Y%m%d-%H%M%S}-{scenario_id.lower()}-{secrets.token_hex(2)}"
            )
            self.active = run_id
        plan = build_plan(self.cfg, sc, actor, run_id)
        run = {
            "id": run_id,
            "scenario": scenario_context(self.cfg, sc),
            "repetitions_planned": repetitions,
            "actor": actor,
            "created_at": now_iso(),
            "finished_at": None,
            "status": "running",
            "progress": {"repetition": 0, "phase": "starting"},
            "plan": plan,
            "repetitions": [],
            "aggregate": None,
            "verdict": None,
            "error": None,
        }
        self.store.save(run)
        threading.Thread(
            target=self._run, args=(run,), name=f"campaign-{run_id}", daemon=True
        ).start()
        return run

    def _wait_nominal(self, preferred: str) -> bool:
        deadline = time.time() + SETTLE_TIMEOUT_S
        while time.time() < deadline:
            topo = self.topology()
            path = (topo.get("paths") or {}).get(analysis.WATCHED) or []
            if topo.get("controller_status") == "online" and any(
                h["switch"] == preferred for h in path
            ):
                return True
            time.sleep(1)
        return False

    def _run(self, run: dict[str, Any]) -> None:
        sc = run["scenario"]
        try:
            for i in range(run["repetitions_planned"]):
                run["progress"] = {"repetition": i + 1, "phase": "waiting for nominal state"}
                self.store.save(run)
                if not self._wait_nominal(sc["preferred_core"]):
                    raise RuntimeError(f"fabric not nominal before repetition {i + 1}")
                run["progress"] = {
                    "repetition": i + 1,
                    "phase": "executing",
                    "since": time.time(),
                    "duration_s": run["plan"]["duration_s"],
                }
                self.store.save(run)
                execution = self.execute(run["plan"], run["plan"]["duration_s"] + 60)
                time.sleep(1.5)  # let the controller flush its last events
                events = self.events(execution["started_at"] - 1, execution["ended_at"] + 1)
                rep = analysis.analyse(self.cfg.lab, sc, execution, events)
                rep["index"] = i + 1
                run["repetitions"].append(rep)
                run["aggregate"] = analysis.aggregate(run["repetitions"])
                self.store.save(run)
                if i + 1 < run["repetitions_planned"]:
                    time.sleep(PAUSE_BETWEEN_S)
            run["status"] = "completed"
        except Exception as exc:
            LOG.exception("campaign %s failed", run["id"])
            run["status"] = "failed"
            run["error"] = str(exc)[:300]
        finally:
            reps = run["repetitions"]
            if reps:
                run["aggregate"] = analysis.aggregate(reps)
                ok = run["status"] == "completed" and all(r["verdict"] == "PASS" for r in reps)
                run["verdict"] = "PASS" if ok else "FAIL"
            run["progress"] = {"repetition": len(reps), "phase": run["status"]}
            run["finished_at"] = now_iso()
            self.store.save(run)
            with self.lock:
                self.active = None
