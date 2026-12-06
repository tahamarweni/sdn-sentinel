"""Deterministic execution of a resilience experiment on the fabric (VM1).

The SOC (VM2) sends a *plan*: timed steps (link/switch down/up, flow-table
snapshots) and the precision probes to run around them. This module executes
it to the millisecond, records what actually happened and when, and always
returns the fabric to its nominal state afterwards (rollback), even on error.
Analysis (detection and recovery times, loops) is done on VM2, where the
controller's events live.
"""

from __future__ import annotations

import logging
import re
import subprocess
import sys
import threading
import time
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from sentinel.lab.probe import MISS, REPLY

LOG = logging.getLogger("sentinel.lab.experiment")
FLOW_RE = re.compile(
    r"table=10,.*?priority=\d+,dl_vlan=(?P<vlan>\d+),dl_dst=(?P<mac>[0-9a-f:]{17})"
    r" actions=(?P<actions>\S+)"
)
MAX_DURATION_S = 180


class Step(BaseModel):
    model_config = ConfigDict(extra="forbid")
    at_s: float = Field(ge=0, le=MAX_DURATION_S)
    kind: Literal["link", "switch", "snapshot"]
    target: str = Field(max_length=32)
    state: Literal["up", "down"] | None = None

    @model_validator(mode="after")
    def state_needed(self) -> Step:
        if (self.kind == "snapshot") != (self.state is None):
            raise ValueError("link/switch steps need a state; snapshots take none")
        return self


class ProbeSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(pattern=r"^[a-z0-9-]{1,24}$")
    src: str
    dst: str
    interval_ms: int = Field(default=10, ge=10, le=1000)


class Plan(BaseModel):
    model_config = ConfigDict(extra="forbid")
    duration_s: float = Field(gt=0, le=MAX_DURATION_S)
    steps: list[Step] = Field(max_length=30)
    probes: list[ProbeSpec] = Field(default_factory=list, max_length=3)
    actor: str = Field(min_length=1, max_length=128)
    label: str = Field(default="", max_length=64)

    @model_validator(mode="after")
    def within_duration(self) -> Plan:
        if any(s.at_s > self.duration_s for s in self.steps):
            raise ValueError("a step is scheduled after the end of the experiment")
        return self


class PrecisionPing:
    """High-rate ping inside a host namespace; one sample per sequence number."""

    def __init__(self, spec: ProbeSpec, pid: int, dst_ip: str) -> None:
        self.spec, self.pid, self.dst_ip = spec, pid, dst_ip
        self.samples: dict[int, tuple[float, float | None]] = {}
        self.proc: subprocess.Popen[str] | None = None
        self.thread: threading.Thread | None = None

    def start(self) -> None:
        self.proc = subprocess.Popen(  # noqa: S603
            [
                "/usr/bin/mnexec",
                "-a",
                str(self.pid),
                "ping",
                "-n",
                "-D",
                "-O",
                "-i",
                f"{self.spec.interval_ms / 1000:.3f}",
                "-W",
                "1",
                self.dst_ip,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            bufsize=1,
        )
        self.thread = threading.Thread(target=self._read, daemon=True)
        self.thread.start()

    def _read(self) -> None:
        assert self.proc is not None and self.proc.stdout is not None
        for line in self.proc.stdout:
            if m := REPLY.match(line):
                self.samples[int(m["seq"])] = (float(m["ts"]), float(m["rtt"]))
            elif m := MISS.match(line):
                self.samples.setdefault(int(m["seq"]), (float(m["ts"]), None))

    def stop(self) -> list[list[float | None]]:
        """[[icmp_seq, ts, rtt_ms | None], ...]; a sequence never printed is lost."""
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            self.proc.wait(timeout=5)
        if self.thread:
            self.thread.join(timeout=5)
        return [[seq, round(ts, 4), rtt] for seq, (ts, rtt) in sorted(self.samples.items())]


def dump_flows(fabric: Any) -> dict[str, Any]:
    """Transport-table rules actually installed on every switch (ovs-ofctl)."""
    out: dict[str, Any] = {}
    for s in fabric.lab.switches:
        r = subprocess.run(  # noqa: S603
            [
                "/usr/bin/ovs-ofctl",
                "-O",
                "OpenFlow13",
                "--no-stats",
                "dump-flows",
                s.name,
                "table=10",
            ],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        rules = []
        for line in r.stdout.splitlines():
            m = FLOW_RE.search(line)
            if not m:
                continue
            actions = m["actions"]
            port = re.search(r"output:(\d+)", actions)
            rules.append(
                {
                    "vlan": int(m["vlan"]),
                    "mac": m["mac"],
                    "port": int(port.group(1)) if port else None,
                    "pop": "pop_vlan" in actions or "strip_vlan" in actions,
                }
            )
        out[s.name] = {"alive": fabric.switch_admin.get(s.name, True), "rules": rules}
    return out


def execute(fabric: Any, plan: Plan) -> dict[str, Any]:
    """Run the plan; the fabric is restored to nominal state in every case."""
    for step in plan.steps:
        if step.kind == "link" and step.target not in fabric.link_admin:
            raise KeyError(f"unknown link {step.target}")
        if step.kind == "switch" and step.target not in fabric.switch_admin:
            raise KeyError(f"unknown switch {step.target}")
    pings = []
    for spec in plan.probes:
        dst = fabric.lab.host_by_name[spec.dst]
        pings.append(PrecisionPing(spec, fabric.net.get(spec.src).pid, str(dst.ip)))

    executed: list[dict[str, Any]] = []
    snapshots: list[dict[str, Any]] = []
    error = None
    fabric.experiment_running = plan.label or "experiment"
    t_start = time.time()
    try:
        for p in pings:
            p.start()
        for step in sorted(plan.steps, key=lambda s: s.at_s):
            delay = t_start + step.at_s - time.time()
            if delay > 0:
                time.sleep(delay)
            ts = time.time()
            rec: dict[str, Any] = {**step.model_dump(), "ts": round(ts, 4)}
            try:
                if step.kind == "snapshot":
                    snapshots.append(
                        {
                            "label": step.target,
                            "ts": round(ts, 4),
                            "links_down": sorted(
                                lk.id
                                for lk in fabric.lab.links
                                if lk.enabled and not fabric.link_admin.get(lk.id, True)
                            ),
                            "flows": dump_flows(fabric),
                        }
                    )
                elif step.kind == "link":
                    fabric.set_link(step.target, step.state == "up", plan.actor, force=True)
                else:
                    fabric.set_switch(step.target, step.state == "up", plan.actor, force=True)
                rec["ok"] = True
            except Exception as exc:  # recorded, the run continues to its rollback
                rec["ok"], rec["error"] = False, str(exc)[:200]
            rec["applied_ts"] = round(time.time(), 4)
            executed.append(rec)
        remaining = t_start + plan.duration_s - time.time()
        if remaining > 0:
            time.sleep(remaining)
    except Exception as exc:
        error = str(exc)[:300]
        LOG.exception("experiment failed")
    finally:
        series = {p.spec.name: {**p.spec.model_dump(), "samples": p.stop()} for p in pings}
        rollback = fabric.restore_all(plan.actor)
        fabric.experiment_running = None
    return {
        "label": plan.label,
        "started_at": round(t_start, 4),
        "ended_at": round(time.time(), 4),
        "steps": executed,
        "snapshots": snapshots,
        "probes": series,
        "rollback": rollback,
        "error": error,
        "python": sys.version.split()[0],
    }
