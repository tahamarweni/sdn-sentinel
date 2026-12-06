"""Lab agent: the only way into the fabric from the SOC (VM2 -> VM1:8700).

Bearer-token authenticated, bound to the management address, reachable only
from VM2 (security group). It exposes a closed set of bounded operations and
never runs arbitrary commands: link/switch up-down on inventory objects,
bounded pings between inventory hosts, status and probe series.
"""

from __future__ import annotations

import hmac
import json
import platform
import subprocess
import sys
import threading
import time
from typing import Annotated, Any, Literal

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from sentinel.lab import experiment
from sentinel.lab.fabric import BusyError, Fabric
from sentinel.lab.probe import Probe
from sentinel.lab.traffic import Kind, TrafficSpec


class StateChange(BaseModel):
    model_config = ConfigDict(extra="forbid")
    state: Literal["up", "down"]
    actor: str = Field(min_length=1, max_length=128)


class Actor(BaseModel):
    model_config = ConfigDict(extra="forbid")
    actor: str = Field(min_length=1, max_length=128)


class TrafficRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: Kind
    src: str
    dst: str
    dsts: list[str] = Field(default_factory=list, max_length=7)
    ports: list[int] = Field(default_factory=lambda: [0], min_length=1, max_length=100)
    count: int = Field(ge=1)
    rate_pps: float = Field(gt=0)
    payload_bytes: int = Field(default=0, ge=0, le=1400)
    hold_s: float = Field(default=0, ge=0, le=60)
    bytes_per_s: int = Field(default=0, ge=0, le=2_000_000)
    seed: int = 0
    actor: str = Field(min_length=1, max_length=128)
    label: str = Field(default="", max_length=64)


class TrafficBatch(BaseModel):
    """Concurrent generators (multi-source load, concurrent normal sessions)."""

    model_config = ConfigDict(extra="forbid")
    generators: list[TrafficRequest] = Field(min_length=1, max_length=4)


class PingRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    src: str
    dst: str
    count: int = Field(default=3, ge=1, le=10)


def _version(cmd: list[str]) -> str:
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=5, check=False)  # noqa: S603
        return (out.stdout or out.stderr).strip().splitlines()[0]
    except (OSError, IndexError, subprocess.TimeoutExpired):
        return "unknown"


def create_agent(fabric: Fabric, probes: dict[str, Probe], token: str) -> FastAPI:
    app = FastAPI(title="SDN Sentinel lab agent", docs_url=None, redoc_url=None, openapi_url=None)

    def authorize(authorization: Annotated[str | None, Header()] = None) -> None:
        expected = f"Bearer {token}"
        if not authorization or not hmac.compare_digest(authorization, expected):
            raise HTTPException(401, "invalid token")

    auth = [Depends(authorize)]
    conformance_lock = threading.Lock()
    experiment_lock = threading.Lock()
    traffic_lock = threading.Lock()

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok" if fabric.net is not None else "starting"}

    @app.get("/v1/status", dependencies=auth)
    def status() -> dict[str, Any]:
        st = fabric.status()
        st["probes"] = {name: p.summary() for name, p in probes.items()}
        for f in st["faults"]:
            p = next(iter(probes.values()), None)
            if p is not None:
                f["impact"] = p.outage(f["started_at"], f["restored_at"])
        return st

    @app.get("/v1/probes/{name}", dependencies=auth)
    def probe_series(name: str, seconds: int = 120) -> dict[str, Any]:
        p = probes.get(name)
        if p is None:
            raise HTTPException(404, "unknown probe")
        return {"summary": p.summary(), "series": p.series(max(10, min(seconds, 600)))}

    @app.get("/v1/inventory", dependencies=auth)
    def inventory() -> dict[str, Any]:
        return {
            "collected_at": time.time(),
            "kernel": platform.release(),
            "python": platform.python_version(),
            "ovs": _version(["/usr/bin/ovs-vsctl", "--version"]),
            "mininet": _version(["/usr/bin/mn", "--version"]),
            "bridges": _version(["/usr/bin/ovs-vsctl", "list-br"]),
        }

    @app.post("/v1/links/{link_id}", dependencies=auth)
    def link(link_id: str, body: StateChange) -> dict[str, Any]:
        try:
            rec = fabric.set_link(link_id, body.state == "up", body.actor)
        except BusyError as exc:
            raise HTTPException(409, str(exc)) from exc
        except KeyError as exc:
            raise HTTPException(404, "unknown link") from exc
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from exc
        return {"changed": rec is not None, "fault": vars(rec) if rec else None}

    @app.post("/v1/switches/{name}", dependencies=auth)
    def switch(name: str, body: StateChange) -> dict[str, Any]:
        try:
            rec = fabric.set_switch(name, body.state == "up", body.actor)
        except BusyError as exc:
            raise HTTPException(409, str(exc)) from exc
        except KeyError as exc:
            raise HTTPException(404, "unknown switch") from exc
        return {"changed": rec is not None, "fault": vars(rec) if rec else None}

    @app.get("/v1/sensors", dependencies=auth)
    def sensors() -> dict[str, Any]:
        return {"collected_at": time.time(), "sensors": fabric.sensors()}

    @app.post("/v1/sensors/{iface}", dependencies=auth)
    def sensor(iface: str, body: StateChange) -> dict[str, Any]:
        try:
            rec = fabric.set_sensor(iface, body.state == "up", body.actor)
        except BusyError as exc:
            raise HTTPException(409, str(exc)) from exc
        except KeyError as exc:
            raise HTTPException(404, "unknown sensor") from exc
        return {"changed": rec is not None, "fault": vars(rec) if rec else None}

    @app.post("/v1/restore", dependencies=auth)
    def restore(body: Actor) -> dict[str, Any]:
        if fabric.experiment_running:
            raise HTTPException(409, f"experiment '{fabric.experiment_running}' in progress")
        return {"restored": fabric.restore_all(body.actor)}

    @app.get("/v1/flows", dependencies=auth)
    def flows() -> dict[str, Any]:
        return {"collected_at": time.time(), "switches": experiment.dump_flows(fabric)}

    @app.post("/v1/experiments/execute", dependencies=auth)
    def execute(plan: experiment.Plan) -> dict[str, Any]:
        for p in plan.probes:
            if p.src not in fabric.lab.host_by_name or p.dst not in fabric.lab.host_by_name:
                raise HTTPException(404, "unknown probe host")
        if not experiment_lock.acquire(blocking=False):
            raise HTTPException(409, "another experiment is running")
        try:
            return experiment.execute(fabric, plan)
        except KeyError as exc:
            raise HTTPException(404, str(exc)) from exc
        finally:
            experiment_lock.release()

    def traffic_spec(body: TrafficRequest) -> TrafficSpec:
        lab = fabric.lab
        for name in (body.src, body.dst, *body.dsts):
            if name not in lab.host_by_name:
                raise HTTPException(404, f"unknown host {name}")
        try:
            return TrafficSpec(
                kind=body.kind,
                dst_ip=str(lab.host_by_name[body.dst].ip),
                dst_ips=[str(lab.host_by_name[d].ip) for d in body.dsts],
                ports=body.ports,
                count=body.count,
                rate_pps=body.rate_pps,
                payload_bytes=body.payload_bytes,
                hold_s=body.hold_s,
                bytes_per_s=body.bytes_per_s,
                seed=body.seed,
                names=[f"{h.name}.lab" for h in lab.hosts] if body.kind == "dns_queries" else [],
            )
        except ValueError as exc:
            raise HTTPException(422, str(exc)[:300]) from exc

    def run_generators(reqs: list[TrafficRequest]) -> list[dict[str, Any]]:
        """Start every generator in its source host's namespace, wait for all."""
        if fabric.experiment_running:
            raise HTTPException(409, f"experiment '{fabric.experiment_running}' in progress")
        specs = [traffic_spec(r) for r in reqs]
        if not traffic_lock.acquire(blocking=False):
            raise HTTPException(409, "another traffic generator is running")
        try:
            procs = [
                subprocess.Popen(  # noqa: S603
                    [
                        "/usr/bin/mnexec",
                        "-a",
                        str(fabric.net.get(r.src).pid),
                        sys.executable,
                        "-m",
                        "sentinel.lab.traffic",
                        spec.model_dump_json(),
                    ],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                for r, spec in zip(reqs, specs, strict=True)
            ]
            results = []
            for r, spec, proc in zip(reqs, specs, procs, strict=True):
                try:
                    stdout, stderr = proc.communicate(timeout=spec.max_duration_s + 30)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    stdout, stderr = proc.communicate()
                if proc.returncode != 0:
                    raise HTTPException(500, f"generator failed: {stderr.strip()[-300:]}")
                result = json.loads(stdout)
                result.update(src=r.src, dst=r.dst, dsts=r.dsts, label=r.label, actor=r.actor)
                results.append(result)
            return results
        finally:
            traffic_lock.release()

    @app.post("/v1/traffic", dependencies=auth)
    def traffic(body: TrafficRequest) -> dict[str, Any]:
        """Bounded test traffic between inventory hosts."""
        return run_generators([body])[0]

    @app.post("/v1/traffic/batch", dependencies=auth)
    def traffic_batch(body: TrafficBatch) -> dict[str, Any]:
        return {"results": run_generators(body.generators)}

    @app.get("/v1/firewall", dependencies=auth)
    def firewall() -> dict[str, Any]:
        return fabric.firewall_status()

    @app.get("/v1/conformance", dependencies=auth)
    def conformance() -> dict[str, Any]:
        if fabric.conformance is None:
            raise HTTPException(404, "no conformance run yet")
        return fabric.conformance

    @app.post("/v1/conformance", dependencies=auth)
    def run_conformance(body: Actor) -> dict[str, Any]:
        if not conformance_lock.acquire(blocking=False):
            raise HTTPException(409, "a conformance run is already in progress")
        try:
            return fabric.run_conformance(body.actor)
        finally:
            conformance_lock.release()

    @app.post("/v1/ping", dependencies=auth)
    def ping(body: PingRequest) -> dict[str, Any]:
        if body.src not in fabric.lab.host_by_name or body.dst not in fabric.lab.host_by_name:
            raise HTTPException(404, "unknown host")
        return fabric.ping(body.src, body.dst, body.count)

    return app
