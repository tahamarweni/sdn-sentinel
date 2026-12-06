"""Resilience Lab API: measured failure campaigns (F01-F03), rollback, export.

Reads are open to every authenticated role; launching a campaign or restoring
the fabric is operator-only, CSRF-protected and audited.
"""

from __future__ import annotations

import contextlib
import csv
import io
from typing import Any, Literal

from fastapi import APIRouter, HTTPException
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field

from sentinel.api.auth import CurrentPrincipal, OperatorPrincipal
from sentinel.api.network import (
    Client,
    LabUnavailable,
    Mutation,
    audit,
    get_client,
    get_config,
    read_topology,
)
from sentinel.resilience import analysis
from sentinel.resilience.campaign import SUPPORTED, CampaignRunner, CampaignStore, build_plan

router = APIRouter(prefix="/api/v1/resilience", tags=["resilience"])

_store: CampaignStore | None = None
_runner: CampaignRunner | None = None


def get_store() -> CampaignStore:
    global _store
    if _store is None:
        _store = CampaignStore()
        with contextlib.suppress(OSError):
            _store.recover()
    return _store


def _execute(plan: dict[str, Any], timeout: float) -> dict[str, Any]:
    return get_client().call("POST", "/v1/experiments/execute", plan, timeout=timeout)


def get_runner() -> CampaignRunner:
    global _runner
    if _runner is None:
        _runner = CampaignRunner(get_config(), get_store(), _execute, read_topology)
    return _runner


class CampaignRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    scenario: Literal["F01", "F02", "F03"]
    repetitions: int = Field(default=3, ge=1, le=5)


def _summary(run: dict[str, Any]) -> dict[str, Any]:
    keys = (
        "id",
        "scenario",
        "repetitions_planned",
        "actor",
        "created_at",
        "finished_at",
        "status",
        "progress",
        "aggregate",
        "verdict",
        "error",
    )
    out = {k: run.get(k) for k in keys}
    out["repetitions_done"] = len(run.get("repetitions", []))
    return out


@router.get("/scenarios")
def scenarios(_: CurrentPrincipal) -> list[dict[str, Any]]:
    cfg = get_config()
    out = []
    for sc in cfg.scenarios.scenarios:
        if sc.id not in SUPPORTED:
            continue
        plan = build_plan(cfg, sc, "preview", "preview")
        out.append(
            {
                "id": sc.id,
                "title": sc.title,
                "phase": sc.phase,
                "fault": sc.fault.model_dump(exclude_none=True) if sc.fault else None,
                "expected": sc.expected.model_dump(by_alias=True, exclude_defaults=True),
                "measures": sc.measures,
                "duration_s": plan["duration_s"],
                "steps": [s for s in plan["steps"] if s["kind"] != "snapshot"],
                "probes": plan["probes"],
            }
        )
    return out


@router.get("/runs")
def runs(_: CurrentPrincipal) -> dict[str, Any]:
    runner = get_runner()
    return {"active": runner.active, "runs": [_summary(r) for r in get_store().list()]}


@router.get("/runs/{run_id}")
def run_detail(run_id: str, _: CurrentPrincipal) -> dict[str, Any]:
    run = get_store().load(run_id)
    if run is None:
        raise HTTPException(404, "unknown run")
    return run


@router.get("/runs/{run_id}/export")
def export(run_id: str, _: CurrentPrincipal, format: Literal["json", "csv"] = "json") -> Response:
    run = get_store().load(run_id)
    if run is None:
        raise HTTPException(404, "unknown run")
    if format == "json":
        import json

        body, media = json.dumps(run, indent=2), "application/json"
    else:
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(
            [
                "run",
                "scenario",
                "repetition",
                "verdict",
                "t0",
                "t_detect",
                "t_reprogrammed",
                "t_confirmed",
                "t_restore",
                "t_recovery",
                "detect_ms",
                "reprogram_ms",
                "confirm_ms",
                "failover_ms",
                "recovery_ms",
                "path_changes",
                "loops",
                "blackholes",
                "core_lost",
                "core_sent",
                "core_max_outage_ms",
                "routed_lost",
                "routed_sent",
                "routed_max_outage_ms",
            ]
        )
        for r in run["repetitions"]:
            m, p = r["metrics"], r["probes"]
            core, routed = p.get("core", {}), p.get("routed", {})
            w.writerow(
                [
                    run["id"],
                    run["scenario"]["id"],
                    r["index"],
                    r["verdict"],
                    m["t0"],
                    m["t_detect"],
                    m["t_reprogrammed"],
                    m["t_confirmed"],
                    m["t_restore"],
                    m["t_recovery"],
                    m["detect_ms"],
                    m["reprogram_ms"],
                    m["confirm_ms"],
                    m["failover_ms"],
                    m["recovery_ms"],
                    len(m["path_changes"]),
                    sum(s["loops"] for s in r["snapshots"]),
                    sum(s["blackholes"] for s in r["snapshots"]),
                    core.get("lost"),
                    core.get("sent"),
                    core.get("max_outage_ms"),
                    routed.get("lost"),
                    routed.get("sent"),
                    routed.get("max_outage_ms"),
                ]
            )
        body, media = buf.getvalue(), "text/csv"
    return Response(
        body,
        media_type=media,
        headers={"Content-Disposition": f'attachment; filename="{run_id}.{format}"'},
    )


@router.post("/runs", dependencies=[Mutation], status_code=202)
def start(body: CampaignRequest, principal: OperatorPrincipal) -> dict[str, Any]:
    """Launch a measured campaign (operators only, one at a time, audited)."""
    try:
        run = get_runner().start(body.scenario, body.repetitions, principal.username)
    except RuntimeError as exc:
        audit(principal, "resilience.run", body.scenario, "rejected:409")
        raise HTTPException(409, str(exc)) from exc
    audit(
        principal,
        "resilience.run",
        body.scenario,
        "started",
        run=run["id"],
        repetitions=body.repetitions,
    )
    return _summary(run)


@router.post("/restore", dependencies=[Mutation])
def restore(principal: OperatorPrincipal, client: Client) -> dict[str, Any]:
    """Non-destructive rollback: every failed switch and cut link back up."""
    try:
        result = client.call("POST", "/v1/restore", {"actor": principal.username}, timeout=30)
    except LabUnavailable as exc:
        audit(principal, "resilience.restore", "fabric", "unavailable")
        raise HTTPException(503, "lab agent unavailable") from exc
    except HTTPException as exc:
        audit(principal, "resilience.restore", "fabric", f"rejected:{exc.status_code}")
        raise
    client.invalidate()
    audit(principal, "resilience.restore", "fabric", "applied", restored=result["restored"])
    return result


@router.get("/flows")
def flows(_: CurrentPrincipal, client: Client) -> dict[str, Any]:
    """Live audit of the installed transport rules: loops and black holes."""
    try:
        data = client.call("GET", "/v1/flows", timeout=20)
    except LabUnavailable as exc:
        raise HTTPException(503, "lab agent unavailable") from exc
    snap = {"flows": data["switches"], "links_down": []}
    topo = read_topology()
    snap["links_down"] = [lk["id"] for lk in topo.get("links", []) if lk.get("state") == "down"]
    return {
        "collected_at": data["collected_at"],
        "audit": analysis.verify_snapshot(get_config().lab, snap),
        "path_t1_t2": analysis.probe_path(get_config().lab, snap, "t1", "t2"),
    }
