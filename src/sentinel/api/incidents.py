"""Incident Response (phase 6): correlated incidents and human-approved mitigation.

Reads are open to every authenticated user. Deciding is for operators only,
behind the CSRF header, with an explicit `confirm: true`, and audited:

  approve   PENDING_APPROVAL -> APPROVED   (the controller worker applies and
                                            verifies it: approved is not blocked)
  reject    PENDING_APPROVAL -> REJECTED   (no FlowMod is ever sent)
  rollback  VERIFIED_ACTIVE  -> ROLLBACK_REQUESTED

Each decision is a compare-and-set on the request's current status inside an
immediate transaction: a double click or two operators deciding at once yield
exactly one decision; the loser gets 409. A request nobody decides expires
(PENDING_EXPIRED); the API never decides implicitly.
"""

from __future__ import annotations

import ipaddress
import json
import sqlite3
import time
from typing import Annotated, Any, Literal

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field

from sentinel.api.auth import CurrentPrincipal, OperatorPrincipal
from sentinel.api.network import Mutation, audit, get_config
from sentinel.api.security import database
from sentinel.config.detection import load_detection_config
from sentinel.response.store import (
    OPEN_ACTION,
    ActionRequest,
    Scope,
    action_dict,
    incident_dict,
    transition,
)

router = APIRouter(prefix="/api/v1/incidents", tags=["incidents"])
ACTIVE_STATES = ("APPROVED", "APPLYING", "VERIFIED_ACTIVE", "ROLLBACK_REQUESTED")


class Decision(BaseModel):
    model_config = ConfigDict(extra="forbid")
    confirm: Literal[True]
    note: str | None = Field(default=None, max_length=300)


class Approval(Decision):
    duration_s: int | None = Field(default=None, ge=5, le=60)


def _latest_actions(conn: sqlite3.Connection, ids: list[str]) -> dict[str, dict[str, Any]]:
    if not ids:
        return {}
    marks = ",".join("?" * len(ids))
    rows = conn.execute(
        f"SELECT a.* FROM actions a JOIN (SELECT incident_id, max(seq) AS m FROM actions "  # noqa: S608
        f"WHERE incident_id IN ({marks}) GROUP BY incident_id) l ON a.seq = l.m",
        ids,
    ).fetchall()
    return {r["incident_id"]: action_dict(r) for r in rows}


@router.get("")
def incidents(
    _: CurrentPrincipal,
    state: Literal["open", "closed", "all"] = "all",
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> dict[str, Any]:
    cfg = get_config()
    corr = load_detection_config().correlation
    mit = cfg.policy.mitigation
    where = {"open": "state != 'CLOSED'", "closed": "state = 'CLOSED'", "all": "1=1"}[state]
    now = time.time()
    with database() as conn:
        rows = conn.execute(
            f"SELECT * FROM incidents WHERE {where} ORDER BY last_alert_at DESC LIMIT ?",  # noqa: S608
            (limit,),
        ).fetchall()
        latest = _latest_actions(conn, [r["incident_id"] for r in rows])
        c = conn.execute(
            "SELECT coalesce(sum(state != 'CLOSED'), 0), "
            "(SELECT count(*) FROM actions WHERE status='PENDING_APPROVAL'), "
            "(SELECT count(*) FROM actions WHERE status IN "
            "('APPROVED','APPLYING','VERIFIED_ACTIVE','ROLLBACK_REQUESTED')), "
            "coalesce(sum(state = 'CLOSED' AND closed_at >= ?), 0), "
            "coalesce(sum(opened_at >= ?), 0) FROM incidents",
            (now - 86400, now - 86400),
        ).fetchone()
        counts = dict(
            zip(
                ("open", "pending_approval", "active_actions", "closed_24h", "opened_24h"),
                tuple(c),
                strict=True,
            )
        )
        outcomes = {
            r["status"]: r["n"]
            for r in conn.execute("SELECT status, count(*) AS n FROM actions GROUP BY status")
        }
    return {
        "incidents": [incident_dict(r) | {"action": latest.get(r["incident_id"])} for r in rows],
        "counts": counts,
        "action_outcomes": outcomes,
        "config": {
            "quiet_close_s": corr.quiet_close_s,
            "min_severity": corr.min_severity,
            "escalate_after_alerts": corr.escalate_after_alerts,
            "escalate_after_targets": corr.escalate_after_targets,
            "responses": corr.responses,
            "default_timeout_s": mit.default_timeout_s,
            "max_timeout_s": mit.max_timeout_s,
            "pending_approval_ttl_s": mit.pending_approval_ttl_s,
            "cooldown_s": mit.cooldown_s,
            "critical_targets": sorted(str(ip) for ip in cfg.policy.critical_ips(cfg.lab)),
            "enabled_actions": [k for k, v in mit.actions.items() if v.enabled],
        },
        "server_time": now,
    }


def _measures(
    conn: sqlite3.Connection, inc: dict[str, Any], actions: list[dict[str, Any]]
) -> dict[str, Any] | None:
    """A03-style measures when the incident comes from a labelled test run."""
    if not inc["test_run_id"]:
        return None
    run = conn.execute(
        "SELECT * FROM test_runs WHERE test_run_id=?", (inc["test_run_id"],)
    ).fetchone()
    if run is None:
        return None
    out: dict[str, Any] = {
        "test_run_id": run["test_run_id"],
        "scenario_id": run["scenario_id"],
        "run_status": run["status"],
        "time_to_detect_s": round(inc["opened_at"] - run["started_at"], 2),
    }
    act = next((a for a in reversed(actions) if a["verified_at"]), None)
    if act:
        out["time_to_verified_block_s"] = round(act["verified_at"] - inc["opened_at"], 2)
        out["decision_to_verified_s"] = round(act["verified_at"] - act["decided_at"], 3)
    result = json.loads(run["result"] or "null") or {}
    timeline = result.get("timeline")
    if act and timeline:
        start, end = act["verified_at"] + 1, (act["ended_at"] or act["expires_at"]) - 1

        def ratio(sel: list[list[int]]) -> dict[str, Any]:
            sent, rep = sum(t[1] for t in sel), sum(t[2] for t in sel)
            return {
                "seconds": len(sel),
                "sent": sent,
                "replies": rep,
                "loss": round(1 - rep / sent, 4) if sent else None,
            }

        decided = act["decided_at"] or 0
        out["icmp_before_block"] = ratio([t for t in timeline if t[0] + 1 <= decided])
        out["icmp_during_block"] = ratio([t for t in timeline if start <= t[0] and t[0] + 1 <= end])
        if act["ended_at"]:
            out["icmp_after_removal"] = ratio([t for t in timeline if t[0] >= act["ended_at"] + 1])
    return out


@router.get("/{incident_id}")
def incident(incident_id: str, _: CurrentPrincipal) -> dict[str, Any]:
    with database() as conn:
        row = conn.execute("SELECT * FROM incidents WHERE incident_id=?", (incident_id,)).fetchone()
        if row is None:
            raise HTTPException(404, "unknown incident")
        inc = incident_dict(row)
        timeline = [
            dict(r) | {"detail": json.loads(r["detail"])}
            for r in conn.execute(
                "SELECT * FROM incident_events WHERE incident_id=? ORDER BY ts, id", (incident_id,)
            )
        ]
        alerts = [
            dict(r) | {"evidence": json.loads(r["evidence"] or "{}")}
            for r in conn.execute(
                "SELECT a.event_id, a.ts, a.source, a.classification, a.severity, a.signature, "
                "a.src_ip, a.dst_ip, a.dst_port, a.protocol, a.confidence, a.copies, "
                "a.capture_source_switch, a.test_run_id, a.evidence FROM alerts a "
                "JOIN incident_alerts i ON i.event_id = a.event_id WHERE i.incident_id=? "
                "ORDER BY a.ts LIMIT 200",
                (incident_id,),
            )
        ]
        actions = [
            action_dict(r)
            for r in conn.execute(
                "SELECT * FROM actions WHERE incident_id=? ORDER BY seq", (incident_id,)
            )
        ]
        measures = _measures(conn, inc, actions)
    return {
        "incident": inc,
        "timeline": timeline,
        "alerts": alerts,
        "actions": actions,
        "measures": measures,
    }


# ---------------------------------------------------------------------- decisions
def _decide(
    incident_id: str,
    request_id: str,
    principal: Any,
    expected: str,
    status: str,
    note: str | None,
    **fields: Any,
) -> dict[str, Any]:
    cfg = get_config()
    now = time.time()
    verb = {"APPROVED": "approve", "REJECTED": "reject", "ROLLBACK_REQUESTED": "rollback"}[status]
    with database() as conn:
        conn.execute("BEGIN IMMEDIATE")
        try:
            row = conn.execute(
                "SELECT * FROM actions WHERE request_id=? AND incident_id=?",
                (request_id, incident_id),
            ).fetchone()
            if row is None:
                raise HTTPException(404, "unknown action request")
            a = action_dict(row)
            if a["status"] != expected:
                raise HTTPException(409, f"request is {a['status']}, not {expected}")
            if status == "APPROVED":
                if now > a["created_at"] + cfg.policy.mitigation.pending_approval_ttl_s:
                    raise HTTPException(409, "request expired (PENDING_EXPIRED)")
                _revalidate(a, cfg, fields.get("duration_s") or a["duration_s"])
            ok = transition(
                conn,
                request_id,
                expected,
                status,
                principal.username,
                event=status,
                detail={"note": note, "role": principal.role.value}
                | ({"duration_s": fields["duration_s"]} if fields.get("duration_s") else {}),
                **(
                    {"decided_by": principal.username, "decided_at": now, "decision_note": note}
                    if status != "ROLLBACK_REQUESTED"
                    else {}
                ),
                **({"ended_at": now} if status == "REJECTED" else {}),
                **{k: v for k, v in fields.items() if v is not None},
            )
            if not ok:
                raise HTTPException(409, "request changed concurrently")
            conn.execute("COMMIT")
        except BaseException:
            conn.execute("ROLLBACK")
            audit(principal, f"incident.{verb}", request_id, "refused", incident_id=incident_id)
            raise
        out = action_dict(
            conn.execute("SELECT * FROM actions WHERE request_id=?", (request_id,)).fetchone()
        )
    audit(
        principal,
        f"incident.{verb}",
        request_id,
        "accepted",
        incident_id=incident_id,
        action_type=out["action_type"],
        note=note,
    )
    return {"action": out}


def _revalidate(a: dict[str, Any], cfg: Any, duration: int) -> None:
    """Defence in depth: re-check the request against the current policy."""
    mit = cfg.policy.mitigation
    if duration > mit.max_timeout_s:
        raise HTTPException(422, f"duration above the {mit.max_timeout_s} s maximum")
    if not mit.actions[a["action_type"]].enabled:
        raise HTTPException(409, f"{a['action_type']} is disabled")
    scope = Scope.model_validate(a["scope"])
    critical = cfg.policy.critical_ips(cfg.lab)
    hosts = {h.ip for h in cfg.lab.hosts}
    for ip in (scope.src_ip, scope.dst_ip):
        if ipaddress.IPv4Address(ip) in critical:
            raise HTTPException(409, f"{ip} is a critical target: never blocked")
        if ipaddress.IPv4Address(ip) not in hosts:
            raise HTTPException(409, f"{ip} is outside the lab inventory")
    ActionRequest(
        request_id=a["request_id"],
        incident_id=a["incident_id"],
        requested_by=a["requested_by"],
        action_type=a["action_type"],
        scope=scope,
        target_dpid=a["target_dpid"],
        duration_sec=duration,
        reason=a["reason"],
        created_at=a["created_at"],
        policy_version=a["policy_version"],
    )


@router.post("/{incident_id}/actions/{request_id}/approve", dependencies=[Mutation])
def approve(
    incident_id: str, request_id: str, body: Approval, principal: OperatorPrincipal
) -> dict[str, Any]:
    return _decide(
        incident_id,
        request_id,
        principal,
        "PENDING_APPROVAL",
        "APPROVED",
        body.note,
        duration_s=body.duration_s,
    )


@router.post("/{incident_id}/actions/{request_id}/reject", dependencies=[Mutation])
def reject(
    incident_id: str, request_id: str, body: Decision, principal: OperatorPrincipal
) -> dict[str, Any]:
    return _decide(incident_id, request_id, principal, "PENDING_APPROVAL", "REJECTED", body.note)


@router.post("/{incident_id}/actions/{request_id}/rollback", dependencies=[Mutation])
def rollback(
    incident_id: str, request_id: str, body: Decision, principal: OperatorPrincipal
) -> dict[str, Any]:
    return _decide(
        incident_id, request_id, principal, "VERIFIED_ACTIVE", "ROLLBACK_REQUESTED", body.note
    )


__all__ = ["router", "OPEN_ACTION", "ACTIVE_STATES"]
