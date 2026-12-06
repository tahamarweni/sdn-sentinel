"""Incidents, their timeline and the persistent action queue (spec 7.3, 8, 13.3, 13.5).

One SQLite store (WAL) shared by three writers, each owning distinct transitions:

  collector (correlator)   DETECTED, TRIAGED, PENDING_APPROVAL, PENDING_EXPIRED, CLOSED
  API (human operator)     APPROVED, REJECTED, ROLLBACK_REQUESTED
  controller (one worker)  APPLYING, VERIFIED_ACTIVE, EXPIRED, ROLLED_BACK, FAILED

Every transition is a compare-and-set on the current status inside one
transaction, so a request is decided once, claimed once and applied once
(idempotence by `request_id`); concurrent attempts see `False` and do nothing.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import sqlite3
import time
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from sentinel.config.schema import config_dir

ActionType = Literal["BLOCK_ICMP_PAIR", "BLOCK_TCP_SOURCE_TO_SERVICE"]
BLOCKING: tuple[str, ...] = ("BLOCK_ICMP_PAIR", "BLOCK_TCP_SOURCE_TO_SERVICE")

# action status -> statuses it may move to
TRANSITIONS: dict[str, set[str]] = {
    "PENDING_APPROVAL": {"APPROVED", "REJECTED", "PENDING_EXPIRED"},
    "APPROVED": {"APPLYING", "FAILED"},
    "APPLYING": {"VERIFIED_ACTIVE", "FAILED"},
    "VERIFIED_ACTIVE": {"EXPIRED", "ROLLBACK_REQUESTED", "FAILED"},
    "ROLLBACK_REQUESTED": {"ROLLED_BACK", "EXPIRED", "FAILED"},
}
OPEN_ACTION = ("PENDING_APPROVAL", "APPROVED", "APPLYING", "VERIFIED_ACTIVE", "ROLLBACK_REQUESTED")
FINAL_ACTION = ("REJECTED", "PENDING_EXPIRED", "EXPIRED", "ROLLED_BACK", "FAILED")
INCIDENT_STATES = (
    "DETECTED",
    "TRIAGED",
    *OPEN_ACTION,
    *FINAL_ACTION,
    "CLOSED",
)


class Scope(BaseModel):
    """What the rule matches. Only lab hosts; never a wildcard."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    src_ip: ipaddress.IPv4Address
    dst_ip: ipaddress.IPv4Address
    proto: Literal["icmp", "tcp"]
    dst_port: int | None = Field(default=None, ge=1, le=65535)
    src_host: str
    dst_host: str
    switch: str
    in_port: int = Field(ge=1)


class ActionRequest(BaseModel):
    """Spec 13.3. Unknown fields are refused."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    request_id: str
    incident_id: str
    requested_by: str
    action_type: ActionType
    scope: Scope
    target_dpid: str
    duration_sec: int = Field(ge=5, le=60)
    reason: str
    created_at: float
    policy_version: str

    @field_validator("scope")
    @classmethod
    def consistent(cls, v: Scope, info: Any) -> Scope:
        kind = info.data.get("action_type")
        if kind == "BLOCK_ICMP_PAIR" and (v.proto != "icmp" or v.dst_port is not None):
            raise ValueError("BLOCK_ICMP_PAIR matches ICMP between two hosts only")
        if kind == "BLOCK_TCP_SOURCE_TO_SERVICE" and (v.proto != "tcp" or v.dst_port is None):
            raise ValueError("BLOCK_TCP_SOURCE_TO_SERVICE needs a TCP destination port")
        return v


def policy_version() -> str:
    data = (config_dir() / "policies.yaml").read_bytes()
    return "sha256:" + hashlib.sha256(data).hexdigest()[:16]


def jdump(v: Any) -> str:
    return json.dumps(v, separators=(",", ":"), sort_keys=True, default=str)


def add_event(
    conn: sqlite3.Connection,
    incident_id: str,
    kind: str,
    actor: str,
    ts: float | None = None,
    **detail: Any,
) -> None:
    conn.execute(
        "INSERT INTO incident_events(incident_id, ts, kind, actor, detail) VALUES (?,?,?,?,?)",
        (incident_id, ts or time.time(), kind, actor, jdump(detail)),
    )


def transition(
    conn: sqlite3.Connection,
    request_id: str,
    expected: str | tuple[str, ...],
    status: str,
    actor: str,
    event: str | None = None,
    detail: dict[str, Any] | None = None,
    **fields: Any,
) -> bool:
    """Atomically move an action from `expected` to `status` (no-op and False otherwise).

    The caller owns the transaction (`with conn:`). The incident mirrors the
    status of its latest action and the timeline records who did it.
    """
    expected = (expected,) if isinstance(expected, str) else expected
    for e in expected:
        if status not in TRANSITIONS.get(e, set()):
            raise ValueError(f"illegal transition {e} -> {status}")
    if "evidence" in fields:
        fields["evidence"] = jdump(fields["evidence"])
    sets = ", ".join(f"{k}=?" for k in ("status", *fields))
    marks = ",".join("?" * len(expected))
    cur = conn.execute(
        f"UPDATE actions SET {sets} WHERE request_id=? AND status IN ({marks})",  # noqa: S608
        (status, *fields.values(), request_id, *expected),
    )
    if cur.rowcount != 1:
        return False
    row = conn.execute(
        "SELECT incident_id, seq FROM actions WHERE request_id=?", (request_id,)
    ).fetchone()
    latest = conn.execute(
        "SELECT max(seq) FROM actions WHERE incident_id=?", (row["incident_id"],)
    ).fetchone()[0]
    if latest == row["seq"]:
        conn.execute(
            "UPDATE incidents SET state=? WHERE incident_id=? AND state != 'CLOSED'",
            (status, row["incident_id"]),
        )
    add_event(
        conn,
        row["incident_id"],
        event or status,
        actor,
        request_id=request_id,
        **(detail or {}),
    )
    return True


def action_dict(row: sqlite3.Row) -> dict[str, Any]:
    d = dict(row)
    d["scope"] = json.loads(d["scope"])
    d["evidence"] = json.loads(d["evidence"] or "{}")
    return d


def incident_dict(row: sqlite3.Row) -> dict[str, Any]:
    d = dict(row)
    for k in ("targets", "detectors"):
        d[k] = json.loads(d[k])
    d["evidence"] = json.loads(d["evidence"] or "{}")
    d["is_synthetic"] = bool(d["is_synthetic"])
    d["escalated"] = bool(d["escalated"])
    return d
