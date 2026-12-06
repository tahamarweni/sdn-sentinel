"""Security Events, sensors, detection tests and telemetry history (phase 4).

Reads come from the collector's SQLite store. Operators can start a bounded
detection test (synthetic traffic for A01/A04/A07, labelled *before* it is
sent) and detach/re-attach a sensor (F04). Every mutation is CSRF-protected
and audited.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Annotated, Any, Literal

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, ConfigDict

from sentinel.api.auth import CurrentPrincipal, OperatorPrincipal
from sentinel.api.network import (
    Client,
    LabUnavailable,
    Mutation,
    StateChange,
    audit,
    get_config,
)
from sentinel.collector import db

router = APIRouter(prefix="/api/v1", tags=["security"])

SEVERITIES = ("info", "low", "medium", "high", "critical")
SENSOR_STALE_S = 20


@contextmanager
def database() -> Iterator[sqlite3.Connection]:
    if not db.DB_PATH.exists():
        raise HTTPException(503, "event store not initialised (collector not running)")
    conn = db.connect()
    try:
        yield conn
    finally:
        conn.close()


def _event(row: sqlite3.Row) -> dict[str, Any]:
    d = dict(row)
    d["evidence"] = json.loads(d["evidence"] or "{}")
    d["is_synthetic"] = bool(d["is_synthetic"])
    return d


# ---------------------------------------------------------------------- events
@router.get("/security/events")
def events(
    _: CurrentPrincipal,
    severity: Annotated[list[str] | None, Query()] = None,
    source: Annotated[list[str] | None, Query()] = None,
    zone: str | None = None,
    protocol: str | None = None,
    scenario: str | None = None,
    synthetic: bool | None = None,
    q: Annotated[str | None, Query(max_length=64)] = None,
    since_s: Annotated[int, Query(ge=60, le=30 * 86400)] = 86400,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> dict[str, Any]:
    where, args = ["ts >= ?"], [time.time() - since_s]
    if severity:
        where.append(f"severity IN ({','.join('?' * len(severity))})")
        args += severity
    if source:
        where.append(f"source IN ({','.join('?' * len(source))})")
        args += source
    for col, val in (("protocol", protocol), ("scenario_id", scenario)):
        if val:
            where.append(f"{col} = ?")
            args.append(val)
    if zone:
        where.append("(zone = ? OR src_zone = ? OR dst_zone = ?)")
        args += [zone, zone, zone]
    if synthetic is not None:
        where.append("is_synthetic = ?")
        args.append(int(synthetic))
    if q:
        where.append("(signature LIKE ? OR src_ip LIKE ? OR dst_ip LIKE ? OR event_type LIKE ?)")
        args += [f"%{q}%"] * 4
    clause = " AND ".join(where)
    with database() as conn:
        total = conn.execute(f"SELECT count(*) FROM alerts WHERE {clause}", args).fetchone()[0]  # noqa: S608
        rows = conn.execute(
            f"SELECT * FROM alerts WHERE {clause} ORDER BY ts DESC LIMIT ? OFFSET ?",  # noqa: S608
            [*args, limit, offset],
        ).fetchall()
    return {"total": total, "events": [_event(r) for r in rows]}


@router.get("/security/events/{event_id}")
def event(event_id: str, _: CurrentPrincipal) -> dict[str, Any]:
    with database() as conn:
        row = conn.execute("SELECT * FROM alerts WHERE event_id = ?", (event_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "unknown event")
    return _event(row)


def _services(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    now = time.time()
    out = []
    for r in conn.execute("SELECT * FROM service_health ORDER BY service_id"):
        d = dict(r)
        d["detail"] = json.loads(d["detail"] or "{}")
        d["age_s"] = round(now - d["last_heartbeat"], 1)
        if d["age_s"] > 30:
            d["status"] = "stale"  # a heartbeat that stopped is not "ok"
        out.append(d)
    return out


def _sensors(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    now = time.time()
    out = []
    for t in get_config().lab.collection.tunnels:
        if not t.enabled:
            continue
        row = conn.execute(
            "SELECT * FROM sensor_samples WHERE iface = ? ORDER BY ts DESC LIMIT 1",
            (t.vm2_iface,),
        ).fetchone()
        hist = conn.execute(
            "SELECT ts, pps, state FROM sensor_samples WHERE iface = ? AND ts >= ? ORDER BY ts",
            (t.vm2_iface, now - 600),
        ).fetchall()
        s: dict[str, Any] = {
            "iface": t.vm2_iface,
            "switch": t.switch,
            "key": t.key,
            "state": "OFFLINE",
            "reason": "no sample from the collector",
            "pps": None,
            "observed_at": None,
            "history": [[round(h["ts"], 1), h["pps"], h["state"]] for h in hist],
        }
        if row:
            detail = json.loads(row["detail"] or "{}")
            age = now - row["ts"]
            stale = age > SENSOR_STALE_S
            s.update(
                state="OFFLINE" if stale else row["state"],
                reason=f"collector silent for {age:.0f} s" if stale else detail.get("reason"),
                pps=row["pps"],
                rx_packets=row["rx_packets"],
                observed_at=row["ts"],
                detail=detail,
            )
        out.append(s)
    return out


@router.get("/security/summary")
def summary(_: CurrentPrincipal) -> dict[str, Any]:
    now = time.time()
    day = now - 86400
    with database() as conn:
        by_sev = dict(
            conn.execute("SELECT severity, count(*) FROM alerts WHERE ts>=? GROUP BY 1", (day,))
        )
        by_source = dict(
            conn.execute("SELECT source, count(*) FROM alerts WHERE ts>=? GROUP BY 1", (day,))
        )
        by_class = dict(
            conn.execute(
                "SELECT classification, count(*) FROM alerts WHERE ts>=? GROUP BY 1", (day,)
            )
        )
        top = [
            dict(r)
            for r in conn.execute(
                "SELECT signature, signature_id, source, count(*) AS n, max(ts) AS last "
                "FROM alerts WHERE ts>=? AND source!='sensor' "
                "GROUP BY signature ORDER BY n DESC LIMIT 8",
                (day,),
            )
        ]
        hist = conn.execute(
            "SELECT CAST(ts/300 AS INTEGER)*300 AS b, severity, count(*) FROM alerts "
            "WHERE ts>=? GROUP BY 1, 2 ORDER BY 1",
            (now - 6 * 3600,),
        ).fetchall()
        last = conn.execute("SELECT max(ts) FROM alerts").fetchone()[0]
        synthetic = conn.execute(
            "SELECT count(*) FROM alerts WHERE ts>=? AND is_synthetic=1", (day,)
        ).fetchone()[0]
        result = {
            "generated_at": now,
            "window_s": 86400,
            "total": sum(by_sev.values()),
            "synthetic": synthetic,
            "by_severity": {s: by_sev.get(s, 0) for s in SEVERITIES},
            "by_source": by_source,
            "by_classification": by_class,
            "top_signatures": top,
            "histogram": [[b, sev, n] for b, sev, n in hist],
            "last_event_at": last,
            "sensors": _sensors(conn),
            "services": _services(conn),
        }
    return result


# ---------------------------------------------------------------------- sensors
@router.post("/security/sensors/{iface}", dependencies=[Mutation])
def set_sensor(
    iface: str, body: StateChange, principal: OperatorPrincipal, client: Client
) -> dict[str, Any]:
    """Detach or re-attach a core's mirror (scenario F04, operators only, audited)."""
    if iface not in {t.vm2_iface for t in get_config().lab.collection.tunnels if t.enabled}:
        raise HTTPException(404, "unknown sensor")
    action = f"sensor.{body.state}"
    try:
        result = client.call(
            "POST",
            f"/v1/sensors/{iface}",
            {"state": body.state, "actor": principal.username},
            timeout=15,
        )
    except LabUnavailable as exc:
        audit(principal, action, iface, "unavailable")
        raise HTTPException(503, "lab agent unavailable") from exc
    except HTTPException as exc:
        audit(principal, action, iface, f"rejected:{exc.status_code}")
        raise
    audit(principal, action, iface, "applied" if result["changed"] else "noop")
    return result


# ---------------------------------------------------------------------- detection tests
TESTS: dict[str, dict[str, Any]] = {
    # scenario -> bounded generator parameters (scenario limits: <= 2000 pps, <= 100 ports)
    "A01": {"kind": "tcp_scan", "ports": list(range(1, 101)), "count": 100, "rate_pps": 200},
    # A03 (phase 6): 80 s of echo requests so that the block can be approved,
    # verified and expire while the flood is still running (loss and recovery
    # are measured from the generator's per-second timeline).
    "A03": {"kind": "icmp_echo", "ports": [0], "count": 16000, "rate_pps": 200},
    "A04": {"kind": "syn_burst", "ports": [80], "count": 900, "rate_pps": 300},
    "A07": {"kind": "ssh_attempts", "ports": [22], "count": 12, "rate_pps": 2},
}


class DetectionTest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    scenario: Literal["A01", "A03", "A04", "A07"]


ASYNC_TESTS = {"A03"}  # long runs: the call returns at once, the run finishes in the background


@router.get("/security/tests")
def tests(_: CurrentPrincipal) -> dict[str, Any]:
    cfg = get_config()
    catalogue = []
    for sid, params in TESTS.items():
        sc = next(s for s in cfg.scenarios.scenarios if s.id == sid)
        f = sc.flows[0]
        catalogue.append(
            {
                "id": sid,
                "title": sc.title,
                "src": f.src,
                "dst": f.dst,
                "expected_class": sc.expected.class_,
                "detectors": sc.expected.detectors,
                "kind": params["kind"],
                "count": params["count"],
                "rate_pps": params["rate_pps"],
                "ports": len(params["ports"]),
            }
        )
    with database() as conn:
        runs = []
        for r in conn.execute("SELECT * FROM test_runs ORDER BY started_at DESC LIMIT 20"):
            d = dict(r)
            d["result"] = json.loads(d["result"] or "null")
            d["alerts"] = [
                dict(a)
                for a in conn.execute(
                    "SELECT event_id, ts, signature, classification, severity, "
                    "capture_source_switch, copies FROM alerts WHERE test_run_id=? ORDER BY ts",
                    (d["test_run_id"],),
                )
            ]
            runs.append(d)
    return {"catalogue": catalogue, "runs": runs}


@router.post("/security/tests", dependencies=[Mutation], status_code=201)
def run_test(body: DetectionTest, principal: OperatorPrincipal, client: Client) -> dict[str, Any]:
    """Send bounded synthetic traffic for a scenario; alerts it causes are labelled."""
    lab = get_config().lab
    sc = next(s for s in get_config().scenarios.scenarios if s.id == body.scenario)
    flow = sc.flows[0]
    params = TESTS[body.scenario]
    run_id = str(uuid.uuid4())
    src, dst = lab.host_by_name[flow.src], lab.host_by_name[flow.dst]
    with database() as conn, conn:
        conn.execute(
            "INSERT INTO test_runs VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                run_id,
                sc.id,
                params["kind"],
                src.name,
                dst.name,
                str(src.ip),
                str(dst.ip),
                principal.username,
                time.time(),
                None,
                "running",
                None,
            ),
        )
    if body.scenario in ASYNC_TESTS:
        threading.Thread(
            target=_finish_test,
            args=(client, params, src.name, dst.name, principal, sc.id, run_id),
            daemon=True,
            name=f"test-{run_id[:8]}",
        ).start()
        return {"test_run_id": run_id, "scenario": sc.id, "status": "running", "result": None}
    status, error, result = _finish_test(
        client, params, src.name, dst.name, principal, sc.id, run_id
    )
    if status == "failed":
        raise HTTPException(503 if error == "lab agent unavailable" else 409, error)
    return {"test_run_id": run_id, "scenario": sc.id, "result": result}


def _finish_test(
    client: Any,
    params: dict[str, Any],
    src: str,
    dst: str,
    principal: Any,
    scenario: str,
    run_id: str,
) -> tuple[str, str | None, Any]:
    status, result, error = "done", None, None
    try:
        result = client.call(
            "POST",
            "/v1/traffic",
            {
                **params,
                "src": src,
                "dst": dst,
                "actor": principal.username,
                "label": f"{scenario}:{run_id}",
            },
            timeout=params["count"] / params["rate_pps"] + 30,
        )
    except LabUnavailable:
        status, error = "failed", "lab agent unavailable"
    except HTTPException as exc:
        status, error = "failed", str(exc.detail)
    with database() as conn, conn:
        conn.execute(
            "UPDATE test_runs SET ended_at=?, status=?, result=? WHERE test_run_id=?",
            (time.time(), status, json.dumps(result if result else {"error": error}), run_id),
        )
    audit(principal, "detection.test", scenario, status, test_run_id=run_id)
    return status, error, result


# ---------------------------------------------------------------------- telemetry history
@router.get("/network/telemetry")
def telemetry(
    _: CurrentPrincipal, minutes: Annotated[int, Query(ge=5, le=1440)] = 30
) -> dict[str, Any]:
    since = time.time() - minutes * 60
    with database() as conn:
        rows = conn.execute(
            "SELECT ts, switch_id, sum(rx_bps) AS rx, sum(tx_bps) AS tx FROM observations "
            "WHERE ts >= ? AND kind != 'mirror' GROUP BY ts, switch_id ORDER BY ts",
            (since,),
        ).fetchall()
        mirror = conn.execute(
            "SELECT ts, switch_id, tx_bps FROM observations "
            "WHERE ts >= ? AND kind = 'mirror' ORDER BY ts",
            (since,),
        ).fetchall()
        drops = conn.execute(
            "SELECT switch_id, port_no, max(rx_dropped) - min(rx_dropped) AS rx, "
            "max(tx_dropped) - min(tx_dropped) AS tx FROM observations WHERE ts >= ? "
            "GROUP BY 1, 2 HAVING rx > 0 OR tx > 0",
            (since,),
        ).fetchall()
        flows = conn.execute(
            "SELECT f.switch_id, f.owner, f.flows, f.packets, f.bytes FROM flow_observations f "
            "JOIN (SELECT switch_id, max(ts) AS ts FROM flow_observations GROUP BY switch_id) l "
            "ON f.switch_id = l.switch_id AND f.ts = l.ts"
        ).fetchall()
    series: dict[str, list[list[float]]] = {}
    for r in rows:
        series.setdefault(r["switch_id"], []).append([round(r["ts"], 1), r["rx"], r["tx"]])
    mseries: dict[str, list[list[float]]] = {}
    for r in mirror:
        mseries.setdefault(r["switch_id"], []).append([round(r["ts"], 1), r["tx_bps"]])
    flow_tables: dict[str, dict[str, Any]] = {}
    for r in flows:
        flow_tables.setdefault(r["switch_id"], {})[r["owner"]] = {
            "flows": r["flows"],
            "packets": r["packets"],
            "bytes": r["bytes"],
        }
    return {
        "minutes": minutes,
        "series": series,
        "mirror": mseries,
        "drops": [dict(d) for d in drops],
        "flow_tables": flow_tables,
    }
