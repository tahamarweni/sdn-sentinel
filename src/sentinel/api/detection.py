"""Detection lab (phase 5): detectors, dataset campaigns and evaluations.

Read-only for every authenticated user. Campaigns are launched by operators
on VM2 (deploy/vm2/run_campaign.sh, a supervised transient unit) because
they drive the fabric for ~1 h and must survive API restarts; the page shows
their progress live. Evaluations are written by `sentinel.dataset.evaluate`.
"""

from __future__ import annotations

import json
import sqlite3
import time
from collections import defaultdict
from pathlib import Path
from typing import Annotated, Any

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import FileResponse

from sentinel.api.auth import CurrentPrincipal
from sentinel.api.security import database
from sentinel.config.detection import load_detection_config
from sentinel.dataset.campaign import DATA_DIR
from sentinel.dataset.evaluate import OUT_DIR
from sentinel.detect.model import MODEL_DIR
from sentinel.detect.service import DB_PATH as FEATURES_DB
from sentinel.detect.service import open_db

router = APIRouter(prefix="/api/v1/detection", tags=["detection"])
SAFE = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.")


def _safe(name: str) -> str:
    if not name or not set(name) <= SAFE or name.startswith("."):
        raise HTTPException(404, "not found")
    return name


def _model_info() -> dict[str, Any] | None:
    target = MODEL_DIR / "current.joblib"
    if not target.exists():
        return None
    try:
        meta = json.loads(target.resolve().with_suffix(".json").read_text())
    except (OSError, ValueError):
        return {"model_id": target.resolve().stem, "error": "metadata unreadable"}
    return {k: v for k, v in meta.items() if k != "features"} | {
        "n_features": len(meta["features"])
    }


@router.get("/overview")
def overview(_: CurrentPrincipal) -> dict[str, Any]:
    cfg = load_detection_config()
    now = time.time()
    with database() as conn:
        hb = conn.execute("SELECT * FROM service_health WHERE service_id='detector'").fetchone()
        rows = conn.execute(
            "SELECT classification, json_extract(evidence,'$.detector') AS det, "
            "is_synthetic, count(*) AS n FROM alerts WHERE source='detector' AND ts>=? "
            "GROUP BY 1, 2, 3",
            (now - 86400,),
        ).fetchall()
        evals = [
            {**dict(r), "summary": json.loads(r["summary"])}
            for r in conn.execute(
                "SELECT evaluation_id, created_at, development_campaigns, holdout_campaigns, "
                "summary FROM evaluations ORDER BY created_at DESC LIMIT 20"
            )
        ]
    counts: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for r in rows:
        kind = (r["det"] or "").split(":", 1)[0] or "other"
        counts[r["classification"]][kind] += r["n"]
        counts[r["classification"]]["synthetic" if r["is_synthetic"] else "real"] += r["n"]
    detector = None
    if hb:
        detector = dict(hb) | {"detail": json.loads(hb["detail"] or "{}")}
        detector["age_s"] = round(now - hb["last_heartbeat"], 1)
        if detector["status"] == "ok" and detector["age_s"] > 30:
            detector["status"] = "stale"
    return {
        "detector": detector,
        "config": {
            "window_s": cfg.features.window_s,
            "lookbacks_s": cfg.features.lookbacks_s,
            "classes": cfg.classes,
            "rules": [
                {
                    "id": r.id,
                    "class": r.class_,
                    "severity": r.severity,
                    "conditions": {k: {"gte": c.gte, "lte": c.lte} for k, c in r.all.items()},
                }
                for r in cfg.rules
            ],
            "ml_min_probability": cfg.live.ml_min_probability,
            "cooldown_s": cfg.live.cooldown_s,
        },
        "model": _model_info(),
        "detections_24h": counts,
        "evaluations": evals,
    }


@router.get("/windows")
def windows(
    _: CurrentPrincipal,
    minutes: Annotated[int, Query(ge=1, le=60)] = 5,
    flagged_only: bool = False,
) -> dict[str, Any]:
    """The latest feature windows (what the detectors decided on, per source)."""
    if not FEATURES_DB.exists():
        raise HTTPException(503, "feature store not initialised (detector not running)")
    conn = open_db(FEATURES_DB, readonly=True)
    try:
        where = "ts_end >= ?"
        if flagged_only:
            where += " AND (rule_class != 'NORMAL' OR coalesce(ml_class,'NORMAL') != 'NORMAL')"
        rows = conn.execute(
            f"SELECT * FROM windows WHERE {where} ORDER BY ts_end DESC LIMIT 300",  # noqa: S608
            (time.time() - minutes * 60,),
        ).fetchall()
    finally:
        conn.close()
    return {
        "windows": [
            dict(r) | {"features": json.loads(r["features"]), "sensors": json.loads(r["sensors"])}
            for r in rows
        ]
    }


# ---------------------------------------------------------------------- campaigns
def _campaign(row: sqlite3.Row) -> dict[str, Any]:
    d = dict(row)
    d.pop("plan", None)
    d["artifacts"] = json.loads(d["artifacts"] or "null")
    return d


@router.get("/campaigns")
def campaigns(_: CurrentPrincipal) -> dict[str, Any]:
    with database() as conn:
        rows = conn.execute(
            "SELECT * FROM dataset_campaigns ORDER BY created_at DESC LIMIT 50"
        ).fetchall()
        mix = conn.execute(
            "SELECT campaign_id, expected_class, condition, status, count(*) AS n "
            "FROM dataset_sessions GROUP BY 1, 2, 3, 4"
        ).fetchall()
    per: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for m in mix:
        per[m["campaign_id"]].append(dict(m))
    return {"campaigns": [_campaign(r) | {"mix": per.get(r["campaign_id"], [])} for r in rows]}


@router.get("/campaigns/{campaign_id}")
def campaign(campaign_id: str, _: CurrentPrincipal) -> dict[str, Any]:
    with database() as conn:
        row = conn.execute(
            "SELECT * FROM dataset_campaigns WHERE campaign_id=?", (campaign_id,)
        ).fetchone()
        if not row:
            raise HTTPException(404, "unknown campaign")
        sessions = conn.execute(
            "SELECT * FROM dataset_sessions WHERE campaign_id=? "
            "ORDER BY coalesce(started_at, 9e18)",
            (campaign_id,),
        ).fetchall()
        alerts = conn.execute(
            "SELECT test_run_id, source, json_extract(evidence,'$.detector') AS det, "
            "classification, min(ts) AS first, count(*) AS n FROM alerts "
            "WHERE test_run_id IN (SELECT session_id FROM dataset_sessions WHERE campaign_id=?) "
            "GROUP BY 1, 2, 3, 4",
            (campaign_id,),
        ).fetchall()
    by_session: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for a in alerts:
        by_session[a["test_run_id"]].append(dict(a))
    out = []
    for s in sessions:
        d = dict(s)
        params = json.loads(d.pop("params"))
        d["sources"], d["targets"] = json.loads(d["sources"]), json.loads(d["targets"])
        d["variant"] = params.get("variant")
        d["generators"] = params.get("generators")
        d["result"] = json.loads(d["result"] or "null")
        d["alerts"] = [
            a | {"first_after_s": round(a["first"] - d["started_at"], 2)}
            for a in by_session.get(d["session_id"], [])
        ]
        out.append(d)
    return {"campaign": _campaign(row), "sessions": out}


@router.get("/campaigns/{campaign_id}/files/{name}")
def campaign_file(campaign_id: str, name: str, _: CurrentPrincipal) -> FileResponse:
    """PCAP of the campaign (headers only, 160-byte snap length)."""
    path = DATA_DIR / _safe(campaign_id) / _safe(name)
    if not name.endswith(".pcap.gz") or not path.is_file():
        raise HTTPException(404, "not found")
    return FileResponse(path, media_type="application/gzip", filename=f"{campaign_id}-{name}")


# ---------------------------------------------------------------------- evaluations
def _report_path(evaluation_id: str) -> Path:
    path = OUT_DIR / _safe(evaluation_id) / "report.json"
    if not path.is_file():
        raise HTTPException(404, "unknown evaluation")
    return path


@router.get("/evaluations/{evaluation_id}")
def evaluation(evaluation_id: str, _: CurrentPrincipal) -> dict[str, Any]:
    return json.loads(_report_path(evaluation_id).read_text())


@router.get("/evaluations/{evaluation_id}/windows.csv")
def evaluation_csv(evaluation_id: str, _: CurrentPrincipal) -> FileResponse:
    path = _report_path(evaluation_id).with_name("windows.csv")
    if not path.is_file():
        raise HTTPException(404, "not found")
    return FileResponse(path, media_type="text/csv", filename=f"{evaluation_id}-windows.csv")
