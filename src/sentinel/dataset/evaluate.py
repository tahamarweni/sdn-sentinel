"""Dataset construction and evaluation (spec 7.2, AC5).

Protocol (enforced by the two commands):

  train    development campaigns only. Windows are labelled from the session
           ground truth; a random forest is selected by cross-validation
           *grouped by session* (no window of a session is ever on both sides
           of a split), then fitted on all development sessions and saved with
           its metadata. The threshold baselines are scored on the same data.
  holdout  campaigns never used for tuning. The frozen model and the frozen
           thresholds are scored once; a second scoring of the same model on
           the same holdout is refused, so the test set cannot be used to tune.

Window labels: a 5 s window of source S belongs to session X when it overlaps
X's active period by at least 1 s and S is one of X's hosts. It gets X's class
if S is a source of X ("source" role) and NORMAL if S is a target answering
("responder" role). Windows of a host within COOLDOWN_S after an attack it
took part in ("tail"), windows overlapping a session by less than 1 s
("edge") and windows outside every session ("unscheduled") are excluded and
counted, never silently relabelled.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import logging
import math
import os
import statistics
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from sentinel.collector import db
from sentinel.config.detection import DetectionConfig, load_detection_config
from sentinel.detect import rules
from sentinel.detect.features import FEATURES
from sentinel.detect.model import MODEL_DIR
from sentinel.detect.service import open_db

LOG = logging.getLogger("sentinel.evaluate")
OUT_DIR = Path(os.environ.get("SENTINEL_DATASET_DIR", "/var/lib/sentinel/dataset")) / "evaluations"
COOLDOWN_S = 120
MIN_OVERLAP_S = 1.0
WINDOW_S = 5
CLOSE_DELAY_S = 1  # a window is evaluated 1 s after it ends


# ---------------------------------------------------------------------- loading
def load_sessions(conn: Any, campaigns: list[str]) -> list[dict[str, Any]]:
    marks = ",".join("?" * len(campaigns))
    rows = conn.execute(
        f"SELECT * FROM dataset_sessions WHERE campaign_id IN ({marks}) "  # noqa: S608
        "AND status='done' ORDER BY started_at",
        campaigns,
    ).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["sources"] = json.loads(d["sources"])
        d["targets"] = json.loads(d["targets"])
        d["params"] = json.loads(d["params"])
        out.append(d)
    return out


def load_windows(fconn: Any, t0: float, t1: float) -> list[dict[str, Any]]:
    rows = fconn.execute(
        "SELECT * FROM windows WHERE ts_end BETWEEN ? AND ? ORDER BY ts_end", (t0, t1)
    ).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["features"] = json.loads(d["features"])
        d["sensors"] = json.loads(d["sensors"])
        out.append(d)
    return out


# ---------------------------------------------------------------------- labels
def label_windows(
    windows: list[dict[str, Any]], sessions: list[dict[str, Any]]
) -> tuple[list[dict[str, Any]], Counter]:
    labelled: list[dict[str, Any]] = []
    excluded: Counter = Counter()
    by_host: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for s in sessions:
        for ip in {*s["sources"], *s["targets"]}:
            by_host[ip].append(s)
    for w in windows:
        t, src = w["ts_end"], w["src_ip"]
        lo = t - WINDOW_S
        best = None
        edge = False
        for s in by_host.get(src, []):
            overlap = min(t, s["ended_at"]) - max(lo, s["started_at"])
            if overlap >= MIN_OVERLAP_S:
                role = "source" if src in s["sources"] else "responder"
                if best is None or (role == "source" and best[1] != "source"):
                    best = (s, role)
            elif overlap > 0:
                edge = True
        if best is None:
            tail = any(
                s["expected_class"] != "NORMAL" and s["ended_at"] <= lo < s["ended_at"] + COOLDOWN_S
                for s in by_host.get(src, [])
            )
            excluded["tail" if tail else "edge" if edge else "unscheduled"] += 1
            continue
        s, role = best
        labelled.append(
            {
                **w,
                "session_id": s["session_id"],
                "campaign_id": s["campaign_id"],
                "scenario_id": s["scenario_id"],
                "condition": s["condition"],
                "intensity": s["attack_intensity"],
                "role": role,
                "label": s["expected_class"] if role == "source" else "NORMAL",
            }
        )
    return labelled, excluded


# ---------------------------------------------------------------------- metrics
def wilson(k: int, n: int, z: float = 1.96) -> list[float] | None:
    if n == 0:
        return None
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(max(0.0, c - h), 4), round(min(1.0, c + h), 4)]


def metrics(y_true: list[str], y_pred: list[str], classes: list[str]) -> dict[str, Any]:
    idx = {c: i for i, c in enumerate(classes)}
    cm = [[0] * len(classes) for _ in classes]
    for t, p in zip(y_true, y_pred, strict=True):
        cm[idx[t]][idx[p]] += 1
    n = len(y_true)
    per_class = {}
    f1s = []
    for c, i in idx.items():
        tp = cm[i][i]
        fn = sum(cm[i]) - tp
        fp = sum(row[i] for row in cm) - tp
        tn = n - tp - fn - fp
        prec = tp / (tp + fp) if tp + fp else None
        rec = tp / (tp + fn) if tp + fn else None
        f1 = 2 * prec * rec / (prec + rec) if prec and rec else 0.0 if tp + fn else None
        if tp + fn:
            f1s.append(f1 or 0.0)
        per_class[c] = {
            "support": tp + fn,
            "precision": round(prec, 4) if prec is not None else None,
            "precision_ci95": wilson(tp, tp + fp),
            "recall": round(rec, 4) if rec is not None else None,
            "recall_ci95": wilson(tp, tp + fn),
            "f1": round(f1, 4) if f1 is not None else None,
            "false_positive_rate": round(fp / (fp + tn), 4) if fp + tn else None,
            "tp": tp,
            "fp": fp,
            "fn": fn,
        }
    normal = per_class.get("NORMAL", {})
    attacks_as_normal = sum(cm[idx[c]][idx["NORMAL"]] for c in classes if c != "NORMAL")
    n_attack = sum(sum(cm[idx[c]]) for c in classes if c != "NORMAL")
    normal_flagged = normal.get("fn", 0)
    n_normal = normal.get("support", 0)
    return {
        "windows": n,
        "accuracy": round(sum(cm[i][i] for i in range(len(classes))) / n, 4) if n else None,
        "macro_f1": round(sum(f1s) / len(f1s), 4) if f1s else None,
        "per_class": per_class,
        "confusion_matrix": {"labels": classes, "matrix": cm},
        # Binary view (attack vs normal), the operational question.
        "binary": {
            "false_positive_rate": round(normal_flagged / n_normal, 4) if n_normal else None,
            "false_positive_rate_ci95": wilson(normal_flagged, n_normal),
            "detection_rate": round(1 - attacks_as_normal / n_attack, 4) if n_attack else None,
            "detection_rate_ci95": wilson(n_attack - attacks_as_normal, n_attack),
        },
    }


def session_level(
    rows: list[dict[str, Any]], preds: list[str], sessions: list[dict[str, Any]]
) -> dict[str, Any]:
    """Per session: detected (one source window with the right class), latency."""
    by_session: dict[str, list[tuple[dict, str]]] = defaultdict(list)
    for r, p in zip(rows, preds, strict=True):
        if r["role"] == "source":
            by_session[r["session_id"]].append((r, p))
    per_scenario: dict[str, dict[str, Any]] = defaultdict(
        lambda: {"sessions": 0, "detected": 0, "latencies_s": [], "false_alarm_sessions": 0}
    )
    for s in sessions:
        items = by_session.get(s["session_id"], [])
        agg = per_scenario[f"{s['scenario_id']} {s['expected_class']}"]
        agg["sessions"] += 1
        if s["expected_class"] == "NORMAL":
            if any(p != "NORMAL" for _, p in items):
                agg["false_alarm_sessions"] += 1
            continue
        hits = sorted(r["ts_end"] for r, p in items if p == s["expected_class"])
        if hits:
            agg["detected"] += 1
            agg["latencies_s"].append(round(hits[0] + CLOSE_DELAY_S - s["started_at"], 2))
    out = {}
    for k, v in sorted(per_scenario.items()):
        lat = v.pop("latencies_s")
        out[k] = {
            **v,
            "latency_s_median": round(statistics.median(lat), 2) if lat else None,
            "latency_s_max": max(lat) if lat else None,
        }
    return out


def live_alerts(conn: Any, sessions: list[dict[str, Any]]) -> dict[str, Any]:
    """What the running pipeline raised for each session (labelled alerts)."""
    per: dict[str, dict[str, Any]] = defaultdict(lambda: defaultdict(list))
    for s in sessions:
        rows = conn.execute(
            "SELECT ts, source, classification, json_extract(evidence,'$.detector') AS det "
            "FROM alerts WHERE test_run_id=? ORDER BY ts",
            (s["session_id"],),
        ).fetchall()
        key = f"{s['scenario_id']} {s['expected_class']}"
        firsts: dict[str, float] = {}
        for r in rows:
            src = r["source"]
            if src == "detector":
                det = (r["det"] or "").split(":", 1)[0]
                if det == "policy":
                    src = "policy"
                elif r["classification"] != s["expected_class"]:
                    src = f"{det}_other_class"
                else:
                    src = det  # threshold | ml (right class)
            firsts.setdefault(src, r["ts"])
        per[key]["sessions"].append(1)
        for src, ts in firsts.items():
            per[key][src].append(round(ts - s["started_at"], 2))
    out: dict[str, Any] = {}
    for key, d in sorted(per.items()):
        n = len(d.pop("sessions"))
        out[key] = {
            "sessions": n,
            **{
                src: {
                    "sessions_alerted": len(v),
                    "first_alert_s_median": round(statistics.median(v), 2),
                    "first_alert_s_max": max(v),
                }
                for src, v in sorted(d.items())
            },
        }
    return out


# ---------------------------------------------------------------------- model
def _xy(rows: list[dict[str, Any]]) -> tuple[list[list[float]], list[str], list[str]]:
    from sentinel.detect.model import vector

    return (
        [vector(r["features"]) for r in rows],
        [r["label"] for r in rows],
        [r["session_id"] for r in rows],
    )


GRID = [
    {"max_depth": None, "min_samples_leaf": 1},
    {"max_depth": None, "min_samples_leaf": 3},
    {"max_depth": 12, "min_samples_leaf": 1},
    {"max_depth": 12, "min_samples_leaf": 3},
]


def make_forest(params: dict[str, Any], seed: int) -> Any:
    from sklearn.ensemble import RandomForestClassifier

    return RandomForestClassifier(
        n_estimators=300,
        class_weight="balanced_subsample",
        max_features="sqrt",
        n_jobs=2,
        random_state=seed,
        **params,
    )


def grouped_cv(
    rows: list[dict[str, Any]], classes: list[str], seed: int
) -> tuple[dict[str, Any], dict[str, Any]]:
    from sklearn.model_selection import StratifiedGroupKFold

    x, y, groups = _xy(rows)
    sessions_per_class = Counter()
    for _sid, label in {(r["session_id"], r["label"]) for r in rows if r["role"] == "source"}:
        sessions_per_class[label] += 1
    k = max(2, min(5, min(sessions_per_class.values())))
    folds = list(
        StratifiedGroupKFold(n_splits=k, shuffle=True, random_state=seed).split(x, y, groups)
    )
    results = []
    for params in GRID:
        scores, preds_all = [], [""] * len(y)
        for train, test in folds:
            m = make_forest(params, seed).fit([x[i] for i in train], [y[i] for i in train])
            pred = m.predict([x[i] for i in test])
            for i, p in zip(test, pred, strict=True):
                preds_all[i] = str(p)
            scores.append(
                metrics([y[i] for i in test], [str(p) for p in pred], classes)["macro_f1"] or 0
            )
        results.append(
            {
                "params": params,
                "macro_f1_mean": round(statistics.mean(scores), 4),
                "macro_f1_std": round(statistics.pstdev(scores), 4),
                "fold_scores": [round(s, 4) for s in scores],
                "_pred": preds_all,
            }
        )
    best = max(results, key=lambda r: (r["macro_f1_mean"], -r["macro_f1_std"]))
    oof = metrics(y, best.pop("_pred"), classes)
    for r in results:
        r.pop("_pred", None)
    return (
        {
            "folds": k,
            "grouping": "session",
            "sessions_per_class": dict(sessions_per_class),
            "configs": results,
            "selected": best["params"],
            "out_of_fold": oof,
        },
        best["params"],
    )


# ---------------------------------------------------------------------- reporting
def describe(rows: list[dict[str, Any]], sessions: list[dict[str, Any]], excluded: Counter) -> dict:
    return {
        "sessions": len(sessions),
        "sessions_by_class": dict(Counter(s["expected_class"] for s in sessions)),
        "sessions_by_scenario": dict(Counter(s["scenario_id"] for s in sessions)),
        "sessions_by_condition": dict(Counter(s["condition"] for s in sessions)),
        "windows": len(rows),
        "windows_by_class": dict(Counter(r["label"] for r in rows)),
        "windows_by_role": dict(Counter(r["role"] for r in rows)),
        "windows_by_sensor": dict(Counter("+".join(r["sensors"]) for r in rows)),
        "excluded_windows": dict(excluded),
    }


def threshold_preds(rows: list[dict[str, Any]], cfg: DetectionConfig) -> list[str]:
    return [rules.classify(r["features"], cfg) for r in rows]


def write_csv(path: Path, rows: list[dict[str, Any]], extra: dict[str, list[Any]]) -> None:
    cols = [
        "campaign_id", "session_id", "scenario_id", "condition", "intensity", "role",
        "src_ip", "src_zone", "top_dst", "top_dport", "ts_end", "sensors", "label",
    ]  # fmt: skip
    with path.open("w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(cols + list(extra) + FEATURES)
        for i, r in enumerate(rows):
            w.writerow(
                [("+".join(r[c]) if c == "sensors" else r.get(c)) for c in cols]
                + [v[i] for v in extra.values()]
                + [r["features"].get(f) for f in FEATURES]
            )


def _campaign_span(conn: Any, campaigns: list[str]) -> tuple[float, float]:
    marks = ",".join("?" * len(campaigns))
    row = conn.execute(
        f"SELECT min(started_at), max(coalesce(ended_at, started_at)) FROM dataset_campaigns "  # noqa: S608
        f"WHERE campaign_id IN ({marks})",
        campaigns,
    ).fetchone()
    if row[0] is None:
        raise SystemExit(f"unknown campaigns {campaigns}")
    return row[0], row[1] + COOLDOWN_S


def _purpose(conn: Any, campaigns: list[str]) -> set[str]:
    marks = ",".join("?" * len(campaigns))
    return {
        r[0]
        for r in conn.execute(
            f"SELECT purpose FROM dataset_campaigns WHERE campaign_id IN ({marks})",  # noqa: S608
            campaigns,
        )
    }


def dataset(conn: Any, fconn: Any, campaigns: list[str]) -> tuple[list, list, Counter]:
    sessions = load_sessions(conn, campaigns)
    t0, t1 = _campaign_span(conn, campaigns)
    rows, excluded = label_windows(load_windows(fconn, t0, t1), sessions)
    return rows, sessions, excluded


PROTOCOL = [
    "Sessions are independent generator runs with their own random parameters; windows are "
    "grouped by session for every split (no session contributes to both training and testing).",
    "Thresholds (config/detection.yaml) and the model's hyper-parameters were chosen on the "
    "development campaign only; the holdout campaign (different seed, partly different "
    "intensities, 40 % of sessions with core s0 down) is scored once with both frozen.",
    "Ground truth comes from the generator (ground_truth_source=generator): the session's "
    "sources carry its class, the hosts that answer are NORMAL.",
    "Confidence intervals are Wilson 95 % intervals on window counts; windows of one session "
    "are correlated, so they are optimistic. Session-level results are reported as well.",
]


def train(campaigns: list[str], seed: int, deploy: bool, actor: str) -> dict[str, Any]:
    import joblib
    import sklearn

    conn, fconn = db.connect(readonly=True), open_db(readonly=True)
    if _purpose(conn, campaigns) != {"development"}:
        raise SystemExit("train only accepts development campaigns")
    cfg = load_detection_config()
    rows, sessions, excluded = dataset(conn, fconn, campaigns)
    if not rows:
        raise SystemExit("no labelled windows")
    classes = [c for c in cfg.classes if any(r["label"] == c for r in rows)]
    cv, params = grouped_cv(rows, classes, seed)
    x, y, _ = _xy(rows)
    t = time.perf_counter()
    model = make_forest(params, seed).fit(x, y)
    train_s = time.perf_counter() - t
    eval_id = f"rf-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}"
    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    path = MODEL_DIR / f"{eval_id}.joblib"
    joblib.dump(model, path)
    importances = sorted(
        zip(FEATURES, model.feature_importances_, strict=True), key=lambda kv: -kv[1]
    )
    meta = {
        "model_id": eval_id,
        "algorithm": "RandomForestClassifier",
        "params": {**params, "n_estimators": 300, "class_weight": "balanced_subsample"},
        "features": FEATURES,
        "classes": [str(c) for c in model.classes_],
        "trained_on": campaigns,
        "trained_windows": len(rows),
        "created_at": time.time(),
        "created_by": actor,
        "sklearn": sklearn.__version__,
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "cv_macro_f1": next(c["macro_f1_mean"] for c in cv["configs"] if c["params"] == params),
    }
    path.with_suffix(".json").write_text(json.dumps(meta, indent=2))
    th = threshold_preds(rows, cfg)
    report = {
        "evaluation_id": eval_id,
        "kind": "development",
        "created_at": time.time(),
        "campaigns": {"development": campaigns, "holdout": []},
        "model": meta,
        "protocol": PROTOCOL,
        "dataset": describe(rows, sessions, excluded),
        "cross_validation": cv,
        "detectors": {
            "threshold": {
                "windows": metrics(y, th, classes),
                "sessions": session_level(rows, th, sessions),
                "note": "scored on the data the thresholds were set from (not a test score)",
            },
        },
        "feature_importance": [
            {"feature": f, "importance": round(float(v), 4)} for f, v in importances[:15]
        ],
        "resources": {"train_s": round(train_s, 2), "model_bytes": path.stat().st_size},
        "live": live_alerts(conn, sessions),
    }
    _save(report, rows, {"threshold_pred": th})
    if deploy:
        install(path)
        report["deployed"] = True
    return report


def install(path: Path) -> None:
    """Point current.joblib at a model atomically (the detector reloads it)."""
    tmp = MODEL_DIR / ".current.tmp"
    tmp.unlink(missing_ok=True)
    tmp.symlink_to(path.name)
    os.replace(tmp, MODEL_DIR / "current.joblib")
    LOG.info("model %s installed", path.name)


def holdout(model_id: str, campaigns: list[str], actor: str, allow_repeat: bool) -> dict:
    import joblib

    conn, fconn = db.connect(readonly=True), open_db(readonly=True)
    if _purpose(conn, campaigns) != {"holdout"}:
        raise SystemExit("holdout only accepts holdout campaigns")
    meta = json.loads((MODEL_DIR / f"{model_id}.json").read_text())
    if set(meta["trained_on"]) & set(campaigns):
        raise SystemExit("the model was trained on one of these campaigns")
    previous = [
        r[0]
        for r in conn.execute("SELECT evaluation_id, holdout_campaigns, summary FROM evaluations")
        if set(json.loads(r[1])) == set(campaigns) and json.loads(r[2]).get("model_id") == model_id
    ]
    if previous and not allow_repeat:
        raise SystemExit(f"already scored on this holdout: {previous} (the test set is used once)")
    cfg = load_detection_config()
    model = joblib.load(MODEL_DIR / f"{model_id}.joblib")
    rows, sessions, excluded = dataset(conn, fconn, campaigns)
    classes = list(cfg.classes)
    x, y, _ = _xy(rows)
    t = time.perf_counter()
    proba = model.predict_proba(x)
    names = [str(c) for c in model.classes_]
    rf = [names[max(range(len(p)), key=p.__getitem__)] for p in proba]
    batch_ms = (time.perf_counter() - t) * 1000
    single = []
    for row in x[:200]:
        t = time.perf_counter()
        model.predict_proba([row])
        single.append((time.perf_counter() - t) * 1000)
    th = threshold_preds(rows, cfg)
    live_rule = [r["rule_class"] for r in rows]
    live_ml = [r["ml_class"] for r in rows]
    eval_id = f"holdout-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}"
    single.sort()
    report = {
        "evaluation_id": eval_id,
        "kind": "holdout",
        "created_at": time.time(),
        "created_by": actor,
        "repeated": bool(previous),
        "campaigns": {"development": meta["trained_on"], "holdout": campaigns},
        "model": meta,
        "model_id": model_id,
        "protocol": PROTOCOL,
        "dataset": describe(rows, sessions, excluded),
        "detectors": {
            "threshold": {
                "windows": metrics(y, th, classes),
                "sessions": session_level(rows, th, sessions),
            },
            "random_forest": {
                "windows": metrics(y, rf, classes),
                "sessions": session_level(rows, rf, sessions),
            },
        },
        "by_condition": {
            cond: {
                "threshold": metrics([y[i] for i in idx], [th[i] for i in idx], classes),
                "random_forest": metrics([y[i] for i in idx], [rf[i] for i in idx], classes),
            }
            for cond in sorted({r["condition"] for r in rows})
            if (idx := [i for i, r in enumerate(rows) if r["condition"] == cond])
        },
        "consistency": {
            # live decisions (computed in the detector) vs offline re-scoring
            "threshold_live_agreement": round(
                sum(a == b for a, b in zip(th, live_rule, strict=True)) / len(rows), 4
            ),
            "model_live_agreement": round(
                sum(a == b for a, b in zip(rf, live_ml, strict=True) if b)
                / max(1, sum(1 for b in live_ml if b)),
                4,
            ),
            "windows_with_live_model": sum(1 for b in live_ml if b),
        },
        "resources": {
            "inference_ms_per_window_p50": round(single[len(single) // 2], 3) if single else None,
            "inference_ms_per_window_p95": round(single[int(len(single) * 0.95)], 3)
            if single
            else None,
            "batch_inference_ms": round(batch_ms, 2),
            "model_bytes": (MODEL_DIR / f"{model_id}.joblib").stat().st_size,
            "detector": _detector_resources(conn),
        },
        "live": live_alerts(conn, sessions),
    }
    _save(report, rows, {"threshold_pred": th, "rf_pred": rf, "live_ml_pred": live_ml})
    return report


def _detector_resources(conn: Any) -> dict[str, Any] | None:
    row = conn.execute("SELECT detail FROM service_health WHERE service_id='detector'").fetchone()
    if not row:
        return None
    d = json.loads(row[0])
    return {k: d.get(k) for k in ("cpu_s", "max_rss_mb", "packets", "copies_merged", "windows")}


def _save(report: dict[str, Any], rows: list[dict], extra: dict[str, list]) -> None:
    out = OUT_DIR / report["evaluation_id"]
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.json").write_text(json.dumps(report, indent=2, default=str))
    write_csv(out / "windows.csv", rows, extra)
    summary = {
        "kind": report["kind"],
        "model_id": report.get("model_id") or report["model"]["model_id"],
        "windows": report["dataset"]["windows"],
        "sessions": report["dataset"]["sessions"],
        **{name: d["windows"]["macro_f1"] for name, d in report["detectors"].items()},
    }
    conn = db.connect()
    with conn:
        conn.execute(
            "INSERT INTO evaluations VALUES (?,?,?,?,?,?)",
            (
                report["evaluation_id"],
                report["created_at"],
                json.dumps(report["campaigns"]["development"]),
                json.dumps(report["campaigns"]["holdout"]),
                json.dumps(summary),
                str(out / "report.json"),
            ),
        )
    LOG.info("evaluation %s written to %s", report["evaluation_id"], out)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s", stream=sys.stdout)
    p = argparse.ArgumentParser(prog="sentinel-evaluate")
    sub = p.add_subparsers(dest="cmd", required=True)
    tr = sub.add_parser("train")
    tr.add_argument("--campaigns", nargs="+", required=True)
    tr.add_argument("--seed", type=int, default=7)
    tr.add_argument("--deploy", action="store_true")
    tr.add_argument("--actor", default="operator")
    ho = sub.add_parser("holdout")
    ho.add_argument("--model", required=True)
    ho.add_argument("--campaigns", nargs="+", required=True)
    ho.add_argument("--actor", default="operator")
    ho.add_argument("--allow-repeat", action="store_true")
    args = p.parse_args()
    if args.cmd == "train":
        r = train(args.campaigns, args.seed, args.deploy, args.actor)
    else:
        r = holdout(args.model, args.campaigns, args.actor, args.allow_repeat)
    brief = {
        "evaluation_id": r["evaluation_id"],
        "dataset": r["dataset"],
        "macro_f1": {k: v["windows"]["macro_f1"] for k, v in r["detectors"].items()},
    }
    if "cross_validation" in r:
        brief["cv"] = {
            "selected": r["cross_validation"]["selected"],
            "out_of_fold_macro_f1": r["cross_validation"]["out_of_fold"]["macro_f1"],
        }
    print(json.dumps(brief, indent=2))


if __name__ == "__main__":
    main()
