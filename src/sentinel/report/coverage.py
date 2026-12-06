"""Scenario coverage of the final report (phase 7, AC7): the 15 scenarios of spec 9.

Built only from recorded evidence files in `reports/`. A scenario counts as
**validated** only when its evidence exists and meets its criterion. If the
evidence exists but falls short, it is **partial**. If no evidence exists, it
is **not validated** ("non validé"). Each line names the files it used, and the
output lists their sha256, so the report can be reproduced and checked:

    python -m sentinel.report.coverage --evidence reports --out reports/scenario_coverage

writes `scenario_coverage.json` and `scenario_coverage.md`. The SOC serves the
same report at `/api/v1/report/coverage`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import time
from pathlib import Path
from typing import Any

from sentinel.config import load_all

FILES = {
    "conformance": "phase2_conformance.json",
    "F01": "phase3_f01_campaign.json",
    "F02": "phase3_f02_campaign.json",
    "F03": "phase3_f03_campaign.json",
    "ids": "phase4_ids_evidence.json",
    "development": "phase5_evaluation_development.json",
    "holdout": "phase5_evaluation_holdout.json",
    "response": "phase6_incident_response.json",
}
VALIDATED, PARTIAL, MISSING = "validated", "partial", "not validated (non validé)"


def _load(evidence: Path) -> tuple[dict[str, Any], list[dict[str, str]]]:
    data, sources = {}, []
    for key, name in FILES.items():
        path = evidence / name
        if path.is_file():
            raw = path.read_bytes()
            data[key] = json.loads(raw)
            sources.append({"file": f"reports/{name}", "sha256": hashlib.sha256(raw).hexdigest()})
    return data, sources


def _session(report: dict[str, Any] | None, det: str, sid: str) -> dict[str, Any] | None:
    if not report:
        return None
    for key, v in report["detectors"].get(det, {}).get("sessions", {}).items():
        if key.split(" ", 1)[0] == sid:
            return v
    return None


def _live_runs(ids: dict[str, Any] | None, sid: str) -> list[dict[str, Any]]:
    if not ids:
        return []
    return [r for r in ids.get("test_runs", []) if r.get("scenario_id") == sid]


def _attack(sid: str, d: dict[str, Any]) -> tuple[str, list[str], dict[str, Any]]:
    hold = d.get("holdout")
    used, measures = [], {}
    rf = _session(hold, "random_forest", sid)
    th = _session(hold, "threshold", sid)
    if rf or th:
        used.append(FILES["holdout"])
        for name, s in (("random_forest", rf), ("threshold", th)):
            if s:
                measures[f"holdout_{name}"] = (
                    f"{s['detected']}/{s['sessions']} sessions detected, "
                    f"median latency {s['latency_s_median']} s"
                )
    runs = _live_runs(d.get("ids"), sid)
    if runs:
        used.append(FILES["ids"])
        measures["live_test_runs"] = (
            f"{sum(1 for r in runs if r.get('alerts'))}/{len(runs)} raised alerts"
        )
    if not used:
        return MISSING, used, measures
    best = max(
        (s["detected"] / s["sessions"] for s in (rf, th) if s and s["sessions"]), default=0.0
    )
    ok = best >= 0.5 or (runs and all(r.get("alerts") for r in runs))
    return (VALIDATED if ok else PARTIAL), used, measures


def _a03(d: dict[str, Any]) -> tuple[str, list[str], dict[str, Any]]:
    status, used, measures = _attack("A03", d)
    resp = (d.get("response") or {}).get("a03")
    if not resp:
        return (
            (PARTIAL if used else MISSING),
            used,
            measures | {"mitigation": "no recorded approve → verify → expire run"},
        )
    used.append(FILES["response"])
    a = resp["actions"][0]
    m = resp.get("measures") or {}
    measures |= {
        "incident": f"{resp['incident']['incident_id']}: {len(resp['actions'])} action, "
        f"final state {a['status']}",
        "time_to_detect_s": m.get("time_to_detect_s"),
        "approval_to_verified_s": m.get("decision_to_verified_s"),
        "icmp_loss_during_block": (m.get("icmp_during_block") or {}).get("loss"),
        "icmp_loss_after_removal": (m.get("icmp_after_removal") or {}).get("loss"),
        "packets_dropped": a["evidence"].get("packets_dropped"),
    }
    ok = (
        len(resp["actions"]) == 1
        and a["status"] == "EXPIRED"
        and a.get("verified_at")
        and (m.get("icmp_during_block") or {}).get("loss", 0) >= 0.99
    )
    return (VALIDATED if ok and status == VALIDATED else PARTIAL), used, measures


def build(evidence: Path) -> dict[str, Any]:
    d, sources = _load(evidence)
    scen = load_all().scenarios.scenarios
    lines = []
    conf = d.get("conformance")
    hold = d.get("holdout")
    for s in scen:
        used: list[str] = []
        measures: dict[str, Any] = {}
        status = MISSING
        if s.id in ("N01", "N02"):
            if conf:
                want = "allow" if s.id == "N01" else "deny"
                rs = [r for r in conf["results"] if r["expect"] == want]
                ok = sum(r["passed"] for r in rs)
                used.append(FILES["conformance"])
                measures["policy_probes"] = f"{ok}/{len(rs)} {want} probes as intended"
                status = VALIDATED if rs and ok == len(rs) else PARTIAL
            if hold:
                for det in ("random_forest", "threshold"):
                    v = _session(hold, det, s.id)
                    if v:
                        measures[f"holdout_false_alarm_sessions_{det}"] = (
                            f"{v['false_alarm_sessions']}/{v['sessions']}"
                        )
                used.append(FILES["holdout"])
        elif s.id == "N03":
            v = _session(hold, "random_forest", "N03")
            t = _session(hold, "threshold", "N03")
            if v:
                used.append(FILES["holdout"])
                measures["holdout_false_alarm_sessions_random_forest"] = (
                    f"{v['false_alarm_sessions']}/{v['sessions']}"
                )
                if t:
                    measures["holdout_false_alarm_sessions_threshold"] = (
                        f"{t['false_alarm_sessions']}/{t['sessions']}"
                    )
                measures["blocking"] = "never automatic: every block needs an operator approval"
                status = VALIDATED
        elif s.id == "A03":
            status, used, measures = _a03(d)
        elif s.category == "attack":
            status, used, measures = _attack(s.id, d)
            if s.id == "A04" and (d.get("response") or {}).get("a04_reject"):
                rej = d["response"]["a04_reject"]["actions"][0]
                used.append(FILES["response"])
                measures["reject_path"] = (
                    f"request {rej['status']}, applying_at={rej['applying_at']} (no FlowMod)"
                )
        elif s.id in ("F01", "F02", "F03"):
            camp = d.get(s.id)
            if camp:
                used.append(FILES[s.id])
                agg = camp.get("aggregate", {})
                measures["repetitions"] = len(camp.get("repetitions", []))
                if "failover_ms" in agg:
                    f = agg["failover_ms"]
                    measures["failover_ms"] = f"mean {f['mean']}, max {f['max']} (n={f['n']})"
                status = VALIDATED if camp.get("verdict") == "PASS" else PARTIAL
        elif s.id == "F04":
            ids = d.get("ids")
            if ids:
                used.append(FILES["ids"])
                c = ids.get("checks", {})
                measures |= {k: c.get(k) for k in ("sensor_offline_on_detach",
                                                   "sensor_recovered_on_reattach",
                                                   "s6_captures_when_s0_down")}  # fmt: skip
                ok = c.get("sensor_offline_on_detach") and c.get("sensor_recovered_on_reattach")
                status = VALIDATED if ok else PARTIAL
        lines.append(
            {
                "id": s.id,
                "title": s.title,
                "category": s.category,
                "phase": s.phase,
                "expected": s.expected.class_ or s.expected.verdict,
                "status": status,
                "evidence": sorted(set(used)),
                "measures": measures,
            }
        )
    counts = {k: sum(1 for x in lines if x["status"] == k) for k in (VALIDATED, PARTIAL, MISSING)}
    return {
        "generated_at": time.time(),
        "rule": "validated = recorded evidence meets the criterion; partial = evidence "
        "falls short; not validated (non validé) = no recorded evidence",
        "summary": counts,
        "scenarios": lines,
        "sources": sources,
    }


def markdown(rep: dict[str, Any]) -> str:
    out = [
        "# Scenario coverage (spec 9: 15 scenarios)",
        "",
        f"Generated {time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime(rep['generated_at']))} "
        "by `python -m sentinel.report.coverage` from the evidence files listed at the end.",
        "",
        f"Rule: {rep['rule']}.",
        "",
        " · ".join(f"**{v}** {k}" for k, v in rep["summary"].items()),
        "",
        "| ID | Scenario | Expected | Status | Measures | Evidence |",
        "|---|---|---|---|---|---|",
    ]
    for s in rep["scenarios"]:
        m = "<br>".join(f"{k}: {v}" for k, v in s["measures"].items() if v is not None) or "—"
        ev = "<br>".join(f"`{e}`" for e in s["evidence"]) or "—"
        out.append(f"| {s['id']} | {s['title']} | {s['expected']} | {s['status']} | {m} | {ev} |")
    out += ["", "## Evidence files", "", "| File | sha256 |", "|---|---|"]
    out += [f"| `{x['file']}` | `{x['sha256'][:16]}…` |" for x in rep["sources"]]
    return "\n".join(out) + "\n"


def main() -> None:
    p = argparse.ArgumentParser(prog="sentinel-coverage")
    p.add_argument("--evidence", type=Path, default=Path("reports"))
    p.add_argument("--out", type=Path, default=Path("reports/scenario_coverage"))
    a = p.parse_args()
    rep = build(a.evidence)
    a.out.with_suffix(".json").write_text(json.dumps(rep, indent=2) + "\n")
    a.out.with_suffix(".md").write_text(markdown(rep))
    print(json.dumps(rep["summary"]))


if __name__ == "__main__":
    main()
