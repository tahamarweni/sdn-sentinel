import time
from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient

from sentinel.api import network, resilience
from sentinel.api.app import create_app
from sentinel.api.settings import Settings
from sentinel.config import load_all
from sentinel.controller.graph import TopologyModel
from sentinel.resilience import analysis, campaign

from .test_network_api import OPERATOR, VIEWER


class Clock:
    t = 1000.0

    def __call__(self):
        return self.t


@pytest.fixture(scope="module")
def cfg():
    return load_all()


def flows_from_model(model, dead=()):
    out = {}
    for sw, table in model.forwarding_tables().items():
        out[sw] = {
            "alive": sw not in dead,
            "rules": [
                {"vlan": v, "mac": m, "port": port, "pop": pop}
                for (v, m), (port, pop) in table.items()
            ],
        }
    for s in model.lab.switches:
        out.setdefault(s.name, {"alive": s.name not in dead, "rules": []})
    return out


def nominal_model(lab, without=()):
    clock = Clock()
    m = TopologyModel(lab, hold_down_s=3.0, clock=clock)
    for s in lab.switches:
        if s.name not in without:
            m.switch_connected(s.name, {p: True for p in m.expected_ports(s.name)})
    return m


def snap(label, flows, links_down=()):
    return {"label": label, "ts": 0, "flows": flows, "links_down": list(links_down)}


def test_nominal_tables_deliver_everything_without_loops(cfg):
    model = nominal_model(cfg.lab)
    v = analysis.verify_snapshot(cfg.lab, snap("x", flows_from_model(model)))
    assert v["checked"] > 50 and v["loops"] == 0 and v["blackholes"] == 0
    assert analysis.probe_path(cfg.lab, snap("x", flows_from_model(model)), "t1", "t2") == [
        "s1",
        "s0",
        "s5",
    ]


def test_core_failure_tables_use_backup(cfg):
    model = nominal_model(cfg.lab, without=("s0",))
    flows = flows_from_model(model, dead=("s0",))
    v = analysis.verify_snapshot(cfg.lab, snap("during", flows))
    assert v["loops"] == 0 and v["blackholes"] == 0
    assert analysis.probe_path(cfg.lab, snap("during", flows), "t1", "t2") == ["s1", "s6", "s5"]


def test_walker_detects_an_injected_loop(cfg):
    flows = flows_from_model(nominal_model(cfg.lab))
    t2 = cfg.lab.host_by_name["t2"]
    # s0 sends t2's traffic back to s1, and s1 sends it to s0: a two-switch loop.
    for r in flows["s0"]["rules"]:
        if r["mac"] == t2.mac_address:
            r["port"] = 1
    v = analysis.verify_snapshot(cfg.lab, snap("bad", flows))
    assert v["loops"] >= 1
    assert any(p["status"] == "loop" for p in v["problems"])


def test_walker_detects_black_holes(cfg):
    flows = flows_from_model(nominal_model(cfg.lab))
    # rules still point at s0, but s0 is dead and the s0-s1 link is down
    flows["s0"]["alive"] = False
    v = analysis.verify_snapshot(cfg.lab, snap("stale", flows, ["s0-s1"]))
    assert v["blackholes"] > 0 and v["loops"] == 0


def test_probe_metrics_counts_unprinted_sequences_as_lost():
    samples = [[i, 100 + i * 0.01, 0.5] for i in range(100) if not 40 <= i < 52]
    samples.append([45, 100.46, None])  # ping prints a miss when sending the next probe
    m = analysis.probe_metrics(samples, 10)
    assert m["sent"] == 100 and m["lost"] == 12
    assert m["max_outage_ms"] == pytest.approx(120.0, abs=0.5)
    assert m["outage_start"] == pytest.approx(100.40)
    assert m["rtt_p50_ms"] == 0.5


def iso(t):
    return datetime.fromtimestamp(t, UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def fake_execution(cfg, t0=2_000_000_000.0):
    lab = cfg.lab
    before = flows_from_model(nominal_model(lab))
    during = flows_from_model(nominal_model(lab, without=("s0",)), dead=("s0",))
    samples = [[i, t0 + i * 0.01, None if 300 <= i < 303 else 0.3] for i in range(2200)]
    execution = {
        "started_at": t0,
        "ended_at": t0 + 22,
        "steps": [
            {
                "at_s": 3,
                "kind": "switch",
                "target": "s0",
                "state": "down",
                "ts": t0 + 3,
                "ok": True,
            },
            {
                "at_s": 13,
                "kind": "switch",
                "target": "s0",
                "state": "up",
                "ts": t0 + 13,
                "ok": True,
            },
        ],
        "snapshots": [
            {"label": "before", "ts": t0 + 2, "flows": before, "links_down": []},
            {"label": "during", "ts": t0 + 7, "flows": during, "links_down": []},
            {"label": "after", "ts": t0 + 20, "flows": before, "links_down": []},
        ],
        "probes": {
            "core": {"src": "t1", "dst": "t2", "interval_ms": 10, "samples": samples},
        },
        "rollback": [],
        "error": None,
    }
    path = {"t1->t2": {"before": ["s1", "s0", "s5"], "after": ["s1", "s6", "s5"]}}
    back = {"t1->t2": {"before": ["s1", "s6", "s5"], "after": ["s1", "s0", "s5"]}}
    events = [
        {"ts": iso(t0 + 3.012), "kind": "SWITCH_DOWN", "switch": "s0"},
        {"ts": iso(t0 + 3.015), "kind": "PATHS_REPROGRAMMED", "paths": path, "reason": "s0 down"},
        {"ts": iso(t0 + 3.019), "kind": "FLOWS_CONFIRMED", "switches": ["s1"]},
        {"ts": iso(t0 + 13.5), "kind": "SWITCH_UP", "switch": "s0"},
        {"ts": iso(t0 + 16.6), "kind": "PATHS_REPROGRAMMED", "paths": back, "reason": "hold"},
    ]
    return execution, events


def test_analyse_scores_a_clean_failover(cfg):
    sc = campaign.scenario_context(cfg, next(s for s in cfg.scenarios.scenarios if s.id == "F02"))
    execution, events = fake_execution(cfg)
    rep = analysis.analyse(cfg.lab, sc, execution, events)
    m = rep["metrics"]
    assert m["detect_ms"] == pytest.approx(12, abs=1.5)
    assert m["failover_ms"] == pytest.approx(19, abs=1.5)
    assert m["recovery_ms"] == pytest.approx(3600, abs=2)
    assert len(m["path_changes"]) == 2
    assert rep["probes"]["core"]["lost"] == 3
    assert rep["verdict"] == "PASS", [c for c in rep["checks"] if not c["ok"]]
    agg = analysis.aggregate([rep, rep])
    assert agg["passed"] == 2 and agg["detect_ms"]["stdev"] == 0.0


def test_analyse_fails_when_no_reroute(cfg):
    sc = campaign.scenario_context(cfg, next(s for s in cfg.scenarios.scenarios if s.id == "F02"))
    execution, events = fake_execution(cfg)
    execution["snapshots"][1]["flows"] = execution["snapshots"][0]["flows"]  # stale rules via s0
    execution["snapshots"][1]["flows"] = {
        k: {**v, "alive": k != "s0"} for k, v in execution["snapshots"][1]["flows"].items()
    }
    rep = analysis.analyse(cfg.lab, sc, execution, events[:1])
    failed = {c["name"] for c in rep["checks"] if not c["ok"]}
    assert rep["verdict"] == "FAIL"
    assert {"no black hole", "traffic rerouted via s6", "rules confirmed by barrier"} <= failed


def test_flap_plan_is_shorter_than_hold_down(cfg):
    sc = next(s for s in cfg.scenarios.scenarios if s.id == "F03")
    plan = campaign.build_plan(cfg, sc, "op", "x")
    faults = [s for s in plan["steps"] if s["kind"] == "switch"]
    assert [s["state"] for s in faults] == ["down", "up"] * 3
    ups = [s["at_s"] for s in faults if s["state"] == "up"]
    downs = [s["at_s"] for s in faults if s["state"] == "down"]
    assert all(0 < d - u < 3.0 for u, d in zip(ups, downs[1:], strict=False))
    assert plan["duration_s"] <= sc.bounds.duration_s
    assert campaign.cores(cfg) == ("s0", "s6")


def test_runner_completes_and_persists(cfg, tmp_path):
    execution, events = fake_execution(cfg)
    store = campaign.CampaignStore(tmp_path)
    runner = campaign.CampaignRunner(
        cfg,
        store,
        execute=lambda plan, timeout: execution,
        topology=lambda: {
            "controller_status": "online",
            "paths": {"t1->t2": [{"switch": "s1"}, {"switch": "s0"}, {"switch": "s5"}]},
        },
        events=lambda a, b: events,
    )
    campaign.PAUSE_BETWEEN_S = 0
    run = runner.start("F02", 2, "op")
    with pytest.raises(RuntimeError):
        runner.start("F01", 1, "op")
    deadline = time.time() + 15
    while runner.active and time.time() < deadline:
        time.sleep(0.1)
    saved = store.load(run["id"])
    assert saved["status"] == "completed" and saved["verdict"] == "PASS"
    assert saved["aggregate"]["repetitions"] == 2


def test_interrupted_runs_are_marked_aborted(tmp_path):
    store = campaign.CampaignStore(tmp_path)
    store.save({"id": "r1", "status": "running", "created_at": "x", "repetitions": []})
    store.recover()
    assert store.load("r1")["status"] == "aborted"


@pytest.fixture
def api(tmp_path, monkeypatch):
    monkeypatch.setattr(network, "AUDIT_LOG", tmp_path / "audit.jsonl")
    monkeypatch.setattr(resilience, "_store", campaign.CampaignStore(tmp_path / "exp"))
    started = []

    class Runner:
        active = None

        def start(self, scenario, reps, actor):
            started.append((scenario, reps, actor))
            return {"id": "run-1", "scenario": {"id": scenario}, "repetitions": []}

    monkeypatch.setattr(resilience, "_runner", Runner())
    app = create_app(Settings(environment="production"))
    return TestClient(app), started, tmp_path


def test_viewer_can_read_but_not_launch(api):
    client, started, _ = api
    assert client.get("/api/v1/resilience/scenarios", headers=VIEWER).status_code == 200
    assert client.get("/api/v1/resilience/runs", headers=VIEWER).json()["runs"] == []
    r = client.post(
        "/api/v1/resilience/runs",
        json={"scenario": "F01"},
        headers={**VIEWER, "x-sentinel-request": "1"},
    )
    assert r.status_code == 403 and not started


def test_operator_launch_requires_csrf_and_is_audited(api):
    client, started, tmp = api
    hdr = {k: v for k, v in OPERATOR.items() if k != "x-sentinel-request"}
    body = {"scenario": "F02", "repetitions": 3}
    assert client.post("/api/v1/resilience/runs", json=body, headers=hdr).status_code == 403
    r = client.post("/api/v1/resilience/runs", json=body, headers=OPERATOR)
    assert r.status_code == 202 and started == [("F02", 3, "taha")]
    assert "resilience.run" in (tmp / "audit.jsonl").read_text()
    bad = client.post("/api/v1/resilience/runs", json={"scenario": "A01"}, headers=OPERATOR)
    assert bad.status_code == 422


def test_export_csv(api, cfg):
    client, _, tmp = api
    execution, events = fake_execution(cfg)
    sc = campaign.scenario_context(cfg, next(s for s in cfg.scenarios.scenarios if s.id == "F02"))
    rep = {**analysis.analyse(cfg.lab, sc, execution, events), "index": 1}
    resilience._store.save(
        {
            "id": "20261205-f02-abcd",
            "scenario": sc,
            "created_at": "x",
            "status": "completed",
            "repetitions": [rep],
        }
    )
    r = client.get("/api/v1/resilience/runs/20261205-f02-abcd/export?format=csv", headers=VIEWER)
    assert r.status_code == 200 and r.text.splitlines()[1].split(",")[3] == "PASS"
    assert client.get("/api/v1/resilience/runs/..%2Fx", headers=VIEWER).status_code == 404


def test_failed_switch_barrier_does_not_inflate_failover(cfg):
    sc = campaign.scenario_context(cfg, next(s for s in cfg.scenarios.scenarios if s.id == "F02"))
    execution, events = fake_execution(cfg)
    t0 = execution["started_at"]
    # The batch is acked by s1/s5 within 4 ms; s0 (being failed) only "answers" at 500 ms.
    events[2] = {
        "ts": iso(t0 + 3.515),
        "kind": "FLOWS_CONFIRMED",
        "reason": "s0 down",
        "confirm_ms": 500.0,
        "per_switch_ms": {"s1": 3.0, "s5": 4.0, "s0": 500.0},
    }
    events.insert(2, {"ts": iso(t0 + 3.016), "kind": "FLOWS_CONFIRMED", "reason": "other"})
    rep = analysis.analyse(cfg.lab, sc, execution, events)
    assert rep["metrics"]["failover_ms"] == pytest.approx(19, abs=1.5)
    assert rep["metrics"]["confirmed_switches"] == ["s0", "s1", "s5"]
