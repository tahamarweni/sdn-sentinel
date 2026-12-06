import json
import time

import pytest
import yaml
from fastapi.testclient import TestClient

from sentinel.api import network
from sentinel.api.app import create_app
from sentinel.api.settings import Settings
from sentinel.collector import db, normalize, service, suricata_conf
from sentinel.config import load_all
from sentinel.lab import mirrors
from sentinel.lab.traffic import TrafficSpec

from .test_network_api import OPERATOR, VIEWER


@pytest.fixture(scope="module")
def cfg():
    return load_all()


def eve_alert(**over):
    rec = {
        "timestamp": "2026-12-06T10:00:00.250000+0000",
        "flow_id": 1234,
        "in_iface": "mir-s0",
        "event_type": "alert",
        "vlan": [50],
        "src_ip": "172.16.50.10",
        "src_port": 41000,
        "dest_ip": "10.10.30.10",
        "dest_port": 23,
        "proto": "TCP",
        "community_id": "1:abc=",
        "alert": {
            "action": "allowed",
            "gid": 1,
            "signature_id": 9100001,
            "rev": 1,
            "signature": "SENTINEL SCAN connection attempts to many unoffered TCP ports",
            "category": "Attempted Information Leak",
            "severity": 2,
            "metadata": {"sentinel_class": ["PORT_SCAN"], "sentinel_event": ["SCAN_SUSPECTED"]},
        },
    }
    rec.update(over)
    return rec


# ------------------------------------------------------------------ normalization
def test_suricata_alert_is_attributed_to_sensor_switch_and_zones(cfg):
    ev = normalize.from_suricata(eve_alert(), normalize.Attribution(cfg.lab))
    assert ev["source"] == "suricata" and ev["schema_version"] == 1
    assert ev["capture_interface"] == "mir-s0" and ev["capture_source_switch"] == "s0"
    assert ev["switch_id"] == "s0" and ev["dpid"] == "0000000000000001"
    assert (ev["src_zone"], ev["dst_zone"], ev["zone"]) == ("EXTERNAL", "DMZ", "DMZ")
    assert ev["vlan"] == 50
    assert ev["event_type"] == "SCAN_SUSPECTED" and ev["classification"] == "PORT_SCAN"
    assert ev["confidence"] is None and ev["severity"] == "medium"
    assert ev["evidence"]["src_host"] == "ext1" and ev["evidence"]["dst_host"] == "web1"
    assert ev["timestamp"] == "2026-12-06T10:00:00.250Z"


def test_backup_sensor_attribution_and_generic_signature(cfg):
    rec = eve_alert(in_iface="mir-s6")
    rec["alert"] = {"signature_id": 2001219, "signature": "ET SCAN x", "severity": 1}
    ev = normalize.from_suricata(rec, normalize.Attribution(cfg.lab))
    assert ev["capture_source_switch"] == "s6" and ev["dpid"] == "0000000000000002"
    assert (ev["event_type"], ev["classification"], ev["severity"]) == (
        "IDS_ALERT",
        "SIGNATURE",
        "high",
    )


def test_non_alert_records_are_ignored(cfg):
    assert normalize.from_suricata({"event_type": "stats"}, normalize.Attribution(cfg.lab)) is None


def test_controller_spoof_event(cfg):
    ev = normalize.from_controller(
        {
            "ts": "2026-12-06T10:00:00.000Z",
            "kind": "ARP_SPOOF",
            "switch": "s1",
            "port": 11,
            "claimed_ip": "10.10.20.10",
            "claimed_mac": "aa:bb:cc:dd:ee:ff",
            "message": "ARP from s1:11 claims 10.10.20.10",
        },
        normalize.Attribution(cfg.lab),
    )
    assert ev["event_type"] == "ARP_SPOOF" and ev["severity"] == "high"
    assert ev["src_zone"] == "SERVERS" and ev["protocol"] == "ARP"
    assert normalize.from_controller({"ts": "x", "kind": "PORT_UP"}, None) is None


def test_label_attaches_synthetic_runs_by_endpoints_and_time(cfg):
    ev = normalize.from_suricata(eve_alert(), normalize.Attribution(cfg.lab))
    runs = [
        {
            "test_run_id": "other",
            "scenario_id": "A04",
            "src_ip": "10.10.10.11",
            "dst_ip": "10.10.30.10",
            "started_at": ev["ts"] - 2,
            "ended_at": ev["ts"],
        },
        {
            "test_run_id": "r1",
            "scenario_id": "A01",
            "src_ip": "172.16.50.10",
            "dst_ip": "10.10.30.10",
            "started_at": ev["ts"] - 2,
            "ended_at": ev["ts"] - 1,
        },
    ]
    normalize.label(ev, runs)
    assert (ev["scenario_id"], ev["test_run_id"], ev["is_synthetic"]) == ("A01", "r1", True)
    late = normalize.from_suricata(
        eve_alert(timestamp="2026-12-06T11:00:00+0000"), normalize.Attribution(cfg.lab)
    )
    normalize.label(late, runs)
    assert late["is_synthetic"] is False


@pytest.mark.parametrize(
    ("kw", "state"),
    [
        ({"iface_up": False}, "OFFLINE"),
        ({"suricata_up": False}, "OFFLINE"),
        ({"mirror_attached": False}, "OFFLINE"),
        ({"mirror_attached": None}, "OFFLINE"),
        ({}, "ACTIVE"),
        ({"pps": 0.0, "seconds_since_packet": 60}, "STANDBY"),
        ({"pps": 0.0, "seconds_since_packet": None, "switch_alive": False}, "STANDBY"),
    ],
)
def test_sensor_state_distinguishes_no_traffic_from_unavailable(kw, state):
    args = {
        "iface_up": True,
        "suricata_up": True,
        "mirror_attached": True,
        "switch_alive": True,
        "pps": 10.0,
        "seconds_since_packet": 1.0,
        **kw,
    }
    assert normalize.sensor_state(**args)[0] == state


# ------------------------------------------------------------------ store
@pytest.fixture
def collector(cfg, tmp_path, monkeypatch):
    monkeypatch.setattr(service, "EVE", tmp_path / "eve.json")
    monkeypatch.setattr(service, "EVENTS", tmp_path / "controller.jsonl")
    conn = db.connect(tmp_path / "s.db")
    assert db.migrate(conn) == len(db.MIGRATIONS)
    assert db.migrate(conn) == len(db.MIGRATIONS)  # idempotent
    return service.Collector(cfg.lab, conn), tmp_path


def test_hairpin_copies_are_merged(collector, cfg):
    c, tmp = collector
    a = eve_alert()
    b = eve_alert(vlan=[30], timestamp="2026-12-06T10:00:00.900000+0000")
    far = eve_alert(timestamp="2026-12-06T10:00:09.000000+0000")
    (tmp / "eve.json").write_text("".join(json.dumps(r) + "\n" for r in (a, b, far)))
    c.ingest_eve()
    rows = c.conn.execute("SELECT copies, evidence FROM alerts ORDER BY ts").fetchall()
    assert [r["copies"] for r in rows] == [2, 1]
    vlans = [cap["vlan"] for cap in json.loads(rows[0]["evidence"])["captures"]]
    assert vlans == [50, 30]


def test_tail_survives_partial_lines_restart_and_rotation(collector, cfg):
    c, tmp = collector
    eve = tmp / "eve.json"
    eve.write_text(json.dumps(eve_alert()) + "\n" + '{"event_type": "al')  # partial write
    c.ingest_eve()
    assert c.conn.execute("SELECT count(*) FROM alerts").fetchone()[0] == 1
    # restart: the cursor was committed with the rows, nothing is read twice
    c2 = service.Collector(cfg.lab, c.conn)
    with eve.open("a") as fh:
        fh.write('ert"}\n')
    c2.ingest_eve()
    assert c2.conn.execute("SELECT count(*) FROM alerts").fetchone()[0] == 1
    assert c2.counts["malformed"] == 1  # skipped, not retried forever
    # rotation: new file, new inode, read from the start
    eve.rename(tmp / "eve.json.1")
    eve.write_text(json.dumps(eve_alert(timestamp="2026-12-06T12:00:00+0000")) + "\n")
    c2.ingest_eve()
    assert c2.conn.execute("SELECT count(*) FROM alerts").fetchone()[0] == 2


def test_stats_record_feeds_the_suricata_heartbeat(collector):
    c, tmp = collector
    stats = {
        "event_type": "stats",
        "timestamp": "2026-12-06T10:00:00+0000",
        "stats": {
            "uptime": 42,
            "capture": {"kernel_packets": 10, "kernel_drops": 0},
            "detect": {"engines": [{"rules_loaded": 5, "rules_failed": 0}]},
        },
    }
    (tmp / "eve.json").write_text(json.dumps(stats) + "\n")
    c.ingest_eve()
    c.heartbeat()
    row = c.conn.execute("SELECT * FROM service_health WHERE service_id='suricata'").fetchone()
    assert row["status"] == "ok" and json.loads(row["detail"])["rules_loaded"] == 5


# ------------------------------------------------------------------ config renderers
def test_suricata_config_from_inventory(cfg):
    base = {
        "vars": {"address-groups": {"HOME_NET": "[192.168.0.0/16]", "DNS_SERVERS": "x"}},
        "af-packet": [{"interface": "eth0"}],
        "app-layer": {"protocols": {"tls": {"enabled": "yes"}}},
    }
    out = suricata_conf.render(cfg.lab, base, et_open=True)
    groups = out["vars"]["address-groups"]
    assert "172.16.50.0" not in groups["HOME_NET"] and "10.10." in groups["HOME_NET"]
    assert groups["EXTERNAL_NET"] == "!$HOME_NET" and groups["DNS_SERVERS"] == "x"
    assert [a["interface"] for a in out["af-packet"]] == ["mir-s0", "mir-s6", "default"]
    assert len({a.get("cluster-id") for a in out["af-packet"][:-1]}) == 2
    assert out["rule-files"][-1] == suricata_conf.ET_OPEN
    assert out["app-layer"]["protocols"]["tls"]["enabled"] == "yes"  # base strings kept
    eve = out["outputs"][0]["eve-log"]
    assert eve["community-id"] is True
    yaml.safe_dump(out)


def test_gre_mirror_ports(cfg):
    t = cfg.lab.collection.tunnel_for("s0")
    opts = mirrors.tunnel_options(cfg.lab, t)
    assert "type=gre" in opts and "options:key=100" in opts
    assert "options:remote_ip=192.168.56.20" in opts and "ofport_request=99" in opts
    assert cfg.lab.collection.tunnel_for("s1") is None


def test_traffic_spec_bounds():
    ok = TrafficSpec(
        kind="tcp_scan", dst_ip="10.10.30.10", ports=list(range(1, 101)), count=100, rate_pps=200
    )
    assert ok.count == 100
    for bad in (
        {"ports": list(range(1, 102))},
        {"rate_pps": 5000},
        {"count": 400_000, "rate_pps": 2000},
        {"ports": [0]},
    ):
        with pytest.raises(ValueError):
            TrafficSpec(**{**ok.model_dump(), **bad})


# ------------------------------------------------------------------ API
class Agent:
    def __init__(self):
        self.calls = []

    def call(self, method, path, body=None, timeout=4):
        self.calls.append((method, path, body))
        if path == "/v1/traffic":
            return {"attempts": body["count"], "open": 2, "refused": 0, "timeout": 98}
        return {"changed": True, "fault": None}

    def invalidate(self):
        pass


@pytest.fixture
def api(tmp_path, monkeypatch, cfg):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "s.db")
    monkeypatch.setattr(network, "AUDIT_LOG", tmp_path / "audit.jsonl")
    conn = db.connect()
    db.migrate(conn)
    c = service.Collector(cfg.lab, conn)
    ev = normalize.from_suricata(
        eve_alert(timestamp=normalize.iso(time.time())), normalize.Attribution(cfg.lab)
    )
    with conn:
        c.store(ev)
        conn.execute(
            "INSERT INTO sensor_samples VALUES (?,?,?,?,?,?,?,?)",
            (
                time.time(),
                "mir-s0",
                "s0",
                "ACTIVE",
                10,
                1000,
                10.0,
                json.dumps({"reason": "10 packets/s mirrored"}),
            ),
        )
        conn.execute(
            "INSERT INTO observations VALUES (?,?,?,?,?,?,?,?,?,?)",
            (time.time(), "s0", 1, "link", 800.0, 900.0, 1, 2, 0, 0),
        )
    agent = Agent()
    app = create_app(Settings(environment="production"))
    app.dependency_overrides[network.get_client] = lambda: agent
    return TestClient(app), agent, conn, tmp_path


def test_events_feed_and_filters(api):
    client, *_ = api
    r = client.get("/api/v1/security/events", headers=VIEWER).json()
    assert r["total"] == 1 and r["events"][0]["capture_source_switch"] == "s0"
    assert client.get("/api/v1/security/events?zone=DMZ", headers=VIEWER).json()["total"] == 1
    assert client.get("/api/v1/security/events?severity=high", headers=VIEWER).json()["total"] == 0
    eid = r["events"][0]["event_id"]
    assert client.get(f"/api/v1/security/events/{eid}", headers=VIEWER).json()["evidence"]


def test_summary_marks_missing_sensor_offline(api):
    client, *_ = api
    s = client.get("/api/v1/security/summary", headers=VIEWER).json()
    states = {x["iface"]: x["state"] for x in s["sensors"]}
    assert states == {"mir-s0": "ACTIVE", "mir-s6": "OFFLINE"}
    assert s["by_severity"]["medium"] == 1


def test_detection_test_is_operator_only_labelled_and_audited(api):
    client, agent, conn, tmp = api
    body = {"scenario": "A01"}
    hdr = {**VIEWER, "x-sentinel-request": "1"}
    assert client.post("/api/v1/security/tests", json=body, headers=hdr).status_code == 403
    r = client.post("/api/v1/security/tests", json=body, headers=OPERATOR)
    assert r.status_code == 201
    run = conn.execute("SELECT * FROM test_runs").fetchone()
    assert run["scenario_id"] == "A01" and run["status"] == "done"
    assert (run["src_ip"], run["dst_ip"]) == ("172.16.50.10", "10.10.30.10")
    sent = agent.calls[-1][2]
    assert sent["kind"] == "tcp_scan" and len(sent["ports"]) == 100 and sent["rate_pps"] <= 2000
    assert "detection.test" in (tmp / "audit.jsonl").read_text()
    assert (
        client.post(
            "/api/v1/security/tests", json={"scenario": "F01"}, headers=OPERATOR
        ).status_code
        == 422
    )


def test_sensor_toggle_validates_and_audits(api):
    client, agent, _, tmp = api
    hdr = {**VIEWER, "x-sentinel-request": "1"}
    assert (
        client.post(
            "/api/v1/security/sensors/mir-s0", json={"state": "down"}, headers=hdr
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/api/v1/security/sensors/eth0", json={"state": "down"}, headers=OPERATOR
        ).status_code
        == 404
    )
    r = client.post("/api/v1/security/sensors/mir-s0", json={"state": "down"}, headers=OPERATOR)
    assert r.status_code == 200 and agent.calls[-1][1] == "/v1/sensors/mir-s0"
    assert "sensor.down" in (tmp / "audit.jsonl").read_text()


def test_telemetry_history(api):
    client, *_ = api
    t = client.get("/api/v1/network/telemetry?minutes=10", headers=VIEWER).json()
    assert t["series"]["s0"][0][1:] == [800.0, 900.0]


def test_back_to_back_runs_credit_the_latest_started(cfg):
    ev = normalize.from_suricata(eve_alert(), normalize.Attribution(cfg.lab))
    pair = {"src_ip": "172.16.50.10", "dst_ip": "10.10.30.10"}
    runs = [
        {
            "test_run_id": "a01",
            "scenario_id": "A01",
            **pair,
            "started_at": ev["ts"] - 12,
            "ended_at": ev["ts"] - 8,
        },
        {
            "test_run_id": "a04",
            "scenario_id": "A04",
            **pair,
            "started_at": ev["ts"] - 3,
            "ended_at": ev["ts"] + 1,
        },
        {
            "test_run_id": "a07",
            "scenario_id": "A07",
            **pair,
            "started_at": ev["ts"] + 5,
            "ended_at": None,
        },  # not started yet
    ]
    normalize.label(ev, runs)
    assert ev["test_run_id"] == "a04"


def test_conformance_alerts_are_labelled_retroactively(collector, cfg, monkeypatch):
    c, tmp = collector
    now = time.time()
    ev = normalize.from_suricata(
        eve_alert(dest_ip="10.10.20.20", dest_port=5432, timestamp=normalize.iso(now)),
        normalize.Attribution(cfg.lab),
    )
    real = normalize.from_suricata(
        eve_alert(src_ip="172.16.50.11", timestamp=normalize.iso(now)),
        normalize.Attribution(cfg.lab),
    )
    with c.conn:
        c.store(ev)
        c.store(real)
    report = {
        "started_at": now - 2,
        "finished_at": now + 1,
        "actor": "system",
        "passed": 16,
        "total": 16,
        "results": [{"src": "ext1", "dst": "db1"}, {"src": "u1", "dst": "app1"}],
    }
    monkeypatch.setattr(c, "_agent_get", lambda path: report)
    c.sync_conformance()
    c.sync_conformance()  # idempotent
    rows = dict(c.conn.execute("SELECT src_ip, scenario_id FROM alerts").fetchall())
    assert rows == {"172.16.50.10": "CONFORMANCE", "172.16.50.11": None}
    assert c.conn.execute("SELECT count(*) FROM test_runs").fetchone()[0] == 1
