import json

import pytest
from fastapi.testclient import TestClient

from sentinel.api import network
from sentinel.api.app import create_app
from sentinel.api.settings import Settings

VIEWER = {
    "x-forwarded-user": "s1",
    "x-forwarded-preferred-username": "professor",
    "x-forwarded-groups": "viewers",
}
OPERATOR = {
    "x-forwarded-user": "s2",
    "x-forwarded-preferred-username": "taha",
    "x-forwarded-groups": "operators",
    "x-sentinel-request": "1",
}


class FakeAgent:
    def __init__(self):
        self.calls = []

    def call(self, method, path, body=None, timeout=4):
        self.calls.append((method, path, body))
        return {"changed": True, "fault": None}

    def cached(self, path, ttl=1.0):
        if path == "/v1/firewall":
            return {
                "router": "r1",
                "ip_forward": True,
                "interfaces": [],
                "counters": {"FW-010": {"packets": 3, "bytes": 1}},
            }
        if path == "/v1/conformance":
            return {"passed": 16, "total": 16, "results": []}
        return {"running": True, "switches": {}, "links": {}, "faults": [], "probes": {}}

    def invalidate(self):
        pass


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(network, "STATE_DIR", tmp_path)
    monkeypatch.setattr(network, "AUDIT_LOG", tmp_path / "audit.jsonl")
    agent = FakeAgent()
    app = create_app(Settings(environment="production"))
    app.dependency_overrides[network.get_client] = lambda: agent
    return TestClient(app), agent, tmp_path


def test_topology_reports_offline_controller(env):
    client, _, _ = env
    r = client.get("/api/v1/topology", headers=VIEWER)
    assert r.status_code == 200
    assert r.json()["controller_status"] == "offline"
    assert r.json()["lab_status"] == "online"


def test_topology_reads_controller_state(env):
    client, _, tmp = env
    (tmp / "topology.json").write_text(json.dumps({"schema": 1, "switches": []}))
    assert client.get("/api/v1/topology", headers=VIEWER).json()["controller_status"] == "online"


def test_viewer_cannot_inject_faults(env):
    client, agent, _ = env
    r = client.post("/api/v1/lab/switches/s0", json={"state": "down"}, headers=VIEWER)
    assert r.status_code == 403
    assert agent.calls == []


def test_unauthenticated_is_rejected(env):
    client, _, _ = env
    assert client.get("/api/v1/topology").status_code == 401


def test_operator_fault_is_forwarded_and_audited(env):
    client, agent, tmp = env
    r = client.post("/api/v1/lab/links/s0-s1", json={"state": "down"}, headers=OPERATOR)
    assert r.status_code == 200
    assert agent.calls == [("POST", "/v1/links/s0-s1", {"state": "down", "actor": "taha"})]
    record = json.loads((tmp / "audit.jsonl").read_text().splitlines()[-1])
    assert record["actor"] == "taha" and record["action"] == "links.down"
    trail = client.get("/api/v1/audit", headers=VIEWER).json()
    assert trail[0]["target"] == "s0-s1"


@pytest.mark.parametrize(
    ("path", "body", "code"),
    [
        ("/api/v1/lab/links/s0-s9", {"state": "down"}, 404),
        ("/api/v1/lab/links/s0-s6", {"state": "up"}, 409),  # disabled in inventory
        ("/api/v1/lab/switches/s42", {"state": "down"}, 404),
        ("/api/v1/lab/switches/s0", {"state": "melt"}, 422),
        ("/api/v1/lab/switches/s0", {"state": "down", "cmd": "rm -rf /"}, 422),
        ("/api/v1/lab/ping", {"src": "u1", "dst": "8.8.8.8"}, 404),
        ("/api/v1/lab/ping", {"src": "u1", "dst": "u2", "count": 1000}, 422),
    ],
)
def test_operations_are_validated(env, path, body, code):
    client, agent, _ = env
    assert client.post(path, json=body, headers=OPERATOR).status_code == code
    assert agent.calls == []


def test_mutation_without_csrf_header_is_rejected(env):
    client, agent, _ = env
    headers = {k: v for k, v in OPERATOR.items() if k != "x-sentinel-request"}
    r = client.post("/api/v1/lab/switches/s0", json={"state": "down"}, headers=headers)
    assert r.status_code == 403
    assert agent.calls == []


def test_segmentation_matrix(env):
    client, _, _ = env
    d = client.get("/api/v1/segmentation", headers=VIEWER).json()
    cell = {(c["src"], c["dst"]): c for c in d["matrix"]}
    assert cell[("USERS", "DMZ")]["mode"] == "allow"
    assert cell[("EXTERNAL", "SERVERS")]["mode"] == "deny"
    assert cell[("USERS", "USERS")]["mode"] == "intrazone"
    web = next(e for e in cell[("USERS", "DMZ")]["entries"] if e["id"] == "FW-010")
    assert web["dst_hosts"] == ["web1"] and web["ports"] == [80, 443]
    assert d["conformance"]["passed"] == 16 and d["firewall"]["counters"]["FW-010"]["packets"] == 3
    assert [r["id"] for r in d["rules"]][0] == "FW-041"  # highest priority first


def test_conformance_run_requires_operator(env):
    client, agent, _ = env
    assert client.post("/api/v1/lab/conformance", headers=VIEWER).status_code == 403
    assert client.post("/api/v1/lab/conformance", headers=OPERATOR).status_code == 200
    assert agent.calls[-1] == ("POST", "/v1/conformance", {"actor": "taha"})
