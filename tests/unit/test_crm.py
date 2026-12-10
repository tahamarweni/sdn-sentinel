import json
import time

import pytest
from fastapi.testclient import TestClient

from sentinel.api import crm, network
from sentinel.api.app import create_app
from sentinel.api.settings import Settings
from sentinel.collector import db

VIEWER = {
    "x-forwarded-user": "s1",
    "x-forwarded-preferred-username": "professor",
    "x-forwarded-groups": "viewers",
}
OPERATOR = {
    "x-forwarded-user": "s2",
    "x-forwarded-preferred-username": "operator",
    "x-forwarded-groups": "operators",
    "x-sentinel-request": "1",
}
NEW = {
    "name": "Acme Bank",
    "sector": "Finance",
    "tier": "GOLD",
    "status": "ACTIVE",
    "contact_name": "Jane Doe",
    "contact_email": "jane@acme.example",
    "zones": ["ADMIN"],
    "assets": ["admin1"],
    "contract_value_eur": 1000,
}


def incident(conn, iid, src_host, src_ip, zone, targets, state="OPEN", severity="high"):
    now = time.time()
    with conn:
        conn.execute(
            "INSERT INTO incidents(incident_id, corr_key, classification, src_ip, src_host, "
            "target_zone, targets, detectors, severity, state, opened_at, last_alert_at, "
            "alert_count, proposed_action, proposal_reason) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (iid, iid, "PORT_SCAN", src_ip, src_host, zone, json.dumps(targets), "[]",
             severity, state, now, now, 1, "none", "test"),
        )  # fmt: skip


@pytest.fixture
def api(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "sentinel.db")
    monkeypatch.setattr(crm, "CRM_DB", tmp_path / "crm.db")
    monkeypatch.setattr(network, "AUDIT_LOG", tmp_path / "audit.jsonl")
    conn = db.connect()
    db.migrate(conn)
    # u2 (Atlas, USERS) scans the patient-records server app1 (Helios, SERVERS).
    incident(conn, "inc-1", "u2", "10.10.10.12", "SERVERS", ["10.10.20.10"])
    # Closed DMZ incident from outside: Northwind is a target, history only.
    incident(conn, "inc-2", None, "172.16.50.10", "DMZ", ["10.10.30.10"], state="CLOSED")
    conn.close()
    return TestClient(create_app(Settings(environment="production"))), tmp_path


def by_name(client):
    return {
        c["name"]: c for c in client.get("/api/v1/crm/clients", headers=VIEWER).json()["clients"]
    }


def test_seeded_clients_are_linked_to_incidents(api):
    client, _ = api
    c = by_name(client)
    assert c["Helios Health Clinics"]["open_incidents"] == 1
    assert c["Helios Health Clinics"]["health"] == "critical"
    assert c["Atlas Consulting"]["open_incidents"] == 1  # its workstation is the source
    assert c["Northwind Retail"]["open_incidents"] == 0
    assert c["Northwind Retail"]["incidents_30d"] == 1
    assert c["Northwind Retail"]["health"] == "healthy"
    assert c["Orion Logistics"]["health"] == "n/a"

    detail = client.get(
        f"/api/v1/crm/clients/{c['Atlas Consulting']['client_id']}", headers=VIEWER
    ).json()
    assert [(i["incident_id"], i["relation"]) for i in detail["incidents"]] == [("inc-1", "source")]


def test_viewer_is_read_only_and_csrf_is_required(api):
    client, _ = api
    assert client.post("/api/v1/crm/clients", json=NEW, headers=VIEWER).status_code == 403
    no_csrf = {k: v for k, v in OPERATOR.items() if k != "x-sentinel-request"}
    assert client.post("/api/v1/crm/clients", json=NEW, headers=no_csrf).status_code == 403
    assert client.get("/api/v1/crm/clients").status_code == 401


def test_operator_lifecycle_is_validated_and_audited(api):
    client, tmp = api
    r = client.post("/api/v1/crm/clients", json=NEW, headers=OPERATOR)
    assert r.status_code == 201, r.text
    cid = r.json()["client_id"]
    assert client.post("/api/v1/crm/clients", json=NEW, headers=OPERATOR).status_code == 409
    bad = NEW | {"name": "Other", "assets": ["nope"]}
    assert client.post("/api/v1/crm/clients", json=bad, headers=OPERATOR).status_code == 422

    r = client.patch(f"/api/v1/crm/clients/{cid}", json={"tier": "SILVER"}, headers=OPERATOR)
    assert r.json()["tier"] == "SILVER" and r.json()["sla_response_min"] == 60

    note = {"kind": "INCIDENT_NOTICE", "summary": "Told the client", "incident_id": "inc-1"}
    r = client.post(f"/api/v1/crm/clients/{cid}/interactions", json=note, headers=OPERATOR)
    assert r.status_code == 201 and r.json()["author"] == "operator"

    assert client.delete(f"/api/v1/crm/clients/{cid}", headers=OPERATOR).status_code == 200
    assert client.get(f"/api/v1/crm/clients/{cid}", headers=VIEWER).status_code == 404
    actions = [json.loads(x)["action"] for x in (tmp / "audit.jsonl").read_text().splitlines()]
    assert actions == [
        "crm.client.create",
        "crm.client.update",
        "crm.interaction.add",
        "crm.client.delete",
    ]
