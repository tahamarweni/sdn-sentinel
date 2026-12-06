"""Phase 6: correlation, the approval state machine and the verified mitigation worker.

The worker runs against a simulated OpenFlow switch that honours cookies,
hard timeouts and cookie-filtered FlowStats, so every claim the worker makes
("present", "absent") comes from a switch reply, as it does live.
"""

from __future__ import annotations

import json
import threading
import time
import uuid
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from sentinel.api import network
from sentinel.api.app import create_app
from sentinel.api.settings import Settings
from sentinel.collector import db
from sentinel.config import load_all
from sentinel.config.detection import load_detection_config
from sentinel.controller.mitigation import MitigationWorker
from sentinel.response.correlate import Correlator
from sentinel.response.store import transition
from tests.unit.test_network_api import OPERATOR, VIEWER

CFG = load_all()
LAB = CFG.lab
IP = {h.name: str(h.ip) for h in LAB.hosts}
ZONE = {h.name: h.zone for h in LAB.hosts}


@pytest.fixture
def store(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "sentinel.db")
    monkeypatch.setattr(network, "AUDIT_LOG", tmp_path / "audit.jsonl")
    conn = db.connect()
    assert db.migrate(conn) == len(db.MIGRATIONS)
    return conn


def alert(conn, cls="ICMP_FLOOD", src="u2", dst="app1", ts=None, source="detector",
          detector="threshold:icmp_flood", severity="medium", port=None, run=None):  # fmt: skip
    ts = ts or time.time()
    with conn:
        conn.execute(
            "INSERT INTO alerts(event_id, timestamp, ts, source, event_type, classification, "
            "severity, fingerprint, last_seen, src_ip, dst_ip, dst_zone, src_zone, dst_port, "
            "evidence, test_run_id, signature) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (str(uuid.uuid4()), "t", ts, source, cls, cls, severity, uuid.uuid4().hex, ts,
             IP[src], IP[dst], ZONE[dst], ZONE[src], port, json.dumps({"detector": detector}),
             run, f"{detector} {cls}"),
        )  # fmt: skip


def correlator(conn):
    return Correlator(conn, LAB, CFG.policy, load_detection_config())


# ------------------------------------------------------------------ correlation
def test_one_incident_fuses_detectors_and_asks_once(store):
    c = correlator(store)
    alert(store, detector="threshold:icmp_flood")
    alert(store, detector="ml:rf-1")
    alert(store, detector="threshold:icmp_flood")
    c.step()
    incs = store.execute("SELECT * FROM incidents").fetchall()
    assert len(incs) == 1
    inc = incs[0]
    assert inc["alert_count"] == 3 and inc["state"] == "PENDING_APPROVAL"
    assert json.loads(inc["detectors"]) == ["detector:threshold", "detector:ml"]
    acts = store.execute("SELECT * FROM actions").fetchall()
    assert len(acts) == 1  # never two simultaneous requests for one incident
    scope = json.loads(acts[0]["scope"])
    u2 = LAB.host_by_name["u2"]
    assert scope == {
        "src_ip": IP["u2"], "dst_ip": IP["app1"], "proto": "icmp", "dst_port": None,
        "src_host": "u2", "dst_host": "app1", "switch": u2.switch, "in_port": u2.port,
    }  # fmt: skip
    assert acts[0]["duration_s"] == CFG.policy.mitigation.default_timeout_s
    kinds = [r["kind"] for r in store.execute("SELECT kind FROM incident_events ORDER BY id")]
    assert kinds == ["DETECTED", "TRIAGED", "PENDING_APPROVAL", "CORRELATED"]


def test_critical_targets_low_severity_and_unblockable_classes(store):
    c = correlator(store)
    alert(store, cls="SYN_ANOMALY", dst="dns1", port=53)  # dns1 is a critical target
    alert(store, cls="POLICY_VIOLATION", severity="low", dst="db1")  # never an incident
    alert(store, cls="PORT_SCAN", src="ext1", dst="web1")  # many ports: alert only
    c.step()
    rows = {r["classification"]: r for r in store.execute("SELECT * FROM incidents")}
    assert set(rows) == {"SYN_ANOMALY", "PORT_SCAN"}
    assert rows["SYN_ANOMALY"]["proposed_action"] == "ALERT_ONLY"
    assert "critical" in rows["SYN_ANOMALY"]["proposal_reason"]
    assert rows["PORT_SCAN"]["state"] == "TRIAGED"
    assert store.execute("SELECT count(*) FROM actions").fetchone()[0] == 0


def test_escalation_expiry_and_quiet_closure(store):
    c = correlator(store)
    for _ in range(10):
        alert(store, cls="SYN_ANOMALY", src="ext1", dst="web1", port=80)
    c.step()
    inc = store.execute("SELECT * FROM incidents").fetchone()
    assert inc["escalated"] == 1 and inc["severity"] == "high"
    ttl = CFG.policy.mitigation.pending_approval_ttl_s
    c.step(time.time() + ttl + 1)  # nobody decided: no implicit decision
    assert store.execute("SELECT status FROM actions").fetchone()[0] == "PENDING_EXPIRED"
    c.step(time.time() + ttl + 200)
    inc = store.execute("SELECT * FROM incidents").fetchone()
    assert inc["state"] == "CLOSED" and "expired" in inc["resolution"]


def test_illegal_transitions_are_refused(store):
    with pytest.raises(ValueError):
        transition(store, "x", "PENDING_APPROVAL", "VERIFIED_ACTIVE", "me")


# ------------------------------------------------------------------ simulated switch
class Msg(SimpleNamespace):
    xid = None


class Switch:
    """Just enough of an OpenFlow 1.3 datapath: cookies, hard timeout, filtered stats."""

    def __init__(self, clock):
        self.clock, self.xid, self.flows, self.sent, self.replies = clock, 0, {}, [], []
        self.refuse = False
        self.ofproto = SimpleNamespace(
            OFPFC_ADD=0, OFPFC_DELETE=3, OFPFF_SEND_FLOW_REM=1, OFPP_ANY=0xFFFFFFFF,
            OFPG_ANY=0xFFFFFFFF,
        )  # fmt: skip
        self.ofproto_parser = SimpleNamespace(
            OFPMatch=lambda **kw: kw,
            OFPFlowMod=lambda **kw: Msg(type="flow_mod", **kw),
            OFPFlowStatsRequest=lambda dp, **kw: Msg(type="stats", **kw),
        )

    def set_xid(self, msg):
        self.xid += 1
        msg.xid = self.xid

    def send_msg(self, msg):
        self.sent.append(msg)
        if msg.type == "flow_mod" and msg.command == 0 and not self.refuse:
            self.flows[msg.cookie] = (msg, self.clock())
        elif msg.type == "flow_mod" and msg.command == 3:
            self.flows.pop(msg.cookie, None)
        elif msg.type == "stats":
            self.replies.append(msg)

    def deliver(self, worker):
        now = self.clock()
        for cookie, (m, at) in list(self.flows.items()):
            if now >= at + m.hard_timeout:  # the switch enforces the hard timeout
                del self.flows[cookie]
        for q in self.replies:
            hit = self.flows.get(q.cookie)
            flows = []
            if hit:
                m, at = hit
                flows = [SimpleNamespace(
                    table_id=m.table_id, priority=m.priority, cookie=m.cookie, match=m.match,
                    instructions=m.instructions, hard_timeout=m.hard_timeout,
                    duration_sec=int(now - at), duration_nsec=0, packet_count=500,
                    byte_count=50_000,
                )]  # fmt: skip
            worker.on_stats(q.xid, flows)
        self.replies = []

    def adds(self):
        return [m for m in self.sent if m.type == "flow_mod" and m.command == 0]


class App:
    def __init__(self, switch, name):
        self.state_lock = threading.RLock()
        self.datapaths = {name: switch}
        self.of = CFG.policy.openflow
        self.counters = {"flow_mods": 0}
        self.events = []

    def cookie(self, subsystem, ident=0):
        return self.of.cookies.cookie(subsystem, ident)

    def emit(self, kind, severity, **fields):
        self.events.append(kind)


@pytest.fixture
def lab(store):
    clock = [time.time()]
    u2 = LAB.host_by_name["u2"]
    sw = Switch(lambda: clock[0])
    app = App(sw, u2.switch)
    w = MitigationWorker(app)
    w.clock = lambda: clock[0]
    c = correlator(store)
    alert(store)
    c.step()
    inc = store.execute("SELECT * FROM incidents").fetchone()
    act = store.execute("SELECT * FROM actions").fetchone()

    def run(seconds, step=0.5):
        end = clock[0] + seconds
        while clock[0] < end:
            w.tick()
            clock[0] += step
            sw.deliver(w)

    return SimpleNamespace(conn=store, sw=sw, app=app, w=w, clock=clock, run=run,
                           incident=inc["incident_id"], request=act["request_id"], c=c)  # fmt: skip


def status(lab):
    return lab.conn.execute("SELECT * FROM actions WHERE request_id=?", (lab.request,)).fetchone()


def api():
    return TestClient(create_app(Settings(environment="production")))


def url(lab, verb):
    return f"/api/v1/incidents/{lab.incident}/actions/{lab.request}/{verb}"


# ------------------------------------------------------------------ AC6
def test_approve_creates_exactly_one_verified_rule_that_expires(lab):
    client = api()
    lab.run(3)
    assert lab.sw.sent == []  # pending: nothing reaches the switch without a human
    assert (
        client.post(url(lab, "approve"), json={"confirm": True}, headers=VIEWER).status_code == 403
    )
    assert client.post(url(lab, "approve"), json={}, headers=OPERATOR).status_code == 422
    r = client.post(url(lab, "approve"), json={"confirm": True, "duration_s": 20}, headers=OPERATOR)
    assert r.status_code == 200 and r.json()["action"]["status"] == "APPROVED"
    again = client.post(url(lab, "approve"), json={"confirm": True}, headers=OPERATOR)
    assert again.status_code == 409  # a double click is not a second decision
    lab.run(2)
    a = status(lab)
    assert a["status"] == "VERIFIED_ACTIVE"  # approved is not blocked: the switch said so
    adds = lab.sw.adds()
    assert len(adds) == 1
    m = adds[0]
    assert m.hard_timeout == 20 and m.instructions == [] and 200 <= m.priority <= 299
    assert m.cookie >> 56 == 0x40 and m.table_id == CFG.policy.openflow.tables.ingress
    assert m.match == {"in_port": LAB.host_by_name["u2"].port, "eth_type": 0x0800,
                       "ipv4_src": IP["u2"], "ipv4_dst": IP["app1"], "ip_proto": 1}  # fmt: skip
    ev = json.loads(a["evidence"])
    assert ev["verify"]["flow"]["cookie"] == hex(m.cookie)
    lab.run(25)
    a = status(lab)
    assert a["status"] == "EXPIRED" and a["ended_at"] >= a["expires_at"] - 0.5
    ev = json.loads(a["evidence"])
    assert ev["absence"] and ev["packets_dropped"] == 500
    assert len(lab.sw.adds()) == 1
    detail = client.get(f"/api/v1/incidents/{lab.incident}", headers=VIEWER).json()
    kinds = [e["kind"] for e in detail["timeline"]]
    assert kinds == ["DETECTED", "TRIAGED", "PENDING_APPROVAL", "APPROVED", "APPLYING",
                     "VERIFIED_ACTIVE", "EXPIRED"]  # fmt: skip
    assert [e["actor"] for e in detail["timeline"]][3] == "taha"
    audit = [json.loads(x) for x in network.AUDIT_LOG.read_text().splitlines()]
    assert [(x["action"], x["outcome"]) for x in audit] == [
        ("incident.approve", "accepted"), ("incident.approve", "refused")]  # fmt: skip
    lab.c.step(time.time() + 500)
    inc = client.get(f"/api/v1/incidents/{lab.incident}", headers=VIEWER).json()["incident"]
    assert inc["state"] == "CLOSED" and inc["resolution"].startswith("mitigated")


def test_reject_never_sends_a_flowmod(lab):
    client = api()
    r = client.post(url(lab, "reject"), json={"confirm": True, "note": "false positive"},
                    headers=OPERATOR)  # fmt: skip
    assert r.status_code == 200 and r.json()["action"]["status"] == "REJECTED"
    assert (
        client.post(url(lab, "approve"), json={"confirm": True}, headers=OPERATOR).status_code
        == 409
    )
    lab.run(5)
    assert lab.sw.sent == []
    lists = client.get("/api/v1/incidents", headers=VIEWER).json()
    assert lists["incidents"][0]["state"] == "REJECTED"
    assert lists["counts"]["pending_approval"] == 0


def test_rollback_is_verified(lab):
    client = api()
    assert (
        client.post(url(lab, "rollback"), json={"confirm": True}, headers=OPERATOR).status_code
        == 409
    )
    client.post(url(lab, "approve"), json={"confirm": True}, headers=OPERATOR)
    lab.run(2)
    assert status(lab)["status"] == "VERIFIED_ACTIVE"
    r = client.post(url(lab, "rollback"), json={"confirm": True}, headers=OPERATOR)
    assert r.json()["action"]["status"] == "ROLLBACK_REQUESTED"
    lab.run(2)
    a = status(lab)
    assert a["status"] == "ROLLED_BACK" and lab.sw.flows == {}
    assert "FLOW_ROLLED_BACK" in lab.app.events


def test_unverifiable_rule_fails_and_is_cleaned(lab):
    lab.sw.refuse = True  # the switch accepts the message but never shows the rule
    api().post(url(lab, "approve"), json={"confirm": True}, headers=OPERATOR)
    lab.run(10)
    a = status(lab)
    assert a["status"] == "FAILED" and a["attempts"] == 3
    assert any(m.type == "flow_mod" and m.command == 3 for m in lab.sw.sent)  # cleanup delete


def test_attack_that_continues_after_expiry_is_proposed_again(lab):
    client = api()
    client.post(url(lab, "approve"), json={"confirm": True, "duration_s": 10}, headers=OPERATOR)
    lab.run(15)
    assert status(lab)["status"] == "EXPIRED"
    ended = status(lab)["ended_at"]
    alert(lab.conn, ts=ended + 5)  # inside the cooldown: no new request
    lab.c.step()
    assert lab.conn.execute("SELECT count(*) FROM actions").fetchone()[0] == 1
    alert(lab.conn, ts=ended + CFG.policy.mitigation.cooldown_s + 1)
    lab.c.step()
    rows = lab.conn.execute("SELECT status, reason FROM actions ORDER BY seq").fetchall()
    assert [r["status"] for r in rows] == ["EXPIRED", "PENDING_APPROVAL"]
    assert rows[1]["reason"].startswith("attack continued")


# ------------------------------------------------------------------ AC7 coverage report
def test_coverage_lists_the_15_scenarios_and_marks_missing_evidence(tmp_path, monkeypatch):
    from pathlib import Path

    from sentinel.report.coverage import MISSING, VALIDATED, build, markdown

    empty = build(tmp_path)
    assert len(empty["scenarios"]) == 15
    assert {s["status"] for s in empty["scenarios"]} == {MISSING}  # nothing recorded
    real = build(Path(__file__).resolve().parents[2] / "reports")
    by = {s["id"]: s for s in real["scenarios"]}
    assert by["F02"]["status"] == VALIDATED and by["F02"]["evidence"]
    assert "| F02 |" in markdown(real)
    monkeypatch.setenv("SENTINEL_REPORTS_DIR", str(tmp_path))
    client = api()
    assert client.get("/api/v1/report/coverage", headers=VIEWER).json()["summary"][MISSING] == 15
    md = client.get("/api/v1/report/coverage?format=md", headers=VIEWER)
    assert md.headers["content-type"].startswith("text/markdown") and "non validé" in md.text
