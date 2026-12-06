"""Phase 5: packet features, threshold detectors, dataset plans, labelling,
metrics and the train/holdout protocol."""

from __future__ import annotations

import json
import socket
import struct
import time

import pytest

from sentinel.collector import db, normalize
from sentinel.config import load_lab_config, load_policy_config
from sentinel.config.detection import DetectionConfig, load_detection_config
from sentinel.dataset import evaluate as ev
from sentinel.dataset.plan import CATALOGUE, build_plan
from sentinel.detect import rules
from sentinel.detect.features import FEATURES, Aggregator
from sentinel.detect.packets import ACK, RST, SYN, parse
from sentinel.lab.traffic import TrafficSpec

LAB = load_lab_config()
POLICY = load_policy_config(LAB)
CFG = load_detection_config()
IP = {h.name: str(h.ip) for h in LAB.hosts}
R1_MAC = bytes.fromhex("020100000001")


def frame(
    src: str,
    dst: str,
    proto: int = 6,
    *,
    sport: int = 40000,
    dport: int = 80,
    flags: int = SYN,
    seq: int = 1,
    ip_id: int = 1,
    payload: int = 0,
    icmp_type: int = 8,
    vlan: int | None = None,
    src_mac: bytes = bytes.fromhex("02000a0a0a0b"),
) -> bytes:
    if proto == 6:
        l4 = struct.pack("!HHIIBBHHH", sport, dport, seq, 0, 5 << 4, flags, 1024, 0, 0)
    elif proto == 17:
        l4 = struct.pack("!HHHH", sport, dport, 8 + payload, 0)
    else:
        l4 = struct.pack("!BBHHH", icmp_type, 0, 0, 7, seq)
    body = l4 + b"\0" * payload
    ip = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), ip_id, 0x4000, 64, proto, 0,
        socket.inet_aton(src), socket.inet_aton(dst),
    )  # fmt: skip
    eth = bytes.fromhex("020100000001") + src_mac
    if vlan is not None:
        eth += struct.pack("!HH", 0x8100, vlan)
    return eth + struct.pack("!H", 0x0800) + ip + body


# ---------------------------------------------------------------------- parser
def test_parse_tcp_with_vlan_and_payload_length_only():
    p = parse(frame("10.10.10.11", "10.10.30.10", vlan=10, payload=40, flags=ACK), 1.0, "mir-s0")
    assert p and p.vlan == 10 and p.src == "10.10.10.11" and p.dport == 80
    assert p.payload == 40 and not p.syn and p.length == 80
    assert parse(b"\x00" * 20, 1.0, "x") is None
    arp = bytearray(frame("1.1.1.1", "2.2.2.2"))
    arp[12:14] = b"\x08\x06"
    assert parse(bytes(arp), 1.0, "x") is None


def test_parse_icmp_and_udp():
    p = parse(frame("10.10.10.12", "10.10.20.10", 1, seq=9), 1.0, "mir-s0")
    assert p.icmp_type == 8 and p.icmp_seq == 9
    u = parse(frame("10.10.10.13", "10.10.30.53", 17, dport=53, payload=30), 1.0, "mir-s6", 10)
    assert u.dport == 53 and u.payload == 30 and u.vlan == 10


# ---------------------------------------------------------------------- aggregator
def agg() -> Aggregator:
    return Aggregator(LAB, POLICY)


def test_routed_copies_counted_once_and_probes_ignored():
    a = agg()
    t = 1000.2
    # one routed packet seen on the source VLAN and again after r1 (other MAC, same IP id)
    assert a.add(parse(frame(IP["u1"], IP["web1"], ip_id=5), t, "mir-s0", 10))
    assert not a.add(
        parse(frame(IP["u1"], IP["web1"], ip_id=5, src_mac=R1_MAC), t + 0.001, "mir-s0", 30)
    )
    # same packet copied by the other core during a switchover
    assert not a.add(parse(frame(IP["u1"], IP["web1"], ip_id=5), t + 0.002, "mir-s6", 10))
    # the TEST-zone probe is not a dataset host
    a.add(parse(frame(IP["t1"], IP["t2"], 1), t, "mir-s0", 99))
    assert a.stats["packets"] == 1 and a.stats["copies"] == 2 and a.stats["ignored"] == 1
    w = a.windows(1005)
    assert [x["src_ip"] for x in w] == [IP["u1"]]
    assert w[0]["features"]["syn_rate_5"] == 0.2 and w[0]["sensors"] == ["mir-s0"]


def test_scan_features_and_rule():
    a = agg()
    for i in range(40):
        a.add(
            parse(
                frame(IP["ext1"], IP["web1"], dport=1000 + i, seq=i, ip_id=i),
                2000 + i * 0.1,
                "mir-s0",
            )
        )
        # the target refuses most ports
        a.add(
            parse(
                frame(
                    IP["web1"],
                    IP["ext1"],
                    sport=1000 + i,
                    dport=40000,
                    flags=RST | ACK,
                    ip_id=500 + i,
                ),
                2000 + i * 0.1,
                "mir-s0",
            )
        )
    (w,) = [x for x in a.windows(2005) if x["src_ip"] == IP["ext1"]]
    f = w["features"]
    assert f["syn_ports_5"] == 40 and f["rst_in_ratio_5"] == 1.0 and f["synack_ratio_5"] == 0.0
    assert rules.classify(f, CFG) == "PORT_SCAN"
    assert rules.match(f, CFG).id == "tcp_scan_fast"


def test_policy_denials_counted_from_the_policy_matrix():
    a = agg()
    t = 3000.0
    n = 0
    for k in range(4):
        for dst, port in ((IP["db1"], 5432), (IP["backup1"], 22), (IP["admin1"], 22)):
            n += 1
            a.add(parse(frame(IP["u2"], dst, dport=port, seq=n, ip_id=n), t + k, "mir-s0"))
    # allowed traffic and a DNS answer (service -> client) are not denials
    a.add(parse(frame(IP["u2"], IP["web1"], dport=80, seq=99, ip_id=99), t, "mir-s0"))
    a.add(
        parse(
            frame(IP["dns1"], IP["u2"], 17, sport=53, dport=51000, payload=40, ip_id=77),
            t,
            "mir-s0",
        )
    )
    w = {x["src_ip"]: x for x in a.windows(3005)}
    f = w[IP["u2"]]["features"]
    assert f["denied_5"] == 12 and f["denied_dsts_5"] == 3
    assert w[IP["dns1"]]["features"]["denied_5"] == 0
    assert rules.classify(f, CFG) == "LATERAL_MOVEMENT"
    assert {d.rule for d in a.denied_events} == {"FW-030", "default"}


def test_icmp_flood_vs_normal_ping_and_burst_vs_syn_flood():
    a = agg()
    for i in range(1000):
        a.add(parse(frame(IP["u2"], IP["app1"], 1, seq=i, ip_id=i), 4000 + i * 0.005, "mir-s0"))
    for i in range(5):
        a.add(parse(frame(IP["u3"], IP["app1"], 1, seq=i, ip_id=2000 + i), 4000 + i, "mir-s0"))
    w = {x["src_ip"]: x["features"] for x in a.windows(4005)}
    assert rules.classify(w[IP["u2"]], CFG) == "ICMP_FLOOD"
    assert rules.classify(w[IP["u3"]], CFG) == "NORMAL"
    # 400 HTTP requests/s that complete (payload after each SYN) are not a SYN anomaly
    b = agg()
    for i in range(1500):
        t = 5000 + i * 0.0033
        b.add(parse(frame(IP["u1"], IP["app1"], sport=20000 + i, seq=i, ip_id=i), t, "mir-s0"))
        b.add(
            parse(
                frame(
                    IP["u1"],
                    IP["app1"],
                    sport=20000 + i,
                    seq=i + 1,
                    flags=ACK,
                    payload=60,
                    ip_id=9000 + i,
                ),
                t,
                "mir-s0",
            )
        )
        b.add(
            parse(
                frame(IP["ext1"], IP["web1"], sport=30000 + i, seq=i, ip_id=20000 + i), t, "mir-s0"
            )
        )
    w = {x["src_ip"]: x["features"] for x in b.windows(5005)}
    assert rules.classify(w[IP["u1"]], CFG) == "NORMAL"
    assert rules.classify(w[IP["ext1"]], CFG) == "SYN_ANOMALY"


def test_feature_catalogue_matches_vector_and_config_validation():
    a = agg()
    a.add(parse(frame(IP["u1"], IP["web1"]), 10.0, "mir-s0"))
    (w,) = a.windows(15)
    assert list(w["features"]) == FEATURES
    raw = json.loads(json.dumps(CFG.model_dump(by_alias=True)))
    raw["rules"][0]["all"] = {"no_such_feature": {"gte": 1}}
    with pytest.raises(ValueError, match="unknown features"):
        DetectionConfig.model_validate(raw)


# ---------------------------------------------------------------------- collector
def test_detector_and_availability_events_are_normalized():
    attr = normalize.Attribution(LAB)
    e = normalize.from_detector(
        {
            "kind": "DETECTION", "ts": 100.0, "detector": "threshold:tcp_scan_fast",
            "classification": "PORT_SCAN", "severity": "medium", "confidence": None,
            "src_ip": IP["ext1"], "dst_ip": IP["web1"], "dst_port": 80, "sensors": ["mir-s6"],
            "thresholds": {"syn_ports_5": {"observed": 40, "gte": 15, "lte": None}},
        },
        attr,
    )  # fmt: skip
    assert e["source"] == "detector" and e["event_type"] == "SCAN_SUSPECTED"
    assert e["capture_source_switch"] == "s6" and e["zone"] == "DMZ" and e["confidence"] is None
    assert "syn_ports_5 40" in e["signature"]
    ml = normalize.from_detector(
        {"kind": "DETECTION", "ts": 1.0, "detector": "ml:rf-1", "classification": "ICMP_FLOOD",
         "confidence": 0.93, "src_ip": IP["u2"], "dst_ip": IP["app1"], "sensors": []},
        attr,
    )  # fmt: skip
    assert ml["confidence"] == 0.93 and "p=0.93" in ml["signature"]
    assert normalize.from_detector({"kind": "HEARTBEAT", "ts": 1}, attr) is None
    down = normalize.from_controller(
        {
            "kind": "PORT_DOWN",
            "ts": "2026-12-06T10:00:00Z",
            "switch": "s1",
            "port": 1,
            "link": "s0-s1",
        },
        attr,
    )
    assert down["event_type"] == "LINK_DOWN" and down["classification"] == "AVAILABILITY"
    host_port = {
        "kind": "PORT_DOWN",
        "ts": "2026-12-06T10:00:00Z",
        "switch": "s1",
        "port": 11,
        "link": None,
    }
    assert normalize.from_controller(host_port, attr) is None
    sw = normalize.from_controller(
        {"kind": "SWITCH_DOWN", "ts": "2026-12-06T10:00:00Z", "switch": "s0"}, attr
    )
    assert sw["severity"] == "high" and sw["switch_id"] == "s0"


def test_multi_target_sessions_label_through_pairs():
    run = {
        "test_run_id": "r1", "scenario_id": "A06", "src_ip": IP["u2"], "dst_ip": IP["db1"],
        "started_at": 100.0, "ended_at": 130.0,
        "pairs": [(IP["u2"], IP["db1"]), (IP["u2"], IP["admin1"])],
    }  # fmt: skip
    e = {"ts": 120.0, "src_ip": IP["u2"], "dst_ip": IP["admin1"]}
    normalize.label(e, [run])
    assert e["scenario_id"] == "A06"


# ---------------------------------------------------------------------- plans
def test_plans_are_reproducible_bounded_and_split_by_purpose():
    a, b = build_plan("development", 1), build_plan("development", 1)
    assert [s.as_dict() for s in a] == [s.as_dict() for s in b]
    assert [s.as_dict() for s in build_plan("development", 2)] != [s.as_dict() for s in a]
    assert len(a) == sum(c[4] for c in CATALOGUE)
    hold = build_plan("holdout", 2)
    assert len(hold) == sum(c[5] for c in CATALOGUE)
    for plan in (a, hold):
        # one failover per campaign: the s0-down block is last
        conds = [s.condition for s in plan]
        assert conds == sorted(conds, key=lambda c: c == "s0_down")
        for s in plan:
            for g in s.generators:
                TrafficSpec(
                    kind=g["kind"], dst_ip=IP[g["dst"]], dst_ips=[IP[d] for d in g.get("dsts", [])],
                    ports=g.get("ports", [0]), count=g["count"], rate_pps=g["rate_pps"],
                    payload_bytes=g.get("payload_bytes", 0), hold_s=g.get("hold_s", 0),
                    bytes_per_s=g.get("bytes_per_s", 0),
                )  # fmt: skip
    assert {s.expected_class for s in hold} == set(CFG.classes)
    assert sum(s.condition == "s0_down" for s in hold) / len(hold) > sum(
        s.condition == "s0_down" for s in a
    ) / len(a)


# ---------------------------------------------------------------------- labels and metrics
def session(sid, cls, sources, targets, start, end, campaign="dev-1"):
    return {
        "session_id": sid, "campaign_id": campaign, "scenario_id": "X", "expected_class": cls,
        "sources": sources, "targets": targets, "started_at": start, "ended_at": end,
        "condition": "nominal", "attack_intensity": "high",
    }  # fmt: skip


def window(src, t):
    return {
        "src_ip": src,
        "ts_end": t,
        "features": {},
        "sensors": ["mir-s0"],
        "rule_class": "NORMAL",
        "ml_class": None,
    }


def test_window_labels_roles_tail_edge_and_unscheduled():
    s = [session("a", "PORT_SCAN", ["1.1.1.1"], ["2.2.2.2"], 100.0, 120.0)]
    rows, excluded = ev.label_windows(
        [
            window("1.1.1.1", 105),  # source, inside
            window("2.2.2.2", 110),  # target answering -> NORMAL
            window("1.1.1.1", 125),  # overlaps 0 s -> tail of the attack
            window("1.1.1.1", 124.5),  # overlaps 0.5 s -> edge
            window("9.9.9.9", 110),  # not in any session
        ],
        s,
    )
    assert [(r["src_ip"], r["role"], r["label"]) for r in rows] == [
        ("1.1.1.1", "source", "PORT_SCAN"),
        ("2.2.2.2", "responder", "NORMAL"),
    ]
    assert excluded == {"tail": 1, "edge": 1, "unscheduled": 1}


def test_metrics_and_wilson():
    m = ev.metrics(
        ["NORMAL", "NORMAL", "PORT_SCAN", "PORT_SCAN", "ICMP_FLOOD"],
        ["NORMAL", "PORT_SCAN", "PORT_SCAN", "NORMAL", "ICMP_FLOOD"],
        ["NORMAL", "PORT_SCAN", "ICMP_FLOOD"],
    )
    assert m["per_class"]["PORT_SCAN"]["precision"] == 0.5
    assert m["per_class"]["ICMP_FLOOD"]["f1"] == 1.0
    assert m["binary"]["false_positive_rate"] == 0.5 and m["binary"][
        "detection_rate"
    ] == pytest.approx(0.6667, abs=1e-4)
    assert m["confusion_matrix"]["matrix"][1] == [1, 1, 0]
    lo, hi = ev.wilson(9, 10)
    assert lo < 0.9 < hi and ev.wilson(0, 0) is None


# ---------------------------------------------------------------------- protocol
@pytest.fixture
def stores(tmp_path, monkeypatch):
    pytest.importorskip("sklearn")
    from sentinel.detect import service

    monkeypatch.setattr(db, "DB_PATH", tmp_path / "sentinel.db")
    monkeypatch.setattr(ev, "OUT_DIR", tmp_path / "evaluations")
    monkeypatch.setattr(ev, "MODEL_DIR", tmp_path / "models")
    monkeypatch.setattr(service, "DB_PATH", tmp_path / "features.db")
    monkeypatch.setattr(
        ev, "open_db", lambda readonly=False: service.open_db(tmp_path / "features.db", readonly)
    )
    conn = db.connect()
    db.migrate(conn)
    return conn, service.open_db(tmp_path / "features.db")


def _synthetic_campaign(conn, fconn, cid, purpose, t0, seed):
    import random

    rnd = random.Random(seed)  # noqa: S311
    conn.execute(
        "INSERT INTO dataset_campaigns(campaign_id,purpose,seed,actor,created_at,started_at,"
        "ended_at,status,sessions_total,plan) VALUES (?,?,?,?,?,?,?,?,?,?)",
        (cid, purpose, seed, "t", t0, t0, t0 + 3000, "done", 0, "[]"),
    )
    profiles = {
        "NORMAL": {"pps_5": 5, "syn_rate_5": 1, "payload_ratio_5": 1},
        "PORT_SCAN": {"pps_5": 40, "syn_rate_5": 35, "syn_ports_5": 60, "payload_ratio_5": 0},
        "ICMP_FLOOD": {"pps_5": 400, "icmp_req_rate_5": 400, "icmp_share_5": 1},
    }
    t = t0
    for k in range(4):
        for cls, base in profiles.items():
            sid = f"{cid}-{cls}-{k}"
            src = f"10.0.{k}.{list(profiles).index(cls)}"
            conn.execute(
                "INSERT INTO dataset_sessions VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (sid, cid, 0, "X", cls, json.dumps([src]), json.dumps(["10.9.9.9"]), "DMZ",
                 "high", "nominal", "generator", t, t + 30, "done", "{}", "{}"),
            )  # fmt: skip
            for j in range(6):
                feats = {f: 0.0 for f in FEATURES} | {
                    f: v * rnd.uniform(0.7, 1.3) for f, v in base.items()
                }
                fconn.execute(
                    "INSERT INTO windows VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (int(t) + 5 * (j + 1), src, None, None, None, None, None, '["mir-s0"]',
                     json.dumps(feats), "NORMAL", None, None, None, None),
                )  # fmt: skip
            t += 200
    conn.commit()
    fconn.commit()


def test_train_then_holdout_once(stores):
    conn, fconn = stores
    _synthetic_campaign(conn, fconn, "dev-1", "development", 1_000_000.0, 1)
    _synthetic_campaign(conn, fconn, "hol-2", "holdout", 2_000_000.0, 2)
    with pytest.raises(SystemExit, match="development"):
        ev.train(["hol-2"], 7, False, "t")
    rep = ev.train(["dev-1"], 7, deploy=True, actor="t")
    assert rep["cross_validation"]["grouping"] == "session"
    assert rep["cross_validation"]["out_of_fold"]["macro_f1"] > 0.9
    assert (ev.MODEL_DIR / "current.joblib").resolve().name == f"{rep['evaluation_id']}.joblib"
    model_id = rep["model"]["model_id"]
    with pytest.raises(SystemExit, match="holdout"):
        ev.holdout(model_id, ["dev-1"], "t", False)
    h = ev.holdout(model_id, ["hol-2"], "t", False)
    assert h["detectors"]["random_forest"]["windows"]["macro_f1"] > 0.9
    assert h["dataset"]["windows"] == 72 and h["dataset"]["sessions"] == 12
    with pytest.raises(SystemExit, match="used once"):
        ev.holdout(model_id, ["hol-2"], "t", False)
    rows = conn.execute("SELECT count(*) FROM evaluations").fetchone()
    assert rows[0] == 2
    assert (ev.OUT_DIR / h["evaluation_id"] / "windows.csv").read_text().count("\n") == 73


def test_detector_live_decisions(tmp_path, monkeypatch):
    from sentinel.detect import service

    monkeypatch.setattr(service, "OUT", tmp_path / "detector.jsonl")
    monkeypatch.setattr(service, "MODEL_DIR", tmp_path / "none")
    a = agg()
    d = service.Detector(CFG, a, service.open_db(tmp_path / "f.db"))
    t = int(time.time()) // 5 * 5
    for i in range(40):
        a.add(
            parse(
                frame(IP["ext1"], IP["web1"], dport=1000 + i, seq=i, ip_id=i),
                t - 4 + i * 0.05,
                "mir-s0",
            )
        )
    a.add(parse(frame(IP["u1"], IP["db1"], dport=5432, seq=1, ip_id=999), t - 3, "mir-s0"))
    d.on_windows(t)
    d.on_windows(t + 5)  # cooldown: the scan is not reported twice
    lines = [json.loads(x) for x in (tmp_path / "detector.jsonl").read_text().splitlines()]
    kinds = [(x["kind"], x["classification"]) for x in lines]
    assert kinds.count(("DETECTION", "PORT_SCAN")) == 1
    assert ("POLICY_DENIED", "POLICY_VIOLATION") in kinds
    rows = d.conn.execute("SELECT src_ip, rule_class FROM windows").fetchall()
    assert (IP["ext1"], "PORT_SCAN") in [tuple(r) for r in rows]


# ---------------------------------------------------------------------- API
def test_detection_api_read_only_views(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from sentinel.api import detection as api_det
    from sentinel.api.app import create_app
    from sentinel.api.settings import Settings
    from sentinel.detect import service
    from tests.unit.test_collector import VIEWER

    monkeypatch.setattr(db, "DB_PATH", tmp_path / "s.db")
    monkeypatch.setattr(api_det, "FEATURES_DB", tmp_path / "f.db")
    monkeypatch.setattr(api_det, "OUT_DIR", tmp_path / "evals")
    monkeypatch.setattr(api_det, "DATA_DIR", tmp_path / "dataset")
    monkeypatch.setattr(api_det, "MODEL_DIR", tmp_path / "models")
    conn = db.connect()
    db.migrate(conn)
    now = time.time()
    with conn:
        conn.execute(
            "INSERT INTO dataset_campaigns(campaign_id,purpose,seed,actor,created_at,started_at,"
            "status,sessions_total,plan,artifacts) VALUES (?,?,?,?,?,?,?,?,?,?)",
            ("dev-1-x", "development", 1, "taha", now, now, "running", 2, "[]",
             json.dumps({"pcaps": [{"file": "mir-s0.pcap.gz"}]})),
        )  # fmt: skip
        conn.execute(
            "INSERT INTO dataset_sessions VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            ("s-1", "dev-1-x", 1, "A01", "PORT_SCAN", json.dumps([IP["ext1"]]),
             json.dumps([IP["web1"]]), "DMZ", "high", "nominal", "generator", now, now + 2,
             "done", json.dumps({"variant": "fast_scan", "generators": []}), "{}"),
        )  # fmt: skip
        conn.execute(
            "INSERT INTO evaluations VALUES (?,?,?,?,?,?)",
            ("holdout-1", now, "[]", "[]", json.dumps({"kind": "holdout"}), "x"),
        )
    (tmp_path / "evals" / "holdout-1").mkdir(parents=True)
    (tmp_path / "evals" / "holdout-1" / "report.json").write_text('{"evaluation_id": "holdout-1"}')
    (tmp_path / "evals" / "holdout-1" / "windows.csv").write_text("a,b\n1,2\n")
    (tmp_path / "dataset" / "dev-1-x").mkdir(parents=True)
    (tmp_path / "dataset" / "dev-1-x" / "mir-s0.pcap.gz").write_bytes(b"\x1f\x8b")
    f = service.open_db(tmp_path / "f.db")
    with f:
        f.execute(
            "INSERT INTO windows VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (int(now), IP["ext1"], "ext1", "EXTERNAL", IP["web1"], "DMZ", 80, '["mir-s0"]',
             json.dumps({"syn_ports_5": 40}), "PORT_SCAN", "tcp_scan_fast", None, None, None),
        )  # fmt: skip
    client = TestClient(create_app(Settings(environment="production")))
    o = client.get("/api/v1/detection/overview", headers=VIEWER).json()
    assert o["model"] is None and o["detector"] is None
    assert [r["id"] for r in o["config"]["rules"]][0] == "lateral_movement"
    assert o["evaluations"][0]["evaluation_id"] == "holdout-1"
    c = client.get("/api/v1/detection/campaigns", headers=VIEWER).json()["campaigns"][0]
    assert c["campaign_id"] == "dev-1-x" and c["mix"][0]["expected_class"] == "PORT_SCAN"
    d = client.get("/api/v1/detection/campaigns/dev-1-x", headers=VIEWER).json()
    assert d["sessions"][0]["variant"] == "fast_scan"
    pcap = client.get("/api/v1/detection/campaigns/dev-1-x/files/mir-s0.pcap.gz", headers=VIEWER)
    assert pcap.status_code == 200
    bad = client.get("/api/v1/detection/campaigns/dev-1-x/files/..%2Fx.pcap.gz", headers=VIEWER)
    assert bad.status_code == 404
    assert client.get("/api/v1/detection/evaluations/holdout-1", headers=VIEWER).json()
    csv_ = client.get("/api/v1/detection/evaluations/holdout-1/windows.csv", headers=VIEWER)
    assert csv_.text.startswith("a,b")
    assert client.get("/api/v1/detection/evaluations/..", headers=VIEWER).status_code == 404
    w = client.get("/api/v1/detection/windows?flagged_only=true", headers=VIEWER).json()
    assert w["windows"][0]["rule_class"] == "PORT_SCAN"
    assert client.get("/api/v1/detection/overview").status_code in (401, 403)
