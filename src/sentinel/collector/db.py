"""SQLite store of the SOC (spec 6.3): WAL, foreign keys, versioned migrations.

The collector is the only writer of normalized security data (alerts,
observations, sensor samples, service health). The API reads it, and writes
only the `test_runs` it starts itself (so that synthetic traffic is labelled
before any alert can arrive). WAL lets readers proceed while one writer
commits; every connection sets a busy timeout instead of failing on a lock.
"""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path

DB_PATH = Path(os.environ.get("SENTINEL_DB", "/var/lib/sentinel/db/sentinel.db"))

MIGRATIONS: list[str] = [
    # v1 - phase 4: alerts, telemetry, sensors, service health, labelled test runs
    """
    CREATE TABLE alerts (
        event_id TEXT PRIMARY KEY,
        timestamp TEXT NOT NULL,
        ts REAL NOT NULL,
        schema_version INTEGER NOT NULL DEFAULT 1,
        source TEXT NOT NULL,
        scenario_id TEXT,
        test_run_id TEXT REFERENCES test_runs(test_run_id),
        is_synthetic INTEGER NOT NULL DEFAULT 0,
        switch_id TEXT,
        dpid TEXT,
        zone TEXT,
        src_zone TEXT,
        dst_zone TEXT,
        src_ip TEXT,
        dst_ip TEXT,
        src_port INTEGER,
        dst_port INTEGER,
        protocol TEXT,
        vlan INTEGER,
        event_type TEXT NOT NULL,
        classification TEXT NOT NULL,
        confidence REAL,
        severity TEXT NOT NULL CHECK (severity IN ('info','low','medium','high','critical')),
        signature_id INTEGER,
        signature TEXT,
        capture_interface TEXT,
        capture_source_switch TEXT,
        community_id TEXT,
        fingerprint TEXT NOT NULL,
        copies INTEGER NOT NULL DEFAULT 1,
        last_seen REAL NOT NULL,
        evidence TEXT NOT NULL DEFAULT '{}',
        action TEXT NOT NULL DEFAULT 'LOG_ONLY'
    );
    CREATE INDEX alerts_ts ON alerts(ts);
    CREATE INDEX alerts_fp ON alerts(fingerprint, last_seen);
    CREATE INDEX alerts_scenario ON alerts(scenario_id, ts);
    CREATE INDEX alerts_severity ON alerts(severity, ts);

    CREATE TABLE test_runs (
        test_run_id TEXT PRIMARY KEY,
        scenario_id TEXT NOT NULL,
        kind TEXT NOT NULL,
        src TEXT NOT NULL,
        dst TEXT NOT NULL,
        src_ip TEXT NOT NULL,
        dst_ip TEXT NOT NULL,
        actor TEXT NOT NULL,
        started_at REAL NOT NULL,
        ended_at REAL,
        status TEXT NOT NULL,
        result TEXT
    );
    CREATE INDEX test_runs_time ON test_runs(started_at);

    CREATE TABLE observations (
        ts REAL NOT NULL,
        switch_id TEXT NOT NULL,
        port_no INTEGER NOT NULL,
        kind TEXT,
        rx_bps REAL,
        tx_bps REAL,
        rx_packets INTEGER,
        tx_packets INTEGER,
        rx_dropped INTEGER,
        tx_dropped INTEGER
    );
    CREATE INDEX observations_sw_ts ON observations(switch_id, ts);

    CREATE TABLE flow_observations (
        ts REAL NOT NULL,
        switch_id TEXT NOT NULL,
        owner TEXT NOT NULL,
        flows INTEGER,
        packets INTEGER,
        bytes INTEGER
    );
    CREATE INDEX flow_observations_sw_ts ON flow_observations(switch_id, ts);

    CREATE TABLE sensor_samples (
        ts REAL NOT NULL,
        iface TEXT NOT NULL,
        switch_id TEXT NOT NULL,
        state TEXT NOT NULL,
        rx_packets INTEGER,
        rx_bytes INTEGER,
        pps REAL,
        detail TEXT
    );
    CREATE INDEX sensor_samples_iface_ts ON sensor_samples(iface, ts);

    CREATE TABLE service_health (
        service_id TEXT PRIMARY KEY,
        status TEXT NOT NULL,
        last_heartbeat REAL NOT NULL,
        last_event REAL,
        error_count INTEGER NOT NULL DEFAULT 0,
        version TEXT,
        detail TEXT
    );

    CREATE TABLE ingest_cursor (
        name TEXT PRIMARY KEY,
        inode INTEGER,
        offset INTEGER NOT NULL
    );
    """,
    # v2 - phase 5: reproducible dataset campaigns, labelled sessions, evaluations
    """
    CREATE TABLE dataset_campaigns (
        campaign_id TEXT PRIMARY KEY,
        purpose TEXT NOT NULL CHECK (purpose IN ('development', 'holdout')),
        seed INTEGER NOT NULL,
        actor TEXT NOT NULL,
        created_at REAL NOT NULL,
        started_at REAL,
        ended_at REAL,
        status TEXT NOT NULL,
        sessions_total INTEGER NOT NULL,
        sessions_done INTEGER NOT NULL DEFAULT 0,
        plan TEXT NOT NULL,
        artifacts TEXT,
        error TEXT
    );

    CREATE TABLE dataset_sessions (
        session_id TEXT PRIMARY KEY,
        campaign_id TEXT NOT NULL REFERENCES dataset_campaigns(campaign_id),
        seq INTEGER NOT NULL,
        scenario_id TEXT NOT NULL,
        expected_class TEXT NOT NULL,
        sources TEXT NOT NULL,
        targets TEXT NOT NULL,
        zone TEXT,
        attack_intensity TEXT NOT NULL,
        condition TEXT NOT NULL,
        ground_truth_source TEXT NOT NULL,
        started_at REAL,
        ended_at REAL,
        status TEXT NOT NULL,
        params TEXT NOT NULL,
        result TEXT
    );
    CREATE INDEX dataset_sessions_campaign ON dataset_sessions(campaign_id, seq);

    CREATE TABLE evaluations (
        evaluation_id TEXT PRIMARY KEY,
        created_at REAL NOT NULL,
        development_campaigns TEXT NOT NULL,
        holdout_campaigns TEXT NOT NULL,
        summary TEXT NOT NULL,
        report_path TEXT NOT NULL
    );
    """,
    # v3 - phase 6: correlated incidents, timeline, human-approved mitigation actions
    """
    CREATE TABLE incidents (
        incident_id TEXT PRIMARY KEY,
        corr_key TEXT NOT NULL,
        classification TEXT NOT NULL,
        src_ip TEXT,
        src_host TEXT,
        target_zone TEXT,
        targets TEXT NOT NULL,
        detectors TEXT NOT NULL,
        severity TEXT NOT NULL,
        state TEXT NOT NULL,
        opened_at REAL NOT NULL,
        last_alert_at REAL NOT NULL,
        closed_at REAL,
        alert_count INTEGER NOT NULL,
        escalated INTEGER NOT NULL DEFAULT 0,
        scenario_id TEXT,
        test_run_id TEXT,
        is_synthetic INTEGER NOT NULL DEFAULT 0,
        proposed_action TEXT NOT NULL,
        proposal_reason TEXT NOT NULL,
        resolution TEXT,
        evidence TEXT NOT NULL DEFAULT '{}'
    );
    CREATE INDEX incidents_key ON incidents(corr_key, state);
    CREATE INDEX incidents_opened ON incidents(opened_at);
    CREATE INDEX incidents_state ON incidents(state);

    CREATE TABLE incident_alerts (
        incident_id TEXT NOT NULL REFERENCES incidents(incident_id),
        event_id TEXT NOT NULL,
        PRIMARY KEY (incident_id, event_id)
    );

    CREATE TABLE incident_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        incident_id TEXT NOT NULL REFERENCES incidents(incident_id),
        ts REAL NOT NULL,
        kind TEXT NOT NULL,
        actor TEXT NOT NULL,
        detail TEXT NOT NULL DEFAULT '{}'
    );
    CREATE INDEX incident_events_incident ON incident_events(incident_id, id);

    CREATE TABLE actions (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        request_id TEXT NOT NULL UNIQUE,
        incident_id TEXT NOT NULL REFERENCES incidents(incident_id),
        action_type TEXT NOT NULL,
        status TEXT NOT NULL,
        scope TEXT NOT NULL,
        target_dpid TEXT NOT NULL,
        duration_s INTEGER NOT NULL,
        reason TEXT NOT NULL,
        origin TEXT NOT NULL,
        requested_by TEXT NOT NULL,
        created_at REAL NOT NULL,
        decided_by TEXT,
        decided_at REAL,
        decision_note TEXT,
        applying_at REAL,
        verified_at REAL,
        expires_at REAL,
        ended_at REAL,
        cookie TEXT,
        priority INTEGER,
        rollback_token TEXT NOT NULL,
        policy_version TEXT NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0,
        error TEXT,
        evidence TEXT NOT NULL DEFAULT '{}'
    );
    CREATE INDEX actions_status ON actions(status);
    CREATE INDEX actions_incident ON actions(incident_id, seq);
    """,
]


def connect(path: Path | None = None, readonly: bool = False) -> sqlite3.Connection:
    path = path or DB_PATH
    if readonly:
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=5, check_same_thread=False)
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(path, timeout=10, check_same_thread=False)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=5000")
    return conn


def migrate(conn: sqlite3.Connection) -> int:
    """Apply pending migrations atomically; returns the schema version."""
    version = conn.execute("PRAGMA user_version").fetchone()[0]
    for i, sql in enumerate(MIGRATIONS[version:], start=version + 1):
        conn.executescript("BEGIN;" + sql + f"PRAGMA user_version={i};COMMIT;")
    return conn.execute("PRAGMA user_version").fetchone()[0]
