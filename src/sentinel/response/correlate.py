"""Alert correlation into incidents and response proposals (spec 7.3, 8.2, 8.3).

Runs inside the collector (the alert store's writer), once per second:

1. new alerts (by rowid) with severity >= min_severity join the open incident
   of their key (classification, source, target zone) or open a new one;
   Suricata, the behavioural detector and the controller fuse into one
   incident because they share the classification vocabulary;
2. a new incident is triaged at once: the configured response for its class,
   restricted by the anti-incident controls (lab hosts only, critical targets
   never blocked, exact match, bounded duration). A block becomes ONE action
   request waiting for a human; anything else is ALERT_ONLY;
3. undecided requests expire (PENDING_EXPIRED): no implicit decision;
4. an incident closes after a quiet window once no action is open.

An incident never has two open requests. After its block ended, an attack
that continues past the cooldown gets a new request (re-proposal).
"""

from __future__ import annotations

import json
import logging
import secrets
import sqlite3
import time
import uuid
from typing import Any

from sentinel.config.detection import DetectionConfig
from sentinel.config.policies import PolicyConfig
from sentinel.config.schema import LabConfig
from sentinel.response.store import (
    BLOCKING,
    OPEN_ACTION,
    ActionRequest,
    Scope,
    add_event,
    jdump,
    policy_version,
    transition,
)

LOG = logging.getLogger("sentinel.response")
SEVERITY = ("info", "low", "medium", "high", "critical")
ACTOR = "correlator"
CLOSABLE = (
    "DETECTED",
    "TRIAGED",
    "REJECTED",
    "PENDING_EXPIRED",
    "EXPIRED",
    "ROLLED_BACK",
    "FAILED",
)
RESOLUTION = {
    "DETECTED": "closed without triage",
    "TRIAGED": "alert only: journalled and notified, no response action",
    "REJECTED": "block rejected by an operator: no rule was installed",
    "PENDING_EXPIRED": "no decision in time: the request expired, no rule was installed",
    "EXPIRED": "mitigated: block verified on the switch, then expired and verified removed",
    "ROLLED_BACK": "mitigated: block verified, rolled back by an operator, removal verified",
    "FAILED": "mitigation failed: see the action error",
}
NO_REPROPOSE = ("REJECTED",)


def detector_label(source: str, evidence: dict[str, Any]) -> str:
    if source == "detector":
        return "detector:" + (evidence.get("detector") or "?").split(":", 1)[0]
    return source


class Correlator:
    def __init__(
        self,
        conn: sqlite3.Connection,
        lab: LabConfig,
        policy: PolicyConfig,
        detection: DetectionConfig,
    ) -> None:
        self.conn, self.lab, self.policy = conn, lab, policy
        self.cfg = detection.correlation
        self.mit = policy.mitigation
        self.by_ip = {str(h.ip): h for h in lab.hosts}
        self.critical = {str(ip) for ip in policy.critical_ips(lab)}
        self.dpid = {s.name: s.dpid for s in lab.switches}
        self.version = policy_version()
        self.min_sev = SEVERITY.index(self.cfg.min_severity)
        row = conn.execute("SELECT offset FROM ingest_cursor WHERE name='correlator'").fetchone()
        if row is None:  # start at the present: history is not replayed into incidents
            last = conn.execute("SELECT coalesce(max(rowid), 0) FROM alerts").fetchone()[0]
            with conn:
                conn.execute("INSERT INTO ingest_cursor VALUES ('correlator', NULL, ?)", (last,))
            self.cursor = last
        else:
            self.cursor = row[0]
        self.counts = {"alerts": 0, "incidents": 0, "requests": 0, "expired": 0, "closed": 0}

    # ------------------------------------------------------------------ proposal
    def propose(
        self, cls: str, src_ip: str | None, dst_ip: str | None, dst_port: int | None
    ) -> tuple[str, str, Scope | None]:
        """(action type, reason, scope). Blocks only when every control passes."""
        action = self.cfg.responses.get(cls, "ALERT_ONLY")
        if action == "ALERT_ONLY":
            return (
                action,
                f"{cls}: no automated block for this class (journal + notification)",
                None,
            )
        if not self.mit.actions[action].enabled:
            return "ALERT_ONLY", f"{action} is disabled in policies.yaml", None
        src, dst = self.by_ip.get(src_ip or ""), self.by_ip.get(dst_ip or "")
        if src is None or dst is None:
            return "ALERT_ONLY", "source or target outside the lab inventory: never blocked", None
        if src_ip in self.critical or dst_ip in self.critical:
            return (
                "ALERT_ONLY",
                "critical target (controller, router, DNS, admin, management)",
                None,
            )
        if self.lab.zone_by_name[src.zone].diagnostic:
            return "ALERT_ONLY", "diagnostic zone: not a mitigation target", None
        proto = "icmp" if action == "BLOCK_ICMP_PAIR" else "tcp"
        if proto == "tcp" and not dst_port:
            return "ALERT_ONLY", "no single service port to match exactly", None
        scope = Scope(
            src_ip=src.ip,
            dst_ip=dst.ip,
            proto=proto,
            dst_port=dst_port if proto == "tcp" else None,
            src_host=src.name,
            dst_host=dst.name,
            switch=src.switch,
            in_port=src.port,
        )
        what = (
            f"ICMP {src.name} -> {dst.name}"
            if proto == "icmp"
            else (f"TCP {src.name} -> {dst.name}:{dst_port}")
        )
        return action, f"exact drop of {what} at {src.switch} port {src.port}", scope

    def request(self, inc: sqlite3.Row, scope: Scope, action: str, reason: str, now: float) -> str:
        req = ActionRequest(
            request_id=str(uuid.uuid4()),
            incident_id=inc["incident_id"],
            requested_by=ACTOR,
            action_type=action,  # type: ignore[arg-type]
            scope=scope,
            target_dpid=self.dpid[scope.switch],
            duration_sec=self.mit.default_timeout_s,
            reason=reason,
            created_at=now,
            policy_version=self.version,
        )
        self.conn.execute(
            "INSERT INTO actions(request_id, incident_id, action_type, status, scope, "
            "target_dpid, duration_s, reason, origin, requested_by, created_at, "
            "rollback_token, policy_version) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                req.request_id,
                req.incident_id,
                req.action_type,
                "PENDING_APPROVAL",
                scope.model_dump_json(),
                req.target_dpid,
                req.duration_sec,
                req.reason,
                f"correlation:{inc['classification']}",
                req.requested_by,
                now,
                secrets.token_hex(8),
                req.policy_version,
            ),
        )
        self.conn.execute(
            "UPDATE incidents SET state='PENDING_APPROVAL' WHERE incident_id=?",
            (inc["incident_id"],),
        )
        add_event(
            self.conn,
            inc["incident_id"],
            "PENDING_APPROVAL",
            ACTOR,
            now,
            request_id=req.request_id,
            action_type=action,
            duration_s=req.duration_sec,
            expires_if_undecided_at=now + self.mit.pending_approval_ttl_s,
        )
        self.counts["requests"] += 1
        return req.request_id

    # ------------------------------------------------------------------ correlation
    def _open(self, a: sqlite3.Row, key: str, det: str, ev: dict[str, Any]) -> None:
        iid = "INC-" + time.strftime("%Y%m%d", time.gmtime(a["ts"])) + "-" + uuid.uuid4().hex[:6]
        src_host = self.by_ip.get(a["src_ip"] or "")
        action, reason, scope = self.propose(
            a["classification"], a["src_ip"], a["dst_ip"], a["dst_port"]
        )
        self.conn.execute(
            "INSERT INTO incidents(incident_id, corr_key, classification, src_ip, src_host, "
            "target_zone, targets, detectors, severity, state, opened_at, last_alert_at, "
            "alert_count, scenario_id, test_run_id, is_synthetic, proposed_action, "
            "proposal_reason, evidence) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                iid,
                key,
                a["classification"],
                a["src_ip"],
                src_host.name if src_host else None,
                a["dst_zone"] or a["zone"],
                jdump([a["dst_ip"]] if a["dst_ip"] else []),
                jdump([det]),
                a["severity"],
                "DETECTED",
                a["ts"],
                a["ts"],
                1,
                a["scenario_id"],
                a["test_run_id"],
                a["is_synthetic"],
                action,
                reason,
                jdump(
                    {
                        "first_alert": a["event_id"],
                        "first_signature": a["signature"],
                        "dst_port": a["dst_port"],
                        "switch": a["switch_id"] or ev.get("switch"),
                    }
                ),
            ),
        )
        self.conn.execute("INSERT INTO incident_alerts VALUES (?,?)", (iid, a["event_id"]))
        add_event(
            self.conn,
            iid,
            "DETECTED",
            det,
            a["ts"],
            event_id=a["event_id"],
            signature=a["signature"],
            confidence=a["confidence"],
        )
        now = time.time()
        self.conn.execute("UPDATE incidents SET state='TRIAGED' WHERE incident_id=?", (iid,))
        add_event(self.conn, iid, "TRIAGED", ACTOR, now, proposed_action=action, reason=reason)
        if scope is not None:
            inc = self.conn.execute(
                "SELECT * FROM incidents WHERE incident_id=?", (iid,)
            ).fetchone()
            self.request(inc, scope, action, reason, now)
        self.counts["incidents"] += 1

    def _attach(self, inc: sqlite3.Row, a: sqlite3.Row, det: str) -> None:
        iid = inc["incident_id"]
        targets = json.loads(inc["targets"])
        detectors = json.loads(inc["detectors"])
        new_target = a["dst_ip"] and a["dst_ip"] not in targets
        if new_target:
            targets.append(a["dst_ip"])
        if det not in detectors:
            detectors.append(det)
            add_event(
                self.conn,
                iid,
                "CORRELATED",
                det,
                a["ts"],
                event_id=a["event_id"],
                signature=a["signature"],
                note="new detector fused into the incident",
            )
        severity = max(inc["severity"], a["severity"], key=SEVERITY.index)
        count = inc["alert_count"] + 1
        escalated = inc["escalated"]
        if not escalated and (
            count >= self.cfg.escalate_after_alerts
            or len(targets) >= self.cfg.escalate_after_targets
        ):
            escalated = 1
            severity = SEVERITY[min(SEVERITY.index(severity) + 1, len(SEVERITY) - 1)]
            add_event(
                self.conn,
                iid,
                "ESCALATED",
                ACTOR,
                a["ts"],
                severity=severity,
                alerts=count,
                targets=len(targets),
            )
        self.conn.execute(
            "UPDATE incidents SET alert_count=?, last_alert_at=max(last_alert_at, ?), targets=?, "
            "detectors=?, severity=?, escalated=?, test_run_id=coalesce(test_run_id, ?), "
            "scenario_id=coalesce(scenario_id, ?) WHERE incident_id=?",
            (
                count,
                a["ts"],
                jdump(targets),
                jdump(detectors),
                severity,
                escalated,
                a["test_run_id"],
                a["scenario_id"],
                iid,
            ),
        )
        self.conn.execute(
            "INSERT OR IGNORE INTO incident_alerts VALUES (?,?)", (iid, a["event_id"])
        )
        self._repropose(inc, a)

    def _repropose(self, inc: sqlite3.Row, a: sqlite3.Row) -> None:
        if inc["proposed_action"] not in BLOCKING:
            return
        last = self.conn.execute(
            "SELECT * FROM actions WHERE incident_id=? ORDER BY seq DESC LIMIT 1",
            (inc["incident_id"],),
        ).fetchone()
        if last is None or last["status"] in OPEN_ACTION or last["status"] in NO_REPROPOSE:
            return
        ended = last["ended_at"] or last["decided_at"] or last["created_at"]
        if a["ts"] < ended + self.mit.cooldown_s:
            return
        action, reason, scope = self.propose(
            inc["classification"], inc["src_ip"], a["dst_ip"], a["dst_port"]
        )
        if scope is not None:
            self.request(
                inc,
                scope,
                action,
                "attack continued after the previous action: " + reason,
                time.time(),
            )

    def ingest(self, limit: int = 2000) -> int:
        rows = self.conn.execute(
            "SELECT rowid AS rid, * FROM alerts WHERE rowid > ? ORDER BY rowid LIMIT ?",
            (self.cursor, limit),
        ).fetchall()
        if not rows:
            return 0
        with self.conn:
            for a in rows:
                self.cursor = a["rid"]
                if (
                    a["classification"] in self.cfg.ignore_classes
                    or SEVERITY.index(a["severity"]) < self.min_sev
                ):
                    continue
                ev = json.loads(a["evidence"] or "{}")
                det = detector_label(a["source"], ev)
                subject = a["src_ip"] or a["switch_id"] or "-"
                key = f"{a['classification']}|{subject}|{a['dst_zone'] or a['zone'] or '-'}"
                inc = self.conn.execute(
                    "SELECT * FROM incidents WHERE corr_key=? AND state != 'CLOSED' "
                    "ORDER BY opened_at DESC LIMIT 1",
                    (key,),
                ).fetchone()
                if inc is None:
                    self._open(a, key, det, ev)
                else:
                    self._attach(inc, a, det)
                self.counts["alerts"] += 1
            self.conn.execute(
                "UPDATE ingest_cursor SET offset=? WHERE name='correlator'", (self.cursor,)
            )
        return len(rows)

    # ------------------------------------------------------------------ housekeeping
    def expire_pending(self, now: float) -> None:
        stale = self.conn.execute(
            "SELECT request_id FROM actions WHERE status='PENDING_APPROVAL' AND created_at < ?",
            (now - self.mit.pending_approval_ttl_s,),
        ).fetchall()
        for r in stale:
            with self.conn:
                if transition(
                    self.conn,
                    r["request_id"],
                    "PENDING_APPROVAL",
                    "PENDING_EXPIRED",
                    ACTOR,
                    detail={"reason": f"no decision within {self.mit.pending_approval_ttl_s} s"},
                    ended_at=now,
                ):
                    self.counts["expired"] += 1

    def close_quiet(self, now: float) -> None:
        marks = ",".join("?" * len(CLOSABLE))
        rows = self.conn.execute(
            f"SELECT incident_id, state FROM incidents WHERE state IN ({marks}) "  # noqa: S608
            "AND last_alert_at < ?",
            (*CLOSABLE, now - self.cfg.quiet_close_s),
        ).fetchall()
        for r in rows:
            with self.conn:
                cur = self.conn.execute(
                    "UPDATE incidents SET state='CLOSED', closed_at=?, resolution=? "
                    "WHERE incident_id=? AND state=?",
                    (now, RESOLUTION[r["state"]], r["incident_id"], r["state"]),
                )
                if cur.rowcount:
                    add_event(
                        self.conn,
                        r["incident_id"],
                        "CLOSED",
                        ACTOR,
                        now,
                        after=r["state"],
                        quiet_s=self.cfg.quiet_close_s,
                        resolution=RESOLUTION[r["state"]],
                    )
                    self.counts["closed"] += 1

    def step(self, now: float | None = None) -> None:
        now = now or time.time()
        self.ingest()
        self.expire_pending(now)
        self.close_quiet(now)
