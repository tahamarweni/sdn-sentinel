"""The single mitigation worker (spec 8, 13.3, 13.5), inside the controller.

It is the only component that turns an approved action into OpenFlow and the
only one that may declare a rule active or gone. "APPROVED" is never treated as
"BLOCKED": a block is VERIFIED_ACTIVE only once a FlowStats reply filtered on
its own cookie shows the rule on the switch, and EXPIRED / ROLLED_BACK only once
a later reply shows it absent.

  APPROVED            claim (compare-and-set) -> APPLYING; FlowMod ADD
                      (exact match, drop, priority in the mitigation band,
                      cookie 0x40<seq>, hard_timeout = duration, SEND_FLOW_REM)
  APPLYING            FlowStats(cookie) present -> VERIFIED_ACTIVE
                      absent -> resend (same cookie and match: idempotent),
                      at most 3 attempts / 8 s, then FAILED (and delete)
  VERIFIED_ACTIVE     polled every 2 s (packets dropped); after the hard
                      timeout the switch removes it: absent -> EXPIRED.
                      Still present 5 s after expiry -> forced delete.
                      Gone before expiry (switch reconnect) -> FAILED.
  ROLLBACK_REQUESTED  FlowMod DELETE by cookie; absent -> ROLLED_BACK

The worker runs on the controller's green-thread hub, so database calls use a
short busy timeout and simply retry at the next tick instead of blocking
OpenFlow processing.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import sqlite3
import time
from typing import Any

from sentinel.collector import db
from sentinel.response.store import action_dict, transition

LOG = logging.getLogger("sentinel.mitigation")
ACTOR = "controller"
POLL_S = 0.5
QUERY_EVERY_S = {"APPLYING": 0.5, "VERIFIED_ACTIVE": 2.0, "ROLLBACK_REQUESTED": 0.5}
VERIFY_TIMEOUT_S = 8.0
MAX_ATTEMPTS = 3
FORCE_AFTER_S = 5.0
PRIORITY_OFFSET = {"BLOCK_ICMP_PAIR": 10, "BLOCK_TCP_SOURCE_TO_SERVICE": 20}
REMOVED_REASON = {0: "IDLE_TIMEOUT", 1: "HARD_TIMEOUT", 2: "DELETE", 3: "GROUP_DELETE"}
ALL_ONES = 2**64 - 1
SCHEMA = 3


def _match_fields(match: Any) -> dict[str, str]:
    try:
        return {k: str(v) for k, v in match.items()}
    except (AttributeError, TypeError):  # older parsers: fall back to the JSON form
        return {"raw": json.dumps(match.to_jsondict(), default=str)[:400]}


class MitigationWorker:
    def __init__(self, app: Any) -> None:
        self.app = app
        self.conn: sqlite3.Connection | None = None
        self.track: dict[str, dict[str, Any]] = {}
        self.queries: dict[int, str] = {}  # stats xid -> request_id
        self.flowmods: dict[int, str] = {}  # flow-mod xid -> request_id
        self.removed: dict[int, dict[str, Any]] = {}  # cookie -> FlowRemoved
        self.clock = time.time
        self.counts = {"installed": 0, "verified": 0, "expired": 0, "rolled_back": 0, "failed": 0}

    # ------------------------------------------------------------------ store
    def db(self) -> sqlite3.Connection | None:
        if self.conn is None:
            if not db.DB_PATH.exists():
                return None
            conn = db.connect()
            conn.execute("PRAGMA busy_timeout=200")
            if conn.execute("PRAGMA user_version").fetchone()[0] < SCHEMA:
                conn.close()  # the collector owns migrations
                return None
            self.conn = conn
        return self.conn

    def tick(self, now: float | None = None) -> None:
        conn = self.db()
        if conn is None:
            return
        now = now or self.clock()
        try:
            rows = conn.execute(
                "SELECT * FROM actions WHERE status IN "
                "('APPROVED','APPLYING','VERIFIED_ACTIVE','ROLLBACK_REQUESTED') ORDER BY seq"
            ).fetchall()
            for row in rows:
                a = action_dict(row)
                getattr(self, "_" + a["status"].lower())(conn, a, now)
        except sqlite3.OperationalError as exc:  # locked: retry at the next tick
            LOG.debug("action queue busy: %s", exc)
            conn.rollback()

    # ------------------------------------------------------------------ OpenFlow
    def _dp(self, a: dict[str, Any]) -> Any:
        with self.app.state_lock:
            return self.app.datapaths.get(a["scope"]["switch"])

    def cookie(self, a: dict[str, Any]) -> int:
        return self.app.cookie("mitigation", a["seq"])

    def priority(self, a: dict[str, Any]) -> int:
        band = self.app.of.priorities.mitigation
        return min(band.min + PRIORITY_OFFSET[a["action_type"]], band.max)

    def match(self, dp: Any, a: dict[str, Any]) -> Any:
        s = a["scope"]
        fields: dict[str, Any] = {
            "in_port": s["in_port"],
            "eth_type": 0x0800,
            "ipv4_src": str(ipaddress.IPv4Address(s["src_ip"])),
            "ipv4_dst": str(ipaddress.IPv4Address(s["dst_ip"])),
        }
        if s["proto"] == "icmp":
            fields["ip_proto"] = 1
        else:
            fields["ip_proto"] = 6
            fields["tcp_dst"] = int(s["dst_port"])
        return dp.ofproto_parser.OFPMatch(**fields)

    def _send(self, dp: Any, msg: Any) -> int:
        dp.set_xid(msg)
        dp.send_msg(msg)
        return msg.xid

    def install(self, dp: Any, a: dict[str, Any]) -> None:
        ofp, parser = dp.ofproto, dp.ofproto_parser
        msg = parser.OFPFlowMod(
            datapath=dp,
            cookie=self.cookie(a),
            table_id=self.app.of.tables.ingress,
            command=ofp.OFPFC_ADD,
            hard_timeout=int(a["duration_s"]),
            idle_timeout=0,
            priority=self.priority(a),
            flags=ofp.OFPFF_SEND_FLOW_REM,
            match=self.match(dp, a),
            instructions=[],  # no instruction: drop
        )
        self.flowmods[self._send(dp, msg)] = a["request_id"]
        self.app.counters["flow_mods"] += 1

    def delete(self, dp: Any, a: dict[str, Any]) -> None:
        ofp, parser = dp.ofproto, dp.ofproto_parser
        msg = parser.OFPFlowMod(
            datapath=dp,
            cookie=self.cookie(a),
            cookie_mask=ALL_ONES,
            table_id=self.app.of.tables.ingress,
            command=ofp.OFPFC_DELETE,
            out_port=ofp.OFPP_ANY,
            out_group=ofp.OFPG_ANY,
            match=parser.OFPMatch(),
        )
        self.flowmods[self._send(dp, msg)] = a["request_id"]
        self.app.counters["flow_mods"] += 1

    def query(self, dp: Any, a: dict[str, Any], now: float) -> None:
        ofp, parser = dp.ofproto, dp.ofproto_parser
        req = parser.OFPFlowStatsRequest(
            dp,
            table_id=self.app.of.tables.ingress,
            out_port=ofp.OFPP_ANY,
            out_group=ofp.OFPG_ANY,
            cookie=self.cookie(a),
            cookie_mask=ALL_ONES,
            match=parser.OFPMatch(),
        )
        self.queries[self._send(dp, req)] = a["request_id"]
        self.track[a["request_id"]]["queried_at"] = now

    # ------------------------------------------------------------------ replies (hub thread)
    def on_stats(self, xid: int, flows: list[Any]) -> bool:
        """Route a targeted FlowStats reply; False if it is not one of ours."""
        rid = self.queries.pop(xid, None)
        if rid is None:
            return False
        t = self.track.setdefault(rid, {})
        t["observed_at"] = self.clock()
        t["present"] = bool(flows)
        if flows:
            f = flows[0]
            t["flow"] = {
                "table_id": f.table_id,
                "priority": f.priority,
                "cookie": hex(f.cookie),
                "match": _match_fields(f.match),
                "instructions": len(f.instructions),
                "hard_timeout": f.hard_timeout,
                "duration_s": round(f.duration_sec + f.duration_nsec / 1e9, 3),
                "packets_dropped": f.packet_count,
                "bytes_dropped": f.byte_count,
            }
        return True

    def on_removed(self, msg: Any) -> bool:
        if self.app.of.cookies.owner(msg.cookie) != "mitigation":
            return False
        self.removed[msg.cookie] = {
            "reason": REMOVED_REASON.get(msg.reason, str(msg.reason)),
            "packets_dropped": msg.packet_count,
            "bytes_dropped": msg.byte_count,
            "duration_s": round(msg.duration_sec + msg.duration_nsec / 1e9, 3),
            "at": self.clock(),
        }
        self.app.emit(
            "FLOW_REMOVED",
            "info",
            cookie=hex(msg.cookie),
            **self.removed[msg.cookie],
            message=f"mitigation flow {msg.cookie:#x} removed",
        )
        return True

    def on_error(self, xid: int, text: str) -> bool:
        rid = self.flowmods.get(xid)
        if rid is None:
            return False
        self.track.setdefault(rid, {})["error"] = text
        return True

    # ------------------------------------------------------------------ state handlers
    def _fail(self, conn: sqlite3.Connection, a: dict[str, Any], now: float, error: str) -> None:
        dp = self._dp(a)
        if dp is not None:
            self.delete(dp, a)  # never leave a half-applied rule behind
        with conn:
            ok = transition(
                conn,
                a["request_id"],
                a["status"],
                "FAILED",
                ACTOR,
                detail={"error": error},
                ended_at=now,
                error=error,
                evidence=a["evidence"] | {"failure": {"at": now, "error": error}},
            )
        if ok:
            self.counts["failed"] += 1
            self.app.emit(
                "FLOW_INSTALL_FAILED",
                "warning",
                request_id=a["request_id"],
                switch=a["scope"]["switch"],
                message=error,
            )
        self.track.pop(a["request_id"], None)

    def _approved(self, conn: sqlite3.Connection, a: dict[str, Any], now: float) -> None:
        cookie, prio = self.cookie(a), self.priority(a)
        with conn:
            claimed = transition(
                conn,
                a["request_id"],
                "APPROVED",
                "APPLYING",
                ACTOR,
                detail={"cookie": hex(cookie), "priority": prio, "switch": a["scope"]["switch"]},
                applying_at=now,
                cookie=hex(cookie),
                priority=prio,
                attempts=1,
            )
        if not claimed:
            return
        a |= {"status": "APPLYING", "applying_at": now, "attempts": 1}
        dp = self._dp(a)
        if dp is None:
            self._fail(conn, a, now, f"switch {a['scope']['switch']} is not connected")
            return
        self.track[a["request_id"]] = {"installed_at": now, "queried_at": 0.0}
        self.install(dp, a)
        self.counts["installed"] += 1
        self.app.emit(
            "FLOW_INSTALLED",
            "info",
            request_id=a["request_id"],
            switch=a["scope"]["switch"],
            cookie=hex(cookie),
            priority=prio,
            duration_s=a["duration_s"],
            message=f"mitigation {a['action_type']} sent to {a['scope']['switch']} "
            f"(awaiting FlowStats verification)",
        )

    def _applying(self, conn: sqlite3.Connection, a: dict[str, Any], now: float) -> None:
        rid = a["request_id"]
        t = self.track.setdefault(rid, {"installed_at": a["applying_at"], "queried_at": 0.0})
        dp = self._dp(a)
        if t.get("error"):
            self._fail(conn, a, now, f"switch refused the rule: {t['error']}")
            return
        if dp is None:
            self._fail(conn, a, now, f"switch {a['scope']['switch']} disconnected")
            return
        if t.get("present") and t["observed_at"] >= t["installed_at"]:
            installed = t["installed_at"]
            with conn:
                ok = transition(
                    conn,
                    rid,
                    "APPLYING",
                    "VERIFIED_ACTIVE",
                    ACTOR,
                    detail={
                        "flow": t["flow"],
                        "verify_latency_s": round(t["observed_at"] - a["applying_at"], 3),
                    },
                    verified_at=t["observed_at"],
                    expires_at=installed + a["duration_s"],
                    evidence=a["evidence"]
                    | {
                        "verify": {
                            "method": "OFPFlowStatsRequest filtered on the action cookie",
                            "at": t["observed_at"],
                            "switch": a["scope"]["switch"],
                            "dpid": a["target_dpid"],
                            "flow": t["flow"],
                            "latency_s": round(t["observed_at"] - a["applying_at"], 3),
                        }
                    },
                )
            if ok:
                self.counts["verified"] += 1
                self.app.emit(
                    "FLOW_VERIFIED",
                    "info",
                    request_id=rid,
                    switch=a["scope"]["switch"],
                    cookie=t["flow"]["cookie"],
                    message="mitigation rule present on the switch",
                )
            t["present"] = None
            return
        if now - a["applying_at"] > VERIFY_TIMEOUT_S:
            self._fail(
                conn, a, now, f"rule not observed on the switch within {VERIFY_TIMEOUT_S:.0f} s"
            )
            return
        if t.get("present") is False and t["observed_at"] > t["installed_at"] + 0.3:
            if a["attempts"] >= MAX_ATTEMPTS:
                self._fail(conn, a, now, f"rule absent after {MAX_ATTEMPTS} attempts")
                return
            with conn:
                conn.execute("UPDATE actions SET attempts=attempts+1 WHERE request_id=?", (rid,))
            t["installed_at"], t["present"] = now, None
            self.install(dp, a)  # same cookie, match and priority: an idempotent replace
            return
        if (
            now - t.get("queried_at", 0.0) >= QUERY_EVERY_S["APPLYING"]
            and now - t["installed_at"] >= 0.2
        ):
            self.query(dp, a, now)

    def _verified_active(self, conn: sqlite3.Connection, a: dict[str, Any], now: float) -> None:
        rid = a["request_id"]
        t = self.track.setdefault(rid, {"installed_at": a["applying_at"], "queried_at": 0.0})
        dp = self._dp(a)
        expires = a["expires_at"]
        if t.get("present") is False:
            observed = t["observed_at"]
            if observed >= expires - 0.5:
                self._gone(conn, a, now, "EXPIRED")
                return
            if dp is None or observed > (a["verified_at"] or 0) + 0.5:
                self._fail(conn, a, now, "rule disappeared before its expiry (switch reconnected?)")
                return
        if t.get("present") and t.get("flow"):
            last = t["flow"]
            if last != a["evidence"].get("last_stats", {}).get("flow"):
                with conn:
                    conn.execute(
                        "UPDATE actions SET evidence=? "
                        "WHERE request_id=? AND status='VERIFIED_ACTIVE'",
                        (
                            json.dumps(
                                a["evidence"]
                                | {"last_stats": {"at": t["observed_at"], "flow": last}}
                            ),
                            rid,
                        ),
                    )
        if dp is None:
            return
        if now > expires + FORCE_AFTER_S and not t.get("forced"):
            t["forced"] = now  # the switch should have removed it: remove it explicitly
            self.delete(dp, a)
        due = QUERY_EVERY_S["VERIFIED_ACTIVE"] if now < expires - 1 else 0.5
        if now - t.get("queried_at", 0.0) >= due:
            self.query(dp, a, now)

    def _rollback_requested(self, conn: sqlite3.Connection, a: dict[str, Any], now: float) -> None:
        rid = a["request_id"]
        t = self.track.setdefault(rid, {"installed_at": a["applying_at"], "queried_at": 0.0})
        dp = self._dp(a)
        if dp is None:
            return  # nothing can be verified while the switch is away: retry
        if not t.get("delete_sent"):
            t["delete_sent"], t["present"] = now, None
            self.delete(dp, a)
            self.app.emit(
                "FLOW_ROLLBACK",
                "info",
                request_id=rid,
                switch=a["scope"]["switch"],
                message="mitigation rollback sent",
            )
        if t.get("present") is False and t["observed_at"] > t["delete_sent"]:
            expired = t["delete_sent"] >= a["expires_at"]
            self._gone(conn, a, now, "EXPIRED" if expired else "ROLLED_BACK")
            return
        if now - t.get("queried_at", 0.0) >= QUERY_EVERY_S["ROLLBACK_REQUESTED"]:
            self.query(dp, a, now)

    def _gone(self, conn: sqlite3.Connection, a: dict[str, Any], now: float, status: str) -> None:
        rid = a["request_id"]
        t = self.track.get(rid, {})
        removed = self.removed.pop(self.cookie(a), None)
        last = a["evidence"].get("last_stats", {}).get("flow") or a["evidence"].get(
            "verify", {}
        ).get("flow")
        evidence = a["evidence"] | {
            "absence": {
                "method": "OFPFlowStatsRequest filtered on the action cookie returned no flow",
                "at": t.get("observed_at", now),
            },
            "removed": removed,
            "packets_dropped": (removed or {}).get(
                "packets_dropped", (last or {}).get("packets_dropped")
            ),
            "forced_delete": bool(t.get("forced")),
        }
        with conn:
            ok = transition(
                conn,
                rid,
                a["status"],
                status,
                ACTOR,
                detail={
                    "packets_dropped": evidence["packets_dropped"],
                    "removed_reason": (removed or {}).get("reason"),
                    "absence_verified_at": evidence["absence"]["at"],
                },
                ended_at=evidence["absence"]["at"],
                evidence=evidence,
            )
        if ok:
            self.counts["expired" if status == "EXPIRED" else "rolled_back"] += 1
            self.app.emit(
                "FLOW_EXPIRED" if status == "EXPIRED" else "FLOW_ROLLED_BACK",
                "info",
                request_id=rid,
                switch=a["scope"]["switch"],
                packets_dropped=evidence["packets_dropped"],
                message=f"mitigation {status.lower().replace('_', ' ')}: absence verified",
            )
        self.track.pop(rid, None)
