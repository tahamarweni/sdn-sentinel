"""Client Relationship Management (CRM): the SOC's customers and their exposure.

The platform is operated as a managed SOC. Each client owns network zones and
lab hosts; an incident concerns a client when it targets one of the client's
zones or hosts, or when one of the client's hosts is its source. The CRM joins
that relationship data with the live incident store, so an account manager
sees which customers are affected right now and keeps a log of every contact.

Storage is a separate SQLite database written only by the API (the event store
stays single-writer: the collector). Reads are open to every authenticated
user; changes are for operators only, behind the CSRF header, and audited.
"""

from __future__ import annotations

import json
import os
import sqlite3
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Annotated, Any, Literal

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field, field_validator

from sentinel.api.auth import CurrentPrincipal, OperatorPrincipal, Principal
from sentinel.api.network import Mutation, audit, get_config
from sentinel.collector import db as event_db

router = APIRouter(prefix="/api/v1/crm", tags=["crm"])

CRM_DB = Path(os.environ.get("SENTINEL_CRM_DB", "/var/lib/sentinel/db/crm.db"))
WINDOW_S = 30 * 86400

Tier = Literal["GOLD", "SILVER", "BRONZE"]
Status = Literal["ACTIVE", "ONBOARDING", "PROSPECT", "CHURNED"]
Kind = Literal["CALL", "EMAIL", "MEETING", "NOTE", "INCIDENT_NOTICE"]
EMAIL = r"^[^@\s]+@[^@\s]+\.[^@\s]+$"
SLA_RESPONSE_MIN = {"GOLD": 15, "SILVER": 60, "BRONZE": 240}

SCHEMA = """
CREATE TABLE IF NOT EXISTS clients (
    client_id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE COLLATE NOCASE,
    sector TEXT NOT NULL,
    tier TEXT NOT NULL,
    status TEXT NOT NULL,
    contact_name TEXT NOT NULL,
    contact_email TEXT NOT NULL,
    contact_phone TEXT,
    zones TEXT NOT NULL DEFAULT '[]',
    assets TEXT NOT NULL DEFAULT '[]',
    contract_value_eur INTEGER NOT NULL DEFAULT 0,
    notes TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    created_by TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS interactions (
    interaction_id INTEGER PRIMARY KEY AUTOINCREMENT,
    client_id INTEGER NOT NULL REFERENCES clients(client_id) ON DELETE CASCADE,
    ts REAL NOT NULL,
    kind TEXT NOT NULL,
    summary TEXT NOT NULL,
    incident_id TEXT,
    author TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS interactions_client ON interactions(client_id, ts DESC);
"""

# Demo accounts created once, when the database is first initialised.
SEED: list[dict[str, Any]] = [
    {
        "name": "Northwind Retail",
        "sector": "Retail & e-commerce",
        "tier": "GOLD",
        "status": "ACTIVE",
        "contact_name": "Amira Ben Salah",
        "contact_email": "amira.bensalah@northwind.example",
        "contact_phone": "+216 71 000 101",
        "zones": ["DMZ"],
        "assets": ["web1", "dns1"],
        "contract_value_eur": 48000,
        "notes": "Public storefront and DNS hosted in our DMZ. "
        "24/7 monitoring, 15-minute response SLA.",
        "log": [("MEETING", "Quarterly security review: storefront hardening plan agreed.", 20)],
    },
    {
        "name": "Helios Health Clinics",
        "sector": "Healthcare",
        "tier": "GOLD",
        "status": "ACTIVE",
        "contact_name": "Dr. Karim Haddad",
        "contact_email": "k.haddad@helios-health.example",
        "contact_phone": "+216 71 000 202",
        "zones": ["SERVERS"],
        "assets": ["app1", "db1", "backup1"],
        "contract_value_eur": 62000,
        "notes": "Patient records application and database. "
        "Any data-exfiltration alert must be notified immediately.",
        "log": [
            ("CALL", "Onboarding call: confirmed escalation contacts and maintenance windows.", 45),
            ("EMAIL", "Sent monthly SOC report (no critical incident).", 10),
        ],
    },
    {
        "name": "Atlas Consulting",
        "sector": "Professional services",
        "tier": "SILVER",
        "status": "ACTIVE",
        "contact_name": "Sofia Trabelsi",
        "contact_email": "sofia.trabelsi@atlas-consulting.example",
        "contact_phone": "+216 71 000 303",
        "zones": ["USERS"],
        "assets": ["u1", "u2", "u3"],
        "contract_value_eur": 18000,
        "notes": "Employee workstations. "
        "Endpoint compromise is the main risk (scans, brute force from inside).",
        "log": [("NOTE", "Asked for phishing-awareness training quote.", 5)],
    },
    {
        "name": "Orion Logistics",
        "sector": "Transport & logistics",
        "tier": "BRONZE",
        "status": "PROSPECT",
        "contact_name": "Youssef Mansour",
        "contact_email": "y.mansour@orion-logistics.example",
        "contact_phone": None,
        "zones": [],
        "assets": [],
        "contract_value_eur": 9000,
        "notes": "Evaluating a managed SOC offer for its warehouse network. Demo scheduled.",
        "log": [("MEETING", "Discovery meeting: presented the SDN Sentinel platform.", 3)],
    },
]


# ---------------------------------------------------------------------- storage
def _init(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA)
    if conn.execute("SELECT count(*) FROM clients").fetchone()[0]:
        return
    now = time.time()
    for c in SEED:
        cur = conn.execute(
            "INSERT INTO clients(name, sector, tier, status, contact_name, contact_email, "
            "contact_phone, zones, assets, contract_value_eur, notes, created_at, updated_at, "
            "created_by) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                c["name"], c["sector"], c["tier"], c["status"], c["contact_name"],
                c["contact_email"], c["contact_phone"], json.dumps(c["zones"]),
                json.dumps(c["assets"]), c["contract_value_eur"], c["notes"],
                now - 60 * 86400, now - 60 * 86400, "seed",
            ),
        )  # fmt: skip
        for kind, summary, days_ago in c["log"]:
            conn.execute(
                "INSERT INTO interactions(client_id, ts, kind, summary, author) VALUES (?,?,?,?,?)",
                (cur.lastrowid, now - days_ago * 86400, kind, summary, "seed"),
            )


@contextmanager
def crm_db() -> Iterator[sqlite3.Connection]:
    CRM_DB.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(CRM_DB, timeout=10, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=5000")
    try:
        with conn:
            _init(conn)
        yield conn
    finally:
        conn.close()


def _client(row: sqlite3.Row) -> dict[str, Any]:
    d = dict(row)
    d["zones"] = json.loads(d["zones"])
    d["assets"] = json.loads(d["assets"])
    d["sla_response_min"] = SLA_RESPONSE_MIN[d["tier"]]
    return d


# ---------------------------------------------------------------------- incidents
def _recent_incidents(since: float) -> list[dict[str, Any]]:
    """Incidents active in the window (read-only; empty if the event store is absent)."""
    if not event_db.DB_PATH.exists():
        return []
    conn = event_db.connect(readonly=True)
    try:
        rows = conn.execute(
            "SELECT incident_id, classification, src_ip, src_host, target_zone, targets, "
            "severity, state, opened_at, last_alert_at, closed_at, alert_count, is_synthetic "
            "FROM incidents WHERE last_alert_at >= ? OR state != 'CLOSED' "
            "ORDER BY last_alert_at DESC LIMIT 2000",
            (since,),
        ).fetchall()
    except sqlite3.Error:
        return []
    finally:
        conn.close()
    out = []
    for r in rows:
        d = dict(r)
        d["targets"] = json.loads(d["targets"] or "[]")
        d["is_synthetic"] = bool(d["is_synthetic"])
        out.append(d)
    return out


def _relation(client: dict[str, Any], inc: dict[str, Any], host_ips: dict[str, str]) -> str | None:
    """Why an incident concerns a client: 'target' (attacked) or 'source' (their host attacks)."""
    ips = {host_ips[h] for h in client["assets"] if h in host_ips}
    if inc["src_host"] in client["assets"] or (inc["src_ip"] and inc["src_ip"] in ips):
        return "source"
    if inc["target_zone"] in client["zones"] or ips.intersection(inc["targets"]):
        return "target"
    return None


def _host_ips() -> dict[str, str]:
    return {h.name: str(h.ip) for h in get_config().lab.hosts}


def _health(open_n: int, critical_open: bool, status: str) -> str:
    if status in ("PROSPECT", "CHURNED"):
        return "n/a"
    if critical_open:
        return "critical"
    return "at_risk" if open_n else "healthy"


def _enrich(
    clients: list[dict[str, Any]], incidents: list[dict[str, Any]], last: dict[int, float]
) -> None:
    host_ips = _host_ips()
    for c in clients:
        related = [i for i in incidents if _relation(c, i, host_ips)]
        open_ = [i for i in related if i["state"] != "CLOSED"]
        c["open_incidents"] = len(open_)
        c["incidents_30d"] = len(related)
        c["last_incident_at"] = max((i["last_alert_at"] for i in related), default=None)
        c["last_contact_at"] = last.get(c["client_id"])
        c["health"] = _health(
            len(open_), any(i["severity"] in ("critical", "high") for i in open_), c["status"]
        )


# ---------------------------------------------------------------------- models
class ClientIn(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    name: str = Field(min_length=2, max_length=80)
    sector: str = Field(min_length=2, max_length=60)
    tier: Tier = "SILVER"
    status: Status = "PROSPECT"
    contact_name: str = Field(min_length=2, max_length=80)
    contact_email: str = Field(max_length=120, pattern=EMAIL)
    contact_phone: str | None = Field(default=None, max_length=30)
    zones: list[str] = Field(default_factory=list, max_length=10)
    assets: list[str] = Field(default_factory=list, max_length=30)
    contract_value_eur: int = Field(default=0, ge=0, le=10_000_000)
    notes: str = Field(default="", max_length=1000)

    @field_validator("contact_phone")
    @classmethod
    def blank_phone(cls, v: str | None) -> str | None:
        return v or None


class ClientPatch(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    name: str | None = Field(default=None, min_length=2, max_length=80)
    sector: str | None = Field(default=None, min_length=2, max_length=60)
    tier: Tier | None = None
    status: Status | None = None
    contact_name: str | None = Field(default=None, min_length=2, max_length=80)
    contact_email: str | None = Field(default=None, max_length=120, pattern=EMAIL)
    contact_phone: str | None = Field(default=None, max_length=30)
    zones: list[str] | None = Field(default=None, max_length=10)
    assets: list[str] | None = Field(default=None, max_length=30)
    contract_value_eur: int | None = Field(default=None, ge=0, le=10_000_000)
    notes: str | None = Field(default=None, max_length=1000)


class InteractionIn(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    kind: Kind
    summary: str = Field(min_length=2, max_length=500)
    incident_id: str | None = Field(default=None, max_length=64, pattern=r"^[A-Za-z0-9_.:-]+$")


def _check_scope(zones: list[str] | None, assets: list[str] | None) -> None:
    lab = get_config().lab
    known_zones = {z.name for z in lab.zones if not z.diagnostic}
    known_hosts = {h.name for h in lab.hosts if h.zone in known_zones}
    if zones is not None and (bad := sorted(set(zones) - known_zones)):
        raise HTTPException(422, f"unknown zone(s): {', '.join(bad)}")
    if assets is not None and (bad := sorted(set(assets) - known_hosts)):
        raise HTTPException(422, f"unknown host(s): {', '.join(bad)}")


def _get(conn: sqlite3.Connection, client_id: int) -> sqlite3.Row:
    row = conn.execute("SELECT * FROM clients WHERE client_id=?", (client_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "client not found")
    return row


def _last_contacts(conn: sqlite3.Connection) -> dict[int, float]:
    return {
        r[0]: r[1]
        for r in conn.execute("SELECT client_id, max(ts) FROM interactions GROUP BY client_id")
    }


# ---------------------------------------------------------------------- reads
@router.get("/clients")
def list_clients(_: CurrentPrincipal) -> dict[str, Any]:
    """Every client with live exposure (open incidents, 30-day history) and KPIs."""
    with crm_db() as conn:
        clients = [_client(r) for r in conn.execute("SELECT * FROM clients ORDER BY name")]
        last = _last_contacts(conn)
    _enrich(clients, _recent_incidents(time.time() - WINDOW_S), last)
    active = [c for c in clients if c["status"] in ("ACTIVE", "ONBOARDING")]
    return {
        "clients": clients,
        "kpis": {
            "clients": len(clients),
            "active": len(active),
            "prospects": sum(c["status"] == "PROSPECT" for c in clients),
            "affected_now": sum(c["open_incidents"] > 0 for c in active),
            "contract_value_eur": sum(c["contract_value_eur"] for c in active),
            "pipeline_value_eur": sum(
                c["contract_value_eur"] for c in clients if c["status"] == "PROSPECT"
            ),
        },
    }


@router.get("/catalog")
def catalog(_: CurrentPrincipal) -> dict[str, Any]:
    """Zones and hosts that can be assigned to a client."""
    lab = get_config().lab
    zones = [z for z in lab.zones if not z.diagnostic]
    names = {z.name for z in zones}
    return {
        "zones": [{"name": z.name, "subnet": str(z.subnet), "vlan": z.vlan} for z in zones],
        "hosts": [
            {"name": h.name, "zone": h.zone, "ip": str(h.ip), "role": h.role}
            for h in lab.hosts
            if h.zone in names
        ],
        "tiers": SLA_RESPONSE_MIN,
    }


@router.get("/clients/{client_id}")
def client_detail(client_id: int, _: CurrentPrincipal) -> dict[str, Any]:
    """A client, its contact log and every incident that concerns it (30 days)."""
    with crm_db() as conn:
        client = _client(_get(conn, client_id))
        log = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM interactions WHERE client_id=? ORDER BY ts DESC LIMIT 200",
                (client_id,),
            )
        ]
        last = _last_contacts(conn)
    incidents = _recent_incidents(time.time() - WINDOW_S)
    _enrich([client], incidents, last)
    host_ips = _host_ips()
    related = []
    for i in incidents:
        rel = _relation(client, i, host_ips)
        if rel:
            related.append(i | {"relation": rel})
    notified = {e["incident_id"] for e in log if e["incident_id"]}
    for i in related:
        i["notified"] = i["incident_id"] in notified
    return {
        "client": client,
        "interactions": log,
        "incidents": related[:100],
        "assets": [{"name": h, "ip": host_ips.get(h)} for h in client["assets"]],
    }


# ---------------------------------------------------------------------- writes
def _audit(p: Principal, action: str, target: str, **extra: Any) -> None:
    audit(p, f"crm.{action}", target, "ok", **extra)


@router.post("/clients", status_code=201, dependencies=[Mutation])
def create_client(body: ClientIn, principal: OperatorPrincipal) -> dict[str, Any]:
    _check_scope(body.zones, body.assets)
    now = time.time()
    with crm_db() as conn:
        try:
            with conn:
                cur = conn.execute(
                    "INSERT INTO clients(name, sector, tier, status, contact_name, contact_email, "
                    "contact_phone, zones, assets, contract_value_eur, notes, created_at, "
                    "updated_at, created_by) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        body.name, body.sector, body.tier, body.status, body.contact_name,
                        str(body.contact_email), body.contact_phone,
                        json.dumps(sorted(set(body.zones))), json.dumps(sorted(set(body.assets))),
                        body.contract_value_eur, body.notes, now, now, principal.username,
                    ),
                )  # fmt: skip
        except sqlite3.IntegrityError as exc:
            raise HTTPException(409, "a client with this name already exists") from exc
        client = _client(_get(conn, cur.lastrowid))
    _audit(principal, "client.create", body.name)
    return client


@router.patch("/clients/{client_id}", dependencies=[Mutation])
def update_client(
    client_id: int, body: ClientPatch, principal: OperatorPrincipal
) -> dict[str, Any]:
    changes = body.model_dump(exclude_unset=True)
    if not changes:
        raise HTTPException(422, "nothing to update")
    for k in ("name", "sector", "tier", "status", "contact_name", "contact_email"):
        if k in changes and changes[k] is None:
            raise HTTPException(422, f"{k} cannot be empty")
    _check_scope(changes.get("zones"), changes.get("assets"))
    for k in ("zones", "assets"):
        if k in changes:
            changes[k] = json.dumps(sorted(set(changes[k] or [])))
    if "contact_email" in changes:
        changes["contact_email"] = str(changes["contact_email"])
    if "contact_phone" in changes:
        changes["contact_phone"] = changes["contact_phone"] or None
    changes["updated_at"] = time.time()
    cols = ", ".join(f"{k}=?" for k in changes)
    with crm_db() as conn:
        _get(conn, client_id)
        try:
            with conn:
                conn.execute(
                    f"UPDATE clients SET {cols} WHERE client_id=?",  # noqa: S608 (fixed column names)
                    (*changes.values(), client_id),
                )
        except sqlite3.IntegrityError as exc:
            raise HTTPException(409, "a client with this name already exists") from exc
        client = _client(_get(conn, client_id))
    _audit(principal, "client.update", client["name"], fields=sorted(changes))
    return client


@router.delete("/clients/{client_id}", dependencies=[Mutation])
def delete_client(client_id: int, principal: OperatorPrincipal) -> dict[str, Any]:
    with crm_db() as conn:
        name = _get(conn, client_id)["name"]
        with conn:
            conn.execute("DELETE FROM clients WHERE client_id=?", (client_id,))
    _audit(principal, "client.delete", name)
    return {"deleted": client_id}


@router.post("/clients/{client_id}/interactions", status_code=201, dependencies=[Mutation])
def add_interaction(
    client_id: int, body: InteractionIn, principal: OperatorPrincipal
) -> dict[str, Any]:
    with crm_db() as conn:
        name = _get(conn, client_id)["name"]
        with conn:
            cur = conn.execute(
                "INSERT INTO interactions(client_id, ts, kind, summary, incident_id, author) "
                "VALUES (?,?,?,?,?,?)",
                (client_id, time.time(), body.kind, body.summary, body.incident_id,
                 principal.username),
            )  # fmt: skip
        row = conn.execute(
            "SELECT * FROM interactions WHERE interaction_id=?", (cur.lastrowid,)
        ).fetchone()
    _audit(principal, "interaction.add", name, kind=body.kind, incident_id=body.incident_id)
    return dict(row)


@router.get("/interactions")
def recent_interactions(
    _: CurrentPrincipal, limit: Annotated[int, Query(ge=1, le=200)] = 30
) -> list[dict[str, Any]]:
    """Latest contacts across all clients (activity feed)."""
    with crm_db() as conn:
        return [
            dict(r)
            for r in conn.execute(
                "SELECT i.*, c.name AS client_name FROM interactions i "
                "JOIN clients c USING(client_id) ORDER BY i.ts DESC LIMIT ?",
                (limit,),
            )
        ]
