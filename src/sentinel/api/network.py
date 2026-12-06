"""Network endpoints: live topology (controller state) and lab operations.

Reads are open to every authenticated role. Fault injection is restricted to
operators, validated against the inventory, forwarded to the lab agent over
the management network, and written to an append-only audit trail.
"""

from __future__ import annotations

import json
import os
import threading
import time
import urllib.error
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from sentinel.api.auth import CurrentPrincipal, OperatorPrincipal, Principal
from sentinel.config import LabConfig, SentinelConfig, load_all

STATE_DIR = Path(os.environ.get("SENTINEL_STATE_DIR", "/var/lib/sentinel/state"))
AUDIT_LOG = Path(os.environ.get("SENTINEL_AUDIT_LOG", "/var/lib/sentinel/audit/actions.jsonl"))
TOKEN_FILE = Path(os.environ.get("SENTINEL_AGENT_TOKEN_FILE", "/etc/sdn-sentinel/lab-agent.token"))
STALE_AFTER_S = 5.0

router = APIRouter(prefix="/api/v1", tags=["network"])


class LabUnavailable(Exception):
    pass


class LabAgentClient:
    """Minimal client for the lab agent (stdlib only, short timeouts, tiny cache)."""

    def __init__(self, lab: LabConfig) -> None:
        a = lab.management.lab_agent
        self.base = f"http://{a.host}:{a.port}"
        self._cache: dict[str, tuple[float, Any]] = {}
        self._lock = threading.Lock()

    def _token(self) -> str:
        try:
            return TOKEN_FILE.read_text().strip()
        except OSError as exc:
            raise LabUnavailable("lab agent token is not provisioned") from exc

    def call(self, method: str, path: str, body: dict | None = None, timeout: float = 4) -> Any:
        req = urllib.request.Request(  # noqa: S310 (fixed http URL on the management network)
            self.base + path,
            method=method,
            data=json.dumps(body).encode() if body is not None else None,
            headers={
                "Authorization": f"Bearer {self._token()}",
                "Content-Type": "application/json",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
                return json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode(errors="replace")[:300]
            raise HTTPException(exc.code, f"lab agent: {detail}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise LabUnavailable(str(exc)) from exc

    def cached(self, path: str, ttl: float = 1.0) -> Any:
        with self._lock:
            hit = self._cache.get(path)
            if hit and time.monotonic() - hit[0] < ttl:
                return hit[1]
        value = self.call("GET", path)
        with self._lock:
            self._cache[path] = (time.monotonic(), value)
        return value

    def invalidate(self) -> None:
        with self._lock:
            self._cache.clear()


_config: SentinelConfig | None = None
_client: LabAgentClient | None = None


def get_config() -> SentinelConfig:
    global _config
    if _config is None:
        _config = load_all()
    return _config


def get_lab() -> LabConfig:
    return get_config().lab


def get_client() -> LabAgentClient:
    global _client
    if _client is None:
        _client = LabAgentClient(get_lab())
    return _client


Client = Annotated[LabAgentClient, Depends(get_client)]


def audit(principal: Principal, action: str, target: str, outcome: str, **extra: Any) -> None:
    record = {
        "ts": datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "actor": principal.username,
        "role": principal.role.value,
        "action": action,
        "target": target,
        "outcome": outcome,
        **extra,
    }
    AUDIT_LOG.parent.mkdir(parents=True, exist_ok=True)
    with AUDIT_LOG.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, sort_keys=True) + "\n")


def read_topology() -> dict[str, Any]:
    path = STATE_DIR / "topology.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        age = time.time() - path.stat().st_mtime
    except (OSError, ValueError):
        return {"controller_status": "offline", "detail": "no controller state published"}
    data["controller_status"] = "online" if age <= STALE_AFTER_S else "stale"
    data["state_age_s"] = round(age, 1)
    return data


# ---------------------------------------------------------------------- reads
@router.get("/topology")
def topology(_: CurrentPrincipal, client: Client) -> dict[str, Any]:
    """Live fabric: switches, links, hosts, paths and controller events."""
    data = read_topology()
    try:
        data["lab"] = client.cached("/v1/status")
        data["lab_status"] = "online"
    except LabUnavailable as exc:
        data["lab"] = None
        data["lab_status"] = "offline"
        data["lab_detail"] = str(exc)[:200]
    return data


@router.get("/probes/{name}")
def probe(name: str, _: CurrentPrincipal, client: Client, seconds: int = 120) -> dict[str, Any]:
    """Time series of a continuous reachability probe (RTT or loss per sample)."""
    if not name.isalnum():
        raise HTTPException(404, "unknown probe")
    try:
        return client.cached(f"/v1/probes/{name}?seconds={max(10, min(seconds, 600))}", ttl=0.8)
    except LabUnavailable as exc:
        raise HTTPException(503, "lab agent unavailable") from exc


@router.get("/audit")
def audit_trail(_: CurrentPrincipal, limit: int = 50) -> list[dict[str, Any]]:
    """Most recent operator actions (newest first)."""
    try:
        lines = AUDIT_LOG.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    out = []
    for line in reversed(lines[-max(1, min(limit, 500)) :]):
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out


def segmentation_model(cfg: SentinelConfig) -> dict[str, Any]:
    """Static view of the interzone policy: zones, rules and the zone matrix."""
    lab, policy = cfg.lab, cfg.policy
    routed = [z for z in lab.zones if not z.diagnostic]
    zone_of = {h.name: h.zone for h in lab.hosts}
    rules = []
    for r in sorted(policy.firewall.rules, key=lambda r: -r.priority):
        srcs = set().union(*(policy.resolve(lab, x) for x in r.src))
        dsts = set().union(*(policy.resolve(lab, x) for x in r.dst))
        rules.append(
            {
                "id": r.id,
                "owner": r.owner,
                "priority": r.priority,
                "action": r.action,
                "src": r.src,
                "dst": r.dst,
                "proto": r.proto,
                "ports": r.ports,
                "log": r.log,
                "enabled": r.enabled,
                "temporary": r.temporary.model_dump() if r.temporary else None,
                "justification": r.justification,
                "src_zones": sorted({zone_of[h] for h in srcs}),
                "dst_zones": sorted({zone_of[h] for h in dsts}),
                "dst_hosts": sorted(dsts),
            }
        )
    matrix = []
    for a in routed:
        for b in routed:
            if a.name == b.name:
                matrix.append({"src": a.name, "dst": b.name, "mode": "intrazone", "entries": []})
                continue
            entries = [
                {k: r[k] for k in ("id", "action", "proto", "ports", "dst_hosts")}
                for r in rules
                if r["enabled"] and a.name in r["src_zones"] and b.name in r["dst_zones"]
            ]
            for e in entries:
                e["dst_hosts"] = [h for h in e["dst_hosts"] if zone_of[h] == b.name]
            mode = "allow" if any(e["action"] == "allow" for e in entries) else "deny"
            matrix.append({"src": a.name, "dst": b.name, "mode": mode, "entries": entries})
    return {
        "default_policy": policy.firewall.default_policy,
        "zones": [
            {
                "name": z.name,
                "vlan": z.vlan,
                "subnet": str(z.subnet),
                "gateway": str(z.gateway),
                "simulated": z.simulated,
            }
            for z in routed
        ],
        "rules": rules,
        "matrix": matrix,
        "probes": len(policy.firewall.probes),
    }


@router.get("/segmentation")
def segmentation(_: CurrentPrincipal, client: Client) -> dict[str, Any]:
    """Interzone policy, live r1 counters and the latest conformance run."""
    data = segmentation_model(get_config())
    try:
        data["firewall"] = client.cached("/v1/firewall", ttl=2.0)
        data["lab_status"] = "online"
    except LabUnavailable:
        data["firewall"], data["lab_status"] = None, "offline"
    try:
        data["conformance"] = client.cached("/v1/conformance", ttl=2.0)
    except (LabUnavailable, HTTPException):
        data["conformance"] = None
    return data


# ---------------------------------------------------------------------- operations
def same_origin_request(x_sentinel_request: Annotated[str | None, Header()] = None) -> None:
    """CSRF defence in depth: a custom header cannot be sent cross-site without CORS."""
    if x_sentinel_request != "1":
        raise HTTPException(403, "missing X-Sentinel-Request header")


Mutation = Depends(same_origin_request)


class StateChange(BaseModel):
    model_config = ConfigDict(extra="forbid")
    state: Literal["up", "down"]


class PingRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    src: str = Field(max_length=32)
    dst: str = Field(max_length=32)
    count: int = Field(default=5, ge=1, le=10)


def _operate(
    principal: Principal, client: LabAgentClient, kind: str, target: str, body: dict
) -> dict[str, Any]:
    try:
        result = client.call("POST", f"/v1/{kind}/{target}", body, timeout=15)
    except LabUnavailable as exc:
        audit(principal, f"{kind}.{body['state']}", target, "unavailable")
        raise HTTPException(503, "lab agent unavailable") from exc
    except HTTPException as exc:
        audit(principal, f"{kind}.{body['state']}", target, f"rejected:{exc.status_code}")
        raise
    client.invalidate()
    audit(principal, f"{kind}.{body['state']}", target, "applied" if result["changed"] else "noop")
    return result


@router.post("/lab/links/{link_id}", dependencies=[Mutation])
def set_link(
    link_id: str, body: StateChange, principal: OperatorPrincipal, client: Client
) -> dict[str, Any]:
    """Cut or restore an inter-switch link (operators only, audited)."""
    lab = get_lab()
    link = next((lk for lk in lab.links if lk.id == link_id), None)
    if link is None:
        raise HTTPException(404, "unknown link")
    if not link.enabled:
        raise HTTPException(409, "link is disabled in the inventory")
    return _operate(
        principal, client, "links", link_id, {"state": body.state, "actor": principal.username}
    )


@router.post("/lab/switches/{name}", dependencies=[Mutation])
def set_switch(
    name: str, body: StateChange, principal: OperatorPrincipal, client: Client
) -> dict[str, Any]:
    """Fail or restore a switch: all ports down and controller detached (operators only)."""
    if name not in get_lab().switch_by_name:
        raise HTTPException(404, "unknown switch")
    return _operate(
        principal, client, "switches", name, {"state": body.state, "actor": principal.username}
    )


@router.post("/lab/conformance", dependencies=[Mutation])
def run_conformance(principal: OperatorPrincipal, client: Client) -> dict[str, Any]:
    """Re-run every positive and negative policy probe through the real fabric."""
    try:
        result = client.call("POST", "/v1/conformance", {"actor": principal.username}, timeout=90)
    except LabUnavailable as exc:
        raise HTTPException(503, "lab agent unavailable") from exc
    client.invalidate()
    audit(
        principal,
        "conformance.run",
        "policy",
        "done",
        passed=result.get("passed"),
        total=result.get("total"),
    )
    return result


@router.post("/lab/ping", dependencies=[Mutation])
def ping(body: PingRequest, principal: OperatorPrincipal, client: Client) -> dict[str, Any]:
    """Bounded ping between two inventory hosts (operators only)."""
    lab = get_lab()
    if body.src not in lab.host_by_name or body.dst not in lab.host_by_name:
        raise HTTPException(404, "unknown host")
    try:
        result = client.call("POST", "/v1/ping", body.model_dump(), timeout=25)
    except LabUnavailable as exc:
        raise HTTPException(503, "lab agent unavailable") from exc
    audit(principal, "ping", f"{body.src}->{body.dst}", "done", received=result.get("received"))
    return result
