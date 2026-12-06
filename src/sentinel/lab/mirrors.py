"""Passive collection on VM1: OVS mirrors into GRE (or VXLAN) tunnels to VM2.

Each mirrored core bridge gets one tunnel port (pinned to the inventory's
mirror port number, output-only) and one OVS mirror selecting every frame on
the bridge. OVS sends a given frame to a mirror at most once per bridge.

Everything is idempotent and re-applied after every fabric build: restarting
Mininet deletes bridges and their mirrors (a V1 failure, spec section 17).
Disabling a sensor removes only the mirror and keeps the tunnel port, so the
"sensor down" fault (F04) is non-destructive and instantly reversible.
"""

from __future__ import annotations

import json
import subprocess
from typing import Any

from sentinel.config.schema import LabConfig, Tunnel

VSCTL = "/usr/bin/ovs-vsctl"


def _vsctl(*args: str, check: bool = True) -> str:
    r = subprocess.run(  # noqa: S603
        [VSCTL, "--timeout=10", *args], capture_output=True, text=True, timeout=15, check=False
    )
    if check and r.returncode != 0:
        raise RuntimeError(f"ovs-vsctl {' '.join(args)}: {r.stderr.strip()}")
    return r.stdout.strip()


def port_name(t: Tunnel) -> str:
    return f"mir-{t.switch}"


def mirror_name(t: Tunnel) -> str:
    return f"sentinel-{t.switch}"


def tunnel_options(lab: LabConfig, t: Tunnel) -> list[str]:
    c = lab.collection
    opts = [
        f"type={c.transport}",
        f"options:remote_ip={lab.management.vm2.mgmt_ip}",
        f"options:key={t.key}",
        f"ofport_request={c.mirror_port}",
    ]
    if c.transport == "vxlan":
        opts.append(f"options:dst_port={c.udp_port}")
    return opts


def ensure_tunnel(lab: LabConfig, t: Tunnel) -> None:
    name = port_name(t)
    _vsctl(
        "--may-exist",
        "add-port",
        t.switch,
        name,
        "--",
        "set",
        "interface",
        name,
        *tunnel_options(lab, t),
    )


def _mirror_uuid(t: Tunnel) -> str | None:
    out = _vsctl("--bare", "--columns=_uuid", "find", "mirror", f"name={mirror_name(t)}")
    return out.split()[0] if out else None


def enable(lab: LabConfig, t: Tunnel) -> bool:
    """Attach the mirror (idempotent). Returns True if it was created."""
    ensure_tunnel(lab, t)
    if _mirror_uuid(t):
        return False
    _vsctl(
        "--",
        "--id=@p",
        "get",
        "port",
        port_name(t),
        "--",
        "--id=@m",
        "create",
        "mirror",
        f"name={mirror_name(t)}",
        "select-all=true",
        "output-port=@p",
        "--",
        "set",
        "bridge",
        t.switch,
        "mirrors=@m",
    )
    return True


def disable(t: Tunnel) -> bool:
    """Detach the mirror; the tunnel port stays. Returns True if one was removed."""
    if not _mirror_uuid(t):
        return False
    _vsctl("clear", "bridge", t.switch, "mirrors")  # unreferenced mirror rows are GC'd
    return True


def status(lab: LabConfig, t: Tunnel) -> dict[str, Any]:
    out: dict[str, Any] = {
        "switch": t.switch,
        "key": t.key,
        "vm2_iface": t.vm2_iface,
        "transport": lab.collection.transport,
        "port": port_name(t),
        "ofport": None,
        "link_state": None,
        "mirror": False,
        "tx_packets": None,
        "tx_bytes": None,
        "error": None,
    }
    try:
        raw = _vsctl(
            "--format=json",
            "--columns=ofport,link_state",
            "list",
            "interface",
            port_name(t),
            check=False,
        )
        if raw:
            row = json.loads(raw)["data"][0]
            out["ofport"] = row[0] if isinstance(row[0], int) else None
            out["link_state"] = row[1] if isinstance(row[1], str) else None
        raw = _vsctl(
            "--format=json", "--columns=statistics", "find", "mirror", f"name={mirror_name(t)}"
        )
        rows = json.loads(raw)["data"] if raw else []
        if rows:
            out["mirror"] = True
            stats = dict(rows[0][0][1]) if rows[0][0][0] == "map" else {}
            out["tx_packets"] = stats.get("tx_packets")
            out["tx_bytes"] = stats.get("tx_bytes")
    except (RuntimeError, ValueError, KeyError, IndexError, OSError) as exc:
        out["error"] = str(exc)[:200]
    return out
