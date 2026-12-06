"""VM2 capture interfaces: one gretap (or VXLAN) device per mirror tunnel.

`setup` runs as root from a systemd one-shot before Suricata starts. It is
idempotent and converges: a device with the wrong parameters is recreated.
Offloads that merge packets (GRO/LRO) are disabled so the IDS sees the frames
as they were mirrored. `read` is unprivileged (sysfs) and used by the
collector for sensor health.

    python -m sentinel.collector.sensors setup
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from sentinel.config import load_lab_config
from sentinel.config.schema import LabConfig, Tunnel

SYS = Path("/sys/class/net")


def _ip(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        ["/usr/sbin/ip", *args], capture_output=True, text=True, timeout=10, check=check
    )


def wanted(lab: LabConfig, t: Tunnel) -> list[str]:
    local, remote = str(lab.management.vm2.mgmt_ip), str(lab.management.vm1.mgmt_ip)
    if lab.collection.transport == "gre":
        return ["type", "gretap", "local", local, "remote", remote, "key", str(t.key)]
    return [
        "type",
        "vxlan",
        "id",
        str(t.key),
        "dstport",
        str(lab.collection.udp_port),
        "local",
        local,
        "remote",
        remote,
        "nolearning",
    ]


def _matches(lab: LabConfig, t: Tunnel) -> bool:
    r = _ip("-d", "-j", "link", "show", t.vm2_iface, check=False)
    if r.returncode != 0:
        return False
    info = json.loads(r.stdout)[0].get("linkinfo", {})
    data = info.get("info_data", {})
    if lab.collection.transport == "gre":
        # iproute2 prints GRE keys in dotted form (key 100 -> "0.0.0.100")
        dotted = ".".join(str(b) for b in t.key.to_bytes(4, "big"))
        return (
            info.get("info_kind") == "gretap"
            and data.get("ikey") in (dotted, str(t.key))
            and data.get("remote") == str(lab.management.vm1.mgmt_ip)
        )
    return info.get("info_kind") == "vxlan" and data.get("id") == t.key


def setup(lab: LabConfig) -> list[str]:
    done = []
    for t in lab.collection.tunnels:
        if not t.enabled:
            continue
        if not _matches(lab, t):
            _ip("link", "del", t.vm2_iface, check=False)
            _ip("link", "add", t.vm2_iface, *wanted(lab, t))
            done.append(f"created {t.vm2_iface}")
        _ip("link", "set", t.vm2_iface, "up")
        if shutil.which("ethtool"):
            subprocess.run(  # noqa: S603
                [
                    shutil.which("ethtool") or "ethtool",
                    "-K",
                    t.vm2_iface,
                    "gro",
                    "off",
                    "lro",
                    "off",
                    "tso",
                    "off",
                    "gso",
                    "off",
                ],
                capture_output=True,
                timeout=10,
                check=False,
            )
        done.append(f"{t.vm2_iface} up ({lab.collection.transport} key {t.key} from {t.switch})")
    return done


def read(iface: str) -> dict[str, Any]:
    """Unprivileged sysfs view of a capture interface."""
    base = SYS / iface
    if not base.exists():
        return {
            "exists": False,
            "up": False,
            "rx_packets": None,
            "rx_bytes": None,
            "rx_dropped": None,
        }

    def num(name: str) -> int | None:
        try:
            return int((base / "statistics" / name).read_text())
        except (OSError, ValueError):
            return None

    try:
        up = bool(int((base / "flags").read_text(), 16) & 0x1)
    except (OSError, ValueError):
        up = False
    return {
        "exists": True,
        "up": up,
        "rx_packets": num("rx_packets"),
        "rx_bytes": num("rx_bytes"),
        "rx_dropped": num("rx_dropped"),
    }


def main() -> None:
    if sys.argv[1:] != ["setup"]:
        raise SystemExit("usage: python -m sentinel.collector.sensors setup")
    for line in setup(load_lab_config()):
        print(line)


if __name__ == "__main__":
    main()
