"""Render the Suricata configuration of the SOC sensor from config/lab.yaml.

The distribution's suricata.yaml (matching the installed Suricata version) is
the base, so application-layer and engine defaults stay correct; only what
belongs to the lab is overridden: protected networks, one AF_PACKET capture
per mirror tunnel, EVE output with community-id, periodic stats (used as the
sensor heartbeat), log directory and rule files.

    python -m sentinel.collector.suricata_conf render OUT.yaml [--et-open]
"""

from __future__ import annotations

import argparse
import ipaddress
from pathlib import Path
from typing import Any

import yaml

from sentinel.config import load_lab_config
from sentinel.config.schema import LabConfig

BASE = Path("/etc/suricata/suricata.yaml")
LOG_DIR = "/var/log/sentinel/suricata"
RULES_DIR = "/etc/sdn-sentinel/suricata"
ET_OPEN = "/var/lib/suricata/rules/suricata.rules"
STATS_INTERVAL_S = 10


def home_net(lab: LabConfig) -> list[str]:
    """Protected networks: every non-simulated zone (EXTERNAL plays the Internet)."""
    nets = [z.subnet for z in lab.zones if not z.simulated]
    return [str(n) for n in ipaddress.collapse_addresses(nets)]


def overrides(lab: LabConfig, et_open: bool) -> dict[str, Any]:
    ifaces = [t.vm2_iface for t in lab.collection.tunnels if t.enabled]
    return {
        "home": "[" + ",".join(home_net(lab)) + "]",
        "default-log-dir": LOG_DIR,
        "stats": {"enabled": True, "interval": STATS_INTERVAL_S},
        "outputs": [
            {
                "eve-log": {
                    "enabled": True,
                    "filetype": "regular",
                    "filename": "eve.json",
                    "community-id": True,
                    "community-id-seed": 0,
                    "types": [
                        {"alert": {"metadata": True, "tagged-packets": False}},
                        {"stats": {"totals": True, "threads": False, "deltas": True}},
                    ],
                }
            }
        ],
        "logging": {
            "default-log-level": "notice",
            "outputs": [
                {"console": {"enabled": False}},
                {"file": {"enabled": True, "level": "info", "filename": f"{LOG_DIR}/suricata.log"}},
                {"syslog": {"enabled": False}},
            ],
        },
        "af-packet": [
            {
                "interface": iface,
                "cluster-id": 90 + i,
                "cluster-type": "cluster_flow",
                "defrag": True,
                "use-mmap": True,
                "tpacket-v3": True,
                "checksum-checks": "no",  # mirrored copies: offloaded checksums are not errors
            }
            for i, iface in enumerate(ifaces)
        ]
        + [{"interface": "default"}],
        "default-rule-path": RULES_DIR,
        "rule-files": [f"{RULES_DIR}/sentinel.rules", *([ET_OPEN] if et_open else [])],
        "pid-file": "/run/sentinel-suricata/suricata.pid",
        "unix-command": {"enabled": False},
    }


def render(lab: LabConfig, base: dict[str, Any], et_open: bool) -> dict[str, Any]:
    o = overrides(lab, et_open)
    cfg = dict(base)
    groups = dict(cfg.get("vars", {}).get("address-groups", {}))
    groups["HOME_NET"] = o.pop("home")
    groups["EXTERNAL_NET"] = "!$HOME_NET"
    cfg["vars"] = {**cfg.get("vars", {}), "address-groups": groups}
    cfg.update(o)
    return cfg


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("command", choices=["render"])
    ap.add_argument("out")
    ap.add_argument("--base", default=str(BASE))
    ap.add_argument("--et-open", action="store_true")
    args = ap.parse_args()
    # BaseLoader keeps every scalar a string: Suricata compares several values
    # literally ("yes", "no", "detection-only", "auto"), which booleans would break.
    base = yaml.load(Path(args.base).read_text(), Loader=yaml.BaseLoader)  # noqa: S506
    cfg = render(load_lab_config(), base, args.et_open)
    text = "%YAML 1.1\n---\n" + yaml.safe_dump(cfg, sort_keys=False, default_flow_style=False)
    Path(args.out).write_text(text)
    print(f"wrote {args.out}: capture on {[a['interface'] for a in cfg['af-packet'][:-1]]}")


if __name__ == "__main__":
    main()
