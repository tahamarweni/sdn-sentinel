"""Router r1: interface plan and nftables ruleset, generated from the config.

The forward chain is a literal translation of config/policies.yaml: default
DROP, established/related accepted, then every enabled rule in descending
priority (first match wins, exactly like PolicyConfig.evaluate). Each rule
carries its id as comment and a counter, so the SOC can show live hits per
rule. Denies are logged with a "SENTINEL" prefix for the policy detector.
"""

from __future__ import annotations

from dataclasses import dataclass

from sentinel.config.policies import PolicyConfig, Rule
from sentinel.config.schema import LabConfig

TABLE = "sentinel"


@dataclass(frozen=True)
class SubInterface:
    name: str
    vlan: int
    zone: str
    address: str  # gateway/prefix


def router_interfaces(lab: LabConfig) -> list[SubInterface]:
    trunk = f"{lab.router.name}-eth0"
    out = []
    for vlan in sorted(lab.router.trunk_vlans):
        z = lab.zone_by_vlan[vlan]
        out.append(
            SubInterface(f"{trunk}.{vlan}", vlan, z.name, f"{z.gateway}/{z.subnet.prefixlen}")
        )
    return out


def router_commands(lab: LabConfig) -> list[str]:
    """Shell commands run inside the r1 namespace (idempotent order)."""
    trunk = f"{lab.router.name}-eth0"
    cmds = [
        f"ip link set {trunk} address {lab.router.mac}",
        f"ip link set {trunk} up",
        "sysctl -qw net.ipv4.ip_forward=1",
        "sysctl -qw net.ipv4.conf.all.rp_filter=1",
        "sysctl -qw net.ipv4.conf.default.rp_filter=1",
        # Proxy ARP is the controller's job; r1 must not answer for others.
        "sysctl -qw net.ipv4.conf.all.proxy_arp=0",
    ]
    for sub in router_interfaces(lab):
        cmds += [
            f"ip link add link {trunk} name {sub.name} type vlan id {sub.vlan}",
            f"ip addr add {sub.address} dev {sub.name}",
            f"ip link set {sub.name} up",
        ]
    return cmds


def _ips(lab: LabConfig, policy: PolicyConfig, selectors: list[str]) -> list[str]:
    hosts = set().union(*(policy.resolve(lab, s) for s in selectors))
    return sorted(
        (str(lab.host_by_name[h].ip) for h in hosts), key=lambda ip: tuple(map(int, ip.split(".")))
    )


def _set(values: list[str] | list[int]) -> str:
    return "{ " + ", ".join(str(v) for v in values) + " }"


LOG_LIMIT = "limit rate 20/second burst 40 packets"


def _logged(match: str, prefix: str, verdict: str, comment: str) -> list[str]:
    """A rate-limited log rule (no verdict, falls through) followed by the verdict.

    `limit` is a match: placing it in the verdict rule would make packets
    above the rate skip the verdict, so logging gets its own rule.
    """
    lead = f"{match} " if match else ""
    return [
        f'{lead}{LOG_LIMIT} log prefix "{prefix} " comment "{comment}-log"',
        f'{lead}counter {verdict} comment "{comment}"',
    ]


def render_rule(lab: LabConfig, policy: PolicyConfig, rule: Rule) -> list[str]:
    parts = [
        f"ip saddr {_set(_ips(lab, policy, rule.src))}",
        f"ip daddr {_set(_ips(lab, policy, rule.dst))}",
    ]
    if rule.proto == "icmp":
        parts.append("meta l4proto icmp")
    elif rule.proto in ("tcp", "udp"):
        parts.append(f"{rule.proto} dport {_set(sorted(rule.ports))}")
    match = " ".join(parts)
    verdict = "drop" if rule.action == "deny" else "accept"
    log = rule.log or (rule.action == "deny" and policy.firewall.log_denied)
    if log:
        tag = "DROP" if rule.action == "deny" else "ALLOW"
        return _logged(match, f"SENTINEL {rule.id} {tag}", verdict, rule.id)
    return [f'{match} counter {verdict} comment "{rule.id}"']


def render_ruleset(lab: LabConfig, policy: PolicyConfig) -> str:
    fw = policy.firewall
    subs = router_interfaces(lab)
    rules = sorted((r for r in fw.rules if r.enabled), key=lambda r: -r.priority)
    lines = [
        "# Generated from config/policies.yaml - do not edit by hand.",
        f"table inet {TABLE}",
        f"delete table inet {TABLE}",
        f"table inet {TABLE} {{",
        "  chain input {",
        "    type filter hook input priority filter; policy drop;",
        '    ct state established,related accept comment "established"',
        '    iifname "lo" accept',
        # Hosts may ping their own gateway (diagnostics); nothing else reaches r1.
    ]
    for sub in subs:
        gw = sub.address.split("/")[0]
        lines.append(
            f'    iifname "{sub.name}" ip daddr {gw} meta l4proto icmp counter accept '
            f'comment "gateway-icmp-{sub.vlan}"'
        )
    lines += [
        '    counter drop comment "input-default"',
        "  }",
        "  chain forward {",
        "    type filter hook forward priority filter; policy drop;",
    ]
    if fw.accept_established:
        lines.append('    ct state established,related counter accept comment "established"')
    lines.append('    ct state invalid counter drop comment "invalid"')
    # Anti-spoofing: a sub-interface only sources its own zone's subnet.
    for sub in subs:
        subnet = lab.zone_by_vlan[sub.vlan].subnet
        lines += [
            "    " + ln
            for ln in _logged(
                f'iifname "{sub.name}" ip saddr != {subnet}',
                "SENTINEL SPOOF DROP",
                "drop",
                f"antispoof-{sub.vlan}",
            )
        ]
    for rule in rules:
        lines += ["    " + ln for ln in render_rule(lab, policy, rule)]
    if fw.log_denied:
        lines += ["    " + ln for ln in _logged("", "SENTINEL default DROP", "drop", "default")]
    else:
        lines.append('    counter drop comment "default"')
    lines += [
        "  }",
        "  chain output {",
        "    type filter hook output priority filter; policy accept;",
        "  }",
        "}",
    ]
    return "\n".join(lines) + "\n"


def parse_counters(nft_json: dict) -> dict[str, dict[str, int]]:
    """{comment: {packets, bytes}} from `nft -j list table inet sentinel`."""
    out: dict[str, dict[str, int]] = {}
    for item in nft_json.get("nftables", []):
        rule = item.get("rule")
        if not rule or "comment" not in rule:
            continue
        for expr in rule.get("expr", []):
            if "counter" in expr:
                c = expr["counter"]
                entry = out.setdefault(rule["comment"], {"packets": 0, "bytes": 0})
                entry["packets"] += c.get("packets", 0)
                entry["bytes"] += c.get("bytes", 0)
    return out
