"""Strict schema for config/policies.yaml, cross-checked against the lab.

Besides structure, the validator enforces the operating rules of spec
sections 4 and 8.3: an ALLOW rule must point at a port the target really
listens on, every rule carries positive or negative conformance probes,
temporary exceptions are disabled at rest, and critical targets resolve.
"""

from __future__ import annotations

import ipaddress
import os
from functools import cached_property
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from sentinel.config.schema import LabConfig, config_dir

Proto = Literal["tcp", "udp", "icmp", "any"]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Range(Strict):
    min: int = Field(ge=0, le=65535)
    max: int = Field(ge=0, le=65535)

    @model_validator(mode="after")
    def ordered(self) -> Range:
        if self.min > self.max:
            raise ValueError(f"range {self.min}..{self.max} is reversed")
        return self

    def __contains__(self, value: int) -> bool:
        return self.min <= value <= self.max


class Priorities(Strict):
    table_miss: Literal[0]
    forwarding: Range
    security: Range
    mitigation: Range

    @model_validator(mode="after")
    def disjoint_and_ordered(self) -> Priorities:
        bands = [self.forwarding, self.security, self.mitigation]
        if self.forwarding.min <= self.table_miss:
            raise ValueError("forwarding priorities must be above the table-miss entry")
        for low, high in zip(bands, bands[1:], strict=False):
            if low.max >= high.min:
                raise ValueError("priority bands must be disjoint and increasing")
        return self


class Tables(Strict):
    ingress: int = Field(ge=0, le=254)
    transport: int = Field(ge=0, le=254)
    egress: int = Field(ge=0, le=254)
    monitoring: int = Field(ge=0, le=254)

    @model_validator(mode="after")
    def increasing(self) -> Tables:
        # OpenFlow goto_table may only move forward.
        order = [self.ingress, self.transport, self.egress, self.monitoring]
        if order != sorted(set(order)):
            raise ValueError("tables must be strictly increasing (goto_table moves forward)")
        return self


class Cookies(Strict):
    prefix_bits: int = Field(ge=4, le=16)
    subsystems: dict[str, int]

    @model_validator(mode="after")
    def unique_prefixes(self) -> Cookies:
        values = list(self.subsystems.values())
        if len(values) != len(set(values)):
            raise ValueError("cookie prefixes must be unique per subsystem")
        for name, v in self.subsystems.items():
            if not 0 < v < 2**self.prefix_bits:
                raise ValueError(
                    f"cookie prefix {name}={v:#x} does not fit {self.prefix_bits} bits"
                )
        return self

    @property
    def shift(self) -> int:
        return 64 - self.prefix_bits

    def cookie(self, subsystem: str, ident: int = 0) -> int:
        """Build a 64-bit cookie: subsystem prefix in the top bits, id below."""
        if ident < 0 or ident >= 2**self.shift:
            raise ValueError(f"cookie id {ident} out of range")
        return (self.subsystems[subsystem] << self.shift) | ident

    def mask(self) -> int:
        return ((2**self.prefix_bits) - 1) << self.shift

    def owner(self, cookie: int) -> str | None:
        prefix = cookie >> self.shift
        return next((n for n, v in self.subsystems.items() if v == prefix), None)


class OpenFlowPolicy(Strict):
    tables: Tables
    priorities: Priorities
    cookies: Cookies


class Temporary(Strict):
    max_ttl_s: int = Field(ge=10, le=3600)
    scenario: str


class Rule(Strict):
    id: str = Field(pattern=r"^FW-\d{3}$")
    owner: str
    priority: int
    action: Literal["allow", "deny"]
    src: list[str] = Field(min_length=1)
    dst: list[str] = Field(min_length=1)
    proto: Proto
    ports: list[int] = Field(default_factory=list)
    log: bool = False
    enabled: bool = True
    temporary: Temporary | None = None
    justification: str = Field(min_length=5)

    @model_validator(mode="after")
    def ports_match_proto(self) -> Rule:
        if self.proto in ("tcp", "udp") and not self.ports:
            raise ValueError(f"{self.id}: {self.proto} rules must list ports")
        if self.proto in ("icmp", "any") and self.ports:
            raise ValueError(f"{self.id}: {self.proto} rules take no ports")
        if any(not 1 <= p <= 65535 for p in self.ports):
            raise ValueError(f"{self.id}: port out of range")
        if self.temporary and self.enabled:
            raise ValueError(f"{self.id}: temporary exceptions must be disabled at rest")
        return self


class Probe(Strict):
    rule: str
    src: str
    dst: str
    proto: Literal["tcp", "udp", "icmp"]
    port: int | None = Field(default=None, ge=1, le=65535)
    expect: Literal["allow", "deny"]

    @model_validator(mode="after")
    def port_matches_proto(self) -> Probe:
        if (self.proto == "icmp") != (self.port is None):
            raise ValueError(f"probe {self.src}->{self.dst}: icmp takes no port, tcp/udp need one")
        return self


class Firewall(Strict):
    default_policy: Literal["drop"]
    accept_established: bool
    log_denied: bool
    rules: list[Rule]
    probes: list[Probe]


class CriticalTargets(Strict):
    hosts: list[str]
    include_gateways: bool
    include_management: bool


class ActionPolicy(Strict):
    enabled: bool


ACTION_NAMES = (
    "ALERT_ONLY",
    "BLOCK_ICMP_PAIR",
    "BLOCK_TCP_SOURCE_TO_SERVICE",
    "RATE_LIMIT",
    "QUARANTINE_HOST",
)


class Mitigation(Strict):
    default_timeout_s: int = Field(ge=5)
    max_timeout_s: int = Field(ge=5, le=60)
    pending_approval_ttl_s: int = Field(ge=30)
    cooldown_s: int = Field(ge=0)
    actions: dict[Literal[ACTION_NAMES], ActionPolicy]

    @model_validator(mode="after")
    def bounded(self) -> Mitigation:
        if self.default_timeout_s > self.max_timeout_s:
            raise ValueError("mitigation default timeout exceeds the maximum")
        missing = set(ACTION_NAMES) - set(self.actions)
        if missing:
            raise ValueError(f"mitigation actions missing: {sorted(missing)}")
        return self


class PolicyConfig(Strict):
    model_config = ConfigDict(extra="forbid", frozen=True, ignored_types=(cached_property,))

    schema_version: Literal[1]
    openflow: OpenFlowPolicy
    firewall: Firewall
    critical_targets: CriticalTargets
    mitigation: Mitigation

    @cached_property
    def rule_by_id(self) -> dict[str, Rule]:
        return {r.id: r for r in self.firewall.rules}

    # ------------------------------------------------------------------ resolution
    @staticmethod
    def resolve(lab: LabConfig, selector: str) -> set[str]:
        """Expand a selector (zone, host or "any") into routed host names."""
        routed = {h.name for h in lab.hosts if not lab.zone_by_name[h.zone].diagnostic}
        if selector == "any":
            return routed
        if selector in lab.zone_by_name:
            return {h.name for h in lab.hosts if h.zone == selector} & routed
        if selector in lab.host_by_name:
            return {selector}
        raise KeyError(selector)

    def critical_ips(self, lab: LabConfig) -> set[ipaddress.IPv4Address]:
        ips = {lab.host_by_name[h].ip for h in self.critical_targets.hosts}
        if self.critical_targets.include_gateways:
            ips |= {z.gateway for z in lab.zones if z.gateway is not None}
        if self.critical_targets.include_management:
            m = lab.management
            ips |= {m.vm1.mgmt_ip, m.vm2.mgmt_ip, m.controller.host}
        return ips

    def evaluate(
        self, lab: LabConfig, src: str, dst: str, proto: str, port: int | None
    ) -> tuple[str, str]:
        """Intended verdict for a flow between two hosts: (allow|deny, rule id).

        Same-zone traffic is switched, not routed, so it never meets r1.
        Rules are matched by descending priority; the default is drop.
        """
        if lab.host_by_name[src].zone == lab.host_by_name[dst].zone:
            return "allow", "intrazone"
        for rule in sorted(self.firewall.rules, key=lambda r: -r.priority):
            if not rule.enabled:
                continue
            srcs = set().union(*(self.resolve(lab, s) for s in rule.src))
            dsts = set().union(*(self.resolve(lab, d) for d in rule.dst))
            if src not in srcs or dst not in dsts:
                continue
            if rule.proto not in ("any", proto):
                continue
            if rule.ports and port not in rule.ports:
                continue
            return rule.action, rule.id
        return "deny", "default"

    # ------------------------------------------------------------------ validation
    def check_against(self, lab: LabConfig) -> PolicyConfig:
        errors: list[str] = []
        pr = self.openflow.priorities
        ids = [r.id for r in self.firewall.rules]
        if len(ids) != len(set(ids)):
            errors.append("duplicate firewall rule id")

        for rule in self.firewall.rules:
            if rule.priority not in pr.security:
                errors.append(f"{rule.id}: priority {rule.priority} outside security band")
            for sel in [*rule.src, *rule.dst]:
                try:
                    self.resolve(lab, sel)
                except KeyError:
                    errors.append(f"{rule.id}: unknown zone or host '{sel}'")
            if rule.action == "allow" and rule.proto in ("tcp", "udp"):
                for d in rule.dst:
                    try:
                        targets = self.resolve(lab, d)
                    except KeyError:
                        continue
                    for t in sorted(targets):
                        listening = lab.host_by_name[t].listening
                        for port in rule.ports:
                            if (rule.proto, port) not in listening:
                                errors.append(
                                    f"{rule.id}: {t} does not listen on {rule.proto}/{port}"
                                )
            if rule.temporary and rule.action != "allow":
                errors.append(f"{rule.id}: temporary entries are exceptions (allow)")

        if any("unknown zone or host" in e for e in errors):
            # Probes cannot be evaluated against unresolvable selectors.
            raise ValueError("invalid policy configuration:\n  - " + "\n  - ".join(errors))

        probed = set()
        for probe in self.firewall.probes:
            for h in (probe.src, probe.dst):
                if h not in lab.host_by_name:
                    errors.append(f"probe: unknown host '{h}'")
            if probe.src not in lab.host_by_name or probe.dst not in lab.host_by_name:
                continue
            if probe.rule != "default" and probe.rule not in self.rule_by_id:
                errors.append(f"probe: unknown rule '{probe.rule}'")
                continue
            verdict, matched = self.evaluate(lab, probe.src, probe.dst, probe.proto, probe.port)
            if verdict != probe.expect or matched != probe.rule:
                rule = self.rule_by_id.get(probe.rule)
                # A disabled temporary rule is probed negatively at rest.
                if not (rule and not rule.enabled and probe.expect == "deny" and verdict == "deny"):
                    errors.append(
                        f"probe {probe.src}->{probe.dst} {probe.proto}/{probe.port}: "
                        f"expected {probe.expect} by {probe.rule}, policy gives "
                        f"{verdict} by {matched}"
                    )
            probed.add(probe.rule)
        for rid in ids:
            if rid not in probed:
                errors.append(f"{rid}: no conformance probe")
        if "default" not in probed:
            errors.append("default policy: no negative conformance probe")

        for h in self.critical_targets.hosts:
            if h not in lab.host_by_name:
                errors.append(f"critical target: unknown host '{h}'")

        if errors:
            raise ValueError("invalid policy configuration:\n  - " + "\n  - ".join(errors))
        return self


def load_policy_config(lab: LabConfig, path: Path | str | None = None) -> PolicyConfig:
    """Load config/policies.yaml and validate it against the lab definition."""
    path = Path(path or os.environ.get("SENTINEL_POLICIES") or config_dir() / "policies.yaml")
    with path.open(encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    return PolicyConfig.model_validate(data).check_against(lab)
