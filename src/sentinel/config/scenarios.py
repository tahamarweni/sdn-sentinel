"""Strict schema for config/scenarios.yaml (the 15 mandatory scenarios)."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from sentinel.config.policies import PolicyConfig
from sentinel.config.schema import LabConfig, config_dir

REQUIRED_IDS = (
    *(f"N0{i}" for i in range(1, 4)),
    *(f"A0{i}" for i in range(1, 9)),
    *(f"F0{i}" for i in range(1, 5)),
)
CATEGORY_PREFIX = {"normal": "N", "attack": "A", "failure": "F"}


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Limits(Strict):
    max_duration_s: int = Field(ge=10, le=600)
    max_rate_pps: int = Field(ge=1, le=10_000)
    max_ports_scanned: int = Field(ge=1, le=1024)


class Flow(Strict):
    src: str
    dst: str
    proto: Literal["tcp", "udp", "icmp"]
    port: int | None = Field(default=None, ge=1, le=65535)
    ports_scanned: int | None = Field(default=None, ge=1)


class Expected(Strict):
    verdict: Literal["allow", "deny"] | None = None
    class_: str = Field(alias="class", pattern=r"^[A-Z_]+$")
    detectors: list[str] = Field(default_factory=list)
    action: str | None = None
    no_mitigation: bool = False
    correlation_windows_s: list[int] = Field(default_factory=list)
    reroute_via: str | None = None
    stable_path: bool = False
    sensor_state: Literal["offline"] | None = None


class Fault(Strict):
    kind: Literal["link_down", "switch_down", "switch_flap", "sensor_down"]
    link: str | None = None
    switch: str | None = None
    tunnel: str | None = None
    cycles: int | None = Field(default=None, ge=1, le=10)


class Bounds(Strict):
    duration_s: int = Field(ge=1)
    rate_pps: int = Field(ge=1)


class Scenario(Strict):
    id: str = Field(pattern=r"^[NAF]\d{2}$")
    title: str
    category: Literal["normal", "attack", "failure"]
    phase: int = Field(ge=1, le=7)
    flows: list[Flow] = Field(min_length=1)
    expected: Expected
    measures: list[str] = Field(min_length=1)
    bounds: Bounds
    fault: Fault | None = None
    requires_exception: str | None = None

    @model_validator(mode="after")
    def coherent(self) -> Scenario:
        if not self.id.startswith(CATEGORY_PREFIX[self.category]):
            raise ValueError(f"{self.id}: id prefix does not match category {self.category}")
        if (self.category == "failure") != (self.fault is not None):
            raise ValueError(f"{self.id}: exactly the failure scenarios declare a fault")
        return self


class ScenarioCatalogue(Strict):
    schema_version: Literal[1]
    limits: Limits
    scenarios: list[Scenario]

    def by_id(self, scenario_id: str) -> Scenario:
        return next(s for s in self.scenarios if s.id == scenario_id)

    def check_against(self, lab: LabConfig, policy: PolicyConfig) -> ScenarioCatalogue:
        errors: list[str] = []
        ids = [s.id for s in self.scenarios]
        if sorted(ids) != sorted(REQUIRED_IDS):
            missing = set(REQUIRED_IDS) - set(ids)
            extra = [i for i in ids if i not in REQUIRED_IDS or ids.count(i) > 1]
            errors.append(
                f"catalogue must hold exactly the 15 scenarios (missing "
                f"{sorted(missing)}, unexpected or duplicate {sorted(set(extra))})"
            )
        link_ids = {link.id for link in lab.links}
        tunnels = {t.vm2_iface for t in lab.collection.tunnels}

        for s in self.scenarios:
            if s.bounds.duration_s > self.limits.max_duration_s:
                errors.append(f"{s.id}: duration above the {self.limits.max_duration_s}s limit")
            if s.bounds.rate_pps > self.limits.max_rate_pps:
                errors.append(f"{s.id}: rate above the {self.limits.max_rate_pps} pps limit")
            for f in s.flows:
                for h in (f.src, f.dst):
                    if h not in lab.host_by_name:
                        errors.append(f"{s.id}: unknown host '{h}' (lab hosts only)")
                if f.ports_scanned and f.ports_scanned > self.limits.max_ports_scanned:
                    errors.append(f"{s.id}: scans more than {self.limits.max_ports_scanned} ports")
                if f.proto != "icmp" and f.port is None and f.ports_scanned is None:
                    errors.append(f"{s.id}: {f.proto} flow needs a port or ports_scanned")
                if (
                    s.expected.verdict
                    and f.src in lab.host_by_name
                    and f.dst in lab.host_by_name
                    and f.ports_scanned is None
                ):
                    verdict, _ = policy.evaluate(lab, f.src, f.dst, f.proto, f.port)
                    if verdict != s.expected.verdict:
                        errors.append(
                            f"{s.id}: {f.src}->{f.dst} {f.proto}/{f.port} is {verdict} by "
                            f"policy, scenario expects {s.expected.verdict}"
                        )
            if s.expected.action and s.expected.action not in policy.mitigation.actions:
                errors.append(f"{s.id}: unknown action {s.expected.action}")
            elif s.expected.action and not policy.mitigation.actions[s.expected.action].enabled:
                errors.append(f"{s.id}: action {s.expected.action} is not enabled")
            if s.expected.reroute_via and s.expected.reroute_via not in lab.switch_by_name:
                errors.append(f"{s.id}: unknown switch {s.expected.reroute_via}")
            if s.requires_exception:
                rule = policy.rule_by_id.get(s.requires_exception)
                if rule is None or rule.temporary is None or rule.temporary.scenario != s.id:
                    errors.append(f"{s.id}: {s.requires_exception} is not its temporary exception")
            if f := s.fault:
                if f.kind == "link_down" and f.link not in link_ids:
                    errors.append(f"{s.id}: unknown link {f.link}")
                if f.kind in ("switch_down", "switch_flap") and f.switch not in lab.switch_by_name:
                    errors.append(f"{s.id}: unknown switch {f.switch}")
                if f.kind == "sensor_down" and f.tunnel not in tunnels:
                    errors.append(f"{s.id}: unknown tunnel {f.tunnel}")
        if errors:
            raise ValueError("invalid scenario catalogue:\n  - " + "\n  - ".join(errors))
        return self


def load_scenarios(
    lab: LabConfig, policy: PolicyConfig, path: Path | str | None = None
) -> ScenarioCatalogue:
    path = Path(path or os.environ.get("SENTINEL_SCENARIOS") or config_dir() / "scenarios.yaml")
    with path.open(encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    return ScenarioCatalogue.model_validate(data).check_against(lab, policy)
