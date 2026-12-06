"""Validated configuration: config/lab.yaml, policies.yaml and scenarios.yaml."""

from __future__ import annotations

from dataclasses import dataclass

from sentinel.config.policies import PolicyConfig, load_policy_config
from sentinel.config.scenarios import ScenarioCatalogue, load_scenarios
from sentinel.config.schema import LabConfig, load_lab_config


@dataclass(frozen=True)
class SentinelConfig:
    lab: LabConfig
    policy: PolicyConfig
    scenarios: ScenarioCatalogue


def load_all() -> SentinelConfig:
    """Load the three files and cross-validate them (fails fast on any error)."""
    lab = load_lab_config()
    policy = load_policy_config(lab)
    return SentinelConfig(lab, policy, load_scenarios(lab, policy))


__all__ = [
    "LabConfig",
    "PolicyConfig",
    "ScenarioCatalogue",
    "SentinelConfig",
    "load_all",
    "load_lab_config",
    "load_policy_config",
    "load_scenarios",
]
