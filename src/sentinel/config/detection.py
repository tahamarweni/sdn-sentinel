"""Schema of config/detection.yaml: feature windows, threshold rules, classes."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from sentinel.config.schema import config_dir


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Condition(Strict):
    gte: float | None = None
    lte: float | None = None

    @model_validator(mode="after")
    def one_bound(self) -> Condition:
        if self.gte is None and self.lte is None:
            raise ValueError("a condition needs gte and/or lte")
        return self

    def holds(self, value: float) -> bool:
        return (self.gte is None or value >= self.gte) and (self.lte is None or value <= self.lte)


class Rule(Strict):
    id: str
    class_: str = Field(alias="class")
    severity: Literal["low", "medium", "high"]
    all: dict[str, Condition] = Field(min_length=1)


class Features(Strict):
    window_s: int = Field(ge=1, le=60)
    lookbacks_s: list[int]
    dedup_window_s: float = Field(gt=0, le=5)
    retention_days: int = Field(ge=1, le=365)


class PolicyEvents(Strict):
    severity: Literal["low", "medium", "high"]
    cooldown_s: int = Field(ge=1)


class Live(Strict):
    cooldown_s: int = Field(ge=1)
    ml_min_probability: float = Field(ge=0, le=1)


class Correlation(Strict):
    min_severity: Literal["low", "medium", "high", "critical"]
    ignore_classes: list[str]
    quiet_close_s: int = Field(ge=10, le=3600)
    escalate_after_alerts: int = Field(ge=2)
    escalate_after_targets: int = Field(ge=2)
    responses: dict[
        str, Literal["ALERT_ONLY", "BLOCK_ICMP_PAIR", "BLOCK_TCP_SOURCE_TO_SERVICE"]
    ] = Field(default_factory=dict)


class DetectionConfig(Strict):
    schema_version: Literal[1]
    features: Features
    classes: list[str]
    rules: list[Rule]
    policy_events: PolicyEvents
    live: Live
    correlation: Correlation

    @model_validator(mode="after")
    def consistent(self) -> DetectionConfig:
        from sentinel.detect.features import FEATURES  # feature catalogue (no cycle at runtime)

        if self.classes[0] != "NORMAL":
            raise ValueError("NORMAL must be the first class")
        for r in self.rules:
            if r.class_ not in self.classes:
                raise ValueError(f"rule {r.id}: unknown class {r.class_}")
            unknown = set(r.all) - set(FEATURES)
            if unknown:
                raise ValueError(f"rule {r.id}: unknown features {sorted(unknown)}")
        if len({r.id for r in self.rules}) != len(self.rules):
            raise ValueError("duplicate rule id")
        if sorted(self.features.lookbacks_s) != [5, 30, 120]:
            raise ValueError("the feature catalogue is built for lookbacks 5/30/120 s")
        return self


def load_detection_config(path: Path | str | None = None) -> DetectionConfig:
    path = Path(
        path or os.environ.get("SENTINEL_DETECTION_CONFIG") or config_dir() / "detection.yaml"
    )
    with path.open(encoding="utf-8") as fh:
        return DetectionConfig.model_validate(yaml.safe_load(fh))
