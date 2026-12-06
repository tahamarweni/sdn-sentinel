"""Threshold baselines (config/detection.yaml): first matching rule wins."""

from __future__ import annotations

from sentinel.config.detection import DetectionConfig, Rule


def match(features: dict[str, float], cfg: DetectionConfig) -> Rule | None:
    for rule in cfg.rules:
        if all(c.holds(features.get(name, 0.0)) for name, c in rule.all.items()):
            return rule
    return None


def classify(features: dict[str, float], cfg: DetectionConfig) -> str:
    rule = match(features, cfg)
    return rule.class_ if rule else "NORMAL"


def evidence(features: dict[str, float], rule: Rule) -> dict[str, dict[str, float | None]]:
    """The observed values next to the thresholds they crossed."""
    return {
        name: {"observed": features.get(name), "gte": c.gte, "lte": c.lte}
        for name, c in rule.all.items()
    }
