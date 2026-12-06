"""Trained classifier used live by the detector (optional: absent until trained).

The model file is produced by `sentinel.dataset.evaluate` from the development
campaign only. Its metadata (`<model>.json`) records the feature order, the
classes, the campaign it was trained on and its holdout scores, so a running
detector can always say which model produced a prediction.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from sentinel.detect.features import FEATURES

MODEL_DIR = Path("/var/lib/sentinel/models")


def vector(features: dict[str, float], names: list[str] = FEATURES) -> list[float]:
    return [float(features.get(n, 0.0)) for n in names]


class Model:
    def __init__(self, path: Path) -> None:
        import joblib  # optional dependency (extra "ml")

        self.path = path
        self.estimator = joblib.load(path)
        self.meta: dict[str, Any] = json.loads(path.with_suffix(".json").read_text())
        self.features: list[str] = self.meta["features"]
        self.classes: list[str] = [str(c) for c in self.estimator.classes_]
        self.mtime = path.stat().st_mtime

    @property
    def id(self) -> str:
        return str(self.meta.get("model_id", self.path.stem))

    def predict(self, rows: list[dict[str, float]]) -> list[tuple[str, float]]:
        if not rows:
            return []
        proba = self.estimator.predict_proba([vector(r, self.features) for r in rows])
        out = []
        for p in proba:
            i = max(range(len(p)), key=p.__getitem__)
            out.append((self.classes[i], float(p[i])))
        return out


def load_current(directory: Path = MODEL_DIR) -> Model | None:
    target = directory / "current.joblib"
    if not target.exists():
        return None
    return Model(target.resolve())
