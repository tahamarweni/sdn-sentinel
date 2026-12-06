"""Final report export (phase 7, AC7): the 15-scenario coverage, built from the
recorded evidence shipped with the release (`reports/`), as JSON or Markdown."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Literal

from fastapi import APIRouter, HTTPException
from fastapi.responses import PlainTextResponse

from sentinel.api.auth import CurrentPrincipal
from sentinel.config.schema import config_dir
from sentinel.report.coverage import build, markdown

router = APIRouter(prefix="/api/v1/report", tags=["report"])


def reports_dir() -> Path:
    env = os.environ.get("SENTINEL_REPORTS_DIR")
    return Path(env) if env else config_dir().parent / "reports"


@router.get("/coverage", response_model=None)
def coverage(
    _: CurrentPrincipal, format: Literal["json", "md"] = "json"
) -> dict[str, Any] | PlainTextResponse:
    path = reports_dir()
    if not path.is_dir():
        raise HTTPException(503, "no evidence directory shipped with this release")
    rep = build(path)
    if format == "md":
        return PlainTextResponse(
            markdown(rep),
            media_type="text/markdown",
            headers={"Content-Disposition": 'attachment; filename="scenario_coverage.md"'},
        )
    return rep
