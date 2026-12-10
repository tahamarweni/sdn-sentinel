"""FastAPI application factory for the SOC platform."""

from __future__ import annotations

import platform
import time
from datetime import UTC, datetime
from typing import Annotated

from fastapi import Depends, FastAPI
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles

from sentinel import __version__
from sentinel.api.auth import CurrentPrincipal, Principal
from sentinel.api.crm import router as crm_router
from sentinel.api.detection import router as detection_router
from sentinel.api.documentation import router as documentation_router
from sentinel.api.incidents import router as incidents_router
from sentinel.api.network import router as network_router
from sentinel.api.report import router as report_router
from sentinel.api.resilience import router as resilience_router
from sentinel.api.security import router as security_router
from sentinel.api.settings import Settings, get_settings

_STARTED = time.monotonic()

SIGNED_OUT_HTML = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Signed out - SDN Sentinel</title>
<style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#f4f6fa;
color:#0f172a;font:16px/1.5 system-ui,sans-serif}main{text-align:center}
a{display:inline-block;margin-top:1rem;padding:.6rem 1.2rem;border-radius:.5rem;
background:#0d9488;color:#ffffff;text-decoration:none;font-weight:600}</style></head>
<body><main><h1>You are signed out</h1><p>Your SDN Sentinel session has ended.</p>
<a href="/">Sign in again</a></main></body></html>"""


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    app = FastAPI(
        title="SDN Sentinel SOC API",
        version=__version__,
        docs_url="/api/docs",
        redoc_url=None,
        openapi_url="/api/openapi.json",
    )
    app.dependency_overrides[get_settings] = lambda: settings

    @app.get("/healthz", tags=["platform"])
    def healthz() -> dict[str, str]:
        """Liveness probe (unauthenticated, reveals nothing)."""
        return {"status": "ok"}

    @app.get("/signed-out", response_class=HTMLResponse, include_in_schema=False)
    def signed_out() -> str:
        return SIGNED_OUT_HTML

    @app.get("/api/v1/me", tags=["identity"])
    def me(principal: CurrentPrincipal) -> Principal:
        """The authenticated user and their role."""
        return principal

    @app.get("/api/v1/platform", tags=["platform"])
    def platform_info(
        _: CurrentPrincipal, s: Annotated[Settings, Depends(get_settings)]
    ) -> dict[str, object]:
        """Build and runtime information about this API instance."""
        return {
            "version": __version__,
            "environment": s.environment,
            "python": platform.python_version(),
            "server_time_utc": datetime.now(UTC).isoformat(),
            "uptime_s": round(time.monotonic() - _STARTED, 1),
            "logout_url": s.logout_url,
        }

    app.include_router(network_router)
    app.include_router(resilience_router)
    app.include_router(security_router)
    app.include_router(detection_router)
    app.include_router(incidents_router)
    app.include_router(crm_router)
    app.include_router(report_router)
    app.include_router(documentation_router)

    dist = settings.web_dist
    if (dist / "index.html").is_file():
        app.mount("/assets", StaticFiles(directory=dist / "assets"), name="assets")

        @app.get("/{path:path}", include_in_schema=False)
        def spa(path: str) -> FileResponse:
            """Single-page app: every non-API route returns index.html."""
            candidate = (dist / path).resolve()
            if path and candidate.is_file() and dist.resolve() in candidate.parents:
                return FileResponse(candidate)
            return FileResponse(dist / "index.html")

    return app


app = create_app()
