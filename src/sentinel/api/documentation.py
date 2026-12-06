"""Documentation API (phase 7): documents, figures, screenshots and evidence
shipped with the release, for the platform's Documentation module."""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import FileResponse, PlainTextResponse

from sentinel.api.auth import CurrentPrincipal
from sentinel.api.settings import Settings, get_settings
from sentinel.config.schema import config_dir
from sentinel.report.docsite import DocSite

router = APIRouter(prefix="/api/v1/docs", tags=["documentation"])

MEDIA = {
    ".json": "application/json",
    ".md": "text/markdown; charset=utf-8",
    ".nft": "text/plain; charset=utf-8",
    ".txt": "text/plain; charset=utf-8",
    ".gz": "application/gzip",
}


def release_root() -> Path:
    env = os.environ.get("SENTINEL_RELEASE_ROOT")
    return Path(env) if env else config_dir().parent


@lru_cache(maxsize=4)
def _site(root: str, repo_url: str, branch: str) -> DocSite:
    return DocSite(Path(root), repo_url, branch)


def get_site(s: Annotated[Settings, Depends(get_settings)]) -> DocSite:
    return _site(str(release_root()), s.repo_url, s.repo_branch)


Site = Annotated[DocSite, Depends(get_site)]


@router.get("")
def index(_: CurrentPrincipal, site: Site) -> dict[str, Any]:
    """Every document, figure, screenshot and evidence file shipped with this release."""
    return site.index()


@router.get("/search")
def search(
    _: CurrentPrincipal, site: Site, q: Annotated[str, Query(min_length=2, max_length=80)]
) -> dict[str, Any]:
    """Full-text search across the documents, by section."""
    results = site.search(q)
    return {"query": q, "results": results, "total": len(results)}


@router.get("/assets/{kind}/{name}")
def asset(
    _: CurrentPrincipal, site: Site, kind: Literal["diagrams", "screenshots"], name: str
) -> FileResponse:
    path = site.asset(kind, name)
    if not path:
        raise HTTPException(404, "unknown figure")
    return FileResponse(
        path, media_type="image/png", headers={"Cache-Control": "private, max-age=300"}
    )


@router.get("/evidence/{name}")
def evidence(_: CurrentPrincipal, site: Site, name: str, download: bool = False) -> FileResponse:
    path = site.evidence(name)
    if not path:
        raise HTTPException(404, "unknown evidence file")
    return FileResponse(
        path,
        media_type=MEDIA.get(path.suffix, "application/octet-stream"),
        filename=name if download or path.suffix == ".gz" else None,
        content_disposition_type="attachment" if download or path.suffix == ".gz" else "inline",
        headers={"X-Content-Type-Options": "nosniff"},
    )


@router.get("/{doc_id}")
def document(_: CurrentPrincipal, site: Site, doc_id: str) -> dict[str, Any]:
    """One document rendered to HTML, with its outline and neighbours in reading order."""
    doc = site.document(doc_id)
    if not doc:
        raise HTTPException(404, "unknown document")
    order = [d.id for d in site.available()]
    i = order.index(doc_id)
    out = {k: v for k, v in doc.items() if k not in ("source", "all_headings")}
    out["previous"] = site.meta(order[i - 1]) if i > 0 else None
    out["next"] = site.meta(order[i + 1]) if i + 1 < len(order) else None
    return out


@router.get("/{doc_id}/source")
def source(_: CurrentPrincipal, site: Site, doc_id: str) -> PlainTextResponse:
    """The Markdown source, as a download."""
    doc = site.document(doc_id)
    if not doc:
        raise HTTPException(404, "unknown document")
    name = Path(doc["path"]).name
    return PlainTextResponse(
        doc["source"],
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{name}"'},
    )
