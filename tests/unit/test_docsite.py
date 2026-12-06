"""Documentation module (phase 7): rendering, link resolution, search and file access."""

from __future__ import annotations

import re
from pathlib import Path

from fastapi.testclient import TestClient

from sentinel.api.app import create_app
from sentinel.api.settings import Settings
from sentinel.report.docsite import CATALOG, DocSite, slugify

ROOT = Path(__file__).resolve().parents[2]
REPO = "https://github.com/example/sdn-sentinel"


def site() -> DocSite:
    return DocSite(ROOT, REPO)


def test_catalog_documents_exist_and_render() -> None:
    s = site()
    assert [d.id for d in s.available()] == [d.id for d in CATALOG]
    for entry in CATALOG:
        doc = s.document(entry.id)
        assert doc and doc["title"] and doc["summary"] and doc["html"]
        assert doc["reading_min"] >= 1
        assert "<h1" not in doc["html"]  # the title is shown by the reader


def test_every_link_resolves_to_a_route_an_asset_or_the_repository() -> None:
    s = site()
    for entry in CATALOG:
        body = s.document(entry.id)["html"]  # type: ignore[index]
        for url in re.findall(r'(?:href|src)="([^"]+)"', body):
            assert url != "#", f"unresolved link in {entry.id}"
            if url.startswith("/docs#"):
                continue  # a section of the documentation hub
            if url.startswith("/docs/"):
                assert url.split("/")[2].split("#")[0] in {d.id for d in CATALOG}
            elif url.startswith("/api/v1/docs/"):
                kind, name = url.split("/")[-2:]
                assert s.evidence(name) if kind == "evidence" else s.asset(kind, name), url
            else:
                assert url.startswith(("#", "https://", "http://", "mailto:")), url


def test_heading_anchors_are_github_compatible_and_unique() -> None:
    assert slugify("7. Tests") == "7-tests"
    assert slugify("Phase 6: incident response") == "phase-6-incident-response"
    doc = site().document("resilience-lab")
    anchors = [h["anchor"] for h in doc["all_headings"]]  # type: ignore[index]
    assert "7-tests" in anchors and len(anchors) == len(set(anchors))
    for a in anchors:
        assert f'id="{a}"' in doc["html"] or a == anchors[0]  # type: ignore[index]


def test_raw_html_and_script_links_are_neutralised(tmp_path: Path) -> None:
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "final_report.md").write_text(
        "# T\n\nIntro.\n\n<script>alert(1)</script>\n\n[x](javascript:alert(1)) "
        "[y](../src/sentinel/api/app.py) [z](../../etc/passwd)\n"
    )
    doc = DocSite(tmp_path, REPO).document("final-report")
    assert doc and "<script>" not in doc["html"] and "&lt;script&gt;" in doc["html"]
    assert 'href="javascript:' not in doc["html"]
    assert f'href="{REPO}/blob/main/src/sentinel/api/app.py"' in doc["html"]
    assert "etc/passwd" not in doc["html"]


def test_search_points_to_existing_sections() -> None:
    s = site()
    results = s.search("hard timeout")
    assert results
    for r in results:
        doc = s.document(r["doc_id"])
        assert r["anchor"] == "" or f'id="{r["anchor"]}"' in doc["html"]  # type: ignore[index]
        assert "hard" in r["snippet"].lower()


def test_api_serves_index_documents_and_only_shipped_files() -> None:
    client = TestClient(
        create_app(Settings(environment="development", dev_identity="prof:viewers"))
    )
    index = client.get("/api/v1/docs").json()
    assert index["totals"]["documents"] == len(CATALOG)
    assert len(index["diagrams"]) == 6 and index["evidence"]
    doc = client.get("/api/v1/docs/final-report").json()
    assert doc["next"]["id"] == "demo-guide" and doc["previous"]["id"] == "overview"
    assert "source" not in doc
    src = client.get("/api/v1/docs/final-report/source")
    assert src.status_code == 200 and src.text.startswith("# ")
    assert client.get(index["diagrams"][0]["url"]).headers["content-type"] == "image/png"
    assert client.get(index["evidence"][0]["url"]).status_code == 200
    for bad in (
        "/api/v1/docs/assets/diagrams/..%2F..%2Fpyproject.toml",
        "/api/v1/docs/assets/other/x.png",
        "/api/v1/docs/evidence/..%2Fpyproject.toml",
        "/api/v1/docs/evidence/.hidden.json",
        "/api/v1/docs/unknown",
    ):
        assert client.get(bad).status_code in (404, 422), bad
    assert client.get("/api/v1/docs/search", params={"q": "a"}).status_code == 422
