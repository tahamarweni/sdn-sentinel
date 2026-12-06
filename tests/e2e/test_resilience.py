"""End-to-end: an operator runs F01 from the Resilience Lab and gets a measured
PASS (reroute via s6, no loop, return to s0); the viewer can read results but
cannot launch or restore anything."""

from __future__ import annotations

import re

import pytest

from tests.e2e.test_public_login import ACCOUNTS_FILE, PUBLIC_URL, load_accounts, login
from tests.e2e.test_segmentation import browser, kpi

playwright = pytest.importorskip("playwright.sync_api")
expect = playwright.expect

pytestmark = pytest.mark.skipif(
    not (PUBLIC_URL and ACCOUNTS_FILE), reason="deployed-platform E2E settings not provided"
)


def test_viewer_reads_but_cannot_launch() -> None:
    with playwright.sync_playwright() as p:
        b = browser(p)
        page = b.new_page(viewport={"width": 1600, "height": 1000})
        login(page, "professor", load_accounts()["professor"])
        page.goto(PUBLIC_URL + "/resilience")
        expect(page.get_by_role("heading", name="Resilience Lab")).to_be_visible(timeout=20_000)
        expect(kpi(page, "Core A · s0 (preferred)")).to_contain_text("connected")
        expect(
            page.get_by_text("Read-only: campaigns can only be launched by operators.")
        ).to_be_visible()
        assert page.get_by_role("button", name=re.compile(r"Run F0\d")).count() == 0
        r = page.request.post(
            PUBLIC_URL + "/api/v1/resilience/runs",
            data={"scenario": "F01", "repetitions": 1},
            headers={"X-Sentinel-Request": "1"},
        )
        assert r.status == 403
        b.close()


def test_operator_runs_f01_and_gets_a_measured_pass() -> None:
    with playwright.sync_playwright() as p:
        b = browser(p)
        page = b.new_page(viewport={"width": 1600, "height": 1000})
        login(page, "operator", load_accounts()["operator"])
        page.goto(PUBLIC_URL + "/resilience")
        page.get_by_label("F01 repetitions").select_option("1")
        page.get_by_role("button", name="Run F01").click()
        expect(page.get_by_text(re.compile(r"F01 · repetition 1/1"))).to_be_visible(timeout=15_000)
        results = page.locator("section", has=page.get_by_role("heading", name="Campaign results"))
        expect(results.get_by_text("PASS").first).to_be_visible(timeout=120_000)
        expect(results.get_by_text("traffic rerouted via s6")).to_be_visible()
        expect(results.get_by_text("s1 → s6 → s5")).to_be_visible()
        runs = page.request.get(PUBLIC_URL + "/api/v1/resilience/runs").json()
        latest = runs["runs"][0]
        assert latest["scenario"]["id"] == "F01" and latest["verdict"] == "PASS"
        detail = page.request.get(PUBLIC_URL + f"/api/v1/resilience/runs/{latest['id']}").json()
        rep = detail["repetitions"][0]
        assert all(s["loops"] == 0 for s in rep["snapshots"])
        assert rep["metrics"]["failover_ms"] < 500
        trail = page.request.get(PUBLIC_URL + "/api/v1/audit").json()
        assert any(a["action"] == "resilience.run" and a["actor"] == "operator" for a in trail)
        b.close()
