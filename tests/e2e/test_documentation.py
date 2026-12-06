"""End-to-end: a reviewer finds, searches and reads the documentation in the
platform, opens a figure, and downloads the evidence behind the reports."""

from __future__ import annotations

import os
import re

import pytest

from tests.e2e.test_public_login import ACCOUNTS_FILE, PUBLIC_URL, load_accounts, login

playwright = pytest.importorskip("playwright.sync_api")
expect = playwright.expect

pytestmark = pytest.mark.skipif(
    not (PUBLIC_URL and ACCOUNTS_FILE), reason="deployed-platform E2E settings not provided"
)


def kpi(page, label: str):
    return page.locator("p.label", has_text=label).locator("xpath=..")


def test_viewer_reads_searches_and_downloads_documentation() -> None:
    with playwright.sync_playwright() as p:
        b = p.chromium.launch(executable_path=os.environ.get("SENTINEL_E2E_BROWSER") or None)
        page = b.new_page(viewport={"width": 1600, "height": 1000})
        login(page, "professor", load_accounts()["professor"])

        # Sidebar entry and hub with live figures.
        page.locator("aside nav").get_by_role("link", name="Documentation").click()
        expect(page).to_have_url(re.compile(r"/docs$"))
        expect(kpi(page, "Documents")).to_contain_text("11", timeout=20_000)
        expect(kpi(page, "Scenario coverage")).to_contain_text("15 / 15")
        expect(page.locator("#diagrams button")).to_have_count(6)

        # A figure opens in the lightbox and the arrow keys browse.
        page.locator("#diagrams button").first.click()
        dialog = page.get_by_role("dialog")
        expect(dialog).to_have_attribute("aria-label", "Cloud infrastructure")
        page.keyboard.press("ArrowRight")
        expect(dialog).to_have_attribute("aria-label", "SDN fabric and segmentation")
        page.keyboard.press("Escape")
        expect(dialog).to_have_count(0)

        # Search jumps to a section of a document.
        page.get_by_role("searchbox", name="Search the documentation").fill("hard timeout")
        result = page.locator("a[href^='/docs/final-report#']").first
        expect(result).to_be_visible(timeout=10_000)
        result.click()
        expect(page.locator("article h1")).to_have_text("Enterprise SDN Sentinel V2: final report")
        expect(page.locator("aside ol a.text-ok")).to_have_count(1)

        # Links inside a document stay in the app; evidence is served.
        page.locator(".doc-prose a[href='/docs/resilience-lab']").first.click()
        expect(page).to_have_url(re.compile(r"/docs/resilience-lab$"))
        expect(page.locator("article h1")).to_contain_text("Resilience Lab")
        index = page.request.get(PUBLIC_URL + "/api/v1/docs").json()
        evidence = page.request.get(PUBLIC_URL + index["evidence"][0]["url"])
        assert evidence.ok
        source = page.request.get(PUBLIC_URL + "/api/v1/docs/final-report/source")
        assert source.ok and source.text().startswith("# ")
        b.close()
