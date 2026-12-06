"""End-to-end: an operator cuts the s0-s1 uplink from the browser and watches
the controller reroute t1 -> t2 through the backup core, then restores it.

Also checks that a viewer cannot reach the fault-injection controls or API.
Runs against the deployed platform (same settings as test_public_login.py).
"""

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


def path_kpi(page):
    return page.locator("p.label", has_text="Path t1").locator("xpath=..")


def toggle_link(page, link: str) -> None:
    page.get_by_role("button", name=re.compile(rf"^{link}\s*(cut|restore)$")).click()
    page.get_by_role("button", name="Confirm").click()


def test_operator_link_failover_from_the_browser() -> None:
    accounts = load_accounts()
    with playwright.sync_playwright() as p:
        browser = p.chromium.launch(executable_path=os.environ.get("SENTINEL_E2E_BROWSER") or None)
        page = browser.new_page(viewport={"width": 1600, "height": 1000})
        login(page, "operator", accounts["operator"])
        page.goto(PUBLIC_URL + "/topology")
        expect(path_kpi(page)).to_contain_text("s1 → s0 → s5", timeout=20_000)

        toggle_link(page, "s0-s1")
        try:
            expect(path_kpi(page)).to_contain_text("s1 → s6 → s5", timeout=15_000)
            expect(page.get_by_text("Failover: routed via backup core")).to_be_visible()
        finally:
            toggle_link(page, "s0-s1")
        # Back on the preferred core once the 3 s hold-down has elapsed.
        expect(path_kpi(page)).to_contain_text("s1 → s0 → s5", timeout=20_000)

        trail = page.request.get(PUBLIC_URL + "/api/v1/audit").json()
        assert {"links.down", "links.up"} <= {r["action"] for r in trail[:4]}
        assert trail[0]["actor"] == "operator"
        browser.close()


def test_viewer_cannot_inject_faults() -> None:
    accounts = load_accounts()
    with playwright.sync_playwright() as p:
        browser = p.chromium.launch(executable_path=os.environ.get("SENTINEL_E2E_BROWSER") or None)
        page = browser.new_page(viewport={"width": 1600, "height": 1000})
        login(page, "professor", accounts["professor"])
        page.goto(PUBLIC_URL + "/topology")
        expect(page.get_by_text("Fault injection is reserved for")).to_be_visible(timeout=20_000)
        assert page.get_by_role("button", name=re.compile(r"^s0-s1")).count() == 0
        r = page.request.post(
            PUBLIC_URL + "/api/v1/lab/switches/s0",
            data={"state": "down"},
            headers={"X-Sentinel-Request": "1"},
        )
        assert r.status == 403
        browser.close()
