"""End-to-end: the segmentation page shows a fully passing policy, and an
operator can re-run the conformance tests from the browser (audited)."""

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


def browser(p):
    return p.chromium.launch(executable_path=os.environ.get("SENTINEL_E2E_BROWSER") or None)


def test_viewer_sees_passing_policy() -> None:
    with playwright.sync_playwright() as p:
        b = browser(p)
        page = b.new_page(viewport={"width": 1600, "height": 1000})
        login(page, "professor", load_accounts()["professor"])
        page.goto(PUBLIC_URL + "/segmentation")
        expect(kpi(page, "Policy conformance")).to_contain_text("16 / 16", timeout=20_000)
        expect(kpi(page, "Default interzone policy")).to_contain_text("DROP")
        assert page.get_by_role("button", name=re.compile("Run now")).count() == 0
        data = page.request.get(PUBLIC_URL + "/api/v1/segmentation").json()
        assert data["firewall"]["ip_forward"] is True
        assert all(r["passed"] for r in data["conformance"]["results"])
        b.close()


def test_operator_reruns_conformance() -> None:
    with playwright.sync_playwright() as p:
        b = browser(p)
        page = b.new_page(viewport={"width": 1600, "height": 1000})
        login(page, "operator", load_accounts()["operator"])
        page.goto(PUBLIC_URL + "/segmentation")
        page.get_by_role("button", name=re.compile("Run now")).click()
        expect(page.get_by_text(re.compile(r"Last run \d+s ago by operator"))).to_be_visible(
            timeout=60_000
        )
        expect(kpi(page, "Policy conformance")).to_contain_text("16 / 16")
        trail = page.request.get(PUBLIC_URL + "/api/v1/audit").json()
        assert trail[0]["action"] == "conformance.run" and trail[0]["actor"] == "operator"
        b.close()
