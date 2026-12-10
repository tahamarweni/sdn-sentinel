"""End-to-end: the CRM. The professor (viewer) reads client accounts and their
exposure; an operator creates a client, logs a contact, and deletes it."""

from __future__ import annotations

import os
import re
import time

import pytest

from tests.e2e.test_public_login import ACCOUNTS_FILE, PUBLIC_URL, load_accounts, login

playwright = pytest.importorskip("playwright.sync_api")
expect = playwright.expect

pytestmark = pytest.mark.skipif(
    not (PUBLIC_URL and ACCOUNTS_FILE), reason="deployed-platform E2E settings not provided"
)
SHOTS = os.environ.get("SENTINEL_E2E_SHOTS")


def kpi(page, label: str):
    return page.locator("p.label", has_text=label).locator("xpath=..")


def browser(p):
    return p.chromium.launch(executable_path=os.environ.get("SENTINEL_E2E_BROWSER") or None)


def test_viewer_reads_clients_without_edit_controls() -> None:
    with playwright.sync_playwright() as p:
        b = browser(p)
        page = b.new_page(viewport={"width": 1600, "height": 1000})
        errors: list[str] = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        login(page, "professor", load_accounts()["professor"])

        page.locator("aside nav").get_by_role("link", name="Clients (CRM)").click()
        expect(page).to_have_url(re.compile(r"/clients"))
        expect(kpi(page, "Active clients")).to_contain_text("3", timeout=20_000)
        page.get_by_role("button", name=re.compile("Helios Health Clinics")).click()
        expect(page.locator("h2", has_text="Helios Health Clinics")).to_be_visible()
        expect(page.get_by_text("k.haddad@helios-health.example")).to_be_visible()
        expect(page.get_by_text("Security incidents affecting this client")).to_be_visible()
        expect(page.get_by_role("button", name="New client")).to_have_count(0)
        expect(page.get_by_role("button", name="Edit")).to_have_count(0)
        if SHOTS:
            page.screenshot(path=f"{SHOTS}/14_clients_crm.png", full_page=True)
        assert errors == []
        b.close()


def test_operator_creates_logs_and_deletes_a_client() -> None:
    name = f"E2E Client {int(time.time())}"
    with playwright.sync_playwright() as p:
        b = browser(p)
        page = b.new_page(viewport={"width": 1600, "height": 1000})
        page.on("dialog", lambda d: d.accept())
        login(page, "operator", load_accounts()["operator"])
        page.goto(PUBLIC_URL + "/clients")

        page.get_by_role("button", name="New client").click()
        form = page.get_by_role("dialog", name="New client")
        form.get_by_label("Company name").fill(name)
        form.get_by_label("Sector").fill("Testing")
        form.get_by_label("Contact person").fill("Test Person")
        form.get_by_label("Contact email").fill("test@example.com")
        form.get_by_text("ADMIN VLAN").click()
        form.get_by_role("button", name="Create client").click()
        expect(page.locator("h2", has_text=name)).to_be_visible(timeout=10_000)

        page.get_by_label("Interaction summary").fill("E2E: kickoff call")
        page.get_by_role("button", name="Log", exact=True).click()
        expect(page.get_by_text("E2E: kickoff call")).to_be_visible(timeout=10_000)

        page.get_by_role("button", name="Delete", exact=True).click()
        expect(page.locator("h2", has_text=name)).to_have_count(0, timeout=10_000)
        b.close()
