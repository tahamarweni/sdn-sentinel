"""End-to-end: public URL -> Cognito managed login -> authenticated API, per role.

Runs against the deployed platform. Requires:
  SENTINEL_PUBLIC_URL, SENTINEL_E2E_ACCOUNTS=<file with "user role=... password=...">
"""

from __future__ import annotations

import os
import re
from pathlib import Path

import pytest

playwright = pytest.importorskip("playwright.sync_api")

PUBLIC_URL = os.environ.get("SENTINEL_PUBLIC_URL", "")
ACCOUNTS_FILE = os.environ.get("SENTINEL_E2E_ACCOUNTS", "")

pytestmark = pytest.mark.skipif(
    not (PUBLIC_URL and ACCOUNTS_FILE), reason="deployed-platform E2E settings not provided"
)


def load_accounts() -> dict[str, str]:
    accounts = {}
    for line in Path(ACCOUNTS_FILE).read_text().splitlines():
        m = re.match(r"^(\S+)\s+role=\S+\s+password=(\S+)$", line)
        if m:
            accounts[m.group(1)] = m.group(2)
    return accounts


def login(page, username: str, password: str) -> None:
    page.goto(PUBLIC_URL + "/")
    page.wait_for_url(re.compile(r"amazoncognito\.com"))
    page.locator("input[name='username']").first.fill(username)
    # Managed login v2 may ask for the username first, then the password.
    if not page.locator("input[name='password']").first.is_visible():
        page.get_by_role("button", name=re.compile("next|continue|sign in", re.I)).first.click()
    page.locator("input[name='password']").first.fill(password)
    page.get_by_role("button", name=re.compile("^(sign in|continue)$", re.I)).first.click()
    # Back on the platform itself (not merely a URL that mentions it in redirect_uri).
    page.wait_for_url(
        lambda url: url.startswith(PUBLIC_URL + "/") and "/oauth2/" not in url, timeout=30_000
    )


@pytest.mark.parametrize(
    ("username", "expected_role"), [("operator", "operator"), ("professor", "viewer")]
)
def test_login_and_role(username: str, expected_role: str) -> None:
    accounts = load_accounts()
    with playwright.sync_playwright() as p:
        browser = p.chromium.launch(executable_path=os.environ.get("SENTINEL_E2E_BROWSER") or None)
        page = browser.new_page()
        login(page, username, accounts[username])
        me = page.request.get(PUBLIC_URL + "/api/v1/me")
        assert me.status == 200, me.text()
        body = me.json()
        assert body["username"] == username
        assert body["role"] == expected_role
        # The web app itself renders for the signed-in user.
        page.goto(PUBLIC_URL + "/")
        page.get_by_text("Platform online").wait_for(timeout=15_000)
        page.get_by_text(username, exact=True).first.wait_for()
        browser.close()


def test_unauthenticated_api_gets_401_not_a_login_page() -> None:
    with playwright.sync_playwright() as p:
        ctx = p.request.new_context()
        r = ctx.get(PUBLIC_URL + "/api/v1/me", max_redirects=0)
        assert r.status == 401
        forged = ctx.get(
            PUBLIC_URL + "/api/v1/me",
            headers={"X-Forwarded-User": "attacker", "X-Forwarded-Groups": "operators"},
            max_redirects=0,
        )
        assert forged.status == 401


def test_wrong_password_is_refused() -> None:
    with playwright.sync_playwright() as p:
        browser = p.chromium.launch(executable_path=os.environ.get("SENTINEL_E2E_BROWSER") or None)
        page = browser.new_page()
        page.goto(PUBLIC_URL + "/")
        page.wait_for_url(re.compile(r"amazoncognito\.com"))
        page.locator("input[name='username']").first.fill("professor")
        if not page.locator("input[name='password']").first.is_visible():
            page.get_by_role("button", name=re.compile("next|continue|sign in", re.I)).first.click()
        page.locator("input[name='password']").first.fill("Definitely-Wrong-Password-1!")
        page.get_by_role("button", name=re.compile("^(sign in|continue)$", re.I)).first.click()
        page.wait_for_timeout(3000)
        assert "amazoncognito.com" in page.url
        browser.close()
