"""Capture screenshots of the deployed SOC platform for reports and reviews.

Usage:
  SENTINEL_PUBLIC_URL=https://... SENTINEL_E2E_ACCOUNTS=~/.config/sdn-sentinel/soc-accounts.txt \
  [SENTINEL_E2E_BROWSER=/path/to/chromium] python scripts/capture_screenshots.py [route ...]

Logs in as the read-only `professor` account (what a reviewer sees) and writes
PNGs to reports/screenshots/. Routes default to every platform module.
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "reports" / "screenshots"
URL = os.environ["SENTINEL_PUBLIC_URL"].rstrip("/")
ACCOUNTS = Path(os.environ["SENTINEL_E2E_ACCOUNTS"]).expanduser()
BROWSER = os.environ.get("SENTINEL_E2E_BROWSER") or None
USER = os.environ.get("SENTINEL_SCREENSHOT_USER", "professor")
DEFAULT_ROUTES = [
    "/",
    "/topology",
    "/segmentation",
    "/events",
    "/incidents",
    "/network",
    "/resilience",
    "/experiments",
]


def password_for(user: str) -> str:
    for line in ACCOUNTS.read_text().splitlines():
        m = re.match(rf"^{re.escape(user)}\s+role=\S+\s+password=(\S+)$", line)
        if m:
            return m.group(1)
    raise SystemExit(f"no password for {user} in {ACCOUNTS}")


def slug(route: str) -> str:
    return "overview" if route == "/" else route.strip("/").replace("/", "-")


def main(routes: list[str]) -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=BROWSER)
        page = browser.new_page(
            viewport={
                "width": 1440,
                "height": int(os.environ.get("SENTINEL_VIEWPORT_HEIGHT", "900")),
            }
        )
        page.goto(URL + "/")
        page.wait_for_url(lambda u: "amazoncognito.com" in u)
        page.wait_for_timeout(800)
        page.screenshot(path=OUT / "00-login.png")
        page.locator("input[name='username']").first.fill(USER)
        page.locator("input[name='password']").first.fill(password_for(USER))
        page.get_by_role("button", name=re.compile("^(sign in|continue)$", re.I)).first.click()
        page.wait_for_url(lambda u: u.startswith(URL + "/") and "/oauth2/" not in u, timeout=30_000)
        for i, route in enumerate(routes, start=1):
            page.goto(URL + route)
            page.wait_for_load_state("networkidle")
            page.wait_for_timeout(1500)  # let entrance animations settle
            path = OUT / f"{i:02d}-{slug(route)}.png"
            page.screenshot(path=path, full_page=os.environ.get("SENTINEL_FULL_PAGE") == "1")
            print(path.relative_to(ROOT))
        browser.close()


if __name__ == "__main__":
    main(sys.argv[1:] or DEFAULT_ROUTES)
