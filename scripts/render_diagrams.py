"""Render the architecture diagrams (docs/diagrams/src/NN-*.html) to PNG.

Usage: .venv/bin/python scripts/render_diagrams.py [name ...]
Uses Playwright's Chromium, or the browser given by SENTINEL_E2E_BROWSER.
"""

import os
import pathlib
import sys

from playwright.sync_api import sync_playwright

ROOT = pathlib.Path(__file__).resolve().parents[1]
SRC = ROOT / "docs" / "diagrams" / "src"
OUT = ROOT / "docs" / "diagrams"


def main(names: list[str]) -> None:
    exe = os.environ.get("SENTINEL_E2E_BROWSER") or None
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=exe)
        page = browser.new_page(device_scale_factor=2, viewport={"width": 1800, "height": 1300})
        errors: list[str] = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        for src in sorted(SRC.glob("[0-9]*.html")):
            if names and src.stem not in names:
                continue
            errors.clear()
            page.goto(src.as_uri())
            page.wait_for_function("window.__ready === true", timeout=10_000)
            if errors:
                raise SystemExit(f"{src.name}: {errors}")
            page.locator("#d").screenshot(path=OUT / f"{src.stem}.png")
            print("rendered", src.stem)
        browser.close()


if __name__ == "__main__":
    main(sys.argv[1:])
