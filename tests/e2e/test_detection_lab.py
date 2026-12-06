"""End-to-end (phase 5, AC5): the professor (viewer) opens the Detection Lab,
sees the holdout evaluation (confusion matrix, per-class metrics, per-session
detection), both dataset campaigns with their labelled sessions and PCAPs,
and can download the labelled windows. The live detector is healthy."""

from __future__ import annotations

import re

import pytest

from tests.e2e.test_public_login import ACCOUNTS_FILE, PUBLIC_URL, load_accounts, login
from tests.e2e.test_segmentation import browser

playwright = pytest.importorskip("playwright.sync_api")
expect = playwright.expect

pytestmark = pytest.mark.skipif(
    not (PUBLIC_URL and ACCOUNTS_FILE), reason="deployed-platform E2E settings not provided"
)


def test_viewer_reads_the_holdout_evaluation_and_campaigns() -> None:
    with playwright.sync_playwright() as p:
        b = browser(p)
        page = b.new_page(viewport={"width": 1600, "height": 1200})
        login(page, "professor", load_accounts()["professor"])
        page.goto(PUBLIC_URL + "/experiments")
        expect(page.get_by_role("heading", name="Detection lab & evaluation")).to_be_visible(
            timeout=20_000
        )
        expect(page.get_by_text("Holdout · scored once")).to_be_visible(timeout=20_000)
        expect(page.get_by_text("true ↓ / predicted →")).to_be_visible()
        expect(page.get_by_text("Random forest").first).to_be_visible()

        ov = page.request.get(PUBLIC_URL + "/api/v1/detection/overview").json()
        assert ov["detector"]["status"] == "ok"
        assert ov["model"] and ov["model"]["model_id"].startswith("rf-")
        holdout = next(e for e in ov["evaluations"] if e["summary"]["kind"] == "holdout")
        rep = page.request.get(
            PUBLIC_URL + f"/api/v1/detection/evaluations/{holdout['evaluation_id']}"
        ).json()
        # the holdout never overlaps the training campaigns
        assert not set(rep["campaigns"]["holdout"]) & set(rep["model"]["trained_on"])
        assert set(rep["detectors"]) == {"threshold", "random_forest"}
        assert rep["dataset"]["sessions"] >= 30 and rep["dataset"]["windows"] > 100
        assert len(rep["dataset"]["sessions_by_class"]) == 8
        csv = page.request.get(
            PUBLIC_URL + f"/api/v1/detection/evaluations/{holdout['evaluation_id']}/windows.csv"
        )
        assert csv.ok and csv.text().splitlines()[0].startswith("campaign_id,session_id")

        camps = page.request.get(PUBLIC_URL + "/api/v1/detection/campaigns").json()["campaigns"]
        assert {c["purpose"] for c in camps if c["status"] == "done"} == {"development", "holdout"}
        assert camps[0]["artifacts"]["pcaps"], "campaign without PCAP"
        page.get_by_role("button", name=re.compile(re.escape(camps[0]["campaign_id"]))).click()
        expect(page.get_by_text("PCAP (headers only):")).to_be_visible(timeout=15_000)
        # read-only: no endpoint accepts a write from the page
        r = page.request.post(
            PUBLIC_URL + "/api/v1/detection/campaigns", headers={"X-Sentinel-Request": "1"}
        )
        assert r.status in (403, 405)
        b.close()
