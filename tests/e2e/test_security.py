"""End-to-end (phase 4, AC4): the viewer reads security events and sensor
health but cannot send traffic or touch a sensor; an operator runs A01 and the
resulting alert is attributed to the active core (s0) and labelled with its
test run; detaching the s0 mirror (F04) turns the sensor OFFLINE, and
re-attaching it brings it back."""

from __future__ import annotations

import time

import pytest

from tests.e2e.test_public_login import ACCOUNTS_FILE, PUBLIC_URL, load_accounts, login
from tests.e2e.test_segmentation import browser

playwright = pytest.importorskip("playwright.sync_api")
expect = playwright.expect

pytestmark = pytest.mark.skipif(
    not (PUBLIC_URL and ACCOUNTS_FILE), reason="deployed-platform E2E settings not provided"
)
CSRF = {"X-Sentinel-Request": "1"}


def _open(p, account: str):  # noqa: ANN001, ANN202
    b = browser(p)
    page = b.new_page(viewport={"width": 1600, "height": 1100})
    login(page, account, load_accounts()[account])
    page.goto(PUBLIC_URL + "/events")
    expect(page.get_by_role("heading", name="Security events")).to_be_visible(timeout=20_000)
    return b, page


def test_viewer_reads_events_but_cannot_act() -> None:
    with playwright.sync_playwright() as p:
        b, page = _open(p, "professor")
        s0 = page.get_by_role("group", name="Sensor mir-s0")
        expect(s0).to_contain_text("ACTIVE", timeout=20_000)
        expect(page.get_by_role("group", name="Sensor mir-s6")).to_contain_text("STANDBY")
        expect(page.get_by_text("Read-only: only operators can send test traffic.")).to_be_visible()
        assert page.get_by_role("button", name="Run A01").count() == 0
        assert page.get_by_role("button", name="Detach (F04)").count() == 0
        r = page.request.post(
            PUBLIC_URL + "/api/v1/security/tests", data={"scenario": "A01"}, headers=CSRF
        )
        assert r.status == 403
        r = page.request.post(
            PUBLIC_URL + "/api/v1/security/sensors/mir-s0", data={"state": "down"}, headers=CSRF
        )
        assert r.status == 403
        summary = page.request.get(PUBLIC_URL + "/api/v1/security/summary").json()
        assert {s["iface"] for s in summary["sensors"]} == {"mir-s0", "mir-s6"}
        b.close()


def test_operator_runs_a01_alert_attributed_to_s0() -> None:
    with playwright.sync_playwright() as p:
        b, page = _open(p, "operator")
        before = time.time()
        page.get_by_role("button", name="Run A01").click()
        run = None
        for _ in range(30):
            runs = page.request.get(PUBLIC_URL + "/api/v1/security/tests").json()["runs"]
            run = next(
                (r for r in runs if r["scenario_id"] == "A01" and r["started_at"] >= before - 5),
                None,
            )
            if run and run["alerts"] and run["status"] == "done":
                break
            page.wait_for_timeout(2000)
        assert run and run["actor"] == "operator" and run["status"] == "done"
        assert run["alerts"], "A01 produced no alert"
        assert {a["capture_source_switch"] for a in run["alerts"]} == {"s0"}
        assert any(a["classification"] == "PORT_SCAN" for a in run["alerts"])
        ev = page.request.get(
            PUBLIC_URL + f"/api/v1/security/events/{run['alerts'][0]['event_id']}"
        ).json()
        assert (
            ev["scenario_id"] == "A01"
            and ev["test_run_id"] == run["test_run_id"]
            and ev["is_synthetic"]
        )
        assert (
            ev["capture_interface"] == "mir-s0"
            and ev["src_zone"] == "EXTERNAL"
            and ev["dst_zone"] == "DMZ"
        )
        expect(
            page.get_by_text("SENTINEL SCAN connection attempts to many unoffered TCP ports").first
        ).to_be_visible(timeout=15_000)
        trail = page.request.get(PUBLIC_URL + "/api/v1/audit").json()
        assert any(a["action"] == "detection.test" and a["actor"] == "operator" for a in trail)
        b.close()


def test_operator_detaches_s0_mirror_sensor_goes_offline() -> None:
    with playwright.sync_playwright() as p:
        b, page = _open(p, "operator")
        card = page.get_by_role("group", name="Sensor mir-s0")
        expect(card).to_contain_text("ACTIVE", timeout=20_000)
        try:
            card.get_by_role("button", name="Detach (F04)").click()
            expect(card).to_contain_text("OFFLINE", timeout=20_000)
            expect(card).to_contain_text("mirror detached on VM1")
            card.get_by_role("button", name="Re-attach").click()
            expect(card).to_contain_text("ACTIVE", timeout=40_000)
        finally:
            page.request.post(
                PUBLIC_URL + "/api/v1/security/sensors/mir-s0", data={"state": "up"}, headers=CSRF
            )
        trail = page.request.get(PUBLIC_URL + "/api/v1/audit").json()
        actions = {a["action"] for a in trail if a["actor"] == "operator"}
        assert {"sensor.down", "sensor.up"} <= actions
        b.close()
