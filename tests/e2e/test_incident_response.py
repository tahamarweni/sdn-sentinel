"""End-to-end (phase 6, AC6, scenario A03 of spec 9.5) on the deployed platform.

Approve path, from real traffic, never a synthetic alert:
  A03 ICMP flood u2 -> app1 -> detector alerts -> ONE incident -> ONE request
  waiting for a human -> the operator approves in the dashboard (with
  confirmation) -> FlowMod -> rule seen in FlowStats (VERIFIED_ACTIVE) -> ICMP
  replies stop -> hard timeout -> absence verified (EXPIRED) -> replies resume.
  A second approval is refused (exactly one validated action).

Reject path: A04 SYN burst ext1 -> web1:80 -> request -> rejected -> no FlowMod
ever reaches a switch.

The viewer sees the incidents but has no decision button and is refused by
the API.
"""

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
U2, APP1, EXT1 = "10.10.10.12", "10.10.20.10", "172.16.50.10"


def _wait(fn, timeout: float, step: float = 1.0):  # noqa: ANN001, ANN202
    end = time.time() + timeout
    while time.time() < end:
        v = fn()
        if v:
            return v
        time.sleep(step)
    raise AssertionError(f"condition not met within {timeout} s")


def _open(p, account: str):  # noqa: ANN001, ANN202
    b = browser(p)
    page = b.new_page(viewport={"width": 1600, "height": 1300})
    login(page, account, load_accounts()[account])
    page.goto(PUBLIC_URL + "/incidents")
    expect(page.get_by_role("heading", name="Incident response")).to_be_visible(timeout=20_000)
    return b, page


def _pending(page, cls: str, src: str, since: float):  # noqa: ANN001, ANN202
    incs = page.request.get(PUBLIC_URL + "/api/v1/incidents?state=open").json()["incidents"]
    for i in incs:
        a = i.get("action")
        if (
            i["classification"] == cls
            and i["src_ip"] == src
            and a
            and a["status"] == "PENDING_APPROVAL"
            and a["created_at"] >= since - 2
        ):
            return i
    return None


def _clean_start(page, cls: str, src: str) -> None:  # noqa: ANN001
    """Precondition: no traffic generator running and no open incident for this key.

    An open incident would absorb the new alerts (one incident per key) and
    re-propose a block only after the cooldown, so the test starts clean:
    stale requests are rejected and the incident is left to close (quiet window).
    """

    def idle() -> bool:
        runs = page.request.get(PUBLIC_URL + "/api/v1/security/tests").json()["runs"]
        return not any(r["status"] == "running" for r in runs)

    def closed() -> bool:
        incs = page.request.get(PUBLIC_URL + "/api/v1/incidents?state=open").json()["incidents"]
        mine = [i for i in incs if i["classification"] == cls and i["src_ip"] == src]
        for i in mine:
            a = i.get("action")
            if a and a["status"] == "PENDING_APPROVAL":
                page.request.post(
                    PUBLIC_URL
                    + f"/api/v1/incidents/{i['incident_id']}/actions/{a['request_id']}/reject",
                    data={"confirm": True, "note": "E2E clean start"},
                    headers=CSRF,
                )
        return not mine

    _wait(idle, 150, step=3)
    _wait(closed, 300, step=5)


def _mitigation_flows(page) -> int:  # noqa: ANN001
    topo = page.request.get(PUBLIC_URL + "/api/v1/topology").json()
    return sum(s["flows"].get("mitigation", 0) for s in topo["switches"])


def test_a03_approve_verify_expire_and_recover() -> None:
    with playwright.sync_playwright() as p:
        b, page = _open(p, "operator")
        _clean_start(page, "ICMP_FLOOD", U2)
        t0 = time.time()
        r = page.request.post(
            PUBLIC_URL + "/api/v1/security/tests", data={"scenario": "A03"}, headers=CSRF
        )
        assert r.ok, r.text()
        run_id = r.json()["test_run_id"]
        inc = _wait(lambda: _pending(page, "ICMP_FLOOD", U2, t0), 60)
        iid, rid = inc["incident_id"], inc["action"]["request_id"]
        assert (
            inc["action"]["scope"]["dst_ip"] == APP1 and inc["action"]["scope"]["proto"] == "icmp"
        )
        # dashboard decision with confirmation
        page.goto(PUBLIC_URL + f"/incidents?id={iid}")
        expect(page.get_by_text("Decision needed:")).to_be_visible(timeout=15_000)
        page.get_by_label("Block duration").select_option("20")
        page.get_by_role("button", name="Approve").click()
        dialog = page.get_by_role("dialog", name="Confirm decision")
        expect(dialog).to_contain_text("only reported active once the switch shows it")
        dialog.get_by_label("Decision note").fill("E2E A03")
        approved_at = time.time()
        dialog.get_by_role("button", name="Confirm approve").click()
        expect(page.get_by_text("Block active and verified")).to_be_visible(timeout=15_000)

        def detail():  # noqa: ANN202
            return page.request.get(PUBLIC_URL + f"/api/v1/incidents/{iid}").json()

        d = detail()
        assert len(d["actions"]) == 1
        a = d["actions"][0]
        assert a["status"] == "VERIFIED_ACTIVE" and a["decided_by"] == "operator"
        assert a["verified_at"] - approved_at < 10
        flow = a["evidence"]["verify"]["flow"]
        assert 200 <= flow["priority"] <= 299 and flow["cookie"].startswith("0x40")
        assert flow["match"]["ipv4_src"] == U2 and flow["match"]["ipv4_dst"] == APP1
        # the topology's per-owner flow counts are sampled every stats interval
        _wait(lambda: _mitigation_flows(page) >= 1, 12)
        again = page.request.post(
            PUBLIC_URL + f"/api/v1/incidents/{iid}/actions/{rid}/approve",
            data={"confirm": True},
            headers=CSRF,
        )
        assert again.status == 409  # exactly one validated action
        # hard timeout on the switch, then absence verified by the controller
        a = _wait(lambda: (x := detail()["actions"][0])["status"] == "EXPIRED" and x, 45, step=2)
        assert a["evidence"]["absence"] and (a["evidence"]["packets_dropped"] or 0) > 100
        assert a["ended_at"] >= a["expires_at"] - 1
        # the flood continues after the expiry: the generator's timeline shows the recovery
        m = _wait(
            lambda: (
                (d := detail())["measures"]
                and d["measures"]["run_status"] == "done"
                and d["measures"]
            ),
            120,
            step=3,
        )
        assert m["test_run_id"] == run_id
        assert m["icmp_during_block"]["sent"] > 1000 and m["icmp_during_block"]["loss"] >= 0.99
        assert m["icmp_after_removal"]["sent"] > 500 and m["icmp_after_removal"]["loss"] <= 0.05
        assert m["icmp_before_block"]["loss"] <= 0.05
        kinds = [e["kind"] for e in detail()["timeline"]]
        for k in ("DETECTED", "TRIAGED", "PENDING_APPROVAL", "APPROVED", "APPLYING",
                  "VERIFIED_ACTIVE", "EXPIRED"):  # fmt: skip
            assert k in kinds
        audit = page.request.get(PUBLIC_URL + "/api/v1/audit").json()
        assert any(x["action"] == "incident.approve" and x["target"] == rid for x in audit)
        b.close()


def test_a04_reject_sends_no_flowmod_and_viewer_cannot_decide() -> None:
    with playwright.sync_playwright() as p:
        b, page = _open(p, "operator")
        _clean_start(page, "SYN_ANOMALY", EXT1)
        t0 = time.time()
        r = page.request.post(
            PUBLIC_URL + "/api/v1/security/tests", data={"scenario": "A04"}, headers=CSRF
        )
        assert r.ok, r.text()
        inc = _wait(lambda: _pending(page, "SYN_ANOMALY", EXT1, t0), 60)
        iid, rid = inc["incident_id"], inc["action"]["request_id"]
        assert inc["action"]["scope"]["dst_port"] == 80

        v = browser(p)
        vp = v.new_page(viewport={"width": 1400, "height": 1000})
        login(vp, "professor", load_accounts()["professor"])
        vp.goto(PUBLIC_URL + f"/incidents?id={iid}")
        expect(vp.get_by_text("Waiting for an operator decision")).to_be_visible(timeout=20_000)
        assert vp.get_by_role("button", name="Approve").count() == 0
        refused = vp.request.post(
            PUBLIC_URL + f"/api/v1/incidents/{iid}/actions/{rid}/approve",
            data={"confirm": True},
            headers=CSRF,
        )
        assert refused.status == 403
        v.close()

        page.goto(PUBLIC_URL + f"/incidents?id={iid}")
        expect(page.get_by_text("Decision needed:")).to_be_visible(timeout=15_000)
        page.get_by_role("button", name="Reject").click()
        page.get_by_role("dialog", name="Confirm decision").get_by_role(
            "button", name="Confirm reject"
        ).click()
        d = _wait(
            lambda: (
                (x := page.request.get(PUBLIC_URL + f"/api/v1/incidents/{iid}").json())["actions"][
                    0
                ]["status"]
                == "REJECTED"
                and x
            ),
            15,
        )
        a = d["actions"][0]
        assert a["applying_at"] is None and a["cookie"] is None and a["decided_by"] == "operator"
        time.sleep(6)  # several controller worker ticks and one stats interval
        a = page.request.get(PUBLIC_URL + f"/api/v1/incidents/{iid}").json()["actions"][0]
        assert a["status"] == "REJECTED" and a["applying_at"] is None
        assert _mitigation_flows(page) == 0
        b.close()
