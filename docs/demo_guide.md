# Demonstration guide (12–18 min)

This guide follows the order recommended in spec 18.2. Every step uses the web application only: no shell is needed during the demo.

**URL:** `https://sentinel.securinets-enit.club`

**Accounts:** in `~/.config/sdn-sentinel/soc-accounts.txt`.

| Account | Role | Can do |
|---|---|---|
| `operator` | operators | everything below |
| `professor` | viewers | sees everything; every button that acts is hidden, and the API refuses with `403` |

## Before the demo (5 min, the day before or 15 min before)

1. **Status.** Open **Overview** and **Architecture → Live components**. Everything should be green:
   - 7/7 switches connected;
   - the controller online;
   - Suricata, the detector, the collector and the correlator `ok`.
2. **Topology.** Open **Topology**. Nothing should be down, and `t1 → t2` should go through `s0`. If anything is left down, use **Resilience Lab → Restore all**.
3. **Incidents.** Open **Incident Response**. No request should be pending (`Pending approval = 0`). An old pending request expires on its own after 300 s.
4. **Campaigns.** Make sure no dataset campaign is running: on **Detection Lab**, no campaign card should say `running`. A campaign drives the fabric for about an hour.

## The demo

| # | Time | Page | Action | What to point out |
|---|---|---|---|---|
| 1 | 0:00 | **Overview**, **Topology**, **Architecture** | Log in as `operator` (Cognito). | 7 switches, 5 zones, 12 hosts, active paths through `s0`. On **Architecture**: two private servers, an authenticated edge, live heartbeats of every service. |
| 2 | 2:00 | **Segmentation** | **Run now** (policy conformance). | 16/16 probes pass. N01: `u1 → web1:80` is allowed. N02: `ext1 → db1` and `u1 → db1` are dropped by `r1` (default DROP). The zone matrix and the live hit counters of every nftables rule. |
| 3 | 4:00 | **Security Events** | **Run A01** (scan of 100 ports, `ext1 → web1`). | The alert appears within seconds, attributed to core `s0` (`mir-s0`), labelled with its test run. Its incident is *alert only*: a scan is never blocked automatically. |
| 4 | 6:00 | **Incident Response** | **Run A03** (ICMP flood `u2 → app1`, 200/s for 80 s). | Within about 5–10 s, **one** incident appears (`ICMP_FLOOD`), with threshold and model alerts fused, and **one** request *Pending approval*. The badge in the menu shows it. |
| 5 | 7:00 | **Incident Response** | **Approve** with 20 s, then **Confirm approve**. | The lifecycle: *Approved → Rule sent → Verified on switch*. The OpenFlow evidence: cookie `0x40…`, priority 210, exact match, packets dropped increasing. After 20 s: *Expired, removal verified*. When the flood ends, the measures show 100 % ICMP loss during the block and recovery afterwards. |
| 6 | 9:30 | **Incident Response** | Optional: **Run A04** from Security Events, then **Reject** the request. | The request becomes `REJECTED` and nothing is sent to any switch (no *Rule sent* step). |
| 7 | 10:30 | **Resilience Lab** | Run **F01** (link `s0–s1` down). | Rerouting through `s6`, failover in about 17 ms (barrier-confirmed), 0 loops, the probe-loss chart, automatic rollback. |
| 8 | 12:00 | **Resilience Lab** / **Topology** | Run **F02** (core `s0` down). | The topology switches to `s6`, `SWITCH_DOWN` is shown on Security Events, failover in about 40 ms, the timeline. Then `s0` is restored: one path change back after the 3 s hold-down. Export the run (JSON/CSV). |
| 9 | 14:00 | **Detection Lab** | Read only. | The holdout evaluation, scored once: confusion matrix, per-class precision and recall with confidence intervals, detection per session and latency, results per condition (`s0` down), both campaigns with their PCAPs. |
| 10 | 15:30 | **Architecture** → *Scenario coverage* | **Export Markdown**. | The 15 scenarios, each with its status and its evidence files. Then conclude with the limits (see [`final_report.md`](final_report.md) §9). |
| 11 | 16:30 | **Documentation** | Search `hard timeout`, open a diagram, open an evidence file. | Every report, design document, figure and evidence file is served from the running release, so the documents always match the code. A search result opens the exact section, and links in the documents open the evidence behind each number. |

## If something goes wrong (recovery)

| Symptom | Recovery |
|---|---|
| A link or switch stays down after a resilience run | Use **Resilience Lab → Restore all**. It is idempotent and brings every port and core back up. |
| "Another traffic generator is running" | A03 is still running (80 s). Wait for its run to show `done`. |
| A request expired before you approved it | Run A03 again. A new incident is created once the previous one has closed (120 s without alerts). Otherwise, if the flood continues more than 120 s after a block, a new request is proposed. |
| The detector or collector shows `down` | Run `AWS_PROFILE=sdn infra/aws/scripts/remote.sh vm2 'sudo systemctl restart sentinel-detector sentinel-collector'`. |
| The controller is offline | Run `... remote.sh vm2 'sudo systemctl restart sentinel-controller'`. The switches reconnect within a few seconds. |
| The web session expired | Reload the page; Cognito asks you to log in again. |

## Cleanup after the demo

- **Blocks.** Every block expires on the switch by itself (`hard_timeout` of 60 s at most). Pending requests expire after 300 s. Nothing needs to be removed by hand.
- **Fabric.** Run **Resilience Lab → Restore all** if a run was interrupted.
- **Records.** Test runs and incidents are kept on purpose: they are the demo's audit trail. You can export them from the pages.
