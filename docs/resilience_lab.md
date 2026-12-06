# Resilience Lab (phase 3)

The Resilience Lab turns the failover of phase 1 into **measured, repeatable campaigns**. An operator chooses a scenario and a number of repetitions in the web application, and the platform does the following:

1. It checks that the fabric is nominal: the controller is online and `t1 → t2` goes through the preferred core.
2. It sends a timed plan to the lab agent on VM1.
3. VM1 executes the plan to the millisecond. While it runs, two precision probes send 100 probes/s each, and the installed OpenFlow tables are snapshot before, during and after the fault.
4. The fabric is always rolled back to nominal at the end, including when an error occurs.
5. VM2 correlates the execution with the controller's own events and computes the metrics and a verdict from evidence.
6. Every campaign is persisted and can be exported as JSON or CSV.

Acceptance criteria covered (AC3): F01, F02 and F03 are documented; communication is restored via `s6`; there is no loop; F02 was reproduced 3 times with measurements; there is a non-destructive restore tool and an automatic rollback.

## 1. Scenarios and timing

| Scenario | Fault | Plan (seconds from start) | Duration |
|---|---|---|---|
| F01 | Link `s0–s1` down (both veth ends administratively down) | snapshot `before` 2 · down 3 · snapshot `during` 7 · up 13 · snapshot `after` 20 | 22 s |
| F02 | Core `s0` down: all ports down and controller detached. The switch is not deleted, so the failure is non-destructive. | same as F01 | 22 s |
| F03 | `s0` flaps 3 times: down 5 s, up 1.5 s | down 3 / 9.5 / 16 · up 8 / 14.5 / 21 · snapshots `during-1..3`, `after` at 28 | 30 s |

In F03 the switch stays up for 1.5 s, which is shorter than the controller's **3 s hold-down**. So the flapping core must never be trusted again until it has stayed stable. The expected result is exactly **two** path changes, whatever the number of flaps: one away to `s6` and one back to `s0` after the last recovery.

Probes:

- `core`: `t1 → t2`, crosses the core in VLAN 99.
- `routed`: `u1 → app1`, crosses the core twice, hairpins through `r1`, and is filtered by nftables.

Both run `ping -D -O -i 0.01` inside the hosts' namespaces. The bounds are recorded in `config/scenarios.yaml` (`rate_pps: 200`).

## 2. What is measured, and how

| Measure | Definition | Source |
|---|---|---|
| `t0` | Time the fault command started on VM1 | Lab agent step timestamp |
| `t_detect` | First `PORT_DOWN` / `SWITCH_DOWN` handled by the controller | Controller event log |
| `t_reprogrammed` | First `PATHS_REPROGRAMMED` that changed the `t1 → t2` path | Controller event log |
| `t_confirmed` | Every switch still carrying traffic has answered the **OpenFlow barrier** sent after the FlowMods of that reprogramming. A barrier reply proves that the switch processed every rule before it. | Controller `FLOWS_CONFIRMED` event (reply time per switch) |
| `failover` | `t_confirmed − t0` | |
| `t_recovery` | The path returns to `s0` after the restore, so it includes the 3 s hold-down | Controller event log |
| Lost probes and longest outage | Missing ICMP sequence numbers. The outage is measured on timestamps, from the first lost probe to the next answered one. | Precision probes |
| Loops and black holes | The **installed** tables (`ovs-ofctl dump-flows table=10`) are walked hop by hop, for every destination, from every switch hosting a source in the same VLAN and from every switch holding a transit rule for it. A frame must leave on exactly the destination's access port. | Snapshots |

Notes:

- **Clocks.** VM1 and VM2 are both disciplined by the Amazon Time Sync Service, so cross-host differences are well under a millisecond.
- **A failing switch does not count towards the failover time.** In F02, `s0` itself is still connected when its ports go down. It receives the FlowMods of the first recomputation but never answers the barrier, because it is being detached. The controller releases a switch from pending barriers when it disconnects, and the failover time counts only the switches that keep carrying traffic.
- **Verdicts are computed, never assumed.** A repetition passes only if every check below holds:
  - every step applied;
  - the failure was detected;
  - the rules were confirmed by barrier;
  - 0 loops and 0 black holes in every snapshot;
  - the probe path goes via `s6` during the fault and back on `s0` afterwards;
  - exactly 2 path changes;
  - each probe's longest outage is ≤ 1 s;
  - the rollback succeeded.

## 3. Results (AWS, 2026-12-05)

The full records are in `reports/phase3_f01_campaign.json`, `phase3_f02_campaign.json` and `phase3_f03_campaign.json`; the screenshots are `reports/screenshots/05-resilience-f02.png` and `06-resilience-f03-flapping.png`. Figures are min / mean / max over the repetitions.

| | F01 link down (×3) | F02 core down (×3) | F03 flapping ×3 (×1) |
|---|---|---|---|
| Verdict | **3 / 3 PASS** | **3 / 3 PASS** | **PASS** |
| Detection `t_detect − t0` | 8.3 / 9.4 / 10.7 ms | 13.8 / 16.7 / 19.0 ms | 26.5 ms |
| Reprogramming after detection | 4.0 / 4.7 / 6.0 ms | 4.0 / 9.0 / 19.0 ms | 17.0 ms |
| Barrier-confirmed after detection | 7.0 / 7.7 / 9.0 ms | 18.5 / 23.6 / 29.7 ms | 25.0 ms |
| **Failover `t_confirmed − t0`** | **16.3 / 17.1 / 17.7 ms** | **36.5 / 40.3 / 46.9 ms** | **51.5 ms** |
| Probes lost (each probe, out of ~2,000) | 1–2 | 2–3 | 4 (out of ~2,700) |
| Longest outage `t1 → t2` | 11.3–22.2 ms | 22.2–32.9 ms | 44.3 ms |
| Path during the fault | `s1 → s6 → s5` | `s1 → s6 → s5` | `s1 → s6 → s5` in all 3 down phases |
| Path changes | 2 | 2 | **2 for 3 flaps** (hysteresis) |
| Return to `s0` after restore | 3,062 ms | 3,065 ms | 3,067 ms after the last recovery |
| Loops / black holes | 0 / 0 in 9 snapshots (133 paths each) | 0 / 0 in 9 snapshots (114 paths while `s0` is down, since `s0` holds no endpoint) | 0 / 0 in 5 snapshots |

Reading the results:

- **Detection** includes the time of the fault command itself (`ip link set … down` or `ovs-vsctl`), which explains why a switch failure (6 ports) is slower to "detect" than a single link.
- **Recovery** is dominated by the 3 s hold-down, by design. A port must stay up 3 s before it is trusted again. That trades 3 s on the slower path for stability.
- **F03 proves the hysteresis.** `s0` came back twice for 1.5 s, and the controller kept the traffic on `s6` both times. It returned to `s0` only 3 s after the final recovery. That is two path changes in total, with 0 loops at any point.
- **Honest comparison with phase 1.** At 5 probes/s the same failovers showed 0 losses. At 100 probes/s, a 10–45 ms outage becomes visible. This is the real cost of a controller-driven reroute: detection, then a round trip to VM2, then the FlowMods.

## 4. Why no OpenFlow fast-failover groups

Fast-failover groups (`OFPGT_FF`) let a switch choose a pre-installed backup port locally, without the controller. They were evaluated and deliberately **not deployed**. The specification lists them as optional (§5.5), for three reasons:

- **Correctness with VLAN-scoped trees.** A backup port is only loop-free for the tree it was computed for. With per-(VLAN, MAC) shortest-path trees, a local switch-over on an access switch can send a frame towards a core whose own rules still point back, which creates a transient loop. The current design guarantees, and verifies by walking the installed tables, 0 loops in every snapshot. Groups would need a second verification model (group liveness) to keep that guarantee.
- **Little to gain here.** The measured failover is 16–52 ms, and most of it is the fault command and detection, not the controller round trip (4–19 ms).
- **Observability.** With controller-driven rerouting, every change is an event with a reason, a barrier confirmation and an audit trail. Local group switch-overs are invisible to the controller until the next statistics poll.

The comparison remains a documented extension. The analysis module (loop walker and per-probe outage) would measure it unchanged.

## 5. Safety

- **Exclusive runs.** One campaign at a time. While a campaign owns the fabric, manual link or switch changes are refused with 409, and so is "Restore all".
- **Rollback.** The rollback runs in a `finally` block on VM1: every switch and link that is still down is brought back up. The "Restore all" button (operators only, audited) does the same on demand.
- **Restart recovery.** A campaign interrupted by a service restart is marked `aborted`; it is never left `running`.
- **Bounded plans.** Plans are bounded and validated twice, on VM2 and again on VM1: at most 180 s, 30 steps and 3 probes, inventory objects only, and no arbitrary commands.
- **Access control.**
  - Viewers can read every result and export it.
  - Launching a campaign and restoring the fabric require the operator role and the CSRF header, and both are written to the audit trail.

## 6. API

| Method | Path | Role |
|---|---|---|
| GET | `/api/v1/resilience/scenarios` | any |
| GET | `/api/v1/resilience/runs`, `/runs/{id}`, `/runs/{id}/export?format=json\|csv` | any |
| GET | `/api/v1/resilience/flows` (live loop / black-hole audit of the installed tables) | any |
| POST | `/api/v1/resilience/runs` `{scenario: F01\|F02\|F03, repetitions: 1–5}` → 202 | operator |
| POST | `/api/v1/resilience/restore` | operator |

The web page is `/resilience`. A specific campaign can be linked with `/resilience?run=<id>`.

## 7. Tests

| Suite | Content |
|---|---|
| `tests/unit/test_resilience.py` | Nominal and failover tables are loop-free and deliver everything; an injected loop and stale rules towards a dead core are detected; loss counts unprinted sequence numbers; outage is measured on timestamps; a clean failover scores PASS with exact metrics; a missing reroute fails the right checks; the failing switch's late barrier does not inflate failover; the flap plan stays inside the hold-down; the runner persists and refuses concurrent campaigns; interrupted runs are aborted; RBAC, CSRF, audit and CSV export work |
| `tests/e2e/test_resilience.py` | Real browser on the public URL. The viewer reads results but has no launch controls, and the API refuses with 403. The operator runs F01 from the page and sees PASS, the reroute via `s6` and 0 loops, and the action is audited. |
