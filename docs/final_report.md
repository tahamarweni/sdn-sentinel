# Enterprise SDN Sentinel V2: final report

This is the final report, structured as in spec 18.1. Every figure comes from a recorded evidence file in `reports/`. The 15-scenario coverage table is generated from those files by `python -m sentinel.report.coverage`, and the platform serves the same table on the **Architecture** page (export as Markdown or JSON).

**Detailed documents:**

| Phases | Document |
|---|---|
| 0–2 | [network_and_controller.md](network_and_controller.md) |
| 3 | [resilience_lab.md](resilience_lab.md) |
| 4 | [telemetry_and_ids.md](telemetry_and_ids.md) |
| 5 | [detection_and_dataset.md](detection_and_dataset.md) |
| 6 | [incident_response.md](incident_response.md) |
| AWS | [aws_deployment.md](aws_deployment.md) |
| Demo | [demo_guide.md](demo_guide.md) |

## 1. Problem and objectives

An enterprise network needs three properties at once:

- **Segmentation.** Zones may only talk to each other as the policy allows.
- **Resilience.** The loss of a core link or switch must not cut the service.
- **Supervised security.** Attacks must be detected, explained, and answered in a controlled way: a human decides, and every action is bounded, verified and reversible.

The project builds such a network as software (SDN). It adds a SOC that observes the network without being on its path, and it measures each of these properties instead of asserting them.

## 2. Architecture

- **Two servers.** On AWS (`eu-north-1`, Terraform), two private servers keep the addresses of the specification:
  - **VM1** (192.168.56.10) emulates the enterprise network.
  - **VM2** (192.168.56.20) runs the OpenFlow controller and the SOC.
- **Public access.** Only an HTTPS edge is public. Access requires Amazon Cognito single sign-on, with two roles: operators and viewers.
- **Fabric.** It has seven Open vSwitch bridges with DPIDs `…01` to `…07`:
  - a dual core: `s0` (preferred) and `s6` (standby);
  - five access switches, one per zone.
- **Zones.**

  | Zone | VLAN | Subnet |
  |---|---|---|
  | USERS | 10 | 10.10.10.0/24 |
  | SERVERS | 20 | 10.10.20.0/24 |
  | DMZ | 30 | 10.10.30.0/24 |
  | ADMIN | 40 | 10.10.40.0/24 |
  | EXTERNAL | 50 | 172.16.50.0/24 |
  | TEST (diagnostic) | 99 | 10.10.99.0/24 |

- **Router.** All inter-zone traffic goes through router `r1`, which applies the nftables policy: default DROP, then the rules of `config/policies.yaml`. The policy is checked by 16 conformance probes.
- **Single source of truth.** `config/lab.yaml`, `policies.yaml` and `scenarios.yaml`, all validated at load time.

## 3. OpenFlow controller and rerouting

The OS-Ken application installs proactive, loop-free, shortest-path forwarding over the redundant core. Every rule carries a cookie that names its subsystem, so the controller only ever changes its own rules. It handles failures as follows:

- **Detection.** A port or switch loss is detected from `PortStatus` or the switch disconnecting.
- **Rerouting.** The paths are recomputed, the changed rules are sent, and an **OpenFlow barrier** confirms the switches applied them.
- **Hold-down.** A recovered port must stay up 3 s before it is trusted again, which protects against flapping.

**Measured results (phase 3, campaigns of 100 probes/s, mean and maximum):**

| Scenario | Failover | Outage | Loops |
|---|---|---|---|
| F01 link down | 17.1 ms (max 17.7) | ≤ 22 ms | 0 |
| F02 core down | 40.3 ms (max 46.9) | ≤ 33 ms | 0 |
| F03 flapping | — | — | 0 |

In F03, `s0` came back three times, and there were exactly **2 path changes for 3 flaps**.

## 4. Passive and active monitoring

- **Passive.** Both cores mirror every frame into a GRE tunnel to VM2, where Suricata inspects the copies with ET Open and lab rules. The behavioural detector reads the same copies.
- **Active.** The controller samples OpenFlow port and flow statistics every few seconds.
- **Collection.** The collector normalises every input, merges the copies of one packet, labels the alerts of registered test runs, and checks the health of every sensor.
- **Sensor states.** A detached mirror is reported OFFLINE, never silently "healthy" (F04). With `s0` down, the capture moves to `s6`.

## 5. Dataset, detectors and evaluation without leakage

**Detector.** It reads the same mirrored copies as Suricata:

- headers only, with copies merged;
- one vector of 37 features per source host every 5 s, with lookbacks of 5, 30 and 120 s;
- scored by threshold baselines and by a random forest.

**Dataset.** Two seeded **campaigns** of independent sessions were generated on the live fabric by bounded traffic generators. Each session is registered with its ground truth before its first packet, and a host that took part in an attack rests 125 s, so no feature window mixes two sessions.

| Campaign | Sessions | Windows | Share under `s0` down | Seed | Intensities |
|---|---|---|---|---|---|
| Development | 73 | 875 | 20 % | 1 | development range |
| Holdout | 39 | 473 | 40 % | 2 | partly lower |

**No leakage.**

- Thresholds and hyper-parameters were chosen on development only, with cross-validation grouped by session (out-of-fold macro-F1 0.9925).
- One threshold was changed, on development evidence, and documented.
- The holdout was run with the model already frozen and installed. It was scored **once**: the tool refuses a second scoring.

**Holdout results.**

| | Thresholds | Random forest |
|---|---|---|
| Window macro-F1 | 0.978 | 0.989 |
| Attack sessions detected | 24/24 | 24/24 |
| False-positive rate (NORMAL windows) | 0 % | 1.3 % |
| NORMAL sessions with a false alarm | 0/16 | 4/16 |

The confusion matrices, per-class intervals, session latencies and per-condition results are in [detection_and_dataset.md](detection_and_dataset.md) and on the Detection Lab page.

## 6. Decision engine, SOC and controlled mitigation

**Correlation.** Alerts are correlated into incidents by *(class, source, target zone)*, fusing Suricata, the behavioural detector and the controller.

**Response.** A response is only ever **proposed**:

- `BLOCK_ICMP_PAIR` or `BLOCK_TCP_SOURCE_TO_SERVICE`, as an exact drop on the source's access port, bounded to 60 s by a switch hard timeout;
- never against a critical target;
- one request per incident;
- expiring after 300 s without a decision.

**Execution.** An operator approves or rejects in the dashboard, with confirmation and an audit trail. A single worker in the controller applies approved actions. A block counts as active only when a cookie-filtered FlowStats reply shows it, and as removed only when a later reply no longer does.

**Measured A03.** The approval was verified on the switch in 0.69 s. The block caused 100 % ICMP loss, then expired (`HARD_TIMEOUT`, absence verified 0.52 s later), and traffic recovered fully. Rejecting the A04 request sent no FlowMod. Details: [incident_response.md](incident_response.md).

## 7. Scenarios

All 15 scenarios are **validated** from recorded evidence. The table is generated by `python -m sentinel.report.coverage` (`reports/scenario_coverage.md`); a scenario without evidence would be marked *not validated (non validé)*.

| ID | Scenario | Expected | Status | Measures | Evidence |
|---|---|---|---|---|---|
| N01 | Legitimate ping and HTTP | NORMAL | validated | policy_probes: 8/8 allow probes as intended<br>holdout_false_alarm_sessions_random_forest: 2/12<br>holdout_false_alarm_sessions_threshold: 0/12 | `phase2_conformance.json`<br>`phase5_evaluation_holdout.json` |
| N02 | Zone isolation | NORMAL | validated | policy_probes: 8/8 deny probes as intended<br>holdout_false_alarm_sessions_random_forest: 2/2<br>holdout_false_alarm_sessions_threshold: 0/2 | `phase2_conformance.json`<br>`phase5_evaluation_holdout.json` |
| N03 | Legitimate burst (false-positive check) | NORMAL | validated | holdout_false_alarm_sessions_random_forest: 0/2<br>holdout_false_alarm_sessions_threshold: 0/2<br>blocking: never automatic: every block needs an operator approval | `phase5_evaluation_holdout.json` |
| A01 | Fast port scan of the DMZ | PORT_SCAN | validated | holdout_random_forest: 3/3 sessions detected, median latency 3.9 s<br>holdout_threshold: 3/3 sessions detected, median latency 3.9 s<br>live_test_runs: 2/2 raised alerts | `phase4_ids_evidence.json`<br>`phase5_evaluation_holdout.json` |
| A02 | Slow port scan | PORT_SCAN | validated | holdout_random_forest: 2/2 sessions detected, median latency 4.86 s<br>holdout_threshold: 2/2 sessions detected, median latency 17.36 s | `phase5_evaluation_holdout.json` |
| A03 | Intensive ICMP with approved mitigation | ICMP_FLOOD | validated | holdout_random_forest: 3/3 sessions detected, median latency 3.19 s<br>holdout_threshold: 3/3 sessions detected, median latency 5.59 s<br>incident: INC-20261206-8c42ab: 1 action, final state EXPIRED<br>time_to_detect_s: 5.38<br>approval_to_verified_s: 0.687<br>icmp_loss_during_block: 1.0<br>icmp_loss_after_removal: 0.0<br>packets_dropped: 4052 | `phase5_evaluation_holdout.json`<br>`phase6_incident_response.json` |
| A04 | Bounded abnormal SYN rate | SYN_ANOMALY | validated | holdout_random_forest: 3/3 sessions detected, median latency 3.11 s<br>holdout_threshold: 3/3 sessions detected, median latency 3.11 s<br>live_test_runs: 1/1 raised alerts<br>reject_path: request REJECTED, applying_at=None (no FlowMod) | `phase4_ids_evidence.json`<br>`phase5_evaluation_holdout.json`<br>`phase6_incident_response.json` |
| A05 | Bounded abnormal UDP traffic | UDP_ANOMALY | validated | holdout_random_forest: 3/3 sessions detected, median latency 3.51 s<br>holdout_threshold: 3/3 sessions detected, median latency 3.51 s | `phase5_evaluation_holdout.json` |
| A06 | Simulated lateral movement | LATERAL_MOVEMENT | validated | holdout_random_forest: 3/3 sessions detected, median latency 3.72 s<br>holdout_threshold: 3/3 sessions detected, median latency 8.51 s | `phase5_evaluation_holdout.json` |
| A07 | Failed SSH logins (test exception) | BRUTE_FORCE | validated | holdout_random_forest: 3/3 sessions detected, median latency 5.2 s<br>holdout_threshold: 3/3 sessions detected, median latency 6.56 s<br>live_test_runs: 1/1 raised alerts | `phase4_ids_evidence.json`<br>`phase5_evaluation_holdout.json` |
| A08 | Multi-source load on the web server | DISTRIBUTED_LOAD | validated | holdout_random_forest: 3/3 sessions detected, median latency 3.85 s<br>holdout_threshold: 3/3 sessions detected, median latency 3.85 s | `phase5_evaluation_holdout.json` |
| F01 | Primary uplink down | LINK_DOWN | validated | repetitions: 3<br>failover_ms: mean 17.1, max 17.7 (n=3) | `phase3_f01_campaign.json` |
| F02 | Core A switch failure | SWITCH_DOWN | validated | repetitions: 3<br>failover_ms: mean 40.3, max 46.9 (n=3) | `phase3_f02_campaign.json` |
| F03 | Core restoration and bounded flapping | SWITCH_FLAP | validated | repetitions: 1<br>failover_ms: mean 51.5, max 51.5 (n=1) | `phase3_f03_campaign.json` |
| F04 | Sensor visibility loss | SENSOR_OFFLINE | validated | sensor_offline_on_detach: True<br>sensor_recovered_on_reattach: True<br>s6_captures_when_s0_down: True | `phase4_ids_evidence.json` |

## 8. Quantitative results: false positives, recovery, overhead

| Measure | Result | Source |
|---|---|---|
| Policy conformance | 16/16 probes, also with core `s0` down | phase 2 |
| Failover, link / core / flapping | 17.1 / 40.3 / 51.5 ms (barrier-confirmed); 0 loops in every snapshot | phase 3 |
| Return to the preferred core | about 3.06 s (3 s hold-down, by design) | phase 3 |
| IDS | 0 kernel drops; the sensor moves to `s6` when `s0` is down; a detached sensor shows OFFLINE | phase 4 |
| Detection, holdout | macro-F1 0.978 (thresholds) / 0.989 (forest); 24/24 attack sessions | phase 5 |
| False positives, holdout | thresholds 0/16 NORMAL sessions; forest 4/16 (denied isolation attempts and SSH administration); Suricata alerted on 2/2 legitimate HTTP bursts (N03) | phase 5 |
| Time to first alert, live (median per scenario) | Suricata signatures 0.3–3.8 s where a rule exists; model 2.4–5.6 s; thresholds 2.4–17.5 s (slow scans) | phase 5 |
| Mitigation | approval → verified 0.69 s; 100 % loss during the block; removal verified 0.52 s after expiry; 0 % loss after | phase 6 |
| Detector overhead | 164 MB peak memory; 32 ms per inference batch; 427,134 of 494,379 frames were merged mirror copies | phase 5 |

## 9. Limits

- **Two servers, one router, one controller.** `r1` and the OS-Ken controller are single points of failure. If the controller is lost, the installed flows stay but nothing reacts. Redundancy is shown for the core only.
- **Emulation.**
  - The links are veth pairs, so a failure is seen immediately as a carrier loss. On physical hardware, detection would depend on the PHY and on echo timeouts.
  - The measured failover times describe this emulation, not real equipment.
- **Small, generated dataset.**
  - The traffic comes from bounded generators inside the lab, and the hosts are few.
  - The classes are clean by construction: one attack per session, with a quiet period around it.
  - The holdout evaluation measures generalisation to new seeds, lower intensities and the `s0`-down condition. It does not measure generalisation to real attackers.
- **Visibility.** Only the cores are mirrored. Traffic that stays on one access switch is invisible to the IDS; in this topology, inter-zone traffic always crosses a core.
- **Mitigation scope.** It blocks one source at its access port, for 60 s at most, and only with approval. There is no rate limiting and no quarantine (disabled, not presented as features). A distributed attack needs one decision per source.
- **Failure detection.** It relies on OpenFlow port and connection events. A switch that silently stops forwarding while keeping its control channel would not be detected; there is no data-plane liveness probing such as BFD.

## 10. Perspectives

- **Fast Failover groups with liveness (BFD).** These would cut the controller round trip from the failover path. Section 4 of `resilience_lab.md` explains why they were not used without real liveness.
- **A redundant controller** (OpenFlow master/slave roles) and a second router.
- **Adaptive policies:** temporary quarantine VLANs, and rate limiting with OVS meters, once they have been tested.
- **A read-only investigation assistant.** It would explain an incident from the timeline, the alerts and the playbooks, with citations, and would never execute anything.
- **More varied and real traffic** to re-evaluate the detectors, with drift monitoring.

## Appendix: captures (spec 18.3)

| Capture required | Where |
|---|---|
| Topology before and after a core switch goes down | `reports/screenshots/02-topology-full.png`, `03-topology-core-failure.png` |
| Multi-bridge OVS, flows of `s0`/`s6`, `r1` sub-interfaces | `reports/environment_inventory.json`; live flow tables on the **OpenFlow & Traffic** page (`08-network-telemetry.png`) |
| nftables rules; allowed and denied ACL tests | `reports/r1_ruleset.nft`, `reports/phase2_conformance.json`, `04-segmentation.png` |
| Suricata `eve.json` alerts | `reports/phase4_ids_evidence.json`, `07-security-events.png` |
| ICMP and TCP predictions; metrics and confusion matrices | `09-detection-lab.png`, `reports/phase5_evaluation_*.json`, `reports/phase5_windows_*.csv.gz` |
| Approval UI | `10-incident-approval.png` |
| Active rule, then its removal | `11-incident-rule-verified.png`, `12-incident-expired-recovered.png`, `reports/phase6_incident_response.json` |
| F02 timeline | `05-resilience-f02.png`, `reports/phase3_f02_campaign.json` |
| 15-scenario coverage | `13-architecture-coverage.png`, `reports/scenario_coverage.md` |
