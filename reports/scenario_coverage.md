# Scenario coverage (spec 9: 15 scenarios)

Generated 2026-12-06 01:45:20 UTC by `python -m sentinel.report.coverage` from the evidence files listed at the end.

Rule: validated = recorded evidence meets the criterion; partial = evidence falls short; not validated (non validé) = no recorded evidence.

**15** validated · **0** partial · **0** not validated (non validé)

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

## Evidence files

| File | sha256 |
|---|---|
| `reports/phase2_conformance.json` | `51375d8bd8d8b2bf…` |
| `reports/phase3_f01_campaign.json` | `c9b712f0137e484b…` |
| `reports/phase3_f02_campaign.json` | `77c5270ce5008ef9…` |
| `reports/phase3_f03_campaign.json` | `1c605f5ec408aeef…` |
| `reports/phase4_ids_evidence.json` | `2eb95c51fd965963…` |
| `reports/phase5_evaluation_development.json` | `bb495a2eed20a9d2…` |
| `reports/phase5_evaluation_holdout.json` | `b35dc2f0bab8410f…` |
| `reports/phase6_incident_response.json` | `50d1c1beaea91d08…` |
