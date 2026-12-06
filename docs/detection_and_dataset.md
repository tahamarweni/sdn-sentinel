# Detection, dataset and evaluation (phase 5)

Phase 5 adds behavioural detection next to Suricata and evaluates it honestly:

- **Behavioural detector.** It reads the same GRE copies as Suricata, from both core switches.
- **Feature windows.** Every 5 s it computes one feature vector per source host.
- **Two detectors.** The vectors are scored by:
  - threshold baselines;
  - a random forest.
- **Dataset.** It comes from reproducible, labelled **campaigns** of independent sessions. These were generated on the live fabric by bounded traffic generators.
- **Evaluation protocol.**
  - Development campaign only: tuning, plus model selection by cross-validation grouped by session.
  - A separate holdout campaign is scored **once**, with everything frozen.

Acceptance criterion covered (AC5):

- several classes are detected;
- results are reported per campaign;
- the report includes confusion matrices and limitations.

Results:

- the **Detection Lab** page (`/experiments`);
- `reports/phase5_evaluation_development.json` and `reports/phase5_evaluation_holdout.json`;
- the labelled windows in `reports/phase5_windows_*.csv.gz`.

## Results

**Campaigns:**

| Campaign | Sessions | Windows | Under `s0` down |
|---|---|---|---|
| development `dev-1-20261206T001040Z` | 73 | 875 | 20 % of sessions |
| holdout `hol-2-20261206T010217Z` | 39 | 473 | 16 of 39 sessions; 205 windows captured on `mir-s6` |

**Model:** `rf-20261206T010159Z`, trained on development only, installed in the live detector before the holdout campaign. Grouped 5-fold cross-validation on development gives an out-of-fold macro-F1 of 0.9925; the selected configuration is unbounded depth with `min_samples_leaf=1`.

**Holdout, scored once** (`evaluation holdout-20261206T013613Z`, `repeated: false`):

| | Thresholds | Random forest |
|---|---|---|
| Window macro-F1 | **0.978** | **0.989** |
| Attack windows detected (any attack class) | 94.6 % [90.1–97.2] | 100 % [97.8–100] |
| False-positive rate on NORMAL windows | **0.0 %** [0–1.2] | 1.3 % [0.5–3.3] (4 of 305 windows) |
| Attack sessions detected with the right class | **24 / 24** | **24 / 24** |
| NORMAL sessions with a false alarm | 0 / 16 | 4 / 16 (2 N01, 2 N02) |
| Macro-F1, nominal / `s0` down | 0.970 / 0.982 | 0.991 / 0.994 |
| Median window latency, A02 slow scan | 17.4 s | 4.9 s |

Notes on the table:

- Brackets are Wilson 95 % intervals.
- Latencies are measured from the session start to the first right-class window.

**Per class.**

- The thresholds miss the first windows of an attack: 5 slow-scan windows, 2 lateral, 1 ICMP and 1 brute force. They have no false positive.
- The forest recalls every class at 100 %. Its 4 false positives are NORMAL windows predicted as `PORT_SCAN` (2) and `BRUTE_FORCE` (2), all coming from the denied attempts of the N02 isolation checks and two N01 SSH administration sessions.

**Live pipeline on the holdout** (first alert per session, median):

| Scenario | Suricata | Policy (denied) | Thresholds | Model |
|---|---|---|---|---|
| A01 | 0.27 s | 0.13 s | 2.4 s | 2.4 s |
| A02 | — | 0.13 s | 17.5 s | 5.1 s |
| A03 | — | — | 5.6 s | 5.6 s |
| A04 | 0.29 s | — | 3.2 s | 3.2 s |
| A05 | — | — | 3.6 s | 3.6 s |
| A06 | 3.8 s (2/3 sessions) | 0.13 s | 8.5 s | 3.9 s |
| A07 | 2.6 s | — | 6.8 s | 5.3 s |
| A08 | 0.48 s | — | 3.9 s | 3.9 s |

What the live run shows:

- **Fast signatures, broader behaviour.** Signatures are the fastest where one exists. The behavioural detectors cover the classes Suricata has no rule for: ICMP, UDP, slow scans.
- **No live model alert on normal sessions.** The model raised no live alert on any NORMAL session: the live model alerts need a probability ≥ 0.6 and are rate-limited. Its offline false-positive windows never became alerts.
- **Suricata false alarms.** Suricata alerted on 2/2 N03 legitimate HTTP bursts (its SYN-rate rule) and on 1 N01 session.
- **Consistency.** Live and offline decisions agree on 100 % of the 473 holdout windows, for both thresholds and model.
- **Cost.** The detector processed 494,379 frames (427,134 mirror copies merged) with 164 MB of peak memory. Model inference takes 32 ms per window batch.

**Files.**

- `reports/phase5_evaluation_development.json`
- `reports/phase5_evaluation_holdout.json`
- `reports/phase5_windows_development.csv.gz` and `reports/phase5_windows_holdout.csv.gz` (every labelled window with both predictions)
- The PCAPs of both campaigns can be downloaded from the Detection Lab.


## 1. Detector

```
mir-s0 ┐  AF_PACKET (headers only, CAP_NET_RAW)          features.db (windows)
mir-s6 ┴─► parse ─► dedup ─► 1 s bins per source ─► every 5 s ─┬─► threshold rules ─┐
                    (copies of one packet:                     ├─► random forest ───┤─► detector.jsonl ─► collector ─► alerts
                     two VLAN legs, two cores)                 └─► policy matrix ───┘   (DETECTION, POLICY_DENIED, HEARTBEAT)
```

- **Service.** `sentinel-detector` runs as the unprivileged `sentinel` user with `CAP_NET_RAW` only, under a 1 GB memory cap.
- **Headers only.** It parses Ethernet, 802.1Q (from `PACKET_AUXDATA`, because the kernel strips the tag), IPv4, TCP, UDP and ICMP headers. Payload bytes are never kept: for example, SSH contents are never read.
- **Deduplication.**
  - A routed packet is mirrored once per VLAN leg (hairpin through `r1`). During a switchover it can be copied by both cores.
  - The copies share the same IP identification, length and L4 header; only the TTL and the MACs change.
  - They are merged within 1 s.
  - Measured in the smoke test: 14,066 copies merged out of 33,727 frames.
- **Policy matrix.** Every initiation (TCP SYN, UDP datagram to a service, ICMP echo request) is checked against `config/policies.yaml`, the matrix `r1` enforces. A denied attempt is therefore counted even though `r1` drops it after the sensor has seen it.
- **Policy events.** Single denials are reported as `POLICY_DENIED` (low severity, 60 s cooldown per flow). They are not an attack class: zone-isolation checks (N02) are expected to trigger them.
- **Live output.**
  - At most one event per (detector, source, class) every 30 s.
  - The model's probability is stored as `confidence`. Thresholds and signatures keep `confidence = null`.
  - Heartbeat every 5 s with packets, copies merged, windows, CPU and RSS. The SOC shows the detector as down after 4 missed heartbeats.
- **Availability detector.** The collector maps the controller's `SWITCH_DOWN` and inter-switch `PORT_DOWN` events to `AVAILABILITY` events (`SWITCH_DOWN`, `LINK_DOWN`).

### Features (37, per source IP, `src/sentinel/detect/features.py`)

| Lookback | Features |
|---|---|
| 5 s | packets/s, bits/s, mean size, packets/s standard deviation, TCP/UDP/ICMP shares, SYN/s, distinct (destination, port) with SYN, SYN-ACK/SYN, RST in/SYN, RST out/SYN, payload segments/SYN, ICMP requests/s, ICMP reply ratio, UDP packets/s and bits/s, distinct destinations, denied initiations, distinct denied destinations, SYNs to port 22, SYN rate on the busiest destination (all sources) and its number of sources |
| 30 s | packets/s, SYN/s, distinct (destination, port), SYN-ACK/SYN, distinct destinations, denials, denied destinations, SYNs to 22, ICMP requests/s, UDP packets/s |
| 120 s | SYN count, distinct (destination, port), distinct destinations, denied destinations |

Spec 7.1 maps to these features as follows:

- **TCP scan:** unique ports per pair over 5, 30 and 120 s, SYN and the RST / SYN-ACK answers.
- **SYN anomaly:** SYN/s and established ratio. The payload ratio is what separates a SYN burst from a legitimate HTTP burst.
- **ICMP:** requests/s, packets/s, bytes/s, destinations, variance and reply ratio.
- **UDP:** rate and fan-out.
- **Policy:** violations of the access matrix.
- **Availability:** controller events.

### Threshold baselines (`config/detection.yaml`)

The rules are tried in order and the first match gives the class. The thresholds are environment baselines set on the development campaign (see section 3); their final values are in the configuration file and on the Detection Lab page.

## 2. Dataset

### Generators (VM1, `src/sentinel/lab/traffic.py`)

- **Where they run.** Inside the source host's namespace, using real sockets.
- **Bounds.** Every generator is limited to 2,000 packets/s, 100 ports, 8 targets and 180 s. Targets are inventory hosts only.
- **Kinds:**
  - `tcp_scan`, `lateral` and `syn_burst` (reset after the handshake);
  - `ssh_attempts` (banner exchange, then disconnect);
  - `http_get` (complete requests);
  - `ssh_session` (long session, optional bulk upload, used for backups);
  - `icmp_echo`;
  - `udp_flood`;
  - `dns_queries` (valid queries for `<host>.lab`).
- **Concurrency.** The lab agent runs up to 4 generators concurrently, for the multi-source load and for concurrent normal sessions.

### Campaign plans (`src/sentinel/dataset/plan.py`)

The plan is seeded: the same purpose and seed always give the same plan. Each scenario has templates, and the sampled parameters are:

- source and target;
- rate, which sets the intensity (low, medium or high);
- duration;
- ports, payload and number of targets;
- network condition: nominal (core `s0`) or `s0` down. Under `s0` down, the traffic and the capture move to `s6`, and these sessions run as one block at the end of the campaign.

| Scenario | Class | Variants / sources → targets | Development | Holdout |
|---|---|---|---|---|
| N01 | NORMAL | web (users/external → web1, app1), ping, DNS, SSH admin, backup (bulk SSH), mixed concurrent sessions | 20 | 12 |
| N02 | NORMAL | a few attempts on denied paths (zone isolation) | 3 | 2 |
| N03 | NORMAL | legitimate HTTP burst 150–400 requests/s (false-positive check) | 4 | 2 |
| A01 | PORT_SCAN | fast scan, 30/60/100 ports, from external or users → web1/dns1 | 6 | 3 |
| A02 | PORT_SCAN | slow scan 0.2–0.5 ports/s | 4 | 2 |
| A03 | ICMP_FLOOD | users → app1, 100–1,000 packets/s | 6 | 3 |
| A04 | SYN_ANOMALY | one source → web1:80/443, 100–800 SYN/s | 6 | 3 |
| A05 | UDP_ANOMALY | users → dns1:53, 150–1,000 packets/s | 6 | 3 |
| A06 | LATERAL_MOVEMENT | a user host → 2–4 internal servers on denied ports | 6 | 3 |
| A07 | BRUTE_FORCE | repeated short SSH sessions (external → web1, denied; admin1 → backup1/app1, allowed) | 6 | 3 |
| A08 | DISTRIBUTED_LOAD | ext1 + ext2 → web1, concurrently | 6 | 3 |

**What differs in the holdout:**

- a different seed;
- lower attack intensities for A01, A03, A04, A05 and A08, which falls partly outside the development range;
- 40 % of sessions under `s0` down, against 20 % in development.

### Execution and labels (`src/sentinel/dataset/campaign.py`)

- **How a campaign runs.** It is a supervised transient unit on VM2 (`deploy/vm2/run_campaign.sh development|holdout SEED`).
- **Registration first.** Each session is written to `dataset_sessions` and `test_runs` **before** its first packet, with `scenario_id`, `test_run_id`, start, end, `expected_class`, zone, `attack_intensity`, condition and `ground_truth_source = generator`.
- **Labels.** The collector labels every Suricata, detector and policy alert of the session through its source/target pairs.
- **No mixing between sessions.** A host that took part in an attack is not reused for 125 s, longer than the longest lookback (120 s). So no feature window mixes two sessions.
- **PCAP.** Both mirror interfaces are recorded for the whole campaign (160-byte snap length, headers only), then compressed and hashed. The files can be downloaded from the campaign card.

### Window labels (`src/sentinel/dataset/evaluate.py`)

- **Source role.** A 5 s window of a host belongs to a session when it overlaps the session by at least 1 s and the host is one of the session's hosts. Session sources get the session's class.
- **Responder role.** Targets that answer get NORMAL.
- **Excluded windows.** These are counted in every report, never relabelled:
  - *tail*: the window after an attack whose lookback still contains it;
  - *edge*: overlap under 1 s;
  - *unscheduled*: outside every session.
- **Probes.** The background probes of the TEST zone are not dataset hosts.

## 3. Protocol

1. **Development campaign.** I looked at the thresholds on this data only and corrected them when needed (section 4 records every change).
2. **Random forest training on development only.**
   - 300 trees, balanced class weights.
   - Hyper-parameters from a 4-point grid, chosen by `StratifiedGroupKFold` **grouped by session**.
   - The out-of-fold predictions of the selected configuration are reported.
   - The model is then refitted on all development sessions, saved with its metadata (features, classes, campaigns, sha256) and installed in the live detector.
3. **Holdout campaign.** It runs after the model is installed, so the live detector scores it online.
4. **Holdout evaluation.** It is run **once** (`evaluate holdout`, which refuses a second scoring of the same model on the same campaign). It reports:
   - window metrics: confusion matrix, precision, recall, F1, false-positive rate (FPR), Wilson 95 % intervals;
   - session-level detection and latency;
   - results per network condition;
   - live first-alert latency per source (Suricata, thresholds, model);
   - agreement between live and offline decisions;
   - inference time and the detector's resources.

## 4. Threshold changes on the development campaign

The thresholds were set before any campaign, from the scenario bounds. They were then checked on development campaign `dev-1-20261206T001040Z` (73 sessions, 875 labelled windows). Exactly one change was made, and the holdout campaign had not been run yet:

| Rule | Before | After | Evidence (development windows) |
|---|---|---|---|
| `tcp_scan_slow` | `syn_ports_120 ≥ 10` | `syn_ports_120 ≥ 6` (with SYN-ACK ratio ≤ 0.5) | Catches 8 more of the 59 PORT_SCAN windows and 0 of the 544 NORMAL windows. The NORMAL maximum is 7 ports in 120 s, always with a SYN-ACK ratio of 1.0. |

**Effect on development windows.** The threshold macro-F1 went from 0.956 to 0.968, with 0 false positives on NORMAL windows. The remaining misses are the first windows of an attack, before its lookback fills: A02 slow scans need several ports, and A07 needs 8 SSH SYNs.

## 5. Limitations

- **Generated data.** The traffic comes from bounded generators on a small lab: 12 hosts, one attack per session, with quiet periods around each session. The holdout tests new seeds, lower intensities and the `s0`-down condition. It does not test unknown attacks, real users or encrypted application behaviour.
- **Small holdout.** It has 39 sessions, and only 2–3 per attack scenario. Window intervals are optimistic, because windows of one session are correlated. The session counts, for example 24/24, are the more honest figure.
- **Model false positives.** The model's false positives come from legitimate *denied* attempts (N02) and from SSH administration (N01). These are behaviours close to scans and brute force. Because no block is ever applied without a human decision (phase 6), such false positives cost an operator's attention, not an outage.
- **Thresholds are environment baselines.** They encode this lab's rates (for example 50 ICMP requests/s). A different network would need its own development campaign.
- **Visibility.** Only traffic crossing a core is visible to the detector, as for Suricata.

