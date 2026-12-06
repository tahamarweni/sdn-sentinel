# Telemetry and IDS (phase 4)

Phase 4 adds two independent views of the fabric to the SOC:

- **OpenFlow telemetry.** The controller polls counters from all 7 switches.
- **Passive intrusion detection.** Both cores copy every frame to the SOC server (VM2), where Suricata inspects the copies.

A single collector normalizes everything into one event schema (spec 6.2) and stores it in SQLite (WAL). The web application shows the result on two pages:

- **Security events** (`/events`): sensors, Suricata, the event feed and the detection tests.
- **OpenFlow & traffic** (`/network`): freshness, throughput, rules, ports and mirror volume.

Acceptance criteria covered (AC4):

- every switch reports fresh metrics;
- Suricata alerts are attributed to the core that captured them;
- a stopped sensor is shown as OFFLINE.

Evidence:

- [`reports/phase4_ids_evidence.json`](../reports/phase4_ids_evidence.json);
- the screenshots `07-security-events.png` and `08-network-telemetry.png`;
- the E2E tests in `tests/e2e/test_security.py`.

## 1. Architecture

```
VM1 (fabric)                                     VM2 (SOC)
 s0 ── OVS mirror "sentinel-s0" (select-all) ──► port 99 = GRE key 100 ──► mir-s0 ┐
 s6 ── OVS mirror "sentinel-s6" (select-all) ──► port 99 = GRE key 106 ──► mir-s6 ┤
                                                                                  ▼
                                    sentinel-suricata (AF_PACKET on both, EVE JSON)
 OS-Ken controller ── PortStats / FlowStats every 5 s ──┐                         │
                    └─ controller.jsonl (events) ───────┤                         │
                                                        ▼                         ▼
                                         sentinel-collector (single writer) ──► SQLite WAL
                                                                                  │
                                                       FastAPI (read-only) ◄──────┘
```

**Why GRE and not VXLAN.**

- The specification asks for GRE.
- GRE was verified end-to-end inside the VPC. VM2's security group accepts GRE (IP protocol 47) from VM1's security group only.
- The tunnel key (100 for `s0`, 106 for `s6`) identifies the core that sent each copy. On VM2, each key has its own `gretap` interface, so Suricata's `in_iface` names the capturing switch directly. The source is never guessed from addresses.

Offloads (GRO, LRO, TSO, GSO) are disabled on the capture interfaces, so Suricata sees real frame sizes.

**The mirror port is output-only.** Port 99 exists in the controller's inventory as `kind: mirror`:

- it is never used to compute paths;
- a change of its state raises `MIRROR_PORT_UP` / `MIRROR_PORT_DOWN`, never a link failure or a path recomputation;
- the port audit waits 10 s after the handshake before it reports `PORT_MISMATCH`, because the mirror port is attached shortly after the switch connects.

**Failover of the capture.** Each core mirrors only the traffic it carries:

- In the nominal state, `s0` carries everything, so `mir-s0` is ACTIVE and `mir-s6` is STANDBY.
- When `s0` fails, the controller moves the paths to `s6`. The copies follow the traffic without any IDS reconfiguration.

## 2. Suricata

| Item | Value |
|---|---|
| Version | 7.0.3 (Ubuntu 24.04 package), dedicated unit `sentinel-suricata`; the distribution unit is disabled |
| Capture | AF_PACKET, one cluster per interface (`cluster_flow`), checksum validation off (copies of offloaded traffic) |
| Rules | ET Open (refreshed daily by `sentinel-rules.timer`, then hot-reloaded) + 5 lab rules (`config/suricata/sentinel.rules`, SID 9100001–9100005): 53,612 loaded, 0 failed |
| `HOME_NET` | the lab zones; `EXTERNAL_NET` = `!$HOME_NET` (the EXTERNAL zone is the simulated Internet) |
| Output | `/var/log/sentinel/suricata/eve.json`: `alert` with community-id, and `stats` every 10 s (used as the sensor heartbeat and for kernel drops) |
| Rotation | logrotate daily, then `SIGHUP` so Suricata reopens the file |

The lab rules carry `metadata: sentinel_class X, sentinel_event Y`, which map to the scenario classes of `config/scenarios.yaml`:

| SID | Scenario | Rule | Threshold |
|---|---|---|---|
| 9100001 | A01 port scan | SYNs to ports the lab does not offer | 15 in 5 s, by source |
| 9100002 | A04 SYN anomaly | SYNs to 80/443 from one source | 150 in 5 s, by source |
| 9100003 | A08 distributed load | SYNs to one web server | 400 in 5 s, by destination |
| 9100004 | A07 brute force | SYNs to port 22 from one source | 8 in 60 s, by source |
| 9100005 | A07 policy | SSH banner from the EXTERNAL zone | 1 per minute |

**Thresholds and copies.**

- A routed flow crosses the core twice: once on the source VLAN up to `r1`, then once on the destination VLAN. So one SYN can be seen twice by the same sensor.
- The thresholds above are set with this doubling in mind.
- The generator bounds stay far from them: A01 sends 100 attempts at 200/s, A04 sends 900 at 300/s, and A07 sends 12 at 2/s.

## 3. Normalization, deduplication and labelling

Each event follows the schema of spec 6.2: `event_id`, `timestamp`, `schema_version`, `source`, `scenario_id`, `test_run_id`, `is_synthetic`, `switch_id`, `dpid`, `zone`, `src_ip`, `dst_ip`, `protocol`, `event_type`, `classification`, `confidence`, `severity`, `action`. It also carries capture fields: `capture_interface`, `capture_source_switch`, `vlan`, `src_zone`, `dst_zone`, `community_id` and `evidence`.

- **Severity.** It is mapped from the Suricata priority: 1 is high, 2 medium, 3 low, 4 info.
- **Confidence.** It stays `null` for signatures and thresholds, because these are not probabilities. A value is never invented.
- **Sources.** There are three:
  - `suricata`: alerts;
  - `controller`: ARP spoofing, inventory drift and unknown DPID;
  - `sensor`: sensor state transitions.
- **Deduplication.**
  - The same signature with the same endpoints, protocol and destination port, seen within 2 s, is merged into one event.
  - `copies` is incremented, and every capture (sensor, VLAN) is kept in `evidence.captures`.
  - This removes the hairpin copies, and also the copies seen by both cores during a switchover.
- **Labelling of tests.**
  - A detection test is first registered in `test_runs`, and only then is its first packet sent.
  - An alert is labelled with the run whose endpoints match (in either direction) and whose time window contains it. The window runs from the start of the run to its end plus 10 s, so that alerts emitted at the end of a threshold window are covered.
  - When two runs between the same hosts overlap in that window, the most recent run that had started wins.
  - The connectivity probes of the phase 2 conformance suite (run at each controller start) are imported as a `CONFORMANCE` run. Their alerts (for example the ET rule on PostgreSQL 5432) are labelled as synthetic too, and never look like real attacks.
- **Robustness.**
  - Ingest cursors are committed in the same transaction as the events.
  - Rotation and truncation of the files are detected.
  - A partial last line waits for its end.
  - Malformed records are skipped and counted.
  - Counters that OpenFlow reports as "unsupported" (all ones) are stored as `null`, never as a huge number.

## 4. Sensor health

The collector evaluates each sensor every 5 s. The inputs are:

- the VM2 interface counters;
- the Suricata `stats` heartbeat;
- the mirror state reported by the lab agent on VM1;
- whether the core is alive.

| State | Meaning |
|---|---|
| ACTIVE | at least 1 packet/s mirrored over the last interval, last packet less than 15 s old |
| STANDBY | the sensor works, but this core carries nothing (backup core in the nominal state, or core switch down) |
| OFFLINE | the sensor **cannot** see traffic: VM2 interface down, Suricata not running, mirror detached on VM1, or mirror state unknown (lab agent unreachable) |

- **"No traffic" versus "sensor unavailable".** STANDBY and OFFLINE keep these two cases apart, as required by spec 6.1.
- **Transitions.** Each transition is stored as an event: `SENSOR_OFFLINE` (medium) and `SENSOR_ACTIVE`, `SENSOR_STANDBY` and `SENSOR_RECOVERED` (info).
- **Startup.** During the first 40 s after Suricata starts, before its first stats record, no OFFLINE is declared. This avoids false alarms at deploy time.

**Scenario F04 (sensor failure).** An operator can detach the mirror of a core from the sensor card: OVS `clear bridge mirrors` on VM1. The action is audited. The tunnel stays in place, so re-attaching is immediate.

## 5. OpenFlow telemetry

- **Polling.** The controller sends `PortStatsRequest` and `FlowStatsRequest` to every switch every 5 s.
- **Ports.**
  - Counters include rx/tx bytes, packets, drops and errors.
  - Rates are computed from deltas; a counter reset is clamped to 0.
  - Each port has a kind: link, host, router (trunk to `r1`) or mirror.
- **Flows.** Rules are aggregated per owner (forwarding, arp, security, table_miss, …) and per table, with their packet and byte counts.
- **Freshness.**
  - Each switch exposes `stats_observed_at` and `stats_age_s`.
  - A switch is **fresh** while its last sample is younger than 2.5 intervals (12.5 s), **stale** after that, and **offline** when it is disconnected.
- **History.** The collector samples the snapshot every 5 s and keeps 24 h of history. Alerts are kept 30 days.

## 6. Measured results

The tests ran on the deployed platform on 5 December 2026. Full data: `reports/phase4_ids_evidence.json`.

| Check | Result |
|---|---|
| Telemetry freshness | 7/7 switches fresh, oldest sample 3.5 s |
| A01 (100-port scan at 200/s) | `SENTINEL SCAN` alert, capture `mir-s0` / `s0`, VLAN 50, EXTERNAL → DMZ, labelled A01 |
| A04 (900 SYN at 300/s to port 80) | `SENTINEL DOS` alerts (by source and by destination), `s0`, labelled A04 |
| A07 (12 SSH attempts at 2/s) | `SENTINEL BRUTE-FORCE` + `ET SCAN Potential SSH Scan`, `s0`, labelled A07 |
| F04: detach the mirror of `s0` | `mir-s0` OFFLINE ("mirror detached on VM1") within one cycle; re-attached → `SENSOR_RECOVERED` |
| Core `s0` down, then A01 | `mir-s0` STANDBY ("core switch down"), `mir-s6` ACTIVE; the scan alert is captured by `mir-s6` and attributed to `s6` |
| Suricata | 0 kernel drops, 0 rules failed, 0 malformed records |

## 7. Limits

- **Visibility.** Only the cores are mirrored. Traffic between two hosts on the same access switch never reaches a core, so the IDS does not see it. In this topology, every zone has its own access switch, so all inter-zone traffic does cross a core.
- **Hairpin copies.** Routed traffic is seen twice. Deduplication merges alerts, but Suricata's internal flow counters still count the copies, so the thresholds account for them.
- **Rotation.** If Suricata writes lines after the collector's last read and the file is then rotated, those lines are lost. The window is under 1 s, because the collector reads every second.
- **No inline prevention.** Suricata only observes copies, so it never blocks traffic (`action: LOG_ONLY`). Mitigation is the subject of phase 6.
- **Encrypted traffic.** Detection relies on headers and connection behaviour, not on payloads.
