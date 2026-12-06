# Incident response: correlation, human approval, verified mitigation (phase 6)

Phase 6 turns alerts into **incidents**. For an incident it can propose a **block**, but the block runs only after a human approves it. The block is reported as active only when the switch actually shows the rule, and as gone only when the switch no longer shows it.

**Acceptance criterion covered (AC6):**

- An approval creates exactly one validated action.
- A rejection creates none: no FlowMod is ever sent.
- The rule is verified on the switch, then removed, and the removal is verified.
- Every incident is traceable through its alerts, timeline, decisions, OpenFlow evidence and audit trail.

**Where to see it:**

- the **Incident Response** page (`/incidents`);
- the API under `/api/v1/incidents`;
- the recorded run in `reports/phase6_a03_incident.json`.

## Results

**Measured on the deployed platform, 6 December 2026** (`tests/e2e/test_incident_response.py` passes; evidence in `reports/phase6_incident_response.json`).

**A03, incident `INC-20261206-8c42ab`.** This is real traffic: 200 ICMP echo requests/s from `u2` to `app1`. The threshold and model alerts fused into one incident with one request.

| Measure | Value |
|---|---|
| First packet → incident | 5.4 s |
| Operator approval → rule **verified on the switch** (cookie-filtered FlowStats) | **0.69 s** |
| Rule | `s1` ingress table, priority 210, cookie `0x40…`, `in_port=12, ipv4 10.10.10.12 → 10.10.20.10, ip_proto=1`, drop, `hard_timeout=20` |
| ICMP during the block | 3,400 echo requests, **0 replies (100 % loss)** |
| Removal | switch `FlowRemoved` `HARD_TIMEOUT` after 20.03 s, 4,052 packets dropped; absence verified **0.52 s** after the expiry time |
| ICMP after removal | 9,956 / 9,956 replies (**0 % loss**) |
| Timeline | `DETECTED → CORRELATED → TRIAGED → PENDING_APPROVAL → APPROVED (operator) → APPLYING → VERIFIED_ACTIVE → EXPIRED`; the incident then closes after 120 s without alerts |
| A second approval of the same request | refused (`409`): exactly one validated action |

**A04 reject.** The request became `REJECTED` with no `applying_at` and no cookie, and no mitigation flow appeared on any switch. The viewer `professor` saw the incident without any decision control, and the API refused their approval (`403`).

**At scale, during both dataset campaigns.** The 112 sessions plus the tests produced **62 incidents**:

- **34 alert only.** These are availability, scans, UDP, lateral movement, signatures, and attacks on critical targets: for example, brute force from `admin1`, a critical host, was never proposed for blocking.
- **28 with a proposed block.** Nobody decided the 24 campaign requests, so they expired (`PENDING_EXPIRED`). That is the expected behaviour: no decision is ever implicit.


## 1. Components and ownership

```
Suricata ─┐                                      (one SQLite store, WAL)
detector ─┼─► alerts ─► correlator (collector) ─► incidents, incident_events, actions
controller┘              │                                   ▲            │
                         │ PENDING_APPROVAL                  │ APPROVED   │ APPROVED
                         ▼                                   │ REJECTED   ▼
                   Incident Response page ──► API (operators, CSRF, confirm, audit)
                                                                          │
                                   controller: single mitigation worker ◄─┘
                                   FlowMod ─► switch ─► FlowStats(cookie) ─► VERIFIED_ACTIVE
                                   hard timeout ─► FlowStats(cookie) empty ─► EXPIRED
```

Three processes write to the store. Each one owns separate transitions, and every transition is a compare-and-set on the current status, done inside one transaction (`src/sentinel/response/store.py`):

| Writer | Transitions |
|---|---|
| Correlator (inside the collector, every 1 s) | `DETECTED`, `TRIAGED`, `PENDING_APPROVAL`, `PENDING_EXPIRED`, `CLOSED` |
| API (a human operator) | `APPROVED`, `REJECTED`, `ROLLBACK_REQUESTED` |
| Controller (the single mitigation worker) | `APPLYING`, `VERIFIED_ACTIVE`, `EXPIRED`, `ROLLED_BACK`, `FAILED` |

Spec 13.5 asks for a persistent action queue with one worker, idempotence by `request_id`, explicit acknowledgements and bounded retries. This design provides each of them:

- A request is decided once: a double click or two operators deciding at the same time get `409`.
- A request is claimed once: the worker moves it from `APPROVED` to `APPLYING` with a compare-and-set.
- A request is applied once: a retry re-sends the **same** cookie, match and priority, so the switch replaces the rule instead of adding a second one.

## 2. Correlation (spec 7.3, `src/sentinel/response/correlate.py`, `config/detection.yaml` → `correlation`)

- **Key.** Alerts with the same *(classification, source, target zone)* join the open incident for that key. The sources are:
  - Suricata;
  - the behavioural detector (thresholds and model);
  - the controller.

  All three use the same class vocabulary, which is how their alerts fuse into one incident. The timeline records every detector that joins (`CORRELATED`).
- **Capture duplicates.** These are already merged by the collector before correlation, and the merged copies are counted.
- **Filtering.** Severity below `medium` never opens an incident. Neither do the classes `NORMAL` and `POLICY_VIOLATION`, the single denials that zone-isolation checks are expected to cause.
- **Escalation.** The severity rises by one level, once, after 10 alerts or 2 distinct targets.
- **Closure.** An incident closes after **120 s without alerts**, once no action is open. Its resolution text then records the outcome: alert only, rejected, expired undecided, mitigated then expired, rolled back, or failed.
- **One request at a time.** An incident never has two open requests. If the attack continues more than `cooldown_s` (120 s) after the previous block ended, a **new** request is proposed. This never happens after a rejection: the human has already decided.

## 3. Proposal and anti-incident controls (spec 8.2, 8.3)

| Class | Proposed response |
|---|---|
| `ICMP_FLOOD` | `BLOCK_ICMP_PAIR`: exact IPv4/ICMP `src → dst` |
| `SYN_ANOMALY`, `BRUTE_FORCE`, `DISTRIBUTED_LOAD` | `BLOCK_TCP_SOURCE_TO_SERVICE`: exact `src → dst:port`, TCP |
| everything else (`PORT_SCAN`, `UDP_ANOMALY`, `LATERAL_MOVEMENT`, availability, spoofing, …) | `ALERT_ONLY`: journal and notification |

A block is proposed only when **every** control passes. Otherwise the incident becomes `ALERT_ONLY` and the reason is recorded:

- **Lab hosts only.** The source and the target are inventory hosts, and the source is not in the diagnostic zone.
- **Critical targets never blocked.** These are `dns1`, `admin1` and `monitor1`, every `r1` gateway, VM1, VM2 and the controller. The list comes from `policies.yaml` and is shown on the page.
- **Exact match.** The rule matches `in_port` (the source's own access port), `eth_type`, `ipv4_src`, `ipv4_dst`, `ip_proto` and, for TCP, `tcp_dst`. It is placed in the ingress table. It is never a wildcard and never inter-VLAN.
- **Bounded duration.** The default is 30 s and the maximum 60 s. It is enforced as a switch `hard_timeout`, so the rule expires even if the controller dies.
- **Priority and cookie.** The priority is in the mitigation band (210 for ICMP, 220 for TCP; the band is 200–299). The cookie is `0x40 << 56 | seq`, so the controller only ever touches its own rules.
- **Fields on every request.** Each request carries its `request_id`, origin, reason, `policy_version` (a hash of `policies.yaml`) and a rollback token. The request is a Pydantic `ActionRequest` that refuses unknown fields.
- **Re-check at approval.** On approval, the API re-checks the request against the current policy: critical targets, inventory, enabled actions and maximum duration.
- **No implicit decision.** A request nobody decides expires after **300 s** (`PENDING_EXPIRED`); closing the dashboard changes nothing.
- **No shell.** No shell command and no free-form rule ever comes from the UI.

`RATE_LIMIT` and `QUARANTINE_HOST` are disabled and not presented as features.

## 4. State machine (spec 8.1)

```
DETECTED → TRIAGED ─┬─► (ALERT_ONLY) ─────────────────────────────────────────────► CLOSED
                    └─► PENDING_APPROVAL ─┬─► REJECTED ───────────────────────────► CLOSED
                                          ├─► PENDING_EXPIRED ────────────────────► CLOSED
                                          └─► APPROVED → APPLYING → VERIFIED_ACTIVE ─┬─► EXPIRED ─────► CLOSED
                                                                │                    ├─► ROLLBACK_REQUESTED → ROLLED_BACK → CLOSED
                                                                └─► FAILED ◄─────────┘ (rule lost)  ──► CLOSED
```

**The controller worker (`src/sentinel/controller/mitigation.py`)** is the only place where `APPROVED` turns into OpenFlow:

- **Claim and install.** It claims the request and sends `OFPFlowMod ADD` with no instruction (drop), `hard_timeout` and `SEND_FLOW_REM`.
- **Verify.** It sends an `OFPFlowStatsRequest` filtered on the action's cookie (`cookie_mask` all ones). The request becomes `VERIFIED_ACTIVE` only when the reply contains the rule. The recorded evidence is the table, priority, cookie, match, hard timeout and verification latency.
- **Retries.** The worker makes at most 3 attempts within 8 s, then marks the request `FAILED` and sends a cleanup delete. An OpenFlow error for the FlowMod also gives `FAILED`.
- **While active.** It polls every 2 s and records the packets dropped. If the rule disappears before its expiry (for example, a switch reconnects and its tables are wiped), the request becomes `FAILED`. It is never reported as still active.
- **Expiry.** The switch removes the rule (`FlowRemoved`, reason `HARD_TIMEOUT`). The filtered FlowStats then comes back empty, and the request becomes `EXPIRED`, with the absence time and the final packet count. A rule still present 5 s after expiry is deleted explicitly, and the evidence says so.
- **Rollback.** On rollback, the worker sends `OFPFlowMod DELETE` by cookie, then checks that the rule is absent, and marks the request `ROLLED_BACK`.
- **Controller events.** It emits `FLOW_INSTALLED`, `FLOW_VERIFIED`, `FLOW_REMOVED`, `FLOW_EXPIRED`, `FLOW_ROLLBACK`, `FLOW_ROLLED_BACK` and `FLOW_INSTALL_FAILED` (spec 13.1).

The worker runs on the controller's green-thread hub. Its database calls use a 200 ms busy timeout and retry at the next tick, so a busy store can never stall OpenFlow processing.

## 5. Dashboard (spec 8.4)

- **Navigation badge.** The pending-approval count appears on every page.
- **Incident list.** Each incident shows its state, classification, source and targets, the number of alerts and the fused detectors.
- **Decision bar.**
  - **Pending request.** The operator sees the exact rule, a countdown to the expiry of the undecided request, a duration selector (10–60 s), and **Approve** and **Reject** buttons.
  - **Active block.** The operator sees the countdown to removal and **Roll back now**.
  - **Confirmation.** Every decision opens a confirmation step that explains what will happen, with a note for the audit trail. Viewers see no decision control and the API refuses them (`403`).
- **Lifecycle.** The steps are *Requested → Approved → Rule sent → Verified on switch → Expired, removal verified*. This separates "request sent", "rule verified" and "expired".
- **Evidence panels.**
  - The OpenFlow rule as the switch reported it, with the packets dropped.
  - The incident timeline.
  - The correlated alerts.
  - The measures of a labelled test run: time to detect, detection → verified block, ICMP loss before, during and after the block.
- **Refresh.** The page refreshes every 2 s. Decisions are made on the server, so a refresh can never lose or duplicate one.

## 6. A03 end to end (spec 9.5)

`tests/e2e/test_incident_response.py` runs on the deployed platform and starts from real traffic, never from a synthetic alert:

1. **The A03 run.**
   - An operator starts A03: 200 ICMP echo requests per second from `u2` to `app1` for 80 s.
   - The run is registered before its first packet, so its alerts are labelled.
   - It runs in the background so that the operator can decide while the flood goes on.
2. **Detection.** The detector raises `ICMP_FLOOD` alerts (thresholds and model). They form **one** incident with **one** request.
3. **Approval.** The operator approves it in the dashboard (20 s, with confirmation). The rule appears in FlowStats, and a second approval is refused (`409`).
4. **During the block.** The generator's per-second timeline shows **100 % loss**.
5. **After the hard timeout.** The absence is verified (`EXPIRED`) and the replies come back.
6. **Reject path.** A04 is rejected, and no mitigation rule appears on any switch.

## 7. Limitations

- Mitigation blocks one source at its access port. A distributed attack therefore needs one approval per source; each source is its own incident.
- `UDP_ANOMALY` and `PORT_SCAN` are `ALERT_ONLY`. There is no UDP action in the MVP, and a scan touches many ports.
- A switch reconnection wipes its tables (by design, see phase 1). An active block on that switch becomes `FAILED` rather than being silently re-installed: it needs a new decision.
- The correlator starts from the present when it is first deployed; historical alerts are not replayed into incidents.
