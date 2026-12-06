# Network fabric, controller and segmentation (phases 0–2)

This document covers:
- the emulated enterprise fabric on VM1;
- the OS-Ken controller on VM2;
- VLAN segmentation and the r1 firewall;
- the live Topology and Segmentation modules of the SOC platform. Everything below is implemented, deployed and covered by tests. The measured figures come from runs on the AWS deployment (see §7).

## 1. Single source of truth

Three YAML files under `config/` describe the whole lab. Strict Pydantic schemas (`src/sentinel/config/`) validate them at every start. Unknown keys are rejected, every cross-reference is checked, and an inconsistent file stops the service before any switch or controller starts.

| File | Holds | Notable checks |
|---|---|---|
| `lab.yaml` | Switches and DPIDs, links with explicit port numbers and costs, zones and VLANs, hosts (IP, port, services), router `r1`, mirror tunnels, management endpoints | Unique DPIDs/IPs/MACs, no port used twice, subnets disjoint (including from management), every access switch dual-homed to two cores, router trunk = routed VLANs, controller and agent inside the management CIDR, SOC bound to loopback |
| `policies.yaml` | OpenFlow table numbers, priority bands, 64-bit cookie prefixes, the interzone firewall matrix (spec §4), conformance probes, critical targets, mitigation limits | Priority bands disjoint and increasing, rule priorities inside the security band, an ALLOW must target a port the host really listens on, every rule has a positive or negative probe, temporary exceptions disabled at rest, mitigation timeout ≤ 60 s |
| `scenarios.yaml` | The 15 mandatory scenarios (N01–N03, A01–A08, F01–F04) | Exactly the 15 ids, lab hosts only, duration/rate/port-count bounds, expected verdicts consistent with the policy engine, fault targets exist |

MAC addresses are deterministic (`02:00:<IPv4 bytes>`), so the controller knows every host before it sends a single packet.

## 2. Fabric (VM1)

`sentinel-lab.service` runs `python -m sentinel.lab.daemon` as root and does three things.

1. **Builds the fabric** from `lab.yaml` with Mininet:
   - each switch runs with its inventory DPID, `protocols=OpenFlow13` and `fail-mode=secure`, so nothing is forwarded without the controller;
   - every port is pinned to its inventory number (`ofport_request`);
   - the disabled `s0–s6` interconnect is created administratively down;
   - IPv6 autoconfiguration is turned off in every namespace to keep the lab deterministic.
2. **Probes continuously.** One long-lived `ping -D -O -i 0.2` from `t1` (on `s1`) to `t2` (on `s5`) crosses the core five times a second. Every reply or "no answer yet" line becomes a timestamped sample.
3. **Serves the lab agent** on `192.168.56.10:8700`. It is reachable only from VM2 (security group) and requires a 48-character bearer token (SSM SecureString `/sdn-sentinel/lab/agent_token`). It offers a closed set of bounded operations and never runs a free-form command:

| Endpoint | Effect |
|---|---|
| `GET /v1/status` | Admin state of switches and links, probe summary, fault history with measured impact |
| `GET /v1/probes/{name}` | Probe time series (up to 10 min) |
| `GET /v1/inventory` | Kernel, OVS, Mininet and Python versions |
| `POST /v1/links/{id}` | Cut or restore an inventory link (both veth ends down or up) |
| `POST /v1/switches/{name}` | Fail or restore a switch: every port down **and** the controller detached; bridge and flows are kept (non-destructive, spec §9.1 step 3) |
| `POST /v1/ping` | Bounded ping between inventory hosts (≤ 10 packets) |

## 3. Controller (VM2)

`sentinel-controller.service` runs the OS-Ken 5 application as the unprivileged `sentinel` user, listening on `192.168.56.20:6653`. OS-Ken 5 ships no `osken-manager`, so `sentinel.controller.run` starts the AppManager directly. Echo requests every second (3 unanswered = dead) also catch a switch that goes silent without a TCP reset.

### 3.1. Pipeline

| Table (`policies.yaml`) | Priority | Match | Action | Cookie owner |
|---|---|---|---|---|
| ingress (0) | 99 | host port + host MAC + ARP | to controller (proxy ARP) | `arp` |
| ingress (0) | 98 | host port + host MAC + IPv4 **source = host IP** | push 802.1Q tag of the host's zone, goto transport | `forwarding` |
| ingress (0) | 97 | host port, anything else | drop (spoofed MAC/IP, non-IP), counted | `security` |
| ingress (0) | 99 / 98 | r1 trunk port + r1 MAC + routed VLAN (ARP / IPv4) | to controller / goto transport | `arp` / `forwarding` |
| ingress (0) | 97 | r1 trunk port, anything else | drop | `security` |
| ingress (0) | 10 | inter-switch port + tagged frame | goto transport | `forwarding` |
| ingress (0) | 0 | table-miss | drop | `table_miss` |
| transport (10) | 54 | `vlan_vid=<zone VLAN>, eth_dst=<MAC>` | [pop VLAN on the access port] output to the next hop | `forwarding` (low bits = VLAN + MAC) |
| transport (10) | 0 | table-miss | drop | `table_miss` |

- **No flooding.** ARP requests go to the controller, which answers from the inventory. Nothing is ever flooded over the redundant graph, so broadcast storms are impossible by construction.
- **VLAN-scoped proxy ARP.** A host learns the MACs of its own zone and of its gateway (r1). r1 learns only the hosts of the VLAN it asks on. A request whose sender MAC or IP is not the inventory host for that port is refused and reported (`ARP_SPOOF`, rate-limited).
- **Cookies.** The top byte of each cookie names the owning subsystem: 0x10 forwarding, 0x11 ARP, 0x20 security, 0x40 mitigation, and so on. Flow statistics are therefore attributed per subsystem, and the controller only touches its own rules.

### 3.2. Path computation (`sentinel.controller.graph`)

The live graph contains only connected switches and links whose two ports are both up. Each endpoint gets a **shortest-path tree** rooted at its switch. An endpoint is a (VLAN, MAC) pair: every host in its zone VLAN, and r1 once per routed VLAN on its trunk. Trees are computed with Dijkstra on the link costs, with deterministic tie-breaking. Trees are loop-free by construction. A unit test walks every (switch, destination) pair to prove it.

With the inventory costs (`s0` links 1, `s6` links 10), every path crosses `s0` while it is healthy. `s6` keeps rules installed (for traffic that would enter it) but carries nothing. It is shown as **standby** on the map.

### 3.3. Failure and recovery

| Event | Source | Reaction |
|---|---|---|
| Port down | `OFPPortStatus` (duplicates ignored) | Link removed from the graph immediately; the affected rules are recomputed |
| Switch down | `EventOFPStateChange(DEAD)` or echo timeout | Switch removed; every tree is rebuilt around it |
| Port/switch back | `OFPPortStatus` / reconnect + PortDesc | **Hold-down** of 3 s: the link must stay up before traffic returns to it (anti-flapping, spec §5.4). A timer triggers the recompute when it elapses |
| Unknown DPID | Features reply | Ignored and reported (`UNKNOWN_DPID`) |
| Port mismatch | PortDesc compared to the inventory | Reported (`PORT_MISMATCH`) and shown on the switch card |

Reconciliation is **diff-based**: only the rules that change are sent, followed by a barrier. Every recompute that changes rules emits `PATHS_REPROGRAMMED` with:

- the reason;
- the number of rules changed;
- the compute time;
- the delay since the failure was detected;
- the before/after path of the watched pairs.

### 3.4. Telemetry and state

Every `stats_interval_s` (5 s), the controller sends `PortStats` and `FlowStats` requests to each switch. Throughput is computed from byte deltas over real elapsed time. A counter that goes backwards (reset) is clamped to zero. Telemetry is marked `fresh`, `stale` or `offline` per switch.

Once per second the full state is written atomically to `/var/lib/sentinel/state/topology.json`: switches, ports, flows per owner, links, hosts, zones, paths and the last 100 events. Events are also appended to `/var/lib/sentinel/events/controller.jsonl` for the later detection phases.

## 3.5. Segmentation and router r1 (phase 2)

Interzone traffic can only exist through r1. Three independent layers enforce that:

| Layer | Where | Enforcement |
|---|---|---|
| 1. Edge admission | Access switches (OpenFlow) | Only the inventory host may send on its port: exact MAC **and** IPv4 source. Everything else is dropped at the first switch and counted (`security` cookie) |
| 2. VLAN-scoped forwarding | All switches | Frames carry their zone VLAN. Rules match `(VLAN, destination MAC)`, so no rule delivers a frame to a MAC of another zone, and proxy ARP never reveals one |
| 3. Router/firewall | r1 (Linux namespace on the 802.1Q trunk `s2:3`) | One sub-interface per routed zone (`r1-eth0.<vlan>`, gateway address), `ip_forward=1`, `rp_filter=1`, and an nftables ruleset generated from `policies.yaml` |

**nftables** (`sentinel.lab.firewall`, the generated file is saved in `reports/r1_ruleset.nft`):
- forward chain: policy `drop`; `ct state established,related` accepted; `invalid` dropped;
- per-sub-interface anti-spoofing: a source outside the zone's subnet is dropped;
- then every enabled rule in descending priority (first match wins, exactly like `PolicyConfig.evaluate`);
- each rule has its id as comment and a counter, and denies are logged with the prefix `SENTINEL <rule> DROP`, which feeds the future policy detector;
- input chain: only ICMP to a host's own gateway.

The temporary exception FW-900 (scenario A07) is not loaded at rest.

**Lab services.** Every service declared in `lab.yaml` really listens inside its host namespace (`sentinel.lab.services`):

| Service | Behaviour |
|---|---|
| HTTP | Minimal HTTP/1.1 server |
| HTTPS | Same server with a self-signed certificate |
| SSH | Protocol banner |
| PostgreSQL | Port accepts connections |
| DNS (UDP and TCP) | Authoritative for `<host>.lab` A records |

This is what makes the tests meaningful: a firewall drop (timeout) is always distinguishable from a closed port (refused).

**Conformance tests.** `policies.yaml` holds 16 positive and negative probes, at least one per rule plus the default policy. The lab agent runs them in parallel with real traffic from the source host's namespace (`sentinel.lab.netcheck`). A test passes only if the observed verdict matches the expectation. An expected *allow* that only gets *refused* fails, because it would hide a missing service.

The probes run:
- automatically at every fabric start;
- on demand by an operator from the Segmentation page (audited).

Adversarial checks performed on the deployment (all blocked as expected):

| Attempt | Result |
|---|---|
| u1 sends with a forged source IP `10.10.10.99` | 100 % loss: dropped at `s1` ingress |
| u1 adds a static ARP entry and sends frames straight to web1's MAC (bypassing r1) | No reply: no rule exists for web1's MAC in VLAN 10 |
| u2 changes its MAC address | 100 % loss; connectivity returns with the real MAC |
| EXTERNAL → SERVERS/ADMIN/USERS, USERS → db1:5432, DMZ → SERVERS:5432 | Timeouts; the nftables counters of FW-041/FW-030/FW-031 increment and the kernel log shows `SENTINEL FW-0xx DROP` |

## 4. SOC API

| Method | Path | Role | Purpose |
|---|---|---|---|
| GET | `/api/v1/topology` | any | Controller state + lab agent status (`online`, `stale` after 5 s without an update, or `offline`) |
| GET | `/api/v1/probes/{name}` | any | Probe series for the live chart |
| GET | `/api/v1/audit` | any | Latest operator actions |
| GET | `/api/v1/segmentation` | any | Zones, rules, interzone matrix, live nftables counters, r1 interfaces, latest conformance run |
| POST | `/api/v1/lab/conformance` | operator | Re-run every policy probe through the real fabric |
| POST | `/api/v1/lab/links/{id}` | operator | Cut or restore a link |
| POST | `/api/v1/lab/switches/{name}` | operator | Fail or restore a switch |
| POST | `/api/v1/lab/ping` | operator | Bounded ping |

Mutations are:

- validated against the inventory before anything is forwarded;
- protected against CSRF by a mandatory `X-Sentinel-Request` header (which cannot be sent cross-site without a CORS preflight);
- written to an append-only audit trail (`/var/lib/sentinel/audit/actions.jsonl`) with the authenticated identity and the outcome.

## 5. Topology page

`/topology` shows:

- **KPIs:** switches connected, links up, current `t1 → t2` path, flow-mods sent.
- **The fabric map** (React Flow):
  - cores, access switches and zone cards with every host, IP and probe;
  - links drawn by state: watched path (animated teal), carrying traffic, standby, hold-down, down;
  - a click on a switch or link opens its details: DPID, flows per owner, port audit, and per-port peer, state and RX/TX throughput.
- **Fault injection** (operators only, with confirmation). Viewers get a read-only notice.
- **The live probe chart:** RTT, with lost samples in red.
- **Measured fault impact:** lost probes and outage for each fault.
- **The controller event timeline** and the audit trail.

`/segmentation` shows:

- **KPIs:** default policy, active rules, conformance score, r1 status.
- **The three defense layers.**
- **The interzone matrix:** for every pair of zones, which hosts and services are reachable and which explicit deny rules apply.
- **The firewall rules** with live hit counters (including established, default and anti-spoofing).
- **r1's interfaces.**
- **The conformance results** of every probe (expected, observed outcome, time, pass/fail).

The topology map also has a path selector (`t1 → t2`, `u1 → web1 via r1`, `ext1 → web1 via r1`) showing the hairpin on `s2`.

## 6. Tests

| Suite | Content |
|---|---|
| `tests/unit/test_config.py` | Lab schema: valid file, deterministic MACs, 11 classes of invalid input rejected |
| `tests/unit/test_policies.py` | Policy matrix verdicts, cookie encoding, critical targets, 10 invalid policies and 7 invalid scenario catalogues rejected |
| `tests/unit/test_graph.py` | Preferred path via `s0` with exact ports, loop-freedom of every tree, link and core failover to `s6`, hold-down before switch-back, disabled interconnect never used, backup core in standby, port audit |
| `tests/unit/test_network_api.py` | Offline/online controller state, RBAC (viewer 403), unauthenticated 401, audit record, inventory validation (404/409/422), CSRF header |
| `tests/unit/test_graph.py` (phase 2 additions) | VLAN-scoped tables (a VLAN 10 frame cannot reach web1), router trunk keeps the tag, routed path `u1 → s1 → s0 → s2 → r1 → s2 → s0 → s3`, tags popped only towards access ports |
| `tests/unit/test_firewall.py` | Router interface plan, ruleset order = priority order, IP sets per rule, logging of denies, anti-spoofing, FW-900 absent at rest, diagnostic zone never routed, counter parsing |
| `tests/unit/test_services.py` | Lab DNS responder: answers, NXDOMAIN, malformed input |
| `tests/e2e/test_segmentation.py` | Viewer sees 16/16 and no run button; operator re-runs conformance from the browser, audited |
| `tests/unit/test_resilience.py`, `tests/e2e/test_resilience.py` | Phase 3, see [resilience_lab.md](resilience_lab.md#7-tests) |
| `tests/e2e/test_topology_failover.py` | Real browser on the public URL: the operator cuts `s0–s1`, the page shows `s1 → s6 → s5`, restores, the path returns to `s0` after the hold-down, the audit trail contains both actions; the viewer has no controls and the API refuses with 403 |

## 7. Measured results (AWS, 2026-12-05)

The continuous probe ran at 5 Hz during each fault.

| Scenario | Fault | Path before → after | Reroute after detection | Probes lost | Outage |
|---|---|---|---|---|---|
| F01 | `s0–s1` link down | `s1 → s0 → s5` → `s1 → s6 → s5` | 3.1 ms | 0 / 20 | 0 ms |
| F02 | `s0` switch down (ports down + controller detached) | `s1 → s0 → s5` → `s1 → s6 → s5` | 1.7–3.4 ms per port event | 0 / 24 and 0 / 110 | 0 ms |
| F02 restore | `s0` back | `s1 → s6 → s5` → `s1 → s0 → s5` | after the 3 s hold-down | 0 | 0 ms |

**Segmentation under failure (phase 2).**

| Condition | Routed path u1 → web1 | Conformance |
|---|---|---|
| Nominal | s1 → s0 → s2 → r1 → s2 → s0 → s3 | 16 / 16 |
| Core `s0` down | s1 → s6 → s2 → r1 → s2 → s6 → s3 | 16 / 16 |
| `s0` restored | s1 → s0 → s2 → r1 → s2 → s0 → s3 | 16 / 16 (`reports/phase2_conformance.json`) |

The security policy does not depend on the forwarding path: a failover never opens a shortcut between zones.

**Interpretation and limits.** A cut is seen as an immediate carrier loss on the veth peer, and the rules are replaced within milliseconds. That is faster than the 200 ms probe interval, so no probe is lost at 5 Hz. The phase 3 campaigns, probing at 100 Hz, measure the real outage: 11–45 ms (see [resilience_lab.md](resilience_lab.md)). On physical links, detection would depend on the PHY and on echo timeouts; these figures say nothing about real hardware.

## 8. Operations

```bash
# Deploy both VMs (web build on VM2; VM2 first, then VM1)
AWS_PROFILE=sdn infra/aws/scripts/deploy.sh
ONLY=vm1 SKIP_WEB=1 AWS_PROFILE=sdn infra/aws/scripts/deploy.sh   # fabric only

# Service status and logs
AWS_PROFILE=sdn infra/aws/scripts/remote.sh vm2 'systemctl status sentinel-controller --no-pager; journalctl -u sentinel-controller -n 50 --no-pager'
AWS_PROFILE=sdn infra/aws/scripts/remote.sh vm1 'ovs-vsctl show; ovs-ofctl -O OpenFlow13 dump-flows s1'

# Environment inventory -> reports/environment_inventory.json
AWS_PROFILE=sdn infra/aws/scripts/inventory.sh

# Tests (unit + E2E against the public URL)
SENTINEL_PUBLIC_URL=https://sentinel.securinets-enit.club \
SENTINEL_E2E_ACCOUNTS=~/.config/sdn-sentinel/soc-accounts.txt \
SENTINEL_E2E_BROWSER=/opt/brave.com/brave/brave .venv/bin/python -m pytest tests
```
