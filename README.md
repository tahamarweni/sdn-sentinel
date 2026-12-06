# Enterprise SDN Sentinel V2

A segmented, self-healing **software-defined network** with an integrated **Security Operations Center (SOC)** platform, deployed on AWS as infrastructure-as-code.

- **Network:** 7 Open vSwitch bridges (dual core `s0`/`s6`, five access switches), 5 VLAN-segmented zones, a Linux router/firewall (`r1`), emulated with Mininet and driven by an OS-Ken OpenFlow 1.3 controller.
- **Security:** passive traffic mirroring to Suricata, behavioural and ML detectors, incident correlation, and human-approved, verified, auto-expiring OpenFlow mitigations.
- **Resilience:** controller-driven failover across redundant cores, with measured recovery times.
- **Platform:** a FastAPI + React SOC web application behind Amazon Cognito single sign-on, with role-based access (operators / viewers).

> Status: built phase by phase. A feature is only described as working once it has been demonstrated with recorded evidence in `reports/`.

| Phase | Scope | State |
|---|---|---|
| 0 | Validated source of truth (`config/lab.yaml`, `policies.yaml`, `scenarios.yaml`), environment inventory | Done |
| 1 | 7-switch fabric, OS-Ken controller, loop-free shortest paths, failover via `s6`, live topology page | Done: link and core failover, 0 probes lost at 5 Hz ([details](docs/network_and_controller.md)) |
| 2 | VLANs, router `r1`, nftables interzone firewall, conformance tests | Done: 16/16 policy probes pass, also with core `s0` down; spoofing and L2 bypass blocked |
| 3 | Resilience lab: flapping, hysteresis, measured campaigns, rollback | Done: F01 ×3, F02 ×3 and F03 pass. Failover in 16–52 ms (barrier-confirmed), 0 loops in every installed-table snapshot, 2 path changes for 3 flaps ([details](docs/resilience_lab.md)) |
| 4 | Telemetry and IDS: GRE mirrors of both cores, Suricata (ET Open + lab rules), normalized events in SQLite, sensor health | Done: 7/7 switches fresh; A01, A04 and A07 detected, attributed to `s0` and labelled with their test run; with `s0` down, the capture moves to `s6`; a detached sensor shows OFFLINE, then RECOVERED ([details](docs/telemetry_and_ids.md)) |
| 5 | Behavioural detector (37 features, thresholds + random forest), labelled dataset campaigns, grouped CV, once-only holdout | Done: holdout scored once: macro-F1 0.978 (thresholds) / 0.989 (random forest), 24/24 attack sessions detected, 0 false-positive windows for the thresholds, live and offline decisions identical ([details](docs/detection_and_dataset.md)) |
| 6 | Incident correlation, human approval, verified and auto-expiring OpenFlow mitigation | Done: A03 from real traffic: one incident, one request, approval → rule verified on the switch in 0.69 s, 100 % ICMP loss during the block, expiry with absence verified, full recovery; a rejected request never reaches a switch ([details](docs/incident_response.md)) |
| 7 | Final report, 15-scenario coverage (generated from evidence, exportable), demo guide, architecture page, in-platform documentation | Done: [final report](docs/final_report.md), [demo guide](docs/demo_guide.md), `reports/scenario_coverage.md` |

## How it works

The figures below are generated from HTML sources in [`docs/diagrams/src/`](docs/diagrams/src) with `scripts/render_diagrams.py`. Every number in them comes from `config/` or `reports/`.

### 1. Cloud infrastructure

Only a small edge proxy has a public address. It terminates TLS for `sentinel.securinets-enit.club` and forwards to oauth2-proxy on VM2, which requires a Cognito login before anything reaches the SOC app. The two lab servers sit in a private subnet with outbound-only NAT. Administration goes through SSM, and no SSH port is open.

![Cloud infrastructure](docs/diagrams/01-cloud-infrastructure.png)

### 2. SDN fabric and segmentation

Seven Open vSwitch bridges, emulated with Mininet on VM1: two cores and five access switches, one per zone. The OS-Ken controller on VM2 computes loop-free paths through `s0`, and through `s6` when a link or core fails. Zones are VLANs, and all traffic between zones goes through the `r1` router, whose nftables rules are generated from `config/policies.yaml`.

![SDN fabric and segmentation](docs/diagrams/02-sdn-topology.png)

### 3. Detection and response pipeline

Both cores mirror every frame over GRE to VM2. Suricata (signatures) and the behavioural detector (thresholds plus a random forest) analyse the copies, so detection never sits in the forwarding path. The collector stores everything in SQLite, and the correlator groups alerts into incidents and proposes a response. A drop rule reaches a switch only after an operator approves it. The controller then reads it back from the switch to verify it and lets it expire on its own.

![Detection and response pipeline](docs/diagrams/03-detection-response-pipeline.png)

### 4. Incident and action lifecycle

Every action request follows this state machine. Each state has one owner (the correlator, the operator or the controller), and each transition is a compare-and-set, so a request cannot be applied twice or overwritten by a concurrent writer.

![Incident and action lifecycle](docs/diagrams/04-incident-lifecycle.png)

### 5. Provisioning and release

Terraform creates the whole AWS environment (66 resources). `deploy.sh` builds the web app on VM2, then packages a versioned, checksummed release, ships it through S3 and installs it over SSM with health checks. On each VM the active release is a symlink, so a rollback is one command.

![Provisioning and release pipeline](docs/diagrams/05-deployment-pipeline.png)

### 6. Detection method and results

The thresholds and the model were tuned only on a development campaign. They were then frozen and scored once on a holdout campaign with a different seed, in which 16 of the 39 sessions ran with core `s0` down.

![Detection method and holdout results](docs/diagrams/06-detection-methodology.png)

## Screenshots

All screenshots come from the live platform. More are listed in the [final report](docs/final_report.md#appendix-captures-spec-183).

| | |
|---|---|
| ![Overview](reports/screenshots/01-overview.png)<br>**Overview**: platform health, all 9 modules live | ![Topology](reports/screenshots/02-topology-full.png)<br>**Topology**: live switches, links and paths |
| ![Core failure](reports/screenshots/03-topology-core-failure.png)<br>**Core `s0` down**: traffic rerouted through `s6` | ![Segmentation](reports/screenshots/04-segmentation.png)<br>**Segmentation**: firewall matrix and conformance probes |
| ![Resilience F02](reports/screenshots/05-resilience-f02.png)<br>**Resilience lab**: F02 core failure, measured failover | ![Resilience F03](reports/screenshots/06-resilience-f03-flapping.png)<br>**Resilience lab**: F03 flapping with hysteresis |
| ![Security events](reports/screenshots/07-security-events.png)<br>**Security events**: Suricata and detector alerts | ![Network telemetry](reports/screenshots/08-network-telemetry.png)<br>**OpenFlow and traffic**: flow tables and counters |
| ![Detection lab](reports/screenshots/09-detection-lab.png)<br>**Detection lab**: campaigns, metrics, confusion matrices | ![Incident approval](reports/screenshots/10-incident-approval.png)<br>**Incident response**: operator approval dialog |
| ![Rule verified](reports/screenshots/11-incident-rule-verified.png)<br>**Rule verified on the switch** (cookie, priority, drops) | ![Expired and recovered](reports/screenshots/12-incident-expired-recovered.png)<br>**Expired, then recovered**: 100 % loss during the block, 0 % after |
| ![Architecture and coverage](reports/screenshots/13-architecture-coverage.png)<br>**Architecture**: 15-scenario coverage, exportable | ![Documentation](reports/screenshots/14-documentation.png)<br>**Documentation**: searchable reports, figures and evidence |
| ![Login](reports/screenshots/00-login.png)<br>**Login**: Cognito single sign-on | |

## Repository layout

| Path | Contents |
|---|---|
| `infra/aws/terraform/` | Complete AWS environment (VPC, private servers, NAT, edge, Cognito, S3) |
| `config/` | Single source of truth: lab inventory, security policy, scenario catalogue |
| `infra/aws/scripts/` | Operations: deploy, remote execution, inventory, edge setup, preflight checks |
| `scripts/` | Screenshot capture, diagram rendering (`render_diagrams.py`) |
| `src/sentinel/` | Python platform: `config` (schemas), `controller` (OS-Ken app + mitigation worker), `lab` (fabric + agent + traffic generators), `collector` (IDS and telemetry ingestion), `detect` (behavioural detector), `dataset` (campaigns, evaluation), `response` (correlation, action queue), `report` (scenario coverage), `api` (SOC API) |
| `web/` | React SOC web application |
| `deploy/` | systemd units, logrotate and install scripts for the servers |
| `tests/` | Unit, integration and end-to-end tests |
| `docs/` | Architecture, AWS deployment, operations, limitations; `docs/diagrams/` holds the figures and their sources |

## Quick start (development)

```bash
uv venv --python 3.12 .venv
uv pip install -p .venv -e '.[dev]'
.venv/bin/pytest
SENTINEL_ENVIRONMENT=development SENTINEL_DEV_IDENTITY=dev:operators \
  .venv/bin/uvicorn sentinel.api.app:app --port 8502
```

**Live platform:** https://sentinel.securinets-enit.club (login required; the demo viewer account is provided separately). Its **Documentation** page serves these documents, the figures below and every evidence file, with full-text search.

**For the reviewer:** start with the [final report](docs/final_report.md) and the [demo guide](docs/demo_guide.md). The 15-scenario coverage is generated from the evidence in `reports/` and can be exported from the **Architecture** page.

See [`docs/aws_deployment.md`](docs/aws_deployment.md) for the cloud deployment and [`docs/network_and_controller.md`](docs/network_and_controller.md) for the fabric, the controller and the measured failover results.
