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
| 7 | Final report, 15-scenario coverage (generated from evidence, exportable), demo guide, architecture page | Done: [final report](docs/final_report.md), [demo guide](docs/demo_guide.md), `reports/scenario_coverage.md` |

## Repository layout

| Path | Contents |
|---|---|
| `infra/aws/terraform/` | Complete AWS environment (VPC, private servers, NAT, edge, Cognito, S3) |
| `config/` | Single source of truth: lab inventory, security policy, scenario catalogue |
| `infra/aws/scripts/` | Operations: deploy, remote execution, inventory, edge setup, preflight checks |
| `src/sentinel/` | Python platform: `config` (schemas), `controller` (OS-Ken app + mitigation worker), `lab` (fabric + agent + traffic generators), `collector` (IDS and telemetry ingestion), `detect` (behavioural detector), `dataset` (campaigns, evaluation), `response` (correlation, action queue), `report` (scenario coverage), `api` (SOC API) |
| `web/` | React SOC web application |
| `deploy/` | systemd units, logrotate and install scripts for the servers |
| `tests/` | Unit, integration and end-to-end tests |
| `docs/` | Architecture, AWS deployment, operations, limitations |

## Quick start (development)

```bash
uv venv --python 3.12 .venv
uv pip install -p .venv -e '.[dev]'
.venv/bin/pytest
SENTINEL_ENVIRONMENT=development SENTINEL_DEV_IDENTITY=dev:operators \
  .venv/bin/uvicorn sentinel.api.app:app --port 8502
```

**Live platform:** https://sentinel.securinets-enit.club (login required; the demo viewer account is provided separately).

**For the reviewer:** start with the [final report](docs/final_report.md) and the [demo guide](docs/demo_guide.md). The 15-scenario coverage is generated from the evidence in `reports/` and can be exported from the **Architecture** page.

See [`docs/aws_deployment.md`](docs/aws_deployment.md) for the cloud deployment and [`docs/network_and_controller.md`](docs/network_and_controller.md) for the fabric, the controller and the measured failover results.
