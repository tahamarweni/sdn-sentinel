# AWS Deployment — Enterprise SDN Sentinel V2

How the platform runs on AWS, how to operate it, and why it is built this way.
Decisions that change the original specification are recorded in [`docs/adr/`](adr/).

| | |
|---|---|
| **Region** | `eu-north-1` (Stockholm) — the only region this AWS account's organization policy allows |
| **Public entry point** | `https://sentinel.securinets-enit.club` (`public_hostname`; Cloudflare DNS A record → edge Elastic IP). Without it: `https://<edge-ip-dashed>.sslip.io`. See `terraform output public_url`. Login required. The sslip.io address permanently redirects to the custom hostname. |
| **Infrastructure as code** | `infra/aws/terraform/` — the whole environment is created and destroyed with Terraform |
| **Operations scripts** | `infra/aws/scripts/` |

---

## 1. Architecture

```mermaid
flowchart LR
  User["Browser<br/>(operator / reviewer)"] -- "HTTPS 443" --> Edge
  subgraph VPC["VPC 192.168.56.0/24 · eu-north-1"]
    subgraph PUB["Public subnet 192.168.56.128/26"]
      Edge["Edge (DMZ)<br/>Caddy · Let's Encrypt TLS<br/>no application secrets"]
      NAT["NAT gateway"]
    end
    subgraph PRIV["Private subnet 192.168.56.0/25 · no public IPs"]
      VM2["VM2 sdn-security .20<br/>oauth2-proxy :8080 → SOC API + web :8502 (loopback)<br/>OS-Ken :6653 · Suricata · detectors · SQLite"]
      VM1["VM1 sdn-network .10<br/>Mininet · 7 OVS · r1 · 12 hosts"]
    end
    Edge -- "8080 only" --> VM2
    VM1 -- "OpenFlow 6653" --> VM2
    VM1 -- "VXLAN mirror 4789" --> VM2
    VM2 -. "labctl 8700 (gated)" .-> VM1
    VM1 & VM2 -- "egress (apt, pip, SSM)" --> NAT
  end
  VM2 <-- "OIDC" --> Cognito["Amazon Cognito<br/>user pool · groups"]
  VM2 --> S3[("S3 · releases, reports, backups<br/>private · encrypted · versioned")]
  VM2 --> SSMP[("SSM Parameter Store<br/>runtime secrets")]
```

### 1.1. Mapping from the original VirtualBox design

| Specification (VirtualBox) | AWS implementation |
|---|---|
| VM1 `sdn-network` 192.168.56.10 | EC2 `m7i-flex.large` (2 vCPU / 8 GB), same private IP, private subnet |
| VM2 `sdn-security` 192.168.56.20 | EC2 `m7i-flex.large`, same private IP, private subnet |
| Host-only network `192.168.56.0/24` | VPC with the same CIDR → `config/lab.yaml` keeps the same management addresses |
| Controller "restricted to VM1" | Security group: 6653/TCP only from VM1's security group |
| SOC on `127.0.0.1:8502` only | SOC still binds loopback; published through edge + oauth2-proxy + Cognito ([ADR-0001](adr/0001-authenticated-public-access.md)) |
| Streamlit dashboard | FastAPI + React web application ([ADR-0002](adr/0002-fastapi-react-soc.md)) |
| GRE mirror VM1 → VM2 | VXLAN UDP/4789 (GRE also allowed) between security groups |
| NTP if available | Amazon Time Sync (chrony), measured offset ≈ 0.1 ms |
| Local backups | S3 bucket (private, SSE, versioned) |

The data plane is unchanged: Mininet namespaces, the 7 OVS bridges, `r1`, the 5 VLANs and the lab subnets `10.10.x.0/24` / `172.16.50.0/24` exist **only inside VM1**. No nested virtualization is needed.

### 1.2. Network security groups

| Group | Inbound | Outbound |
|---|---|---|
| `sdn-sentinel-edge-public` | 443, 80 from the Internet | 8080 to VM2 (edge SG only), 80/443 (apt, ACME, SSM) |
| `sdn-security-vm2` | 6653, 4789/UDP, GRE, ICMP from VM1 | 80/443, intra-VPC |
| `sdn-security-vm2-edge` | 8080 from the edge only | — |
| `sdn-network-vm1` | ICMP from VM2, 8700 from VM2 | 80/443, intra-VPC |
| VPC default SG | emptied | emptied |

`source_dest_check` stays enabled: any lab packet (`10.10.x`, `172.16.50.x`) leaking out of Mininet is dropped by the VPC.

---

## 2. Identity and access

| Item | Value |
|---|---|
| Identity provider | Amazon Cognito user pool `sdn-sentinel-soc` (managed login v2) |
| Sign-up | Disabled — accounts are created by an administrator |
| Password policy | ≥ 12 characters, upper/lower/digit/symbol |
| MFA | Optional TOTP (recommended for operators) |
| Session | 8 h encrypted cookie, refreshed every 50 min |
| Roles | `operators` → approve/reject actions, run scenarios, inject faults · `viewers` → read-only |

Accounts currently provisioned: `operator` (operators) and `professor` (viewers). Their initial passwords are stored only on the administrator's machine in `~/.config/sdn-sentinel/soc-accounts.txt` (mode 600).

Manage accounts:

```bash
POOL=$(terraform -chdir=infra/aws/terraform output -raw cognito_user_pool_id)
aws cognito-idp list-users --user-pool-id $POOL --query 'Users[].[Username,UserStatus]' --output table
aws cognito-idp admin-disable-user --user-pool-id $POOL --username professor   # after the evaluation
```

---

## 3. Cost (credits: free plan)

Approximate on-demand rates in `eu-north-1`; check the AWS Pricing Calculator.

| Resource | ≈ per day |
|---|---|
| 2 × `m7i-flex.large` (lab servers) | $4.60 |
| `t3.micro` edge | $0.25 |
| NAT gateway (+ data) | $1.10 |
| 2 public IPv4 (edge EIP, NAT EIP) | $0.24 |
| EBS gp3 ~48 GB | $0.13 |
| Cognito, S3, SSM, CloudWatch at this volume | ≈ $0 |
| **Total, running 24/7** | **≈ $6.30 / day** |

The nightly auto-stop is **disabled** (decision: the lab runs until the operator stops it). Stop compute with `infra/aws/scripts/lab.sh down` (NAT gateway and EIPs still bill; `terraform destroy` removes everything).

---

## 4. Operating the platform

### 4.1. Prerequisites (operator machine)

- AWS CLI v2 with profile `sdn` (region `eu-north-1`), Terraform ≥ 1.5, `jq`, Node 22, `uv`.
- Optional: Session Manager plugin for interactive shells (`lab.sh shell`).

### 4.2. Create / update the environment

```bash
export AWS_PROFILE=sdn
cd infra/aws/terraform
terraform init
terraform plan -out tf.plan && terraform apply tf.plan
terraform output public_url
```

The lab servers depend on the NAT route, so their first-boot setup always has Internet access; every boot script also retries until egress works.

### 4.3. Install the edge authentication proxy (once per VM2 build)

```bash
infra/aws/scripts/remote.sh vm2 -f infra/aws/scripts/vm2_edge_setup.sh
```

Installs a checksum-verified oauth2-proxy as a hardened systemd service. Its secrets are read from SSM Parameter Store at every start.

### 4.4. Release the application

```bash
infra/aws/scripts/deploy.sh            # build web, package, upload to S3, install on VM2 then VM1, health checks
ONLY=vm1 SKIP_WEB=1 infra/aws/scripts/deploy.sh   # one VM only, reuse the current web build
infra/aws/scripts/deploy.sh rollback   # previous release on both VMs
```

Releases are immutable (`/opt/sdn-sentinel/releases/<timestamp>-<commit>`), checksum-verified, and the last five are kept on each VM.

| VM | Service | Runs as | Listens on |
|---|---|---|---|
| VM2 | `sentinel-api` (FastAPI + React build) | `sentinel` | 127.0.0.1:8502 (behind oauth2-proxy :8080) |
| VM2 | `sentinel-controller` (OS-Ken, OpenFlow 1.3) | `sentinel` | 192.168.56.20:6653 (VM1 only) |
| VM1 | `sentinel-lab` (Mininet fabric, probes, lab agent) | root | 192.168.56.10:8700 (VM2 only, bearer token) |

The lab-agent token is generated by Terraform (`/sdn-sentinel/lab/agent_token`, SecureString) and written by the deploy script to `/etc/sdn-sentinel/lab-agent.token` (VM1: root 0600; VM2: group `sentinel` 0640).

### 4.5. Everyday commands

| Command | Purpose |
|---|---|
| `scripts/lab.sh status` | Instance state and SSM registration |
| `scripts/lab.sh up` / `down` | Start / stop the lab servers |
| `scripts/remote.sh vm1\|vm2\|edge '<cmd>'` | Run a command as root through SSM (no SSH, no plugin) |
| `scripts/lab.sh soc` | Private operator tunnel to the SOC, bypassing the public edge |
| `scripts/inventory.sh` | Versions, kernel modules, services and fabric state → `reports/environment_inventory.json` |

---

## 5. Verification (evidence of the current state)

| Check | Result |
|---|---|
| TLS certificate | Let's Encrypt, CN = public hostname, valid 90 days, renewed automatically by Caddy |
| `http://` | 308 redirect to `https://`, HSTS 1 year |
| Unauthenticated `/api/v1/me` | 302 to Cognito login |
| Forged `X-Forwarded-User/Groups` headers | 302 to Cognito login (not trusted) |
| `/healthz` | Public liveness probe, returns only `{"status":"ok"}` |
| Lab servers | No public IP; reachable only through SSM and the edge on 8080 |
| Clock | Amazon Time Sync, offset ≈ 0.1 ms |

Automated end-to-end tests (headless browser, both roles): `tests/e2e/test_public_login.py` (login, RBAC, forged headers) and `tests/e2e/test_topology_failover.py` (operator link failover from the browser, viewer refused).

---

## 6. CloudFront mode (upgrade path)

CloudFront with AWS WAF (IP reputation, common exploits, known bad inputs, per-IP rate limit) and a private VPC origin is fully written in `edge.tf`. It is disabled because this account must first be **verified for CloudFront**:

1. AWS console → Support → Create case → *Account and billing* → ask to enable CloudFront, quoting the error *"Your account must be verified before you can add new CloudFront resources"*.
2. Once confirmed: `terraform apply -var edge_mode=cloudfront`, then rerun `vm2_edge_setup.sh` (the public URL changes; the Cognito callback follows automatically).

---

## 7. Teardown

```bash
cd infra/aws/terraform
terraform destroy          # S3 bucket must be empty, or set artifacts_force_destroy=true first
```

## 8. Troubleshooting

| Symptom | Action |
|---|---|
| Instance not in `ssm describe-instance-information` | Check the NAT gateway and the private route table; the SSM agent retries automatically |
| Public URL returns 502 | `remote.sh vm2 'systemctl status oauth2-proxy sentinel-api'` |
| Login loops back to Cognito | Callback URL must equal `public_url/oauth2/callback` (Terraform keeps them in sync); check the VM2 clock |
| `403 No role assigned` after login | Add the user to `operators` or `viewers` |
| Certificate errors | `remote.sh edge 'journalctl -u caddy -n 50'` — port 80 must be open for ACME |
| `explicit deny in a service control policy` | You are outside `eu-north-1`, or using a service the organization blocks |
