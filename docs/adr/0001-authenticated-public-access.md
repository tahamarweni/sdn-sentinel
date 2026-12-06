# ADR-0001 — Authenticated public access to the SOC platform

- **Status:** Accepted — 2026-12-05
- **Supersedes:** specification §0.2 / §2.2 ("SOC on 127.0.0.1:8502, no Internet exposure")

## Context

The original specification kept the SOC reachable only through a local tunnel. The platform must be evaluated by a reviewer who will not install a CLI or open tunnels: it has to be reachable as a regular web application (SaaS), from a browser, without weakening the lab's security model.

## Decision

Expose **one** authenticated HTTPS entry point; keep everything else private.

```
Browser ─HTTPS─▶ Edge (TLS) ─private VPC─▶ oauth2-proxy (Cognito OIDC, RBAC headers) ─loopback─▶ SOC API + web app
```

| Concern | Control |
|---|---|
| Transport | TLS 1.2+ (Let's Encrypt via Caddy, or CloudFront), HSTS, HTTP→HTTPS redirect |
| Identity | Amazon Cognito user pool, no self sign-up, 12+ char complex passwords, optional TOTP MFA, admin-only recovery |
| Session | Encrypted `__Host-` cookie, Secure/HttpOnly/SameSite=Lax, 8 h lifetime, refresh every 50 min |
| Authorization | Cognito groups → roles: `operators` (approve/reject, scenarios, faults), `viewers` (read-only). Users with no group are refused (403). |
| Header spoofing | The API listens on loopback only; oauth2-proxy overwrites identity headers. Verified: forged `X-Forwarded-*` headers from the Internet get the login redirect. |
| Server exposure | Lab servers have **no public IP** (private subnet, NAT egress). The OpenFlow controller (6653), switches, mirrors and internal APIs are never reachable from the Internet. |
| Secrets | Cognito client secret and cookie key in SSM Parameter Store (SecureString), rendered into a root-only runtime file at service start; never in the repository. |
| Edge compromise | The edge host stores no application secret and can only reach VM2 on the auth-proxy port. |

### Edge modes

| Mode | Components | When |
|---|---|---|
| `proxy` (current) | Dedicated DMZ instance (t3.micro, Elastic IP) running Caddy, automatic Let's Encrypt certificate on `<ip>.sslip.io` or a custom hostname | Works on any account |
| `cloudfront` | CloudFront (HTTP/3, managed security headers) + AWS WAF (IP reputation, common rules, bad inputs, per-IP rate limit) + VPC origin to the private server | Requires the AWS account to be verified for CloudFront (support case) |

Switching is a single Terraform variable (`edge_mode`).

## Consequences

- The SOC is now an Internet-facing application: credential hygiene and account review matter (operator MFA recommended; viewer accounts removed after the evaluation).
- In `proxy` mode there is no managed WAF; mitigations are authentication-before-application, small request bodies, and the AWS network's DDoS baseline protection.
- The offensive lab scenarios remain confined to Mininet namespaces on VM1; nothing about public access changes that boundary.
