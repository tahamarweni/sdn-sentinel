import { useQuery } from "@tanstack/react-query";
import clsx from "clsx";
import { motion } from "framer-motion";
import { ArrowRight } from "lucide-react";
import type { ReactNode } from "react";
import { Badge, Panel, StatusDot, type Tone } from "../components/ui";
import { api } from "../lib/api";
import { MODULES } from "../modules";

// How the platform is built (phase 7). Static structure; live status where the
// platform can prove it (service heartbeats, controller state).

function Box({ title, sub, children, tone = "neutral" }: { title: string; sub?: string; children?: ReactNode; tone?: Tone }) {
  return (
    <div
      className={clsx(
        "rounded-lg border bg-surface p-3",
        tone === "ok" ? "border-ok/40" : tone === "incident" ? "border-incident/40" : tone === "info" ? "border-info/40" : "border-line",
      )}
    >
      <p className="text-sm font-semibold text-ink">{title}</p>
      {sub && <p className="font-mono text-[11px] text-ink-3">{sub}</p>}
      {children && <div className="mt-1.5 space-y-0.5 text-xs text-ink-2">{children}</div>}
    </div>
  );
}

function Flow({ steps }: { steps: { name: string; detail: string }[] }) {
  return (
    <ol className="flex flex-wrap items-stretch gap-1.5">
      {steps.map((s, i) => (
        <li key={s.name} className="flex items-center gap-1.5">
          <div className="rounded-md border border-line bg-surface-2 px-2.5 py-1.5">
            <p className="text-xs font-semibold text-ink">{s.name}</p>
            <p className="text-[11px] text-ink-3">{s.detail}</p>
          </div>
          {i < steps.length - 1 && <ArrowRight className="size-3.5 shrink-0 text-ink-3" />}
        </li>
      ))}
    </ol>
  );
}

const DETECTION_FLOW = [
  { name: "Core switches s0 / s6", detail: "mirror every frame" },
  { name: "GRE tunnels", detail: "VM1 → VM2, keyed per core" },
  { name: "Suricata · detector", detail: "signatures · thresholds · random forest" },
  { name: "Collector", detail: "normalize, dedup copies, label test runs" },
  { name: "Correlator", detail: "incident per class · source · zone" },
];
const RESPONSE_FLOW = [
  { name: "Proposal", detail: "exact, bounded, never a critical target" },
  { name: "Operator", detail: "approve / reject, confirmed, audited" },
  { name: "Mitigation worker", detail: "single executor in the controller" },
  { name: "FlowMod", detail: "drop, priority 200–299, cookie 0x40…" },
  { name: "FlowStats(cookie)", detail: "verified present, then verified absent" },
];

const STATUS_TONE: Record<string, Tone> = { validated: "ok", partial: "pending" };

function Coverage() {
  const q = useQuery({ queryKey: ["coverage"], queryFn: api.coverage, refetchInterval: 60_000 });
  const r = q.data;
  return (
    <Panel
      title="Scenario coverage — the 15 scenarios of the specification"
      action={
        <div className="flex gap-2 text-xs font-semibold">
          <a className="rounded-md border border-line px-2 py-0.5 hover:bg-surface-3" href="/api/v1/report/coverage?format=md">
            Export Markdown
          </a>
          <a className="rounded-md border border-line px-2 py-0.5 hover:bg-surface-3" href="/api/v1/report/coverage" download="scenario_coverage.json">
            Export JSON
          </a>
        </div>
      }
    >
      {!r ? (
        <p className="text-sm text-ink-3">{q.isError ? (q.error as Error).message : "Building the coverage report…"}</p>
      ) : (
        <>
          <p className="mb-3 text-xs text-ink-3">
            {Object.entries(r.summary)
              .map(([k, v]) => `${v} ${k}`)
              .join(" · ")}{" "}
            — {r.rule}. Built from {r.sources.length} recorded evidence files (sha256 in the export).
          </p>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-ink-3">
                <tr className="border-b border-line">
                  <th className="py-1.5 pr-3 font-semibold">ID</th>
                  <th className="py-1.5 pr-3 font-semibold">Scenario</th>
                  <th className="py-1.5 pr-3 font-semibold">Expected</th>
                  <th className="py-1.5 pr-3 font-semibold">Status</th>
                  <th className="py-1.5 pr-3 font-semibold">Measures</th>
                  <th className="py-1.5 font-semibold">Evidence</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {r.scenarios.map((s) => (
                  <tr key={s.id} className="align-top">
                    <td className="py-1.5 pr-3 font-mono font-semibold">{s.id}</td>
                    <td className="py-1.5 pr-3">{s.title}</td>
                    <td className="py-1.5 pr-3 font-mono">{s.expected}</td>
                    <td className="py-1.5 pr-3">
                      <Badge tone={STATUS_TONE[s.status] ?? "neutral"}>{s.status}</Badge>
                    </td>
                    <td className="py-1.5 pr-3 text-ink-2">
                      {Object.entries(s.measures)
                        .filter(([, v]) => v !== null)
                        .map(([k, v]) => (
                          <div key={k}>
                            <span className="text-ink-3">{k.replaceAll("_", " ")}:</span> {String(v)}
                          </div>
                        ))}
                    </td>
                    <td className="py-1.5 font-mono text-[11px] text-ink-3">{s.evidence.join(", ") || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </Panel>
  );
}

export function Architecture() {
  const summary = useQuery({ queryKey: ["sec-summary"], queryFn: api.secSummary, refetchInterval: 10_000 });
  const topo = useQuery({ queryKey: ["topology"], queryFn: api.topology, refetchInterval: 10_000 });
  const platform = useQuery({ queryKey: ["platform"], queryFn: api.platform });
  const services = summary.data?.services ?? [];
  const t = topo.data;
  const ctlTone: Tone = t?.controller_status === "online" ? "ok" : t?.controller_status === "stale" ? "pending" : "incident";

  return (
    <div className="space-y-6">
      <motion.div initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }}>
        <p className="label">Platform · Phase 7</p>
        <h1 className="mt-1 text-2xl font-semibold tracking-tight">Architecture</h1>
        <p className="mt-1 max-w-3xl text-sm text-ink-2">
          Two private servers on AWS reproduce the lab of the specification: VM1 runs the emulated enterprise network, VM2 the
          controller and the SOC. Only an authenticated HTTPS edge is public. Everything below is built from{" "}
          <span className="font-mono">config/lab.yaml</span>, <span className="font-mono">policies.yaml</span> and{" "}
          <span className="font-mono">scenarios.yaml</span>.
        </p>
      </motion.div>

      <Panel title="Cloud deployment (eu-north-1, Terraform)">
        <div className="grid gap-3 lg:grid-cols-[1fr_auto_2fr_auto_2fr]">
          <div className="space-y-3">
            <Box title="Browser" sub="operator · viewer">
              <p>HTTPS only, Cognito single sign-on</p>
            </Box>
            <Box title="Amazon Cognito" sub="user pool · groups" tone="info">
              <p>operators: decide, run scenarios</p>
              <p>viewers: read-only</p>
            </Box>
          </div>
          <ArrowRight className="hidden size-4 self-center text-ink-3 lg:block" />
          <div className="space-y-3">
            <Box title="Edge (public subnet)" sub="Caddy · Let's Encrypt" tone="ok">
              <p>TLS termination, no application secret</p>
              <p>forwards to VM2:8080 only</p>
            </Box>
            <Box title="VM2 · sdn-security" sub="192.168.56.20 · private" tone="ok">
              <p>oauth2-proxy → SOC API + web (loopback :8502)</p>
              <p>OS-Ken controller :6653 · mitigation worker</p>
              <p>Suricata · behavioural detector · collector · correlator</p>
              <p>SQLite (WAL): alerts, telemetry, dataset, incidents, actions</p>
            </Box>
          </div>
          <ArrowRight className="hidden size-4 self-center text-ink-3 lg:block" />
          <div className="space-y-3">
            <Box title="VM1 · sdn-network" sub="192.168.56.10 · private" tone="ok">
              <p>Mininet: 7 Open vSwitch bridges, router r1 (nftables)</p>
              <p>5 VLAN zones · 12 hosts + 2 probes</p>
              <p>lab agent :8700 (token, VM2 only): bounded traffic, faults</p>
            </Box>
            <Box title="Private S3 · SSM" sub="encrypted · versioned">
              <p>releases, reports, backups · runtime secrets</p>
            </Box>
          </div>
        </div>
        <p className="mt-3 text-xs text-ink-3">
          OpenFlow 6653/TCP and the GRE mirror flow from VM1 to VM2 only; the lab agent is reachable from VM2 only; lab subnets
          never leave VM1 (VPC source/destination check). Platform {platform.data ? `v${platform.data.version}` : ""} ·{" "}
          {platform.data?.environment}.
        </p>
      </Panel>

      <div className="grid gap-6 xl:grid-cols-2">
        <Panel title="Software-defined network">
          <div className="grid gap-3 sm:grid-cols-2">
            <Box title="Dual core" sub="s0 (active) · s6 (standby)">
              <p>Shortest loop-free paths, barrier-confirmed failover</p>
              <p>Hold-down {t?.controller?.hold_down_s ?? "—"} s against flapping</p>
            </Box>
            <Box title="Access switches" sub="s1 – s5">
              <p>Ingress table: anti-spoofing (MAC + IP per port)</p>
              <p>Zone VLAN pushed at the edge</p>
            </Box>
            <Box title="Router r1" sub="nftables · default DROP">
              <p>All interzone traffic, 16 conformance probes</p>
            </Box>
            <Box title="OpenFlow priority bands" sub="cookie = subsystem · id">
              <p>forwarding · security · mitigation 200–299</p>
              <p>the controller only touches its own cookies</p>
            </Box>
          </div>
          <div className="mt-3 flex flex-wrap gap-1.5">
            {(t?.zones ?? []).map((z) => (
              <Badge key={z.name} tone={z.diagnostic ? "neutral" : "info"}>
                {z.name} · VLAN {z.vlan} · {z.subnet}
              </Badge>
            ))}
          </div>
        </Panel>

        <Panel title="Live components">
          <ul className="divide-y divide-line text-sm">
            <li className="flex items-center justify-between py-1.5">
              <span>
                OS-Ken controller <span className="text-xs text-ink-3">{t?.controller?.listen}</span>
              </span>
              <Badge tone={ctlTone}>
                <StatusDot tone={ctlTone} pulse={ctlTone === "ok"} />
                {t?.controller_status ?? "…"}
                {t?.switches ? ` · ${t.switches.filter((s) => s.connected).length}/${t.switches.length} switches` : ""}
              </Badge>
            </li>
            {services.map((s) => {
              const tone: Tone = s.status === "ok" ? "ok" : s.status === "stale" ? "pending" : "incident";
              return (
                <li key={s.service_id} className="flex items-center justify-between py-1.5">
                  <span className="capitalize">{s.service_id}</span>
                  <Badge tone={tone}>
                    <StatusDot tone={tone} pulse={s.status === "ok"} />
                    {s.status} · heartbeat {s.age_s?.toFixed(0)} s ago
                  </Badge>
                </li>
              );
            })}
          </ul>
          <p className="mt-2 text-xs text-ink-3">
            "ok" requires a fresh heartbeat from the running service, never the mere presence of a file (spec 13.4).
          </p>
        </Panel>
      </div>

      <Panel title="Detection and response data flow">
        <div className="space-y-3">
          <Flow steps={DETECTION_FLOW} />
          <Flow steps={RESPONSE_FLOW} />
        </div>
        <p className="mt-3 text-xs text-ink-3">
          Approved is never treated as blocked: the controller reports a rule active only when the switch returns it in a
          cookie-filtered FlowStats reply, and expired only when a later reply no longer contains it.
        </p>
      </Panel>

      <Coverage />

      <Panel title="Modules and build phases">
        <ul className="grid gap-2 text-sm md:grid-cols-2 xl:grid-cols-3">
          {MODULES.map((m) => (
            <li key={m.id} className="flex items-start gap-2 rounded-lg border border-line p-2.5">
              <m.icon className="mt-0.5 size-4 shrink-0 text-ink-3" />
              <span>
                <span className="font-semibold">{m.title}</span>{" "}
                <span className="text-[11px] text-ink-3">phase {m.phase}</span>
                <span className="block text-xs text-ink-2">{m.summary}</span>
              </span>
            </li>
          ))}
        </ul>
      </Panel>
    </div>
  );
}
