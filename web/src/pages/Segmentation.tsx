import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import clsx from "clsx";
import { motion } from "framer-motion";
import { Fingerprint, Play, Route, ShieldCheck, Split } from "lucide-react";
import { Fragment, useState } from "react";

import { ZONE_TONE } from "../components/topology/FabricMap";
import { Badge, Kpi, Panel, StatusDot } from "../components/ui";
import { api, type MatrixCell, type MatrixEntry, type Segmentation as Seg } from "../lib/api";

function service(e: { proto: string; ports: number[] }): string {
  if (e.proto === "icmp") return "ICMP";
  if (e.proto === "any") return "all";
  return `${e.proto}/${e.ports.join(",")}`;
}

function ago(ts: number | undefined): string {
  if (!ts) return "—";
  const s = Math.max(0, Math.round(Date.now() / 1000 - ts));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  return `${Math.round(s / 3600)} h ago`;
}

// ------------------------------------------------------------------ matrix
function groupByTarget(entries: MatrixEntry[]): [string, string[]][] {
  const out = new Map<string, string[]>();
  for (const e of entries) {
    const key = e.dst_hosts.join(", ");
    out.set(key, [...(out.get(key) ?? []), service(e)]);
  }
  return [...out.entries()];
}

function Cell({ cell }: { cell: MatrixCell }) {
  if (cell.mode === "intrazone")
    return (
      <div className="flex h-full min-h-16 items-center justify-center rounded-md bg-surface-3 text-[11px] text-ink-3">
        switched (L2)
      </div>
    );
  const allows = cell.entries.filter((e) => e.action === "allow");
  const denies = cell.entries.filter((e) => e.action === "deny");
  return (
    <div
      className={clsx(
        "flex h-full min-h-16 flex-col gap-1 rounded-md p-2 ring-1 ring-inset",
        cell.mode === "allow" ? "bg-ok-dim/60 ring-ok/20" : "bg-incident-dim/40 ring-incident/15",
      )}
    >
      {groupByTarget(allows).map(([target, services]) => (
        <span key={target} className="flex items-center justify-between gap-1 text-[11px]">
          <span className="font-mono font-semibold text-ok">{target}</span>
          <span className="text-right font-mono text-ink-2">{services.join(" · ")}</span>
        </span>
      ))}
      {!allows.length && <span className="text-[11px] font-semibold text-incident">DENY</span>}
      {denies.length > 0 && (
        <span className="mt-auto font-mono text-[10px] text-incident/80">
          explicit: {denies.map((d) => d.id).join(", ")}
        </span>
      )}
    </div>
  );
}

function ZoneMatrix({ data }: { data: Seg }) {
  const zones = data.zones.map((z) => z.name);
  const cell = (a: string, b: string) => data.matrix.find((c) => c.src === a && c.dst === b)!;
  return (
    <div className="overflow-x-auto">
      <div className="grid min-w-[760px] gap-1.5" style={{ gridTemplateColumns: `120px repeat(${zones.length}, minmax(0,1fr))` }}>
        <div className="flex items-end pb-1 text-[10px] font-semibold uppercase tracking-wider text-ink-3">
          from ↓ to →
        </div>
        {zones.map((z) => (
          <div key={z} className={clsx("rounded-md px-2 py-1.5 text-center text-[11px] font-bold", ZONE_TONE[z]?.chip)}>
            {z}
          </div>
        ))}
        {zones.map((a) => (
          <Fragment key={a}>
            <div className={clsx("flex items-center rounded-md px-2 text-[11px] font-bold", ZONE_TONE[a]?.chip)}>{a}</div>
            {zones.map((b) => (
              <Cell key={b} cell={cell(a, b)} />
            ))}
          </Fragment>
        ))}
      </div>
    </div>
  );
}

// ------------------------------------------------------------------ rules
function RulesTable({ data }: { data: Seg }) {
  const counters = data.firewall?.counters ?? {};
  const hits = (id: string) => counters[id]?.packets;
  const builtins = [
    { id: "established", label: "Established / related flows", action: "allow" as const },
    { id: "invalid", label: "Invalid connection state", action: "deny" as const },
    { id: "default", label: "Default policy (everything else)", action: "deny" as const },
  ];
  const spoof = Object.entries(counters)
    .filter(([k]) => k.startsWith("antispoof"))
    .reduce((a, [, v]) => a + v.packets, 0);
  return (
    <table className="w-full text-xs">
      <thead className="text-left text-ink-3">
        <tr className="border-b border-line">
          <th className="py-2 font-medium">Rule</th>
          <th className="pr-3 font-medium">Prio</th>
          <th className="pr-3 font-medium">Action</th>
          <th className="font-medium">From → To</th>
          <th className="font-medium">Service</th>
          <th className="text-right font-medium">Hits</th>
          <th className="pl-4 font-medium">Justification</th>
        </tr>
      </thead>
      <tbody>
        {data.rules.map((r) => (
          <tr key={r.id} className={clsx("border-b border-line/70", !r.enabled && "opacity-55")}>
            <td className="py-2 font-mono font-semibold">{r.id}</td>
            <td className="pr-3 font-mono text-ink-3">{r.priority}</td>
            <td>
              <Badge tone={r.action === "allow" ? "ok" : "incident"}>{r.action.toUpperCase()}</Badge>
            </td>
            <td className="font-mono">
              {r.src.join(", ")} → {r.dst.join(", ")}
            </td>
            <td className="font-mono">{service(r)}</td>
            <td className="text-right font-mono tabular-nums">
              {r.enabled ? (hits(r.id) ?? "—") : <span className="text-[10px] text-ink-3">at rest</span>}
            </td>
            <td className="pl-4 text-ink-2">
              {r.justification}
              {r.temporary && (
                <span className="ml-1 text-[10px] text-pending">
                  temporary ({r.temporary.scenario}, TTL ≤ {r.temporary.max_ttl_s}s)
                </span>
              )}
            </td>
          </tr>
        ))}
        {builtins.map((b) => (
          <tr key={b.id} className="border-b border-line/70 bg-surface-2">
            <td className="py-2 font-mono text-ink-3">{b.id}</td>
            <td />
            <td>
              <Badge tone={b.action === "allow" ? "info" : "neutral"}>{b.action === "allow" ? "ACCEPT" : "DROP"}</Badge>
            </td>
            <td colSpan={2} className="text-ink-2">{b.label}</td>
            <td className="text-right font-mono tabular-nums">{hits(b.id) ?? "—"}</td>
            <td />
          </tr>
        ))}
        <tr className="bg-surface-2">
          <td className="py-2 font-mono text-ink-3">antispoof</td>
          <td />
          <td>
            <Badge>DROP</Badge>
          </td>
          <td colSpan={2} className="text-ink-2">Source address outside the ingress sub-interface subnet</td>
          <td className="text-right font-mono tabular-nums">{spoof}</td>
          <td />
        </tr>
      </tbody>
    </table>
  );
}

// ------------------------------------------------------------------ conformance
function ConformancePanel({ data, canOperate }: { data: Seg; canOperate: boolean }) {
  const qc = useQueryClient();
  const [error, setError] = useState<string | null>(null);
  const run = useMutation({
    mutationFn: api.runConformance,
    onSuccess: () => {
      setError(null);
      void qc.invalidateQueries({ queryKey: ["segmentation"] });
    },
    onError: (e: Error) => setError(e.message),
  });
  const c = data.conformance;
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-xs text-ink-2">
          Every rule is proven with real traffic between lab hosts. A drop (timeout) is told apart from a closed port
          (refused): an allowed flow that only gets "refused" fails the test.
        </p>
        {canOperate && (
          <button
            type="button"
            onClick={() => run.mutate()}
            disabled={run.isPending}
            className="inline-flex items-center gap-1.5 rounded-md bg-ink px-3 py-1.5 text-xs font-semibold text-white hover:bg-ink-2 disabled:opacity-60"
          >
            <Play className="size-3" /> {run.isPending ? "Running…" : "Run now"}
          </button>
        )}
      </div>
      {error && <p className="text-xs text-incident">{error}</p>}
      {c ? (
        <table className="w-full text-xs">
          <thead className="text-left text-ink-3">
            <tr className="border-b border-line">
              <th className="py-1.5 font-medium">Rule</th>
              <th className="font-medium">Flow</th>
              <th className="font-medium">Expected</th>
              <th className="font-medium">Observed</th>
              <th className="text-right font-medium">Time</th>
              <th className="text-right font-medium">Result</th>
            </tr>
          </thead>
          <tbody>
            {c.results.map((r, i) => (
              <tr key={i} className="border-b border-line/70">
                <td className="py-1.5 font-mono">{r.rule}</td>
                <td className="font-mono">
                  {r.src} → {r.dst} <span className="text-ink-3">{r.proto}{r.port ? `/${r.port}` : ""}</span>
                </td>
                <td>
                  <span className={r.expect === "allow" ? "text-ok" : "text-incident"}>{r.expect}</span>
                </td>
                <td className="font-mono text-ink-2">{r.outcome}</td>
                <td className="text-right font-mono text-ink-3">{r.elapsed_ms ?? "—"} ms</td>
                <td className="text-right">
                  <Badge tone={r.passed ? "ok" : "incident"}>{r.passed ? "PASS" : "FAIL"}</Badge>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : (
        <p className="text-sm text-ink-3">No conformance run recorded yet.</p>
      )}
      {c && (
        <p className="text-[11px] text-ink-3">
          Last run {ago(c.finished_at)} by {c.actor} · {(c.finished_at - c.started_at).toFixed(1)} s
        </p>
      )}
    </div>
  );
}

// ------------------------------------------------------------------ page
const LAYERS = [
  {
    icon: Fingerprint,
    title: "Edge admission (OpenFlow)",
    text: "Each access port only admits its inventory host: exact MAC and IPv4 source. Spoofed frames are dropped at the first switch and counted.",
  },
  {
    icon: Split,
    title: "VLAN-scoped forwarding",
    text: "Frames are tagged with the zone VLAN and forwarded only to MACs of the same VLAN. Proxy ARP never reveals another zone. No direct path exists between zones.",
  },
  {
    icon: Route,
    title: "Router r1 + nftables",
    text: "Interzone traffic must cross r1: default DROP, stateful exceptions from the policy file, anti-spoofing per sub-interface, denied flows logged.",
  },
];

export function Segmentation() {
  const me = useQuery({ queryKey: ["me"], queryFn: api.me });
  const q = useQuery({ queryKey: ["segmentation"], queryFn: api.segmentation, refetchInterval: 5000 });
  const d = q.data;
  const active = d?.rules.filter((r) => r.enabled).length ?? 0;
  const c = d?.conformance;
  const fw = d?.firewall;

  return (
    <div className="space-y-6">
      <motion.div initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <p className="label">Network · Phase 2</p>
          <h1 className="mt-1 text-2xl font-semibold tracking-tight">Zone segmentation</h1>
          <p className="mt-1 max-w-2xl text-sm text-ink-2">
            Five VLAN zones, one router/firewall, and a policy written once in <span className="font-mono">policies.yaml</span>.
            The same file generates the nftables ruleset, drives the conformance tests and fills this page.
          </p>
        </div>
        {d && (
          <Badge tone={d.lab_status === "online" ? "ok" : "incident"}>
            <StatusDot tone={d.lab_status === "online" ? "ok" : "incident"} pulse={d.lab_status === "online"} />
            r1 {d.lab_status}
          </Badge>
        )}
      </motion.div>

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Kpi label="Default interzone policy" tone="incident" value={d ? d.default_policy.toUpperCase() : "…"} hint="Stateful: established/related accepted" />
        <Kpi
          label="Firewall rules"
          tone="info"
          value={d ? `${active} active` : "…"}
          hint={d ? `${d.rules.length - active} temporary exception at rest` : undefined}
        />
        <Kpi
          label="Policy conformance"
          tone={c ? (c.passed === c.total ? "ok" : "incident") : "pending"}
          value={c ? `${c.passed} / ${c.total}` : "…"}
          hint={c ? `positive and negative probes · ${ago(c.finished_at)}` : "not run yet"}
        />
        <Kpi
          label="Router r1"
          tone={fw?.ip_forward ? "ok" : "pending"}
          value={fw ? `${fw.interfaces.filter((i) => i.name.includes(".")).length} VLANs` : "…"}
          hint={fw ? (fw.ip_forward ? "IPv4 forwarding enabled · 802.1Q trunk on s2:3" : "forwarding disabled") : undefined}
        />
      </div>

      <div className="grid gap-4 md:grid-cols-3">
        {LAYERS.map((l, i) => (
          <motion.div
            key={l.title}
            initial={{ opacity: 0, y: 8 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ delay: 0.05 * i }}
            className="panel p-5"
          >
            <div className="flex items-center gap-2">
              <span className="grid size-7 place-items-center rounded-lg bg-brand/10 text-brand">
                <l.icon className="size-4" />
              </span>
              <span className="label">Layer {i + 1}</span>
            </div>
            <p className="mt-2 text-sm font-semibold">{l.title}</p>
            <p className="mt-1 text-xs leading-relaxed text-ink-2">{l.text}</p>
          </motion.div>
        ))}
      </div>

      {q.isError && <Panel>Unable to load segmentation: {(q.error as Error).message}</Panel>}

      {d && (
        <>
          <Panel
            title="Interzone matrix"
            action={<span className="text-xs text-ink-3">What each zone may reach in every other zone</span>}
          >
            <ZoneMatrix data={d} />
          </Panel>
          <div className="grid gap-6 xl:grid-cols-[minmax(0,1fr)_380px]">
            <Panel
              title={
                <span className="flex items-center gap-2">
                  <ShieldCheck className="size-4 text-brand" /> r1 firewall rules · live hit counters
                </span>
              }
            >
              <RulesTable data={d} />
            </Panel>
            <Panel title="Router r1 interfaces">
              <ul className="space-y-2 text-xs">
                {(fw?.interfaces ?? []).map((i) => (
                  <li key={i.name} className="flex items-center justify-between rounded-md bg-surface-2 px-3 py-2">
                    <span className="flex items-center gap-2 font-mono font-semibold">
                      <span className={clsx("size-2 rounded-full", i.state === "UP" || i.state === "UNKNOWN" ? "bg-ok" : "bg-pending")} />
                      {i.name}
                    </span>
                    <span className="font-mono text-ink-2">{i.addresses.join(", ") || "trunk (no address)"}</span>
                  </li>
                ))}
              </ul>
              <div className="mt-4 space-y-1 text-xs text-ink-2">
                {d.zones.map((z) => (
                  <p key={z.name} className="flex justify-between">
                    <span>
                      <span className={clsx("mr-1.5 inline-block size-2 rounded-full", ZONE_TONE[z.name]?.dot)} />
                      {z.name} <span className="text-ink-3">VLAN {z.vlan}</span>
                    </span>
                    <span className="font-mono">{z.subnet}</span>
                  </p>
                ))}
              </div>
            </Panel>
          </div>
          <Panel title="Policy conformance tests">
            <ConformancePanel data={d} canOperate={me.data?.role === "operator"} />
          </Panel>
        </>
      )}
    </div>
  );
}
