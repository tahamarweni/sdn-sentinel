import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import clsx from "clsx";
import ReactECharts from "echarts-for-react";
import { motion } from "framer-motion";
import { ChevronDown, ChevronRight, FlaskConical, Play, Plug, Radar, Search, Unplug } from "lucide-react";
import { Fragment, useMemo, useState } from "react";

import { Badge, Kpi, Panel, StatusDot, type Tone } from "../components/ui";
import {
  api,
  type DetectionTestDef,
  type EventQuery,
  type SecEvent,
  type SecSummary,
  type SensorInfo,
  type Severity,
  type TestRun,
} from "../lib/api";

const SEV_TONE: Record<Severity, Tone> = {
  critical: "incident",
  high: "incident",
  medium: "pending",
  low: "info",
  info: "neutral",
};
const SEV_COLOR: Record<Severity, string> = {
  critical: "#9f1239",
  high: "#e11d48",
  medium: "#d97706",
  low: "#2563eb",
  info: "#94a3b8",
};
const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];
const SENSOR_TONE: Record<SensorInfo["state"], Tone> = { ACTIVE: "ok", STANDBY: "info", OFFLINE: "incident" };

function ago(ts: number | null | undefined): string {
  if (!ts) return "—";
  const s = Math.max(0, Math.round(Date.now() / 1000 - ts));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return `${Math.floor(s / 86400)} d ago`;
}

const time = (ts: number) => new Date(ts * 1000).toISOString().slice(11, 19);

// ------------------------------------------------------------------ sensors
function Sparkline({ points }: { points: [number, number | null, string][] }) {
  const option = useMemo(
    () => ({
      animation: false,
      grid: { left: 0, right: 0, top: 2, bottom: 0 },
      xAxis: { type: "time", show: false },
      yAxis: { type: "value", show: false, min: 0 },
      series: [
        {
          type: "line",
          showSymbol: false,
          data: points.map(([t, v]) => [t * 1000, v]),
          lineStyle: { color: "#0d9488", width: 1.2 },
          areaStyle: { color: "rgba(13,148,136,0.10)" },
        },
      ],
    }),
    [points],
  );
  return <ReactECharts option={option} style={{ height: 36 }} notMerge />;
}

function SensorCard({ s, canOperate }: { s: SensorInfo; canOperate: boolean }) {
  const qc = useQueryClient();
  const toggle = useMutation({
    mutationFn: (state: "up" | "down") => api.setSensor(s.iface, state),
    onSettled: () => void qc.invalidateQueries({ queryKey: ["sec-summary"] }),
  });
  const attached = s.detail?.mirror !== false;
  return (
    <div role="group" aria-label={`Sensor ${s.iface}`} className="rounded-lg border border-line p-3">
      <div className="flex items-start justify-between gap-2">
        <div>
          <p className="font-mono text-sm font-semibold">
            {s.iface} <span className="font-sans text-xs font-normal text-ink-3">← core {s.switch}</span>
          </p>
          <p className="text-[11px] text-ink-3">
            {s.detail?.transport?.toUpperCase() ?? "GRE"} key {s.key} · {s.pps !== null ? `${s.pps.toFixed(1)} pkt/s` : "—"}
          </p>
        </div>
        <Badge tone={SENSOR_TONE[s.state]}>
          <StatusDot tone={SENSOR_TONE[s.state]} pulse={s.state === "ACTIVE"} />
          {s.state}
        </Badge>
      </div>
      <p className="mt-1 text-xs text-ink-2">{s.reason}</p>
      <Sparkline points={s.history} />
      <div className="mt-1 flex items-center justify-between text-[11px] text-ink-3">
        <span>
          mirror {attached ? "attached" : "detached"} · last packet {ago(s.detail?.last_packet_at)}
        </span>
        {canOperate && (
          <button
            type="button"
            disabled={toggle.isPending}
            onClick={() => toggle.mutate(attached ? "down" : "up")}
            className="inline-flex items-center gap-1 rounded-md border border-line px-2 py-0.5 font-semibold text-ink hover:bg-surface-3 disabled:opacity-40"
            title={attached ? "Scenario F04: detach this core's mirror" : "Re-attach the mirror"}
          >
            {attached ? <Unplug className="size-3" /> : <Plug className="size-3" />}
            {attached ? "Detach (F04)" : "Re-attach"}
          </button>
        )}
      </div>
      {toggle.isError && <p className="mt-1 text-[11px] text-incident">{(toggle.error as Error).message}</p>}
    </div>
  );
}

// ------------------------------------------------------------------ detection tests
function Tests({ canOperate }: { canOperate: boolean }) {
  const qc = useQueryClient();
  const tests = useQuery({ queryKey: ["sec-tests"], queryFn: api.secTests, refetchInterval: 5000 });
  const run = useMutation({
    mutationFn: api.secRunTest,
    onSettled: () => {
      void qc.invalidateQueries({ queryKey: ["sec-tests"] });
      void qc.invalidateQueries({ queryKey: ["sec-events"] });
      void qc.invalidateQueries({ queryKey: ["sec-summary"] });
    },
  });
  const catalogue: DetectionTestDef[] = tests.data?.catalogue ?? [];
  const runs: TestRun[] = tests.data?.runs ?? [];
  return (
    <div className="space-y-3">
      <div className="grid gap-2">
        {catalogue.map((t) => (
          <div key={t.id} className="flex items-center justify-between gap-3 rounded-lg border border-line px-3 py-2">
            <div className="min-w-0">
              <p className="truncate text-sm font-semibold">
                <span className="mr-1.5 font-mono text-ink-3">{t.id}</span>
                {t.title}
              </p>
              <p className="text-[11px] text-ink-3">
                {t.src} → {t.dst} · {t.kind.replace("_", " ")} · {t.count} attempts at {t.rate_pps}/s · expects{" "}
                <span className="font-mono">{t.expected_class}</span>
              </p>
            </div>
            {canOperate && (
              <button
                type="button"
                disabled={run.isPending}
                onClick={() => run.mutate(t.id)}
                className="inline-flex shrink-0 items-center gap-1.5 rounded-md bg-ink px-2.5 py-1 text-xs font-semibold text-white hover:bg-ink-2 disabled:opacity-40"
              >
                <Play className="size-3" /> {run.isPending && run.variables === t.id ? "Sending…" : `Run ${t.id}`}
              </button>
            )}
          </div>
        ))}
      </div>
      {run.isError && <p className="text-xs text-incident">{(run.error as Error).message}</p>}
      <p className="text-[11px] text-ink-3">
        {canOperate
          ? "Bounded synthetic traffic from the lab agent. The run is registered before the first packet, so every alert it causes is labelled with its scenario and test run."
          : "Read-only: only operators can send test traffic."}
      </p>
      {runs.length > 0 && (
        <ul className="divide-y divide-line border-t border-line text-xs">
          {runs.slice(0, 6).map((r) => (
            <li key={r.test_run_id} className="flex items-center justify-between gap-2 py-1.5">
              <span className="min-w-0 truncate">
                <span className="font-mono font-semibold">{r.scenario_id}</span>{" "}
                <span className="text-ink-3">
                  {time(r.started_at)} by {r.actor} · {r.result?.attempts ?? "?"} attempts
                </span>
              </span>
              <span className="flex shrink-0 items-center gap-1.5">
                {r.alerts.length ? (
                  <Badge tone="ok">
                    {r.alerts.length} alert{r.alerts.length > 1 ? "s" : ""} · {[...new Set(r.alerts.map((a) => a.capture_source_switch))].join(", ")}
                  </Badge>
                ) : (
                  <Badge tone={r.status === "running" || Date.now() / 1000 - (r.ended_at ?? 0) < 15 ? "pending" : "neutral"}>
                    {r.status === "running" ? "sending" : Date.now() / 1000 - (r.ended_at ?? 0) < 15 ? "waiting for alerts" : "no alert"}
                  </Badge>
                )}
              </span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

// ------------------------------------------------------------------ chart
function Histogram({ data }: { data: SecSummary }) {
  const option = useMemo(() => {
    const now = Math.floor(Date.now() / 1000 / 300) * 300;
    const buckets = Array.from({ length: 72 }, (_, i) => now - (71 - i) * 300);
    return {
      animation: false,
      grid: { left: 36, right: 8, top: 24, bottom: 22 },
      legend: { top: 0, right: 0, itemWidth: 10, itemHeight: 8, textStyle: { fontSize: 10, color: "#64748b" } },
      tooltip: { trigger: "axis" },
      xAxis: {
        type: "category",
        data: buckets.map((b) => new Date(b * 1000).toISOString().slice(11, 16)),
        axisLabel: { color: "#64748b", fontSize: 10, interval: 11 },
        axisLine: { lineStyle: { color: "#cbd4e1" } },
      },
      yAxis: { type: "value", minInterval: 1, axisLabel: { color: "#64748b", fontSize: 10 }, splitLine: { lineStyle: { color: "#eef2f7" } } },
      series: SEVERITIES.filter((s) => s !== "critical").map((sev) => ({
        name: sev,
        type: "bar",
        stack: "s",
        barMaxWidth: 10,
        itemStyle: { color: SEV_COLOR[sev] },
        data: buckets.map((b) => data.histogram.filter(([t, s]) => t === b && s === sev).reduce((a, [, , n]) => a + n, 0)),
      })),
    };
  }, [data]);
  return <ReactECharts option={option} style={{ height: 180 }} notMerge />;
}

// ------------------------------------------------------------------ table
function EventDetail({ e }: { e: SecEvent }) {
  const rows: [string, React.ReactNode][] = [
    ["Event id", <span className="font-mono">{e.event_id}</span>],
    ["Type / class", `${e.event_type} · ${e.classification}`],
    ["Signature", e.signature_id ? `${e.signature} (sid ${e.signature_id})` : e.signature],
    ["Flow", `${e.src_ip ?? "—"}${e.src_port ? `:${e.src_port}` : ""} → ${e.dst_ip ?? "—"}${e.dst_port ? `:${e.dst_port}` : ""} ${e.protocol ?? ""}`],
    ["Zones", `${e.src_zone ?? "—"} → ${e.dst_zone ?? "—"}`],
    ["Capture", e.capture_interface ? `${e.capture_interface} (core ${e.capture_source_switch}, DPID ${e.dpid})` : e.capture_source_switch ?? "—"],
    ["Copies merged", `${e.copies} (${(e.evidence.captures ?? []).map((c) => `${c.switch}/VLAN ${c.vlan ?? "-"}`).join(", ") || "—"})`],
    ["Community ID", e.community_id ?? "—"],
    ["Confidence", e.confidence ?? "null (signature/threshold: not a probability)"],
    ["Test run", e.is_synthetic ? `${e.scenario_id} · ${e.test_run_id}` : "none (not synthetic)"],
    ["Action", e.action],
  ];
  return (
    <div className="grid gap-4 bg-surface-2 px-4 py-3 lg:grid-cols-2">
      <dl className="grid grid-cols-[130px_1fr] gap-x-3 gap-y-1 text-xs">
        {rows.map(([k, v]) => (
          <Fragment key={k}>
            <dt className="text-ink-3">{k}</dt>
            <dd className="break-all">{v}</dd>
          </Fragment>
        ))}
      </dl>
      <pre className="max-h-64 overflow-auto rounded-md bg-surface p-2 font-mono text-[10px] leading-relaxed text-ink-2 ring-1 ring-line">
        {JSON.stringify(e.evidence, null, 2)}
      </pre>
    </div>
  );
}

function EventsTable({ zones }: { zones: string[] }) {
  const [q, setQ] = useState<EventQuery>({ since_s: 86400, limit: 100 });
  const [open, setOpen] = useState<string | null>(null);
  const events = useQuery({
    queryKey: ["sec-events", q],
    queryFn: () => api.secEvents(q),
    refetchInterval: 5000,
    placeholderData: keepPreviousData,
  });
  const set = (patch: Partial<EventQuery>) => setQ((p) => ({ ...p, ...patch }));
  const sev = q.severity ?? [];
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2 text-xs">
        <div className="flex rounded-lg bg-surface-3 p-0.5">
          {SEVERITIES.filter((s) => s !== "critical").map((s) => (
            <button
              key={s}
              type="button"
              onClick={() => set({ severity: sev.includes(s) ? sev.filter((x) => x !== s) : [...sev, s] })}
              className={clsx(
                "rounded-md px-2 py-1 font-medium capitalize",
                sev.includes(s) ? "bg-surface text-ink shadow-sm" : "text-ink-3 hover:text-ink",
              )}
            >
              <span className="mr-1 inline-block size-2 rounded-full" style={{ background: SEV_COLOR[s] }} />
              {s}
            </button>
          ))}
        </div>
        <select
          aria-label="Source"
          className="rounded-md border border-line bg-surface px-2 py-1"
          value={q.source?.[0] ?? ""}
          onChange={(e) => set({ source: e.target.value ? [e.target.value] : undefined })}
        >
          <option value="">All sources</option>
          <option value="suricata">Suricata</option>
          <option value="controller">Controller</option>
          <option value="sensor">Sensors</option>
        </select>
        <select
          aria-label="Zone"
          className="rounded-md border border-line bg-surface px-2 py-1"
          value={q.zone ?? ""}
          onChange={(e) => set({ zone: e.target.value || undefined })}
        >
          <option value="">All zones</option>
          {zones.map((z) => (
            <option key={z}>{z}</option>
          ))}
        </select>
        <select
          aria-label="Origin"
          className="rounded-md border border-line bg-surface px-2 py-1"
          value={q.synthetic === undefined ? "" : String(q.synthetic)}
          onChange={(e) => set({ synthetic: e.target.value === "" ? undefined : e.target.value === "true" })}
        >
          <option value="">Real and test traffic</option>
          <option value="false">Real traffic only</option>
          <option value="true">Labelled test runs only</option>
        </select>
        <select
          aria-label="Window"
          className="rounded-md border border-line bg-surface px-2 py-1"
          value={q.since_s}
          onChange={(e) => set({ since_s: Number(e.target.value) })}
        >
          <option value={3600}>Last hour</option>
          <option value={86400}>Last 24 h</option>
          <option value={604800}>Last 7 days</option>
        </select>
        <label className="flex items-center gap-1 rounded-md border border-line bg-surface px-2 py-1">
          <Search className="size-3 text-ink-3" />
          <input
            aria-label="Search events"
            className="w-44 bg-transparent outline-none"
            placeholder="signature, IP, type…"
            value={q.q ?? ""}
            onChange={(e) => set({ q: e.target.value || undefined })}
          />
        </label>
        <span className="ml-auto text-ink-3">{events.data ? `${events.data.total} events` : "…"}</span>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full min-w-[980px] text-xs">
          <thead>
            <tr className="text-left text-[10px] uppercase tracking-wider text-ink-3">
              {["", "Time (UTC)", "Severity", "Source", "Event", "Signature / detail", "Flow", "Capture", ""].map((h, i) => (
                <th key={i} className="pb-1.5 pr-2 font-semibold">
                  {h}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {(events.data?.events ?? []).map((e) => (
              <Fragment key={e.event_id}>
                <tr
                  onClick={() => setOpen(open === e.event_id ? null : e.event_id)}
                  className="cursor-pointer border-t border-line align-top hover:bg-surface-3"
                >
                  <td className="py-1.5 pl-1 pr-1 text-ink-3">
                    {open === e.event_id ? <ChevronDown className="size-3.5" /> : <ChevronRight className="size-3.5" />}
                  </td>
                  <td className="whitespace-nowrap py-1.5 pr-2 font-mono">{time(e.ts)}</td>
                  <td className="py-1.5 pr-2">
                    <Badge tone={SEV_TONE[e.severity]}>{e.severity}</Badge>
                  </td>
                  <td className="py-1.5 pr-2">{e.source}</td>
                  <td className="py-1.5 pr-2">
                    <span className="font-mono font-semibold">{e.event_type}</span>
                    <span className="block text-[10px] text-ink-3">{e.classification}</span>
                  </td>
                  <td className="max-w-[360px] py-1.5 pr-2">
                    <span className="line-clamp-2">{e.signature}</span>
                  </td>
                  <td className="whitespace-nowrap py-1.5 pr-2 font-mono">
                    {e.src_ip ? (
                      <>
                        {e.src_ip} → {e.dst_ip ?? "—"}
                        {e.dst_port ? `:${e.dst_port}` : ""}
                        <span className="block font-sans text-[10px] text-ink-3">
                          {e.src_zone ?? "?"} → {e.dst_zone ?? "?"} {e.protocol ? `· ${e.protocol}` : ""}
                        </span>
                      </>
                    ) : (
                      "—"
                    )}
                  </td>
                  <td className="whitespace-nowrap py-1.5 pr-2">
                    {e.capture_source_switch ? (
                      <>
                        <span className="font-mono">{e.capture_source_switch}</span>
                        {e.vlan !== null && <span className="text-ink-3"> · VLAN {e.vlan}</span>}
                        {e.copies > 1 && <span className="block text-[10px] text-ink-3">{e.copies} copies merged</span>}
                      </>
                    ) : (
                      "—"
                    )}
                  </td>
                  <td className="py-1.5">
                    {e.is_synthetic && (
                      <Badge tone="ml">
                        <FlaskConical className="size-3" /> {e.scenario_id}
                      </Badge>
                    )}
                  </td>
                </tr>
                {open === e.event_id && (
                  <tr>
                    <td colSpan={9} className="p-0">
                      <EventDetail e={e} />
                    </td>
                  </tr>
                )}
              </Fragment>
            ))}
          </tbody>
        </table>
        {events.data && !events.data.events.length && (
          <p className="py-6 text-center text-sm text-ink-3">No event matches these filters.</p>
        )}
        {events.isError && <p className="py-4 text-sm text-incident">{(events.error as Error).message}</p>}
      </div>
    </div>
  );
}

// ------------------------------------------------------------------ page
export function SecurityEvents() {
  const me = useQuery({ queryKey: ["me"], queryFn: api.me });
  const summary = useQuery({ queryKey: ["sec-summary"], queryFn: api.secSummary, refetchInterval: 5000 });
  const topo = useQuery({ queryKey: ["topology"], queryFn: api.topology, refetchInterval: 10_000 });
  const s = summary.data;
  const canOperate = me.data?.role === "operator";
  const suricata = s?.services.find((x) => x.service_id === "suricata");
  const online = s?.sensors.filter((x) => x.state !== "OFFLINE").length ?? 0;
  const zones = (topo.data?.zones ?? []).map((z) => z.name);
  const serious = (s?.by_severity.high ?? 0) + (s?.by_severity.critical ?? 0);

  return (
    <div className="space-y-6">
      <motion.div initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }}>
        <p className="label">Detection · Phase 4</p>
        <h1 className="mt-1 text-2xl font-semibold tracking-tight">Security events</h1>
        <p className="mt-1 max-w-3xl text-sm text-ink-2">
          Both cores mirror every frame into a GRE tunnel to the SOC, where Suricata inspects the copies; the original
          traffic never transits the SOC. Alerts, controller security events and sensor transitions are normalized into
          one schema, attributed to the capturing core, the VLAN leg and the zones involved, and deduplicated.
        </p>
      </motion.div>

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Kpi
          label="Events · last 24 h"
          tone={serious ? "incident" : s?.total ? "pending" : "ok"}
          value={s ? s.total.toLocaleString() : "…"}
          hint={s ? `${serious} high · ${s.by_severity.medium} medium · ${s.synthetic} from labelled tests` : undefined}
        />
        <Kpi
          label="Capture sensors"
          tone={s && online === s.sensors.length ? "ok" : "incident"}
          value={s ? `${online} / ${s.sensors.length} online` : "…"}
          hint={s?.sensors.map((x) => `${x.switch} ${x.state.toLowerCase()}`).join(" · ")}
        />
        <Kpi
          label="Suricata"
          tone={suricata?.status === "ok" ? "ok" : "incident"}
          value={suricata ? (suricata.status === "ok" ? "running" : suricata.status) : "…"}
          hint={
            suricata
              ? `${Number(suricata.detail.rules_loaded ?? 0).toLocaleString()} rules · ${suricata.detail.kernel_drops ?? 0} kernel drops · heartbeat ${ago(suricata.last_event)}`
              : undefined
          }
        />
        <Kpi
          label="Last event"
          tone="info"
          value={<span className="text-xl">{ago(s?.last_event_at)}</span>}
          hint={s?.services.filter((x) => x.status !== "ok").map((x) => `${x.service_id} ${x.status}`).join(" · ") || "all pipeline services healthy"}
        />
      </div>

      <div className="grid gap-6 xl:grid-cols-3">
        <Panel
          title={
            <span className="flex items-center gap-2">
              <Radar className="size-4 text-ink-3" /> Sensors
            </span>
          }
        >
          <div className="space-y-3">
            {s?.sensors.map((x) => <SensorCard key={x.iface} s={x} canOperate={canOperate} />) ?? (
              <p className="text-sm text-ink-3">Loading…</p>
            )}
            <p className="text-[11px] text-ink-3">
              STANDBY = sensor healthy, no traffic on that core (the backup core carries traffic only during failover).
              OFFLINE = the sensor cannot see traffic.
            </p>
          </div>
        </Panel>
        <Panel title="Activity · last 6 h" className="xl:col-span-2">
          {s ? (
            <div className="grid gap-4 lg:grid-cols-5">
              <div className="lg:col-span-3">
                <Histogram data={s} />
              </div>
              <div className="lg:col-span-2">
                <p className="label mb-2">Top signatures · 24 h</p>
                <ul className="space-y-1.5 text-xs">
                  {s.top_signatures.map((t) => (
                    <li key={t.signature} className="flex items-baseline justify-between gap-2">
                      <span className="line-clamp-1" title={t.signature}>
                        {t.signature}
                      </span>
                      <span className="shrink-0 font-mono text-ink-3">{t.n}</span>
                    </li>
                  ))}
                  {!s.top_signatures.length && <li className="text-ink-3">No events yet.</li>}
                </ul>
              </div>
            </div>
          ) : (
            <p className="text-sm text-ink-3">{summary.isError ? (summary.error as Error).message : "Loading…"}</p>
          )}
        </Panel>
      </div>

      <Panel title="Detection tests">
        <Tests canOperate={canOperate} />
      </Panel>

      <Panel title="Event feed">
        <EventsTable zones={zones} />
      </Panel>
    </div>
  );
}
