import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import clsx from "clsx";
import ReactECharts from "echarts-for-react";
import { motion } from "framer-motion";
import { CheckCircle2, Download, Play, RotateCcw, XCircle } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";

import { Badge, Kpi, Panel, StatusDot, type Tone } from "../components/ui";
import {
  api,
  type Repetition,
  type ResScenario,
  type RunDetail,
  type RunSummary,
  type Stat,
} from "../lib/api";

const fmt = (v: number | null | undefined, unit = "ms", digits = 1) =>
  v === null || v === undefined ? "—" : `${v.toFixed(digits)} ${unit}`;

const STATUS_TONE: Record<RunSummary["status"], Tone> = {
  running: "info",
  completed: "ok",
  failed: "incident",
  aborted: "pending",
};

function verdictTone(v: string | null): Tone {
  return v === "PASS" ? "ok" : v === "FAIL" ? "incident" : "neutral";
}

function describeFault(sc: ResScenario): string {
  const f = sc.fault;
  if (f.kind === "link_down") return `Cut link ${f.link} for 10 s`;
  if (f.kind === "switch_down") return `Fail core switch ${f.switch} for 10 s`;
  return `Flap ${f.switch} ${f.cycles ?? 3}× (5 s down, 1.5 s up)`;
}

// ------------------------------------------------------------------ launcher
function StepStrip({ sc }: { sc: ResScenario }) {
  return (
    <div className="relative mt-3 h-6 rounded bg-surface-3">
      {sc.steps.map((s, i) => {
        const next = sc.steps[i + 1];
        if (s.state !== "down") return null;
        const end = next?.at_s ?? sc.duration_s;
        return (
          <div
            key={i}
            className="absolute inset-y-0 rounded bg-incident/25 ring-1 ring-inset ring-incident/40"
            style={{
              left: `${(s.at_s / sc.duration_s) * 100}%`,
              width: `${((end - s.at_s) / sc.duration_s) * 100}%`,
            }}
            title={`${s.target} down at ${s.at_s}s`}
          />
        );
      })}
      <span className="absolute right-1.5 top-1 font-mono text-[10px] text-ink-3">{sc.duration_s}s</span>
    </div>
  );
}

function Launcher({
  scenarios,
  canOperate,
  busy,
  onStarted,
}: {
  scenarios: ResScenario[];
  canOperate: boolean;
  busy: boolean;
  onStarted: (id: string) => void;
}) {
  const qc = useQueryClient();
  const [reps, setReps] = useState<Record<string, number>>({ F01: 3, F02: 3, F03: 1 });
  const start = useMutation({
    mutationFn: ({ id, n }: { id: string; n: number }) => api.resStart(id, n),
    onSuccess: (run) => {
      onStarted(run.id);
      void qc.invalidateQueries({ queryKey: ["res-runs"] });
    },
  });
  const restore = useMutation({
    mutationFn: api.resRestore,
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["topology"] }),
  });

  return (
    <div className="space-y-3">
      {scenarios.map((sc) => (
        <div key={sc.id} className="rounded-lg border border-line p-3">
          <div className="flex items-start justify-between gap-3">
            <div>
              <p className="text-sm font-semibold">
                <span className="mr-2 font-mono text-ink-3">{sc.id}</span>
                {sc.title}
              </p>
              <p className="mt-0.5 text-xs text-ink-2">
                {describeFault(sc)} · probes {sc.probes.map((p) => `${p.src}→${p.dst}`).join(", ")} at{" "}
                {Math.round(1000 / (sc.probes[0]?.interval_ms ?? 10))} Hz
              </p>
            </div>
            {canOperate && (
              <div className="flex shrink-0 items-center gap-2">
                <select
                  aria-label={`${sc.id} repetitions`}
                  className="rounded-md border border-line bg-surface px-1.5 py-1 text-xs"
                  value={reps[sc.id] ?? 1}
                  onChange={(e) => setReps({ ...reps, [sc.id]: Number(e.target.value) })}
                >
                  {[1, 2, 3, 4, 5].map((n) => (
                    <option key={n} value={n}>
                      ×{n}
                    </option>
                  ))}
                </select>
                <button
                  type="button"
                  disabled={busy || start.isPending}
                  onClick={() => start.mutate({ id: sc.id, n: reps[sc.id] ?? 1 })}
                  className="inline-flex items-center gap-1.5 rounded-md bg-ink px-2.5 py-1 text-xs font-semibold text-white hover:bg-ink-2 disabled:opacity-40"
                >
                  <Play className="size-3.5" /> Run {sc.id}
                </button>
              </div>
            )}
          </div>
          <StepStrip sc={sc} />
        </div>
      ))}
      {start.isError && <p className="text-xs text-incident">{(start.error as Error).message}</p>}
      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-line pt-3">
        <p className="text-xs text-ink-3">
          {canOperate
            ? "Runs are exclusive: manual faults are refused while a campaign owns the fabric, and every run ends with an automatic rollback."
            : "Read-only: campaigns can only be launched by operators."}
        </p>
        {canOperate && (
          <button
            type="button"
            disabled={busy || restore.isPending}
            onClick={() => restore.mutate()}
            className="inline-flex items-center gap-1.5 rounded-md border border-line px-2.5 py-1 text-xs font-semibold text-ink hover:bg-surface-3 disabled:opacity-40"
          >
            <RotateCcw className="size-3.5" /> Restore all
          </button>
        )}
      </div>
      {restore.data && (
        <p className="text-xs text-ok">
          {restore.data.restored.length ? `Restored: ${restore.data.restored.join(", ")}` : "Fabric already nominal."}
        </p>
      )}
      {restore.isError && <p className="text-xs text-incident">{(restore.error as Error).message}</p>}
    </div>
  );
}

// ------------------------------------------------------------------ timeline
const MARKS: { key: keyof Repetition["metrics"]; label: string; color: string }[] = [
  { key: "t0", label: "t0 fault", color: "#be123c" },
  { key: "t_detect", label: "detect", color: "#b45309" },
  { key: "t_confirmed", label: "rules confirmed", color: "#0d9488" },
  { key: "t_restore", label: "restore", color: "#2563eb" },
  { key: "t_recovery", label: "back on core A", color: "#7c3aed" },
];

function Timeline({ rep }: { rep: Repetition }) {
  const option = useMemo(() => {
    const base = rep.started_at;
    const colors: Record<string, string> = { core: "#0d9488", routed: "#6366f1" };
    const series: object[] = [];
    Object.entries(rep.probes).forEach(([name, p], i) => {
      series.push({
        name: `${p.route} RTT`,
        type: "line",
        showSymbol: false,
        connectNulls: false,
        data: p.series.map(([ms, v]) => [ms / 1000, v]),
        lineStyle: { color: colors[name] ?? "#64748b", width: 1.2 },
        itemStyle: { color: colors[name] ?? "#64748b" },
        ...(i === 0
          ? {
              markLine: {
                symbol: "none",
                silent: true,
                label: { fontSize: 10, formatter: "{b}", position: "insideEndTop" },
                data: MARKS.flatMap((m) => {
                  const t = rep.metrics[m.key] as number | null;
                  return t === null
                    ? []
                    : [{ name: m.label, xAxis: +(t - base).toFixed(3), lineStyle: { color: m.color, type: "dashed" } }];
                }),
              },
              markArea: {
                silent: true,
                itemStyle: { color: "rgba(190,18,60,0.06)" },
                data: rep.steps
                  .filter((s) => s.state === "down")
                  .map((s) => {
                    const up = rep.steps.find((u) => u.state === "up" && u.ts > s.ts);
                    return [{ xAxis: +(s.ts - base).toFixed(3) }, { xAxis: +((up?.ts ?? rep.ended_at) - base).toFixed(3) }];
                  }),
              },
            }
          : {}),
      });
      series.push({
        name: `${p.route} lost`,
        type: "scatter",
        symbolSize: 4,
        data: p.series.filter(([, v]) => v === null).map(([ms]) => [ms / 1000, -0.05 * (i + 1)]),
        itemStyle: { color: "#be123c" },
      });
    });
    return {
      animation: false,
      grid: { left: 48, right: 16, top: 36, bottom: 40 },
      legend: { top: 0, textStyle: { fontSize: 11, color: "#475569" } },
      tooltip: { trigger: "axis", valueFormatter: (v: number | null) => (v == null ? "lost" : `${Number(v).toFixed(3)} ms`) },
      dataZoom: [{ type: "inside" }, { type: "slider", height: 14, bottom: 6 }],
      xAxis: {
        type: "value",
        name: "s",
        min: 0,
        max: +(rep.ended_at - base).toFixed(1),
        axisLabel: { color: "#64748b", fontSize: 10 },
        splitLine: { show: false },
      },
      yAxis: {
        type: "value",
        name: "RTT ms",
        nameTextStyle: { color: "#64748b", fontSize: 10 },
        // below zero is the lane where lost probes are drawn, not an RTT
        axisLabel: { color: "#64748b", fontSize: 10, formatter: (v: number) => (v < 0 ? "" : String(v)) },
        splitLine: { lineStyle: { color: "#eef2f7" } },
      },
      series,
    };
  }, [rep]);
  return <ReactECharts option={option} style={{ height: 320 }} notMerge />;
}

// ------------------------------------------------------------------ run detail
function StatRow({ label, s, hint }: { label: string; s: Stat | undefined; hint?: string }) {
  return (
    <tr className="border-t border-line">
      <td className="py-1.5 pr-3 text-xs">
        {label}
        {hint && <span className="block text-[10px] text-ink-3">{hint}</span>}
      </td>
      {(["mean", "min", "max", "stdev"] as const).map((k) => (
        <td key={k} className="py-1.5 pr-3 text-right font-mono text-xs tabular-nums">
          {s?.[k] ?? "—"}
        </td>
      ))}
      <td className="py-1.5 text-right font-mono text-xs text-ink-3">{s?.n ?? 0}</td>
    </tr>
  );
}

function RunView({ run }: { run: RunDetail }) {
  const [idx, setIdx] = useState(0);
  const reps = run.repetitions;
  const rep = reps[Math.min(idx, reps.length - 1)];
  const agg = run.aggregate;
  useEffect(() => setIdx(0), [run.id]);

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center gap-2">
        <Badge tone={verdictTone(run.verdict)}>{run.verdict ?? run.status}</Badge>
        <span className="font-mono text-xs text-ink-2">{run.id}</span>
        <span className="text-xs text-ink-3">
          by {run.actor} · {run.repetitions_done}/{run.repetitions_planned} repetitions
        </span>
        <span className="ml-auto flex gap-2">
          {(["json", "csv"] as const).map((f) => (
            <a
              key={f}
              href={`/api/v1/resilience/runs/${encodeURIComponent(run.id)}/export?format=${f}`}
              className="inline-flex items-center gap-1 rounded-md border border-line px-2 py-1 text-xs font-medium hover:bg-surface-3"
            >
              <Download className="size-3.5" /> {f.toUpperCase()}
            </a>
          ))}
        </span>
      </div>
      {run.error && <p className="text-xs text-incident">{run.error}</p>}

      {agg && (
        <div className="overflow-x-auto">
          <table className="w-full min-w-[560px]">
            <thead>
              <tr className="text-[10px] uppercase tracking-wider text-ink-3">
                <th className="pb-1 text-left font-semibold">Measure (over repetitions)</th>
                {["mean", "min", "max", "σ", "n"].map((h) => (
                  <th key={h} className="pb-1 pr-3 text-right font-semibold">
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              <StatRow label="t_detect − t0 (ms)" s={agg.detect_ms} hint="fault applied → PORT/SWITCH_DOWN at the controller" />
              <StatRow label="t_reprogrammed − t_detect (ms)" s={agg.reprogram_ms} hint="new paths computed and FlowMods sent" />
              <StatRow label="t_confirmed − t_detect (ms)" s={agg.confirm_ms} hint="barrier replies: switches applied every rule" />
              <StatRow label="failover t_confirmed − t0 (ms)" s={agg.failover_ms} />
              <StatRow label="recovery to core A after restore (ms)" s={agg.recovery_ms} hint="includes the 3 s hold-down (hysteresis)" />
              {Object.entries(agg.probes).map(([n, p]) => (
                <StatRow key={n} label={`probe ${n}: longest outage (ms)`} s={p.max_outage_ms} />
              ))}
              {Object.entries(agg.probes).map(([n, p]) => (
                <StatRow key={n + "l"} label={`probe ${n}: packets lost`} s={p.lost} />
              ))}
            </tbody>
          </table>
        </div>
      )}

      {rep && (
        <>
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="label mr-1">Repetition</span>
            {reps.map((r, i) => (
              <button
                key={r.index}
                type="button"
                onClick={() => setIdx(i)}
                className={clsx(
                  "inline-flex items-center gap-1 rounded-md px-2 py-1 font-mono text-xs ring-1 ring-inset",
                  i === idx ? "bg-surface-3 ring-line-strong" : "ring-line hover:bg-surface-3",
                )}
              >
                <StatusDot tone={verdictTone(r.verdict)} />#{r.index}
              </button>
            ))}
          </div>
          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-5">
            {[
              ["Detection", fmt(rep.metrics.detect_ms), rep.metrics.detected_by ?? "—"],
              ["Reprogrammed", fmt(rep.metrics.reprogram_ms), "after detection"],
              ["Rules confirmed", fmt(rep.metrics.confirm_ms), "after detection (barrier)"],
              ["Back on core A", fmt(rep.metrics.recovery_ms), "after restore"],
              [
                "Packets lost",
                Object.values(rep.probes).map((p) => p.lost).join(" / "),
                Object.values(rep.probes).map((p) => `${fmt(p.max_outage_ms, "ms", 0)} max`).join(" / "),
              ],
            ].map(([l, v, h]) => (
              <div key={l} className="rounded-lg border border-line p-3">
                <p className="label">{l}</p>
                <p className="mt-1 font-mono text-lg font-semibold tabular-nums">{v}</p>
                <p className="text-[11px] text-ink-3">{h}</p>
              </div>
            ))}
          </div>
          <Timeline rep={rep} />
          <div className="grid gap-5 xl:grid-cols-2">
            <div>
              <p className="label mb-2">Acceptance checks</p>
              <ul className="space-y-1.5">
                {rep.checks.map((c) => (
                  <li key={c.name} className="flex items-start gap-2 text-xs">
                    {c.ok ? (
                      <CheckCircle2 className="mt-px size-4 shrink-0 text-ok" />
                    ) : (
                      <XCircle className="mt-px size-4 shrink-0 text-incident" />
                    )}
                    <span>
                      <span className="font-semibold">{c.name}</span>
                      <span className="block font-mono text-[11px] text-ink-3">{c.detail}</span>
                    </span>
                  </li>
                ))}
              </ul>
            </div>
            <div className="space-y-4">
              <div>
                <p className="label mb-2">Installed flow tables (ovs-ofctl dump, walked hop by hop)</p>
                <table className="w-full text-xs">
                  <thead>
                    <tr className="text-[10px] uppercase tracking-wider text-ink-3">
                      <th className="pb-1 text-left font-semibold">Snapshot</th>
                      <th className="pb-1 text-left font-semibold">t1 → t2</th>
                      <th className="pb-1 text-right font-semibold">paths</th>
                      <th className="pb-1 text-right font-semibold">loops</th>
                      <th className="pb-1 text-right font-semibold">holes</th>
                    </tr>
                  </thead>
                  <tbody>
                    {rep.snapshots.map((s) => (
                      <tr key={s.label} className="border-t border-line">
                        <td className="py-1.5">
                          {s.label} <span className="font-mono text-[10px] text-ink-3">+{s.offset_s.toFixed(1)}s</span>
                          {s.switches_down.length > 0 && (
                            <span className="block text-[10px] text-incident">{s.switches_down.join(", ")} down</span>
                          )}
                          {s.links_down.length > 0 && (
                            <span className="block text-[10px] text-incident">{s.links_down.join(", ")} cut</span>
                          )}
                        </td>
                        <td className="py-1.5 font-mono">{s.path_t1_t2?.join(" → ") ?? "unreachable"}</td>
                        <td className="py-1.5 text-right font-mono">{s.checked}</td>
                        <td className={clsx("py-1.5 text-right font-mono", s.loops ? "text-incident" : "text-ok")}>{s.loops}</td>
                        <td className={clsx("py-1.5 text-right font-mono", s.blackholes ? "text-incident" : "text-ok")}>
                          {s.blackholes}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <div>
                <p className="label mb-2">Path changes t1 → t2 (controller events)</p>
                <ul className="space-y-1 font-mono text-[11px]">
                  {rep.metrics.path_changes.map((c, i) => (
                    <li key={i}>
                      <span className="text-ink-3">+{c.offset_s.toFixed(3)}s</span> {c.before.join("→") || "∅"} ⇒{" "}
                      <span className="font-semibold">{c.after.join("→") || "∅"}</span>{" "}
                      <span className="text-ink-3">({c.reason})</span>
                    </li>
                  ))}
                  {!rep.metrics.path_changes.length && <li className="text-ink-3">none</li>}
                </ul>
              </div>
            </div>
          </div>
        </>
      )}
    </div>
  );
}

// ------------------------------------------------------------------ page
function Progress({ run }: { run: RunSummary }) {
  const [, tick] = useState(0);
  useEffect(() => {
    const t = setInterval(() => tick((x) => x + 1), 500);
    return () => clearInterval(t);
  }, []);
  const p = run.progress;
  const frac =
    p.since && p.duration_s ? Math.min(1, (Date.now() / 1000 - p.since) / (p.duration_s + 3)) : 0;
  const overall = ((p.repetition - 1 + frac) / run.repetitions_planned) * 100;
  return (
    <div className="rounded-lg border border-info/30 bg-info-dim/40 p-3">
      <div className="flex items-center justify-between text-xs">
        <span className="font-semibold">
          <StatusDot tone="info" pulse /> {run.scenario.id} · repetition {p.repetition}/{run.repetitions_planned}
        </span>
        <span className="text-ink-2">{p.phase}</span>
      </div>
      <div className="mt-2 h-1.5 overflow-hidden rounded bg-surface-3">
        <div className="h-full bg-info transition-all" style={{ width: `${Math.max(2, overall)}%` }} />
      </div>
    </div>
  );
}

export function Resilience() {
  const me = useQuery({ queryKey: ["me"], queryFn: api.me });
  const scenarios = useQuery({ queryKey: ["res-scenarios"], queryFn: api.resScenarios });
  const runs = useQuery({
    queryKey: ["res-runs"],
    queryFn: api.resRuns,
    refetchInterval: (q) => (q.state.data?.active ? 1500 : 10_000),
  });
  const topo = useQuery({ queryKey: ["topology"], queryFn: api.topology, refetchInterval: 3000 });
  const flows = useQuery({ queryKey: ["res-flows"], queryFn: api.resFlows, refetchInterval: 15_000 });
  // ?run=<id> makes a campaign linkable (e.g. from the report or the docs)
  const [params, setParams] = useSearchParams();
  const selected = params.get("run");
  const setSelected = (id: string) => setParams({ run: id }, { replace: true });
  const list = runs.data?.runs ?? [];
  const active = list.find((r) => r.id === runs.data?.active);
  const shownId = selected ?? list.find((r) => r.repetitions_done > 0)?.id ?? null;
  const shown = list.find((r) => r.id === shownId);
  // The key follows the run's progress, so the detail refreshes on every new
  // repetition and once more when the campaign completes.
  const detail = useQuery({
    queryKey: ["res-run", shownId, shown?.repetitions_done, shown?.status],
    queryFn: () => api.resRun(shownId!),
    enabled: !!shownId,
    placeholderData: (prev) => (prev?.id === shownId ? prev : undefined),
  });

  const sw = (n: string) => topo.data?.switches?.find((s) => s.name === n);
  const path = topo.data?.paths?.["t1->t2"];
  const viaBackup = !!path?.some((h) => h.switch === "s6");
  const audit = flows.data?.audit;
  const completed = list.filter((r) => r.verdict);
  const passed = completed.filter((r) => r.verdict === "PASS").length;

  return (
    <div className="space-y-6">
      <motion.div initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }}>
        <p className="label">Network · Phase 3</p>
        <h1 className="mt-1 text-2xl font-semibold tracking-tight">Resilience Lab</h1>
        <p className="mt-1 max-w-3xl text-sm text-ink-2">
          Measured failure campaigns on the real fabric. Each repetition injects a timed fault, runs two
          100 Hz probes, snapshots the installed OpenFlow tables before, during and after, and correlates
          everything with the controller&apos;s events: detection, reprogramming, barrier confirmation and the
          return to the preferred core after the 3 s hold-down.
        </p>
      </motion.div>

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {(["s0", "s6"] as const).map((n, i) => {
          const s = sw(n);
          return (
            <Kpi
              key={n}
              label={i === 0 ? "Core A · s0 (preferred)" : "Core B · s6 (backup)"}
              tone={s?.connected ? "ok" : "incident"}
              value={s ? (s.connected ? "connected" : "down") : "…"}
              hint={s ? `${s.ports.filter((p) => p.up).length}/${s.ports.length} ports up` : undefined}
            />
          );
        })}
        <Kpi
          label="Path t1 → t2"
          tone={viaBackup ? "pending" : path ? "ok" : "incident"}
          value={<span className="text-xl">{path ? path.map((h) => h.switch).join(" → ") : "…"}</span>}
          hint={audit ? `installed tables: ${audit.loops} loops · ${audit.blackholes} black holes / ${audit.checked} paths` : "auditing flow tables…"}
        />
        <Kpi
          label="Campaign verdicts"
          tone={completed.length && passed === completed.length ? "ok" : completed.length ? "incident" : "neutral"}
          value={completed.length ? `${passed} / ${completed.length} PASS` : "—"}
          hint={`${list.reduce((a, r) => a + r.repetitions_done, 0)} measured repetitions`}
        />
      </div>

      <div className="grid gap-6 xl:grid-cols-5">
        <Panel title="Scenarios" className="xl:col-span-2">
          {active && <div className="mb-3"><Progress run={active} /></div>}
          {scenarios.data ? (
            <Launcher
              scenarios={scenarios.data}
              canOperate={me.data?.role === "operator"}
              busy={!!runs.data?.active}
              onStarted={(id) => setSelected(id)}
            />
          ) : (
            <p className="text-sm text-ink-3">Loading scenarios…</p>
          )}
        </Panel>
        <Panel title="Campaigns" className="xl:col-span-3">
          {list.length ? (
            <div className="max-h-[420px] overflow-auto">
              <table className="w-full text-xs">
                <thead className="sticky top-0 bg-surface">
                  <tr className="text-[10px] uppercase tracking-wider text-ink-3">
                    {["Run", "Status", "Reps", "Detect", "Failover", "Recovery", "Max outage", "Verdict"].map((h) => (
                      <th key={h} className="pb-1.5 pr-2 text-left font-semibold">
                        {h}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {list.map((r) => {
                    const outage = r.aggregate?.probes?.core?.max_outage_ms.max;
                    return (
                      <tr
                        key={r.id}
                        onClick={() => setSelected(r.id)}
                        className={clsx(
                          "cursor-pointer border-t border-line hover:bg-surface-3",
                          r.id === shownId && "bg-surface-3",
                        )}
                      >
                        <td className="py-1.5 pr-2">
                          <span className="font-mono font-semibold">{r.scenario.id}</span>
                          <span className="block font-mono text-[10px] text-ink-3">{r.created_at.replace("T", " ").slice(0, 19)}</span>
                        </td>
                        <td className="py-1.5 pr-2">
                          <Badge tone={STATUS_TONE[r.status]}>{r.status}</Badge>
                        </td>
                        <td className="py-1.5 pr-2 font-mono">
                          {r.repetitions_done}/{r.repetitions_planned}
                        </td>
                        <td className="py-1.5 pr-2 font-mono">{fmt(r.aggregate?.detect_ms.mean)}</td>
                        <td className="py-1.5 pr-2 font-mono">{fmt(r.aggregate?.failover_ms.mean)}</td>
                        <td className="py-1.5 pr-2 font-mono">
                          {r.aggregate?.recovery_ms.mean != null ? `${(r.aggregate.recovery_ms.mean / 1000).toFixed(2)} s` : "—"}
                        </td>
                        <td className="py-1.5 pr-2 font-mono">{fmt(outage, "ms", 0)}</td>
                        <td className="py-1.5">
                          <Badge tone={verdictTone(r.verdict)}>{r.verdict ?? "—"}</Badge>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          ) : (
            <p className="text-sm text-ink-3">No campaign yet. Operators can launch F01, F02 or F03.</p>
          )}
        </Panel>
      </div>

      <Panel title="Campaign results">
        {detail.data ? (
          detail.data.repetitions.length ? (
            <RunView run={detail.data} />
          ) : (
            <p className="text-sm text-ink-3">First repetition in progress…</p>
          )
        ) : (
          <p className="text-sm text-ink-3">{shownId ? "Loading…" : "Select a campaign."}</p>
        )}
      </Panel>
    </div>
  );
}
