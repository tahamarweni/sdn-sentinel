import { useQuery } from "@tanstack/react-query";
import clsx from "clsx";
import ReactECharts from "echarts-for-react";
import { motion } from "framer-motion";
import { ChevronDown, ChevronRight, Download } from "lucide-react";
import { Fragment, useEffect, useMemo, useState } from "react";

import { Badge, Kpi, Panel, StatusDot, type Tone } from "../components/ui";
import {
  api,
  type Campaign,
  type DatasetSession,
  type DetectorResult,
  type EvaluationReport,
  type LiveSource,
  type WindowMetrics,
} from "../lib/api";

const SHORT: Record<string, string> = {
  NORMAL: "Normal",
  PORT_SCAN: "Port scan",
  ICMP_FLOOD: "ICMP flood",
  SYN_ANOMALY: "SYN anomaly",
  UDP_ANOMALY: "UDP anomaly",
  LATERAL_MOVEMENT: "Lateral mvt",
  BRUTE_FORCE: "Brute force",
  DISTRIBUTED_LOAD: "Distrib. load",
};
const DETECTOR_NAME: Record<string, string> = { random_forest: "Random forest", threshold: "Threshold baselines" };

const pct = (v: number | null | undefined, digits = 1) => (v === null || v === undefined ? "—" : `${(v * 100).toFixed(digits)} %`);
const ci = (c: number[] | null | undefined) => (c ? `${(c[0]! * 100).toFixed(0)}–${(c[1]! * 100).toFixed(0)}` : "");
const time = (t: number | null | undefined) => (t ? new Date(t * 1000).toISOString().slice(0, 16).replace("T", " ") : "—");
const dur = (a: number | null, b: number | null) => (a && b ? `${Math.round(b - a)} s` : "—");

function f1Tone(v: number | null | undefined): Tone {
  if (v === null || v === undefined) return "neutral";
  return v >= 0.9 ? "ok" : v >= 0.7 ? "pending" : "incident";
}

// ------------------------------------------------------------------ confusion matrix
function Confusion({ m }: { m: WindowMetrics }) {
  const { labels, matrix } = m.confusion_matrix;
  const rows = labels.map((l, i) => ({ l, row: matrix[i]!, total: matrix[i]!.reduce((a, b) => a + b, 0) })).filter((r) => r.total > 0);
  return (
    <div className="overflow-x-auto">
      <table className="text-[11px]">
        <thead>
          <tr>
            <th className="px-1.5 pb-1 text-left text-[10px] font-semibold uppercase tracking-wider text-ink-3">true ↓ / predicted →</th>
            {labels.map((l) => (
              <th key={l} className="w-[74px] px-1 pb-1 text-center text-[10px] font-semibold text-ink-3">
                {SHORT[l] ?? l}
              </th>
            ))}
            <th className="px-1.5 pb-1 text-right text-[10px] font-semibold text-ink-3">recall</th>
          </tr>
        </thead>
        <tbody>
          {rows.map(({ l, row, total }) => {
            const i = labels.indexOf(l);
            return (
              <tr key={l}>
                <td className="whitespace-nowrap px-1.5 py-0.5 font-semibold">{SHORT[l] ?? l}</td>
                {row.map((v, j) => {
                  const share = total ? v / total : 0;
                  const diag = i === j;
                  return (
                    <td
                      key={j}
                      className={clsx("h-8 rounded text-center font-mono", v === 0 && "text-ink-3/50")}
                      style={{
                        background: v
                          ? diag
                            ? `rgba(13,148,136,${0.12 + share * 0.7})`
                            : `rgba(225,29,72,${0.1 + share * 0.6})`
                          : undefined,
                        color: v && share > 0.55 ? "white" : undefined,
                      }}
                      title={`${v} of ${total} ${l} windows predicted ${labels[j]}`}
                    >
                      {v}
                    </td>
                  );
                })}
                <td className="px-1.5 text-right font-mono">{pct(m.per_class[l]?.recall, 0)}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

function ClassTable({ m }: { m: WindowMetrics }) {
  const entries = Object.entries(m.per_class).filter(([, c]) => c.support > 0 || c.fp > 0);
  return (
    <table className="w-full text-xs">
      <thead>
        <tr className="text-left text-[10px] uppercase tracking-wider text-ink-3">
          {["Class", "Windows", "Precision (95 % CI)", "Recall (95 % CI)", "F1", "FPR"].map((h) => (
            <th key={h} className="pb-1.5 pr-2 font-semibold">
              {h}
            </th>
          ))}
        </tr>
      </thead>
      <tbody>
        {entries.map(([cls, c]) => (
          <tr key={cls} className="border-t border-line">
            <td className="py-1 pr-2 font-semibold">{SHORT[cls] ?? cls}</td>
            <td className="py-1 pr-2 font-mono">{c.support}</td>
            <td className="py-1 pr-2 font-mono">
              {pct(c.precision)} <span className="text-ink-3">{ci(c.precision_ci95)}</span>
            </td>
            <td className="py-1 pr-2 font-mono">
              {pct(c.recall)} <span className="text-ink-3">{ci(c.recall_ci95)}</span>
            </td>
            <td className="py-1 pr-2">
              <Badge tone={f1Tone(c.f1)}>{c.f1 === null ? "—" : c.f1.toFixed(3)}</Badge>
            </td>
            <td className="py-1 font-mono">{pct(c.false_positive_rate, 2)}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function SessionTable({ r }: { r: DetectorResult }) {
  return (
    <table className="w-full text-xs">
      <thead>
        <tr className="text-left text-[10px] uppercase tracking-wider text-ink-3">
          {["Scenario", "Sessions", "Detected", "Latency median / max", "False-alarm sessions"].map((h) => (
            <th key={h} className="pb-1.5 pr-2 font-semibold">
              {h}
            </th>
          ))}
        </tr>
      </thead>
      <tbody>
        {Object.entries(r.sessions).map(([k, s]) => {
          const [sc, cls] = k.split(" ");
          const normal = cls === "NORMAL";
          return (
            <tr key={k} className="border-t border-line">
              <td className="py-1 pr-2">
                <span className="font-mono font-semibold">{sc}</span> <span className="text-ink-3">{SHORT[cls!] ?? cls}</span>
              </td>
              <td className="py-1 pr-2 font-mono">{s.sessions}</td>
              <td className="py-1 pr-2">
                {normal ? (
                  <span className="text-ink-3">n/a</span>
                ) : (
                  <Badge tone={s.detected === s.sessions ? "ok" : s.detected ? "pending" : "incident"}>
                    {s.detected}/{s.sessions}
                  </Badge>
                )}
              </td>
              <td className="py-1 pr-2 font-mono">
                {s.latency_s_median !== null ? `${s.latency_s_median} s / ${s.latency_s_max} s` : "—"}
              </td>
              <td className="py-1">
                {normal ? (
                  <Badge tone={s.false_alarm_sessions ? "pending" : "ok"}>
                    {s.false_alarm_sessions}/{s.sessions}
                  </Badge>
                ) : (
                  <span className="text-ink-3">—</span>
                )}
              </td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}

function LiveTable({ live }: { live: EvaluationReport["live"] }) {
  const sources = ["suricata", "threshold", "ml", "policy"];
  return (
    <table className="w-full text-xs">
      <thead>
        <tr className="text-left text-[10px] uppercase tracking-wider text-ink-3">
          <th className="pb-1.5 pr-2 font-semibold">Scenario</th>
          {["Suricata", "Thresholds (right class)", "Model (right class)", "Policy denials"].map((h) => (
            <th key={h} className="pb-1.5 pr-2 font-semibold">
              {h}
            </th>
          ))}
        </tr>
      </thead>
      <tbody>
        {Object.entries(live).map(([k, v]) => {
          const n = v.sessions as number;
          const [sc, cls] = k.split(" ");
          return (
            <tr key={k} className="border-t border-line">
              <td className="py-1 pr-2">
                <span className="font-mono font-semibold">{sc}</span> <span className="text-ink-3">{SHORT[cls!] ?? cls}</span>
              </td>
              {sources.map((s) => {
                const x = v[s] as LiveSource | undefined;
                return (
                  <td key={s} className="py-1 pr-2 font-mono">
                    {x ? (
                      <>
                        {x.sessions_alerted}/{n} <span className="text-ink-3">· {x.first_alert_s_median} s</span>
                      </>
                    ) : (
                      <span className="text-ink-3">0/{n}</span>
                    )}
                  </td>
                );
              })}
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}

function Importance({ items }: { items: { feature: string; importance: number }[] }) {
  const option = useMemo(
    () => ({
      animation: false,
      grid: { left: 130, right: 24, top: 4, bottom: 18 },
      xAxis: { type: "value", axisLabel: { color: "#64748b", fontSize: 10 }, splitLine: { lineStyle: { color: "#eef2f7" } } },
      yAxis: {
        type: "category",
        inverse: true,
        data: items.map((i) => i.feature),
        axisLabel: { color: "#334155", fontSize: 10, fontFamily: "JetBrains Mono, monospace" },
        axisLine: { lineStyle: { color: "#cbd4e1" } },
      },
      tooltip: { trigger: "axis", axisPointer: { type: "shadow" } },
      series: [{ type: "bar", data: items.map((i) => i.importance), barMaxWidth: 12, itemStyle: { color: "#6366f1", borderRadius: [0, 3, 3, 0] } }],
    }),
    [items],
  );
  return <ReactECharts option={option} style={{ height: Math.max(160, items.length * 20) }} notMerge />;
}

// ------------------------------------------------------------------ evaluation
function EvaluationView({ id }: { id: string }) {
  const q = useQuery({ queryKey: ["det-eval", id], queryFn: () => api.detEvaluation(id) });
  const r = q.data;
  const names = r ? Object.keys(r.detectors).sort((a) => (a === "random_forest" ? -1 : 1)) : [];
  const [tab, setTab] = useState<string | null>(null);
  const active = tab && names.includes(tab) ? tab : names[0];
  if (!r) return <p className="text-sm text-ink-3">{q.isError ? (q.error as Error).message : "Loading evaluation…"}</p>;
  const det = r.detectors[active!]!;
  const holdout = r.kind === "holdout";
  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center gap-2 text-xs">
        <Badge tone={holdout ? "ok" : "info"}>{holdout ? "Holdout · scored once" : "Development · tuning data"}</Badge>
        {r.repeated && <Badge tone="pending">repeated scoring</Badge>}
        <span className="text-ink-3">
          model <span className="font-mono text-ink">{r.model.model_id}</span> trained on{" "}
          <span className="font-mono">{r.campaigns.development.join(", ")}</span>
          {holdout && (
            <>
              {" "}
              · tested on <span className="font-mono">{r.campaigns.holdout.join(", ")}</span>
            </>
          )}
        </span>
        <a
          className="ml-auto inline-flex items-center gap-1 rounded-md border border-line px-2 py-1 font-semibold hover:bg-surface-3"
          href={`/api/v1/detection/evaluations/${encodeURIComponent(r.evaluation_id)}/windows.csv`}
        >
          <Download className="size-3" /> windows.csv
        </a>
      </div>

      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <div className="rounded-lg border border-line p-3">
          <p className="label">Dataset</p>
          <p className="mt-1 font-mono text-lg">{r.dataset.windows.toLocaleString()} windows</p>
          <p className="text-[11px] text-ink-3">
            {r.dataset.sessions} sessions · {Object.entries(r.dataset.sessions_by_condition).map(([k, v]) => `${v} ${k}`).join(" · ")}
          </p>
        </div>
        <div className="rounded-lg border border-line p-3">
          <p className="label">Excluded (never relabelled)</p>
          <p className="mt-1 font-mono text-lg">{Object.values(r.dataset.excluded_windows).reduce((a, b) => a + b, 0)}</p>
          <p className="text-[11px] text-ink-3">
            {Object.entries(r.dataset.excluded_windows).map(([k, v]) => `${v} ${k}`).join(" · ") || "none"}
          </p>
        </div>
        {names.map((n) => (
          <div key={n} className="rounded-lg border border-line p-3">
            <p className="label">{DETECTOR_NAME[n] ?? n} · macro F1</p>
            <p className="mt-1 font-mono text-lg">{r.detectors[n]!.windows.macro_f1?.toFixed(3) ?? "—"}</p>
            <p className="text-[11px] text-ink-3">
              FPR {pct(r.detectors[n]!.windows.binary.false_positive_rate, 2)} · detection{" "}
              {pct(r.detectors[n]!.windows.binary.detection_rate)}
            </p>
          </div>
        ))}
        {r.cross_validation && (
          <div className="rounded-lg border border-line p-3">
            <p className="label">Grouped CV · out-of-fold macro F1</p>
            <p className="mt-1 font-mono text-lg">{r.cross_validation.out_of_fold.macro_f1?.toFixed(3)}</p>
            <p className="text-[11px] text-ink-3">
              {r.cross_validation.folds} folds grouped by {r.cross_validation.grouping}
            </p>
          </div>
        )}
      </div>

      <div className="flex gap-1 rounded-lg bg-surface-3 p-0.5 text-xs font-medium">
        {names.map((n) => (
          <button
            key={n}
            type="button"
            onClick={() => setTab(n)}
            className={clsx("rounded-md px-3 py-1.5", active === n ? "bg-surface text-ink shadow-sm" : "text-ink-3 hover:text-ink")}
          >
            {DETECTOR_NAME[n] ?? n}
          </button>
        ))}
      </div>
      {det.note && <p className="text-xs text-pending">{det.note}</p>}

      <div className="grid gap-6 2xl:grid-cols-2">
        <div>
          <p className="label mb-2">Confusion matrix (windows)</p>
          <Confusion m={det.windows} />
        </div>
        <div>
          <p className="label mb-2">Per class</p>
          <ClassTable m={det.windows} />
        </div>
      </div>
      <div className="grid gap-6 xl:grid-cols-2">
        <div>
          <p className="label mb-2">Per session (offline, from the windows)</p>
          <SessionTable r={det} />
        </div>
        {r.by_condition && (
          <div>
            <p className="label mb-2">By network condition (macro F1)</p>
            <table className="w-full text-xs">
              <thead>
                <tr className="text-left text-[10px] uppercase tracking-wider text-ink-3">
                  <th className="pb-1.5 pr-2 font-semibold">Condition</th>
                  {names.map((n) => (
                    <th key={n} className="pb-1.5 pr-2 font-semibold">
                      {DETECTOR_NAME[n]}
                    </th>
                  ))}
                  <th className="pb-1.5 font-semibold">Windows</th>
                </tr>
              </thead>
              <tbody>
                {Object.entries(r.by_condition).map(([cond, m]) => (
                  <tr key={cond} className="border-t border-line">
                    <td className="py-1 pr-2">{cond === "s0_down" ? "core s0 down (capture on s6)" : "nominal (s0)"}</td>
                    {names.map((n) => (
                      <td key={n} className="py-1 pr-2 font-mono">
                        {m[n]?.macro_f1?.toFixed(3) ?? "—"}
                      </td>
                    ))}
                    <td className="py-1 font-mono">{Object.values(m)[0]?.windows}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {r.consistency && (
              <p className="mt-2 text-[11px] text-ink-3">
                Live vs offline agreement: thresholds {pct(r.consistency.threshold_live_agreement)}, model{" "}
                {pct(r.consistency.model_live_agreement)} ({r.consistency.windows_with_live_model} windows scored live).
              </p>
            )}
          </div>
        )}
      </div>
      <div>
        <p className="label mb-2">Live pipeline: sessions alerted and median time to first alert</p>
        <LiveTable live={r.live} />
      </div>
      <div className="grid gap-6 xl:grid-cols-2">
        {r.cross_validation && (
          <div>
            <p className="label mb-2">Model selection (development only)</p>
            <table className="w-full text-xs">
              <thead>
                <tr className="text-left text-[10px] uppercase tracking-wider text-ink-3">
                  {["Hyper-parameters", "Macro F1 mean ± sd", "Folds"].map((h) => (
                    <th key={h} className="pb-1.5 pr-2 font-semibold">
                      {h}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {r.cross_validation.configs.map((c, i) => {
                  const sel = JSON.stringify(c.params) === JSON.stringify(r.cross_validation!.selected);
                  return (
                    <tr key={i} className={clsx("border-t border-line", sel && "bg-ok-dim")}>
                      <td className="py-1 pr-2 font-mono">
                        {Object.entries(c.params).map(([k, v]) => `${k}=${v ?? "none"}`).join(" ")} {sel && <Badge tone="ok">selected</Badge>}
                      </td>
                      <td className="py-1 pr-2 font-mono">
                        {c.macro_f1_mean.toFixed(3)} ± {c.macro_f1_std.toFixed(3)}
                      </td>
                      <td className="py-1 font-mono text-ink-3">{c.fold_scores.map((s) => s.toFixed(2)).join(" ")}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
        {r.feature_importance && (
          <div>
            <p className="label mb-2">Feature importance (top 15, impurity)</p>
            <Importance items={r.feature_importance} />
          </div>
        )}
      </div>
      <div className="rounded-lg bg-surface-2 p-3 text-[11px] leading-relaxed text-ink-2">
        <p className="label mb-1">Protocol</p>
        <ul className="list-disc space-y-0.5 pl-4">
          {r.protocol.map((p) => (
            <li key={p}>{p}</li>
          ))}
        </ul>
      </div>
    </div>
  );
}

// ------------------------------------------------------------------ campaigns
function SessionRows({ id }: { id: string }) {
  const q = useQuery({ queryKey: ["det-campaign", id], queryFn: () => api.detCampaign(id), refetchInterval: 10_000 });
  const sessions: DatasetSession[] = q.data?.sessions ?? [];
  return (
    <div className="max-h-[520px] overflow-auto">
      <table className="w-full min-w-[900px] text-xs">
        <thead className="sticky top-0 bg-surface">
          <tr className="text-left text-[10px] uppercase tracking-wider text-ink-3">
            {["#", "Scenario", "Class", "Sources → targets", "Generators", "Intensity", "Path", "Duration", "Alerts (first after)"].map((h) => (
              <th key={h} className="pb-1.5 pr-2 font-semibold">
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {sessions.map((s) => {
            const firsts = new Map<string, number>();
            for (const a of s.alerts) {
              const k = a.source === "detector" ? (a.det ?? "").split(":")[0]! : a.source;
              firsts.set(k, Math.min(firsts.get(k) ?? Infinity, a.first_after_s));
            }
            return (
              <tr key={s.session_id} className="border-t border-line align-top">
                <td className="py-1 pr-2 font-mono text-ink-3">{s.seq}</td>
                <td className="py-1 pr-2">
                  <span className="font-mono font-semibold">{s.scenario_id}</span> <span className="text-ink-3">{s.variant}</span>
                </td>
                <td className="py-1 pr-2">
                  <Badge tone={s.expected_class === "NORMAL" ? "neutral" : "ml"}>{SHORT[s.expected_class] ?? s.expected_class}</Badge>
                </td>
                <td className="py-1 pr-2 font-mono">
                  {s.sources.join(", ")} → {s.targets.join(", ")}
                </td>
                <td className="py-1 pr-2 text-ink-2">
                  {s.generators?.map((g, i) => (
                    <span key={i} className="block whitespace-nowrap">
                      {g.kind} {g.src}→{[g.dst, ...(g.dsts ?? [])].join("+")} · {g.count} @ {g.rate_pps.toFixed(g.rate_pps < 10 ? 1 : 0)}/s
                    </span>
                  ))}
                </td>
                <td className="py-1 pr-2">{s.attack_intensity}</td>
                <td className="py-1 pr-2">{s.condition === "s0_down" ? <Badge tone="pending">s0 down</Badge> : "s0"}</td>
                <td className="py-1 pr-2 font-mono">{s.status === "running" ? <Badge tone="info">running</Badge> : dur(s.started_at, s.ended_at)}</td>
                <td className="py-1">
                  {[...firsts.entries()].map(([k, v]) => (
                    <span key={k} className="mr-1.5 whitespace-nowrap">
                      <span className="text-ink-3">{k}</span> <span className="font-mono">{v.toFixed(1)} s</span>
                    </span>
                  ))}
                  {s.status === "failed" && <Badge tone="incident">failed</Badge>}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

function CampaignCard({ c, open, onToggle }: { c: Campaign; open: boolean; onToggle: () => void }) {
  const done = c.sessions_done / Math.max(1, c.sessions_total);
  const classes = new Map<string, number>();
  for (const m of c.mix ?? []) classes.set(m.expected_class, (classes.get(m.expected_class) ?? 0) + m.n);
  const tone: Tone = c.status === "done" ? "ok" : c.status === "running" ? "info" : "incident";
  return (
    <div className="rounded-lg border border-line">
      <button type="button" onClick={onToggle} className="flex w-full items-start gap-3 p-3 text-left hover:bg-surface-3">
        {open ? <ChevronDown className="mt-0.5 size-4 text-ink-3" /> : <ChevronRight className="mt-0.5 size-4 text-ink-3" />}
        <div className="min-w-0 flex-1">
          <p className="flex flex-wrap items-center gap-2 text-sm">
            <span className="font-mono font-semibold">{c.campaign_id}</span>
            <Badge tone={c.purpose === "holdout" ? "ml" : "info"}>{c.purpose}</Badge>
            <Badge tone={tone}>
              <StatusDot tone={tone} pulse={c.status === "running"} />
              {c.status}
            </Badge>
            <span className="text-xs text-ink-3">
              seed {c.seed} · by {c.actor} · {time(c.started_at)} → {c.ended_at ? time(c.ended_at).slice(11) : "…"} UTC
            </span>
          </p>
          <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-surface-3">
            <div className="h-full rounded-full bg-ok" style={{ width: `${done * 100}%` }} />
          </div>
          <p className="mt-1.5 text-[11px] text-ink-3">
            {c.sessions_done}/{c.sessions_total} sessions ·{" "}
            {[...classes.entries()].map(([k, v]) => `${v} ${SHORT[k] ?? k}`).join(" · ")}
          </p>
        </div>
      </button>
      {open && (
        <div className="border-t border-line p-3">
          {c.artifacts?.pcaps?.length ? (
            <p className="mb-2 flex flex-wrap gap-2 text-[11px]">
              <span className="text-ink-3">PCAP (headers only):</span>
              {c.artifacts.pcaps.map((p) =>
                p.error ? (
                  <Badge key={p.file} tone="incident">
                    {p.file}: {p.error}
                  </Badge>
                ) : (
                  <a
                    key={p.file}
                    className="inline-flex items-center gap-1 font-mono text-info hover:underline"
                    href={`/api/v1/detection/campaigns/${encodeURIComponent(c.campaign_id)}/files/${encodeURIComponent(p.file)}`}
                  >
                    <Download className="size-3" /> {p.file} ({((p.bytes ?? 0) / 1e6).toFixed(1)} MB)
                  </a>
                ),
              )}
            </p>
          ) : null}
          {c.error && <p className="mb-2 text-xs text-incident">{c.error}</p>}
          <SessionRows id={c.campaign_id} />
        </div>
      )}
    </div>
  );
}

// ------------------------------------------------------------------ page
export function DetectionLab() {
  const ov = useQuery({ queryKey: ["det-overview"], queryFn: api.detOverview, refetchInterval: 10_000 });
  const camps = useQuery({ queryKey: ["det-campaigns"], queryFn: api.detCampaigns, refetchInterval: 10_000 });
  const flagged = useQuery({ queryKey: ["det-windows"], queryFn: () => api.detWindows(30, true), refetchInterval: 10_000 });
  const o = ov.data;
  const evals = o?.evaluations ?? [];
  const [evalId, setEvalId] = useState<string | null>(null);
  useEffect(() => {
    if (!evalId && evals.length) setEvalId((evals.find((e) => e.summary.kind === "holdout") ?? evals[0])!.evaluation_id);
  }, [evals, evalId]);
  const [openCamp, setOpenCamp] = useState<string | null>(null);
  const latestHoldout = evals.find((e) => e.summary.kind === "holdout");
  const d = o?.detector;
  const dtone: Tone = !d ? "neutral" : d.status === "ok" ? "ok" : "incident";
  const real = Object.values(o?.detections_24h ?? {}).reduce((a, c) => a + (c.real ?? 0), 0);
  const synth = Object.values(o?.detections_24h ?? {}).reduce((a, c) => a + (c.synthetic ?? 0), 0);

  return (
    <div className="space-y-6">
      <motion.div initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }}>
        <p className="label">Detection · Phase 5</p>
        <h1 className="mt-1 text-2xl font-semibold tracking-tight">Detection lab &amp; evaluation</h1>
        <p className="mt-1 max-w-4xl text-sm text-ink-2">
          A behavioural detector reads the same GRE copies as Suricata. Every 5 s it computes one feature vector per source (5, 30
          and 120 s lookbacks, after merging mirrored copies) and scores it with threshold baselines and a random forest. The
          dataset is made of independent, labelled sessions from reproducible campaigns. Model selection uses the development
          campaign only, grouped by session. A separate holdout campaign is scored exactly once.
        </p>
      </motion.div>

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Kpi
          label="Behavioural detector"
          tone={dtone}
          value={
            <span className="inline-flex items-center gap-2">
              <StatusDot tone={dtone} pulse={d?.status === "ok"} /> {d ? d.status : "…"}
            </span>
          }
          hint={
            d
              ? `${Number(d.detail.packets ?? 0).toLocaleString()} packets · ${Number(d.detail.copies_merged ?? 0).toLocaleString()} copies merged · ${d.detail.max_rss_mb} MB`
              : "waiting for heartbeat"
          }
        />
        <Kpi
          label="Model in production"
          tone={o?.model ? "ml" : "neutral"}
          value={<span className="font-mono text-base">{o?.model?.model_id ?? "none yet"}</span>}
          hint={o?.model ? `grouped-CV macro F1 ${o.model.cv_macro_f1.toFixed(3)} · ${o.model.trained_windows} windows` : "thresholds only until trained"}
        />
        <Kpi
          label="Holdout macro F1"
          tone={f1Tone(latestHoldout ? Number(latestHoldout.summary.random_forest) : null)}
          value={
            latestHoldout ? (
              <span className="font-mono text-xl">
                {Number(latestHoldout.summary.random_forest).toFixed(3)}{" "}
                <span className="text-sm text-ink-3">RF · {Number(latestHoldout.summary.threshold).toFixed(3)} thr.</span>
              </span>
            ) : (
              "not scored yet"
            )
          }
          hint={latestHoldout ? `${latestHoldout.summary.sessions} unseen sessions · ${latestHoldout.summary.windows} windows` : "after the holdout campaign"}
        />
        <Kpi label="Detections · 24 h" tone="info" value={(real + synth).toLocaleString()} hint={`${synth} labelled test traffic · ${real} unlabelled`} />
      </div>

      <Panel
        title="Evaluation"
        action={
          evals.length > 0 && (
            <select
              aria-label="Evaluation"
              value={evalId ?? ""}
              onChange={(e) => setEvalId(e.target.value)}
              className="rounded-md border border-line bg-surface px-2 py-1 font-mono text-xs"
            >
              {evals.map((e) => (
                <option key={e.evaluation_id} value={e.evaluation_id}>
                  {e.evaluation_id} ({e.summary.kind})
                </option>
              ))}
            </select>
          )
        }
      >
        {evalId ? <EvaluationView id={evalId} /> : <p className="text-sm text-ink-3">No evaluation yet: the development campaign must finish first.</p>}
      </Panel>

      <Panel title="Dataset campaigns">
        <div className="space-y-2">
          {(camps.data?.campaigns ?? []).map((c) => (
            <CampaignCard key={c.campaign_id} c={c} open={openCamp === c.campaign_id} onToggle={() => setOpenCamp(openCamp === c.campaign_id ? null : c.campaign_id)} />
          ))}
          {camps.data && !camps.data.campaigns.length && <p className="text-sm text-ink-3">No campaign yet.</p>}
          <p className="pt-1 text-[11px] text-ink-3">
            Campaigns drive the fabric for about an hour, so operators launch them on the SOC server (
            <span className="font-mono">deploy/vm2/run_campaign.sh development|holdout SEED</span>) as a supervised unit that survives
            API restarts. Each session is registered before its first packet (ground truth = generator). A host that took part in
            an attack is not reused for 125 s, so no 120 s feature window mixes two sessions.
          </p>
        </div>
      </Panel>

      <div className="grid gap-6 xl:grid-cols-5">
        <Panel title="Threshold baselines (config/detection.yaml)" className="xl:col-span-2">
          <table className="w-full text-xs">
            <thead>
              <tr className="text-left text-[10px] uppercase tracking-wider text-ink-3">
                {["Rule", "Class", "Conditions (all)"].map((h) => (
                  <th key={h} className="pb-1.5 pr-2 font-semibold">
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {(o?.config.rules ?? []).map((r) => (
                <tr key={r.id} className="border-t border-line align-top">
                  <td className="py-1 pr-2 font-mono">{r.id}</td>
                  <td className="py-1 pr-2">{SHORT[r.class] ?? r.class}</td>
                  <td className="py-1 font-mono text-[11px]">
                    {Object.entries(r.conditions).map(([k, c]) => (
                      <span key={k} className="block">
                        {k} {c.gte !== null ? `≥ ${c.gte}` : ""}
                        {c.lte !== null ? `≤ ${c.lte}` : ""}
                      </span>
                    ))}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="mt-2 text-[11px] text-ink-3">
            First matching rule wins. The model raises a detection when its probability is at least{" "}
            {o?.config.ml_min_probability ?? "…"}. One event per source and class every {o?.config.cooldown_s ?? "…"} s.
          </p>
        </Panel>
        <Panel title="Flagged windows · last 30 min" className="xl:col-span-3">
          <div className="max-h-[360px] overflow-auto">
            <table className="w-full text-xs">
              <thead className="sticky top-0 bg-surface">
                <tr className="text-left text-[10px] uppercase tracking-wider text-ink-3">
                  {["Window end (UTC)", "Source", "Main target", "Thresholds", "Model", "Sensor"].map((h) => (
                    <th key={h} className="pb-1.5 pr-2 font-semibold">
                      {h}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {(flagged.data?.windows ?? []).slice(0, 80).map((w) => (
                  <Fragment key={`${w.ts_end}-${w.src_ip}`}>
                    <tr className="border-t border-line">
                      <td className="py-1 pr-2 font-mono">{new Date(w.ts_end * 1000).toISOString().slice(11, 19)}</td>
                      <td className="py-1 pr-2 font-mono">
                        {w.src_host ?? w.src_ip} <span className="text-ink-3">{w.src_zone}</span>
                      </td>
                      <td className="py-1 pr-2 font-mono">
                        {w.top_dst}
                        {w.top_dport ? `:${w.top_dport}` : ""}
                      </td>
                      <td className="py-1 pr-2">{w.rule_class !== "NORMAL" ? <Badge tone="pending">{SHORT[w.rule_class] ?? w.rule_class}</Badge> : <span className="text-ink-3">—</span>}</td>
                      <td className="py-1 pr-2">
                        {w.ml_class && w.ml_class !== "NORMAL" ? (
                          <Badge tone="ml">
                            {SHORT[w.ml_class] ?? w.ml_class} {w.ml_probability?.toFixed(2)}
                          </Badge>
                        ) : (
                          <span className="text-ink-3">{w.ml_class ? "normal" : "—"}</span>
                        )}
                      </td>
                      <td className="py-1 font-mono text-ink-3">{w.sensors.join(", ")}</td>
                    </tr>
                  </Fragment>
                ))}
              </tbody>
            </table>
            {flagged.data && !flagged.data.windows.length && <p className="py-4 text-center text-sm text-ink-3">No flagged window in the last 30 minutes.</p>}
          </div>
        </Panel>
      </div>
    </div>
  );
}
