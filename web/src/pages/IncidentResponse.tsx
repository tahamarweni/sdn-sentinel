import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import clsx from "clsx";
import { AnimatePresence, motion } from "framer-motion";
import { Check, CircleSlash, Play, RotateCcw, ShieldAlert, ShieldCheck, X } from "lucide-react";
import { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { Badge, Kpi, Panel, StatusDot, type Tone } from "../components/ui";
import { api, type Incident, type IncidentDetail, type MitigationAction } from "../lib/api";

// ------------------------------------------------------------------ helpers
const STATE_TONE: Record<string, Tone> = {
  DETECTED: "incident",
  TRIAGED: "info",
  PENDING_APPROVAL: "pending",
  APPROVED: "pending",
  APPLYING: "pending",
  VERIFIED_ACTIVE: "incident",
  ROLLBACK_REQUESTED: "pending",
  EXPIRED: "ok",
  ROLLED_BACK: "ok",
  REJECTED: "neutral",
  PENDING_EXPIRED: "neutral",
  FAILED: "incident",
  CLOSED: "neutral",
};
const SEV_TONE: Record<string, Tone> = { critical: "incident", high: "incident", medium: "pending", low: "info", info: "neutral" };
const ACTION_LABEL: Record<string, string> = {
  BLOCK_ICMP_PAIR: "Block ICMP pair",
  BLOCK_TCP_SOURCE_TO_SERVICE: "Block TCP source → service",
  ALERT_ONLY: "Alert only",
};

const clock = (t: number | null | undefined) =>
  t ? new Date(t * 1000).toLocaleTimeString([], { hour12: false }) : "—";
const ago = (t: number | null | undefined) => {
  if (!t) return "—";
  const s = Math.max(0, Date.now() / 1000 - t);
  return s < 60 ? `${s.toFixed(0)} s ago` : s < 3600 ? `${(s / 60).toFixed(0)} min ago` : `${(s / 3600).toFixed(1)} h ago`;
};
// Availability and integrity incidents have no source host: show the switch.
const subject = (i: Incident) => {
  const sw = typeof i.evidence.switch === "string" ? i.evidence.switch : null;
  if (!i.src_host && !i.src_ip) return sw ? `switch ${sw}` : (i.target_zone ?? "—");
  return `${i.src_host ?? i.src_ip} → ${i.targets.join(", ") || i.target_zone || "—"}`;
};
const pct = (v: number | null | undefined) => (v === null || v === undefined ? "—" : `${(v * 100).toFixed(1)} %`);

function useNow(ms = 1000) {
  const [now, setNow] = useState(Date.now() / 1000);
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now() / 1000), ms);
    return () => clearInterval(t);
  }, [ms]);
  return now;
}

function StateBadge({ state }: { state: string }) {
  const tone = STATE_TONE[state] ?? "neutral";
  return (
    <Badge tone={tone}>
      <StatusDot tone={tone} pulse={state === "PENDING_APPROVAL" || state === "VERIFIED_ACTIVE" || state === "APPLYING"} />
      {state.replaceAll("_", " ")}
    </Badge>
  );
}

// ------------------------------------------------------------------ lifecycle
// Spec 8.4: show the difference between "request sent", "rule verified" and "expired".
function Lifecycle({ a }: { a: MitigationAction }) {
  const removed = a.status === "EXPIRED" || a.status === "ROLLED_BACK";
  const steps: { label: string; at: number | null; done: boolean; bad?: boolean; hint: string }[] = [
    { label: "Requested", at: a.created_at, done: true, hint: `by ${a.requested_by}` },
    {
      label: a.status === "REJECTED" ? "Rejected" : a.status === "PENDING_EXPIRED" ? "Expired undecided" : "Approved",
      at: a.decided_at ?? (a.status === "PENDING_EXPIRED" ? a.ended_at : null),
      done: !!a.decided_at || a.status === "PENDING_EXPIRED",
      bad: a.status === "REJECTED" || a.status === "PENDING_EXPIRED",
      hint: a.decided_by ? `by ${a.decided_by}` : "waiting for an operator",
    },
    { label: "Rule sent", at: a.applying_at, done: !!a.applying_at, hint: a.cookie ? `cookie ${a.cookie}` : "FlowMod to the switch" },
    {
      label: "Verified on switch",
      at: a.verified_at,
      done: !!a.verified_at,
      bad: a.status === "FAILED",
      hint: a.verified_at ? `FlowStats in ${a.evidence.verify?.latency_s?.toFixed(2)} s` : a.status === "FAILED" ? (a.error ?? "failed") : "FlowStats(cookie)",
    },
    {
      label: a.status === "ROLLED_BACK" ? "Rolled back" : "Expired, removal verified",
      at: removed ? a.ended_at : null,
      done: removed,
      hint: removed ? `${a.evidence.packets_dropped ?? 0} packets dropped` : a.expires_at ? `hard timeout ${clock(a.expires_at)}` : `${a.duration_s} s hard timeout`,
    },
  ];
  return (
    <ol className="grid grid-cols-5 gap-2" aria-label="Action lifecycle">
      {steps.map((s, i) => (
        <li key={s.label} className="min-w-0">
          <div className="flex items-center gap-1.5">
            <span
              className={clsx(
                "grid size-5 shrink-0 place-items-center rounded-full text-[10px] font-bold",
                s.bad ? "bg-incident text-white" : s.done ? "bg-ok text-white" : "bg-surface-3 text-ink-3 ring-1 ring-line-strong",
              )}
            >
              {s.bad ? "!" : s.done ? "✓" : i + 1}
            </span>
            {i < steps.length - 1 && <span className={clsx("h-px flex-1", s.done ? "bg-ok/60" : "bg-line")} />}
          </div>
          <p className="mt-1 text-xs font-semibold text-ink">{s.label}</p>
          <p className="font-mono text-[11px] text-ink-2">{clock(s.at)}</p>
          <p className="truncate text-[11px] text-ink-3" title={s.hint}>
            {s.hint}
          </p>
        </li>
      ))}
    </ol>
  );
}

// ------------------------------------------------------------------ decision
type Verb = "approve" | "reject" | "rollback";

function DecisionBar({ inc, a, maxTimeout, ttl }: { inc: Incident; a: MitigationAction; maxTimeout: number; ttl: number }) {
  const qc = useQueryClient();
  const now = useNow();
  const [confirm, setConfirm] = useState<Verb | null>(null);
  const [duration, setDuration] = useState(a.duration_s);
  const [note, setNote] = useState("");
  const decide = useMutation({
    mutationFn: (verb: Verb) =>
      api.decide(inc.incident_id, a.request_id, verb, {
        confirm: true,
        note: note || undefined,
        ...(verb === "approve" ? { duration_s: duration } : {}),
      }),
    onSuccess: () => setConfirm(null),
    onSettled: () => {
      void qc.invalidateQueries({ queryKey: ["incidents"] });
      void qc.invalidateQueries({ queryKey: ["incident", inc.incident_id] });
    },
  });
  const pending = a.status === "PENDING_APPROVAL";
  const active = a.status === "VERIFIED_ACTIVE";
  if (!pending && !active) return null;
  const left = pending ? a.created_at + ttl - now : (a.expires_at ?? now) - now;
  const what =
    a.scope.proto === "icmp"
      ? `ICMP ${a.scope.src_host} → ${a.scope.dst_host}`
      : `TCP ${a.scope.src_host} → ${a.scope.dst_host}:${a.scope.dst_port}`;
  return (
    <div className="rounded-lg border border-pending/40 bg-pending-dim/40 p-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-sm text-ink">
          {pending ? (
            <>
              <span className="font-semibold">Decision needed:</span> {ACTION_LABEL[a.action_type]} — {what}, drop at{" "}
              <span className="font-mono">
                {a.scope.switch}:{a.scope.in_port}
              </span>
              . Undecided requests expire in <span className="font-mono font-semibold">{Math.max(0, left).toFixed(0)} s</span>.
            </>
          ) : (
            <>
              <span className="font-semibold">Block active and verified</span> — removed by the switch in{" "}
              <span className="font-mono font-semibold">{Math.max(0, left).toFixed(0)} s</span>.
            </>
          )}
        </p>
        <div className="flex items-center gap-2">
          {pending && (
            <>
              <label className="flex items-center gap-1 text-xs text-ink-2">
                Duration
                <select
                  aria-label="Block duration"
                  value={duration}
                  onChange={(e) => setDuration(Number(e.target.value))}
                  className="rounded-md border border-line bg-surface px-1.5 py-0.5 font-mono text-xs"
                >
                  {[10, 20, 30, 45, 60].filter((d) => d <= maxTimeout).map((d) => (
                    <option key={d} value={d}>
                      {d} s
                    </option>
                  ))}
                </select>
              </label>
              <button
                type="button"
                onClick={() => setConfirm("approve")}
                className="inline-flex items-center gap-1 rounded-md bg-incident px-2.5 py-1 text-xs font-semibold text-white hover:opacity-90"
              >
                <Check className="size-3.5" /> Approve
              </button>
              <button
                type="button"
                onClick={() => setConfirm("reject")}
                className="inline-flex items-center gap-1 rounded-md border border-line-strong bg-surface px-2.5 py-1 text-xs font-semibold text-ink hover:bg-surface-3"
              >
                <X className="size-3.5" /> Reject
              </button>
            </>
          )}
          {active && (
            <button
              type="button"
              onClick={() => setConfirm("rollback")}
              className="inline-flex items-center gap-1 rounded-md border border-line-strong bg-surface px-2.5 py-1 text-xs font-semibold text-ink hover:bg-surface-3"
            >
              <RotateCcw className="size-3.5" /> Roll back now
            </button>
          )}
        </div>
      </div>
      <AnimatePresence>
        {confirm && (
          <motion.div
            role="dialog"
            aria-label="Confirm decision"
            initial={{ opacity: 0, y: -4 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0 }}
            className="mt-3 rounded-md border border-line bg-surface p-3"
          >
            <p className="text-sm text-ink">
              {confirm === "approve" && (
                <>
                  Install an exact drop rule for <span className="font-semibold">{what}</span> on{" "}
                  <span className="font-mono">{a.scope.switch}</span> for <span className="font-mono">{duration} s</span>? The rule
                  is only reported active once the switch shows it.
                </>
              )}
              {confirm === "reject" && <>Reject this request? No rule will be sent to any switch.</>}
              {confirm === "rollback" && <>Remove the rule now? Its absence is verified on the switch.</>}
            </p>
            <input
              aria-label="Decision note"
              value={note}
              onChange={(e) => setNote(e.target.value)}
              maxLength={300}
              placeholder="Note for the audit trail (optional)"
              className="mt-2 w-full rounded-md border border-line bg-surface px-2 py-1 text-xs"
            />
            <div className="mt-2 flex gap-2">
              <button
                type="button"
                disabled={decide.isPending}
                onClick={() => decide.mutate(confirm)}
                className="rounded-md bg-ink px-2.5 py-1 text-xs font-semibold text-white hover:bg-ink-2 disabled:opacity-40"
              >
                {decide.isPending ? "Sending…" : `Confirm ${confirm}`}
              </button>
              <button
                type="button"
                onClick={() => setConfirm(null)}
                className="rounded-md border border-line px-2.5 py-1 text-xs font-semibold text-ink-2 hover:bg-surface-3"
              >
                Cancel
              </button>
            </div>
            {decide.isError && <p className="mt-1 text-xs text-incident">{(decide.error as Error).message}</p>}
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}

// ------------------------------------------------------------------ detail
function RuleEvidence({ a }: { a: MitigationAction }) {
  const flow = a.evidence.last_stats?.flow ?? a.evidence.verify?.flow;
  if (!flow && !a.error) return null;
  return (
    <div className="rounded-lg border border-line p-3 text-xs">
      <p className="label mb-1.5">OpenFlow evidence</p>
      {flow && (
        <dl className="grid grid-cols-[max-content_1fr] gap-x-3 gap-y-0.5">
          <dt className="text-ink-3">Switch / table</dt>
          <dd className="font-mono">
            {a.scope.switch} ({a.target_dpid}) · table {flow.table_id}
          </dd>
          <dt className="text-ink-3">Cookie / priority</dt>
          <dd className="font-mono">
            {flow.cookie} · {flow.priority} (mitigation band)
          </dd>
          <dt className="text-ink-3">Match</dt>
          <dd className="font-mono">
            {Object.entries(flow.match)
              .map(([k, v]) => `${k}=${v}`)
              .join(", ")}
          </dd>
          <dt className="text-ink-3">Instructions</dt>
          <dd className="font-mono">none (drop) · hard_timeout {flow.hard_timeout} s</dd>
          <dt className="text-ink-3">Dropped so far</dt>
          <dd className="font-mono">
            {(a.evidence.packets_dropped ?? flow.packets_dropped).toLocaleString()} packets
          </dd>
          {a.evidence.absence && (
            <>
              <dt className="text-ink-3">Absence verified</dt>
              <dd className="font-mono">
                {clock(a.evidence.absence.at)}
                {a.evidence.removed ? ` · switch reported ${a.evidence.removed.reason}` : ""}
                {a.evidence.forced_delete ? " · forced delete" : ""}
              </dd>
            </>
          )}
        </dl>
      )}
      {a.error && <p className="mt-1 text-incident">Error: {a.error}</p>}
    </div>
  );
}

function Measures({ m }: { m: NonNullable<IncidentDetail["measures"]> }) {
  const icmp = m.scenario_id === "A03";
  const cells: [string, string][] = [
    ["Time to detect", `${m.time_to_detect_s.toFixed(1)} s`],
    ["Detect → verified block", m.time_to_verified_block_s !== undefined ? `${m.time_to_verified_block_s.toFixed(1)} s` : "—"],
    ["Approval → verified", m.decision_to_verified_s !== undefined ? `${m.decision_to_verified_s.toFixed(2)} s` : "—"],
    ...((icmp
      ? [
          ["ICMP loss before block", pct(m.icmp_before_block?.loss)],
          ["ICMP loss during block", pct(m.icmp_during_block?.loss)],
          ["ICMP loss after removal", pct(m.icmp_after_removal?.loss)],
        ]
      : []) as [string, string][]),
  ];
  return (
    <div className="rounded-lg border border-line p-3">
      <p className="label mb-1.5">
        Measured on test run <span className="font-mono normal-case">{m.scenario_id}</span>{" "}
        {icmp && m.run_status === "running" && <span className="normal-case text-pending">(traffic still running: loss is computed when it ends)</span>}
      </p>
      <div className="grid grid-cols-3 gap-2">
        {cells.map(([k, v]) => (
          <div key={k}>
            <p className="text-[11px] text-ink-3">{k}</p>
            <p className="font-mono text-sm font-semibold">{v}</p>
          </div>
        ))}
      </div>
    </div>
  );
}

function Detail({ id, cfg }: { id: string; cfg: { max: number; ttl: number } }) {
  const q = useQuery({ queryKey: ["incident", id], queryFn: () => api.incident(id), refetchInterval: 2000 });
  const d = q.data;
  if (!d) return <p className="text-sm text-ink-3">{q.isError ? (q.error as Error).message : "Loading incident…"}</p>;
  const inc = d.incident;
  const latest = d.actions[d.actions.length - 1];
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <p className="font-mono text-xs text-ink-3">{inc.incident_id}</p>
          <h3 className="text-lg font-semibold">
            {inc.classification.replaceAll("_", " ")}{" "}
            <span className="text-sm font-normal text-ink-2">
              {subject(inc)}
            </span>
          </h3>
          <p className="text-xs text-ink-3">
            {inc.alert_count} alerts from {inc.detectors.join(" + ")} · opened {clock(inc.opened_at)} · last alert{" "}
            {ago(inc.last_alert_at)}
            {inc.test_run_id && <> · test run {inc.scenario_id ?? ""}</>}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Badge tone={SEV_TONE[inc.severity] ?? "neutral"}>
            {inc.severity}
            {inc.escalated ? " · escalated" : ""}
          </Badge>
          <StateBadge state={inc.state} />
        </div>
      </div>
      <div className="rounded-lg border border-line bg-surface-2 p-3 text-xs">
        <span className="font-semibold">Proposed response: {ACTION_LABEL[inc.proposed_action] ?? inc.proposed_action}</span>
        <span className="text-ink-2"> — {inc.proposal_reason}</span>
        {inc.resolution && <p className="mt-1 text-ink-2">Resolution: {inc.resolution}</p>}
      </div>
      {latest && (
        <>
          <DecisionGate inc={inc} a={latest} cfg={cfg} />
          <Lifecycle a={latest} />
          <RuleEvidence a={latest} />
        </>
      )}
      {d.measures && <Measures m={d.measures} />}
      <div className="grid gap-4 lg:grid-cols-2">
        <div>
          <p className="label mb-1.5">Timeline</p>
          <ol className="space-y-1 border-l border-line pl-3 text-xs">
            {d.timeline.map((e) => (
              <li key={e.id}>
                <span className="font-mono text-ink-3">{clock(e.ts)}</span>{" "}
                <span className="font-semibold">{e.kind.replaceAll("_", " ")}</span>{" "}
                <span className="text-ink-3">by {e.actor}</span>
                {typeof e.detail.note === "string" && e.detail.note && <span className="text-ink-2"> — “{e.detail.note}”</span>}
                {typeof e.detail.reason === "string" && <span className="text-ink-2"> — {e.detail.reason}</span>}
                {typeof e.detail.error === "string" && <span className="text-incident"> — {e.detail.error}</span>}
              </li>
            ))}
          </ol>
        </div>
        <div>
          <p className="label mb-1.5">Evidence ({d.alerts.length} alerts)</p>
          <ul className="max-h-64 divide-y divide-line overflow-auto text-xs">
            {d.alerts.map((a) => (
              <li key={a.event_id} className="py-1">
                <span className="font-mono text-ink-3">{clock(a.ts)}</span>{" "}
                <Badge tone={a.source === "suricata" ? "info" : a.evidence.detector?.startsWith("ml") ? "ml" : "neutral"}>
                  {a.source === "detector" ? (a.evidence.detector ?? "detector").split(":")[0] : a.source}
                </Badge>{" "}
                <span className="text-ink-2">{a.signature}</span>
                {a.confidence !== null && <span className="font-mono text-ml"> p={a.confidence.toFixed(2)}</span>}
                {a.copies > 1 && <span className="text-ink-3"> ×{a.copies}</span>}
              </li>
            ))}
          </ul>
        </div>
      </div>
    </div>
  );
}

function DecisionGate({ inc, a, cfg }: { inc: Incident; a: MitigationAction; cfg: { max: number; ttl: number } }) {
  const me = useQuery({ queryKey: ["me"], queryFn: api.me });
  if (me.data?.role !== "operator") {
    return a.status === "PENDING_APPROVAL" ? (
      <p className="rounded-lg border border-pending/40 bg-pending-dim/40 p-3 text-xs text-ink-2">
        Waiting for an operator decision. Viewers can follow the incident but cannot approve or reject.
      </p>
    ) : null;
  }
  return <DecisionBar inc={inc} a={a} maxTimeout={cfg.max} ttl={cfg.ttl} />;
}

// ------------------------------------------------------------------ page
export function IncidentResponse() {
  const qc = useQueryClient();
  const me = useQuery({ queryKey: ["me"], queryFn: api.me });
  const [params, setParams] = useSearchParams();
  const [filter, setFilter] = useState<"open" | "all">("all");
  const list = useQuery({ queryKey: ["incidents", filter], queryFn: () => api.incidents(filter), refetchInterval: 2000 });
  const runA03 = useMutation({
    mutationFn: () => api.secRunTest("A03"),
    onSettled: () => void qc.invalidateQueries({ queryKey: ["incidents"] }),
  });
  const data = list.data;
  const incidents = data?.incidents ?? [];
  const selected = params.get("id") ?? incidents.find((i) => i.state === "PENDING_APPROVAL")?.incident_id ?? incidents[0]?.incident_id;
  const canOperate = me.data?.role === "operator";
  const c = data?.counts;
  const o = data?.action_outcomes ?? {};

  return (
    <div className="space-y-6">
      <motion.div initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }}>
        <p className="label">Response · Phase 6</p>
        <h1 className="mt-1 text-2xl font-semibold tracking-tight">Incident response</h1>
        <p className="mt-1 max-w-3xl text-sm text-ink-2">
          Alerts from Suricata, the behavioural detector and the controller that share a classification, a source and a target
          zone are correlated into one incident. A block is only ever <em>proposed</em>: it needs an operator's approval, is an
          exact time-limited drop on the source's access port, and is reported active only once the switch shows it.
        </p>
      </motion.div>

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Kpi label="Open incidents" value={c?.open ?? "—"} hint={`${c?.opened_24h ?? 0} opened in 24 h`} tone={c?.open ? "incident" : "ok"} />
        <Kpi
          label="Pending approval"
          value={c?.pending_approval ?? "—"}
          hint={`expire after ${data?.config.pending_approval_ttl_s ?? 300} s without a decision`}
          tone={c?.pending_approval ? "pending" : "neutral"}
        />
        <Kpi label="Active blocks" value={c?.active_actions ?? "—"} hint={`max ${data?.config.max_timeout_s ?? 60} s each, verified on the switch`} tone={c?.active_actions ? "incident" : "neutral"} />
        <Kpi
          label="Action outcomes"
          value={`${(o.EXPIRED ?? 0) + (o.ROLLED_BACK ?? 0)} / ${o.REJECTED ?? 0} / ${o.FAILED ?? 0}`}
          hint="removed after mitigation / rejected / failed"
          tone={o.FAILED ? "incident" : "ok"}
        />
      </div>

      <div className="grid gap-6 xl:grid-cols-[minmax(0,5fr)_minmax(0,7fr)]">
        <Panel
          title="Incidents"
          action={
            <div className="flex items-center gap-2">
              {(["all", "open"] as const).map((f) => (
                <button
                  key={f}
                  type="button"
                  onClick={() => setFilter(f)}
                  className={clsx("rounded-md px-2 py-0.5 text-xs font-semibold", filter === f ? "bg-ink text-white" : "text-ink-2 hover:bg-surface-3")}
                >
                  {f}
                </button>
              ))}
            </div>
          }
        >
          {canOperate && (
            <div className="mb-3 flex items-center justify-between gap-2 rounded-lg border border-line px-3 py-2">
              <p className="text-xs text-ink-2">
                <span className="font-mono font-semibold">A03</span> ICMP flood u2 → app1 (200 echo/s for 80 s, labelled test run)
              </p>
              <button
                type="button"
                disabled={runA03.isPending}
                onClick={() => runA03.mutate()}
                className="inline-flex shrink-0 items-center gap-1.5 rounded-md bg-ink px-2.5 py-1 text-xs font-semibold text-white hover:bg-ink-2 disabled:opacity-40"
              >
                <Play className="size-3" /> Run A03
              </button>
            </div>
          )}
          {runA03.isError && <p className="mb-2 text-xs text-incident">{(runA03.error as Error).message}</p>}
          {incidents.length === 0 ? (
            <p className="py-6 text-center text-sm text-ink-3">{list.isError ? (list.error as Error).message : "No incident yet."}</p>
          ) : (
            <ul className="max-h-[720px] divide-y divide-line overflow-auto">
              {incidents.map((i) => (
                <li key={i.incident_id}>
                  <button
                    type="button"
                    onClick={() => setParams({ id: i.incident_id })}
                    className={clsx(
                      "flex w-full items-start justify-between gap-2 px-2 py-2 text-left hover:bg-surface-3",
                      selected === i.incident_id && "bg-surface-3",
                    )}
                  >
                    <span className="min-w-0">
                      <span className="flex items-center gap-1.5 text-sm font-semibold">
                        {i.state === "PENDING_APPROVAL" ? (
                          <ShieldAlert className="size-3.5 text-pending" />
                        ) : i.proposed_action === "ALERT_ONLY" ? (
                          <CircleSlash className="size-3.5 text-ink-3" />
                        ) : (
                          <ShieldCheck className="size-3.5 text-ok" />
                        )}
                        {i.classification.replaceAll("_", " ")}
                      </span>
                      <span className="block truncate text-[11px] text-ink-3">
                        {subject(i)} · {i.alert_count} alerts ·{" "}
                        {i.detectors.join(" + ")} · {ago(i.last_alert_at)}
                      </span>
                    </span>
                    <StateBadge state={i.state} />
                  </button>
                </li>
              ))}
            </ul>
          )}
        </Panel>

        <Panel title="Incident detail">
          {selected ? (
            <Detail id={selected} cfg={{ max: data?.config.max_timeout_s ?? 60, ttl: data?.config.pending_approval_ttl_s ?? 300 }} />
          ) : (
            <p className="text-sm text-ink-3">Select an incident.</p>
          )}
        </Panel>
      </div>

      {data && (
        <Panel title="Response policy">
          <div className="grid gap-4 text-xs md:grid-cols-3">
            <div>
              <p className="label mb-1">Proposed response per class</p>
              <ul className="space-y-0.5">
                {Object.entries(data.config.responses).map(([k, v]) => (
                  <li key={k}>
                    <span className="font-mono">{k}</span> → {ACTION_LABEL[v] ?? v}
                  </li>
                ))}
                <li className="text-ink-3">every other class → alert only (journal + notification)</li>
              </ul>
            </div>
            <div>
              <p className="label mb-1">Anti-incident controls</p>
              <ul className="space-y-0.5 text-ink-2">
                <li>Exact match on the source's access port, never a wildcard</li>
                <li>
                  Default {data.config.default_timeout_s} s, maximum {data.config.max_timeout_s} s (hard timeout on the switch)
                </li>
                <li>One open request per incident; re-proposed after {data.config.cooldown_s} s only if the attack continues</li>
                <li>Undecided requests expire after {data.config.pending_approval_ttl_s} s: no implicit decision</li>
                <li>Incident closes after {data.config.quiet_close_s} s without alerts</li>
              </ul>
            </div>
            <div>
              <p className="label mb-1">Critical targets (never blocked)</p>
              <p className="font-mono text-ink-2">{data.config.critical_targets.join(", ")}</p>
              <p className="mt-2 text-ink-3">Enabled actions: {data.config.enabled_actions.join(", ")}. Rate limiting and quarantine are not implemented.</p>
            </div>
          </div>
        </Panel>
      )}
    </div>
  );
}
