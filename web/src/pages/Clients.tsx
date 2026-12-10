import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import clsx from "clsx";
import { AnimatePresence, motion } from "framer-motion";
import { Bell, Building2, Mail, Pencil, Phone, Plus, Trash2, UserRound, X } from "lucide-react";
import { useState, type FormEvent } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { Badge, Kpi, Panel, StatusDot, type Tone } from "../components/ui";
import {
  api,
  type CrmCatalog,
  type CrmClient,
  type CrmClientInput,
  type CrmIncident,
  type CrmKind,
  type CrmStatus,
  type CrmTier,
} from "../lib/api";

// ------------------------------------------------------------------ helpers
const TIERS: CrmTier[] = ["GOLD", "SILVER", "BRONZE"];
const STATUSES: CrmStatus[] = ["ACTIVE", "ONBOARDING", "PROSPECT", "CHURNED"];
const KINDS: CrmKind[] = ["CALL", "EMAIL", "MEETING", "NOTE", "INCIDENT_NOTICE"];
const TIER_TONE: Record<CrmTier, Tone> = { GOLD: "pending", SILVER: "info", BRONZE: "neutral" };
const STATUS_TONE: Record<CrmStatus, Tone> = { ACTIVE: "ok", ONBOARDING: "info", PROSPECT: "ml", CHURNED: "neutral" };
const HEALTH: Record<string, { tone: Tone; label: string }> = {
  healthy: { tone: "ok", label: "Healthy" },
  at_risk: { tone: "pending", label: "At risk" },
  critical: { tone: "incident", label: "Under attack" },
  "n/a": { tone: "neutral", label: "Not monitored" },
};
const SEV_TONE: Record<string, Tone> = { critical: "incident", high: "incident", medium: "pending", low: "info", info: "neutral" };

const eur = (v: number) => new Intl.NumberFormat("en-IE", { style: "currency", currency: "EUR", maximumFractionDigits: 0 }).format(v);
const ago = (t: number | null | undefined) => {
  if (!t) return "never";
  const s = Math.max(0, Date.now() / 1000 - t);
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  return `${Math.round(s / 86400)} d ago`;
};
const when = (t: number) => new Date(t * 1000).toLocaleString([], { dateStyle: "medium", timeStyle: "short", hour12: false });

const btn = "inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-xs font-semibold disabled:opacity-40";
const btnPrimary = clsx(btn, "bg-ink text-white hover:bg-ink-2");
const btnGhost = clsx(btn, "border border-line-strong bg-surface text-ink hover:bg-surface-3");
const field = "w-full rounded-md border border-line bg-surface px-2 py-1.5 text-sm text-ink";

function HealthBadge({ health }: { health?: string }) {
  const h = HEALTH[health ?? "n/a"] ?? { tone: "neutral" as Tone, label: "Unknown" };
  return (
    <Badge tone={h.tone}>
      <StatusDot tone={h.tone} pulse={health === "critical"} />
      {h.label}
    </Badge>
  );
}

// ------------------------------------------------------------------ client form
const EMPTY: CrmClientInput = {
  name: "",
  sector: "",
  tier: "SILVER",
  status: "PROSPECT",
  contact_name: "",
  contact_email: "",
  contact_phone: null,
  zones: [],
  assets: [],
  contract_value_eur: 0,
  notes: "",
};

function ClientForm({
  initial,
  catalog,
  onClose,
  onSaved,
}: {
  initial?: CrmClient;
  catalog?: CrmCatalog;
  onClose: () => void;
  onSaved: (c: CrmClient) => void;
}) {
  const qc = useQueryClient();
  const [f, setF] = useState<CrmClientInput>(() => {
    if (!initial) return EMPTY;
    const { name, sector, tier, status, contact_name, contact_email, contact_phone, zones, assets, contract_value_eur, notes } = initial;
    return { name, sector, tier, status, contact_name, contact_email, contact_phone, zones, assets, contract_value_eur, notes };
  });
  const save = useMutation({
    mutationFn: () => (initial ? api.crmUpdate(initial.client_id, f) : api.crmCreate(f)),
    onSuccess: (c) => {
      void qc.invalidateQueries({ queryKey: ["crm"] });
      onSaved(c);
    },
  });
  const set = <K extends keyof CrmClientInput>(k: K, v: CrmClientInput[K]) => setF((p) => ({ ...p, [k]: v }));
  const toggle = (k: "zones" | "assets", v: string) =>
    set(k, f[k].includes(v) ? f[k].filter((x) => x !== v) : [...f[k], v]);
  const submit = (e: FormEvent) => {
    e.preventDefault();
    save.mutate();
  };

  return (
    <motion.div
      className="fixed inset-0 z-50 grid place-items-center bg-black/30 p-4"
      initial={{ opacity: 0 }}
      animate={{ opacity: 1 }}
      exit={{ opacity: 0 }}
      onClick={onClose}
    >
      <motion.form
        role="dialog"
        aria-label={initial ? "Edit client" : "New client"}
        onSubmit={submit}
        onClick={(e) => e.stopPropagation()}
        initial={{ y: 10 }}
        animate={{ y: 0 }}
        className="panel max-h-[90vh] w-full max-w-2xl overflow-y-auto p-6"
      >
        <div className="flex items-center justify-between">
          <h2 className="text-lg font-semibold">{initial ? `Edit ${initial.name}` : "New client"}</h2>
          <button type="button" onClick={onClose} aria-label="Close" className="rounded p-1 hover:bg-surface-3">
            <X className="size-4" />
          </button>
        </div>
        <div className="mt-4 grid gap-3 sm:grid-cols-2">
          <label className="text-xs text-ink-2">
            Company name
            <input required minLength={2} maxLength={80} className={field} value={f.name} onChange={(e) => set("name", e.target.value)} />
          </label>
          <label className="text-xs text-ink-2">
            Sector
            <input required minLength={2} maxLength={60} className={field} value={f.sector} onChange={(e) => set("sector", e.target.value)} />
          </label>
          <label className="text-xs text-ink-2">
            Service tier
            <select className={field} value={f.tier} onChange={(e) => set("tier", e.target.value as CrmTier)}>
              {TIERS.map((t) => (
                <option key={t} value={t}>
                  {t} — {catalog?.tiers[t] ?? "?"} min response SLA
                </option>
              ))}
            </select>
          </label>
          <label className="text-xs text-ink-2">
            Status
            <select className={field} value={f.status} onChange={(e) => set("status", e.target.value as CrmStatus)}>
              {STATUSES.map((s) => (
                <option key={s}>{s}</option>
              ))}
            </select>
          </label>
          <label className="text-xs text-ink-2">
            Contact person
            <input required minLength={2} maxLength={80} className={field} value={f.contact_name} onChange={(e) => set("contact_name", e.target.value)} />
          </label>
          <label className="text-xs text-ink-2">
            Contact email
            <input required type="email" maxLength={120} className={field} value={f.contact_email} onChange={(e) => set("contact_email", e.target.value)} />
          </label>
          <label className="text-xs text-ink-2">
            Phone (optional)
            <input maxLength={30} className={field} value={f.contact_phone ?? ""} onChange={(e) => set("contact_phone", e.target.value || null)} />
          </label>
          <label className="text-xs text-ink-2">
            Annual contract value (EUR)
            <input
              type="number"
              min={0}
              max={10000000}
              step={500}
              className={field}
              value={f.contract_value_eur}
              onChange={(e) => set("contract_value_eur", Number(e.target.value))}
            />
          </label>
        </div>

        <fieldset className="mt-4">
          <legend className="label">Monitored network zones</legend>
          <div className="mt-2 flex flex-wrap gap-2">
            {catalog?.zones.map((z) => (
              <label
                key={z.name}
                className={clsx(
                  "cursor-pointer rounded-md border px-2.5 py-1 text-xs",
                  f.zones.includes(z.name) ? "border-ok bg-ok-dim text-ok" : "border-line text-ink-2",
                )}
              >
                <input type="checkbox" className="sr-only" checked={f.zones.includes(z.name)} onChange={() => toggle("zones", z.name)} />
                {z.name} <span className="font-mono opacity-70">VLAN {z.vlan}</span>
              </label>
            ))}
          </div>
        </fieldset>
        <fieldset className="mt-4">
          <legend className="label">Client hosts</legend>
          <div className="mt-2 flex flex-wrap gap-2">
            {catalog?.hosts.map((h) => (
              <label
                key={h.name}
                title={`${h.role} · ${h.zone}`}
                className={clsx(
                  "cursor-pointer rounded-md border px-2.5 py-1 font-mono text-xs",
                  f.assets.includes(h.name) ? "border-ok bg-ok-dim text-ok" : "border-line text-ink-2",
                )}
              >
                <input type="checkbox" className="sr-only" checked={f.assets.includes(h.name)} onChange={() => toggle("assets", h.name)} />
                {h.name} <span className="opacity-70">{h.ip}</span>
              </label>
            ))}
          </div>
        </fieldset>
        <label className="mt-4 block text-xs text-ink-2">
          Notes
          <textarea rows={3} maxLength={1000} className={field} value={f.notes} onChange={(e) => set("notes", e.target.value)} />
        </label>
        {save.isError && <p className="mt-3 text-xs text-incident">{(save.error as Error).message}</p>}
        <div className="mt-5 flex justify-end gap-2">
          <button type="button" className={btnGhost} onClick={onClose}>
            Cancel
          </button>
          <button type="submit" className={btnPrimary} disabled={save.isPending}>
            {save.isPending ? "Saving…" : initial ? "Save changes" : "Create client"}
          </button>
        </div>
      </motion.form>
    </motion.div>
  );
}

// ------------------------------------------------------------------ detail
function IncidentRow({ i, clientId, canOperate }: { i: CrmIncident; clientId: number; canOperate: boolean }) {
  const qc = useQueryClient();
  const notify = useMutation({
    mutationFn: () =>
      api.crmLog(clientId, {
        kind: "INCIDENT_NOTICE",
        incident_id: i.incident_id,
        summary: `Client notified: ${i.classification.replaceAll("_", " ").toLowerCase()} (${i.severity}) ${
          i.relation === "source" ? `originating from their host ${i.src_host ?? i.src_ip}` : `targeting ${i.target_zone ?? i.targets.join(", ")}`
        }.`,
      }),
    onSettled: () => void qc.invalidateQueries({ queryKey: ["crm"] }),
  });
  return (
    <tr className="border-b border-line/70 last:border-0">
      <td className="py-2 pr-2">
        <Link to={`/incidents?id=${encodeURIComponent(i.incident_id)}`} className="font-medium text-ink hover:underline">
          {i.classification.replaceAll("_", " ")}
        </Link>
        <p className="text-[11px] text-ink-3">
          {i.relation === "source" ? "their host is the source" : "their assets are targeted"} · {ago(i.last_alert_at)}
        </p>
      </td>
      <td className="py-2 pr-2">
        <Badge tone={SEV_TONE[i.severity] ?? "neutral"}>{i.severity}</Badge>
      </td>
      <td className="py-2 pr-2 font-mono text-[11px] text-ink-2">{i.state.replaceAll("_", " ")}</td>
      <td className="py-2 text-right">
        {i.notified ? (
          <Badge tone="ok">notified</Badge>
        ) : i.state === "CLOSED" ? (
          <span className="text-[11px] text-ink-3">resolved</span>
        ) : canOperate ? (
          <button type="button" className={btnGhost} disabled={notify.isPending} onClick={() => notify.mutate()}>
            <Bell className="size-3" /> Notify
          </button>
        ) : (
          <Badge tone="pending">not notified</Badge>
        )}
      </td>
    </tr>
  );
}

function ClientDetail({
  id,
  canOperate,
  catalog,
  onDeleted,
}: {
  id: number;
  canOperate: boolean;
  catalog?: CrmCatalog;
  onDeleted: () => void;
}) {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["crm", "client", id], queryFn: () => api.crmClient(id), refetchInterval: 5000 });
  const [editing, setEditing] = useState(false);
  const [allIncidents, setAllIncidents] = useState(false);
  const [kind, setKind] = useState<CrmKind>("CALL");
  const [summary, setSummary] = useState("");
  const log = useMutation({
    mutationFn: () => api.crmLog(id, { kind, summary }),
    onSuccess: () => setSummary(""),
    onSettled: () => void qc.invalidateQueries({ queryKey: ["crm"] }),
  });
  const del = useMutation({
    mutationFn: () => api.crmDelete(id),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["crm"] });
      onDeleted();
    },
  });

  if (q.isError) return <p className="text-sm text-incident">{(q.error as Error).message}</p>;
  if (!q.data) return <p className="text-sm text-ink-3">Loading client…</p>;
  const { client: c, interactions, incidents, assets } = q.data;
  const unnotified = incidents.filter((i) => i.state !== "CLOSED" && !i.notified).length;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-xl font-semibold tracking-tight">{c.name}</h2>
          <p className="text-sm text-ink-2">{c.sector}</p>
          <div className="mt-2 flex flex-wrap gap-1.5">
            <Badge tone={TIER_TONE[c.tier]}>{c.tier}</Badge>
            <Badge tone={STATUS_TONE[c.status]}>{c.status}</Badge>
            <HealthBadge health={c.health} />
          </div>
        </div>
        {canOperate && (
          <div className="flex gap-2">
            <button type="button" className={btnGhost} onClick={() => setEditing(true)}>
              <Pencil className="size-3" /> Edit
            </button>
            <button
              type="button"
              className={clsx(btnGhost, "text-incident")}
              disabled={del.isPending}
              onClick={() => window.confirm(`Delete ${c.name} and its contact history?`) && del.mutate()}
            >
              <Trash2 className="size-3" /> Delete
            </button>
          </div>
        )}
      </div>

      {unnotified > 0 && (
        <div className="rounded-lg border border-incident/40 bg-incident-dim/40 p-3 text-sm text-ink">
          <span className="font-semibold">{unnotified} open incident{unnotified > 1 ? "s" : ""}</span> not yet communicated to the
          client. {c.tier} SLA: first response within <span className="font-mono font-semibold">{c.sla_response_min} min</span>.
        </div>
      )}

      <div className="grid gap-4 md:grid-cols-3">
        <div className="rounded-lg border border-line p-3 text-sm">
          <p className="label">Contact</p>
          <p className="mt-2 flex items-center gap-1.5 text-ink">
            <UserRound className="size-3.5 text-ink-3" /> {c.contact_name}
          </p>
          <a href={`mailto:${c.contact_email}`} className="mt-1 flex items-center gap-1.5 truncate text-ink-2 hover:underline">
            <Mail className="size-3.5 text-ink-3" /> {c.contact_email}
          </a>
          {c.contact_phone && (
            <p className="mt-1 flex items-center gap-1.5 text-ink-2">
              <Phone className="size-3.5 text-ink-3" /> {c.contact_phone}
            </p>
          )}
        </div>
        <div className="rounded-lg border border-line p-3 text-sm">
          <p className="label">Contract</p>
          <p className="mt-2 font-mono text-lg font-semibold text-ink">{eur(c.contract_value_eur)}</p>
          <p className="text-xs text-ink-3">per year · {c.sla_response_min} min response SLA</p>
        </div>
        <div className="rounded-lg border border-line p-3 text-sm">
          <p className="label">Monitored scope</p>
          <div className="mt-2 flex flex-wrap gap-1">
            {c.zones.map((z) => (
              <Badge key={z} tone="info">
                {z}
              </Badge>
            ))}
            {assets.map((a) => (
              <span key={a.name} className="rounded bg-surface-3 px-1.5 py-0.5 font-mono text-[11px] text-ink-2" title={a.ip ?? ""}>
                {a.name}
              </span>
            ))}
            {!c.zones.length && !assets.length && <span className="text-xs text-ink-3">Nothing monitored yet</span>}
          </div>
        </div>
      </div>

      {c.notes && <p className="rounded-lg bg-surface-2 p-3 text-sm text-ink-2">{c.notes}</p>}

      <div>
        <p className="label">Security incidents affecting this client · 30 days</p>
        {incidents.length ? (
          <table className="mt-2 w-full text-sm">
            <tbody>
              {(allIncidents ? incidents : incidents.slice(0, 8)).map((i) => (
                <IncidentRow key={i.incident_id} i={i} clientId={c.client_id} canOperate={canOperate} />
              ))}
            </tbody>
          </table>
        ) : null}
        {incidents.length > 8 && (
          <button type="button" className={clsx(btnGhost, "mt-2")} onClick={() => setAllIncidents((v) => !v)}>
            {allIncidents ? "Show fewer" : `Show all ${incidents.length}`}
          </button>
        )}
        {incidents.length ? null : (
          <p className="mt-2 text-sm text-ink-3">No incident concerned this client in the last 30 days.</p>
        )}
      </div>

      <div>
        <p className="label">Contact history</p>
        {canOperate && (
          <form
            className="mt-2 flex gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              if (summary.trim().length >= 2) log.mutate();
            }}
          >
            <select aria-label="Interaction type" className={clsx(field, "w-40")} value={kind} onChange={(e) => setKind(e.target.value as CrmKind)}>
              {KINDS.map((k) => (
                <option key={k} value={k}>
                  {k.replaceAll("_", " ").toLowerCase()}
                </option>
              ))}
            </select>
            <input
              aria-label="Interaction summary"
              className={field}
              maxLength={500}
              placeholder="What was discussed?"
              value={summary}
              onChange={(e) => setSummary(e.target.value)}
            />
            <button type="submit" className={btnPrimary} disabled={log.isPending || summary.trim().length < 2}>
              Log
            </button>
          </form>
        )}
        {log.isError && <p className="mt-1 text-xs text-incident">{(log.error as Error).message}</p>}
        <ol className="mt-3 space-y-2">
          {interactions.map((e) => (
            <li key={e.interaction_id} className="flex gap-3 rounded-lg border border-line px-3 py-2 text-sm">
              <Badge tone={e.kind === "INCIDENT_NOTICE" ? "incident" : "neutral"}>{e.kind.replaceAll("_", " ")}</Badge>
              <div className="min-w-0 flex-1">
                <p className="text-ink">{e.summary}</p>
                <p className="text-[11px] text-ink-3">
                  {when(e.ts)} · {e.author}
                  {e.incident_id && <> · incident {e.incident_id}</>}
                </p>
              </div>
            </li>
          ))}
          {!interactions.length && <p className="text-sm text-ink-3">No contact logged yet.</p>}
        </ol>
      </div>

      <AnimatePresence>
        {editing && <ClientForm initial={c} catalog={catalog} onClose={() => setEditing(false)} onSaved={() => setEditing(false)} />}
      </AnimatePresence>
    </div>
  );
}

// ------------------------------------------------------------------ page
export function Clients() {
  const me = useQuery({ queryKey: ["me"], queryFn: api.me });
  const list = useQuery({ queryKey: ["crm", "clients"], queryFn: api.crmClients, refetchInterval: 5000 });
  const catalog = useQuery({ queryKey: ["crm", "catalog"], queryFn: api.crmCatalog, staleTime: Infinity });
  const [params, setParams] = useSearchParams();
  const [creating, setCreating] = useState(false);
  const [filter, setFilter] = useState("");
  const canOperate = me.data?.role === "operator";
  const clients = list.data?.clients ?? [];
  const shown = clients.filter((c) => `${c.name} ${c.sector} ${c.contact_name}`.toLowerCase().includes(filter.toLowerCase()));
  const selected = Number(params.get("id")) || clients.find((c) => c.health === "critical")?.client_id || clients[0]?.client_id;
  const k = list.data?.kpis;
  const select = (id: number) => setParams({ id: String(id) }, { replace: true });

  return (
    <div className="space-y-6">
      <motion.div initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }}>
        <p className="label">Business · CRM</p>
        <h1 className="mt-1 text-2xl font-semibold tracking-tight">Clients</h1>
        <p className="mt-1 max-w-3xl text-sm text-ink-2">
          The customers of this managed SOC. Each client owns network zones and hosts of the lab; every incident that targets them,
          or comes from one of their hosts, appears on their account in real time, so the team knows who to call, within which SLA,
          and keeps a record of every contact.
        </p>
      </motion.div>

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Kpi label="Active clients" value={k?.active ?? "—"} hint={`${k?.clients ?? 0} accounts in total`} tone="ok" />
        <Kpi
          label="Affected right now"
          value={k?.affected_now ?? "—"}
          hint="clients with an open incident"
          tone={k?.affected_now ? "incident" : "ok"}
        />
        <Kpi label="Contract value" value={k ? eur(k.contract_value_eur) : "—"} hint="active clients, per year" tone="info" />
        <Kpi label="Pipeline" value={k ? eur(k.pipeline_value_eur) : "—"} hint={`${k?.prospects ?? 0} prospects`} tone="ml" />
      </div>

      <div className="grid gap-6 xl:grid-cols-[minmax(0,5fr)_minmax(0,7fr)]">
        <Panel
          title="Accounts"
          action={
            canOperate && (
              <button type="button" className={btnPrimary} onClick={() => setCreating(true)}>
                <Plus className="size-3.5" /> New client
              </button>
            )
          }
        >
          <input
            aria-label="Search clients"
            placeholder="Search by name, sector or contact"
            className={clsx(field, "mb-3")}
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
          />
          {list.isError && <p className="text-sm text-incident">{(list.error as Error).message}</p>}
          <ul className="space-y-2">
            {shown.map((c) => (
              <li key={c.client_id}>
                <button
                  type="button"
                  onClick={() => select(c.client_id)}
                  className={clsx(
                    "w-full rounded-lg border px-3 py-2.5 text-left transition-colors",
                    c.client_id === selected ? "border-ok bg-ok-dim/30" : "border-line hover:bg-surface-2",
                  )}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="flex min-w-0 items-center gap-2 font-medium text-ink">
                      <Building2 className="size-4 shrink-0 text-ink-3" />
                      <span className="truncate">{c.name}</span>
                    </span>
                    <HealthBadge health={c.health} />
                  </div>
                  <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-ink-3">
                    <Badge tone={TIER_TONE[c.tier]}>{c.tier}</Badge>
                    <Badge tone={STATUS_TONE[c.status]}>{c.status}</Badge>
                    <span>
                      <span className={clsx("font-mono font-semibold", c.open_incidents ? "text-incident" : "text-ink-2")}>
                        {c.open_incidents}
                      </span>{" "}
                      open · {c.incidents_30d} in 30 d
                    </span>
                    <span>last contact {ago(c.last_contact_at)}</span>
                  </div>
                </button>
              </li>
            ))}
            {list.isSuccess && !shown.length && <p className="text-sm text-ink-3">No client matches.</p>}
          </ul>
        </Panel>

        <Panel>
          {selected ? (
            <ClientDetail
              key={selected}
              id={selected}
              canOperate={canOperate}
              catalog={catalog.data}
              onDeleted={() => setParams({}, { replace: true })}
            />
          ) : (
            <p className="text-sm text-ink-3">Select a client.</p>
          )}
        </Panel>
      </div>

      <AnimatePresence>
        {creating && (
          <ClientForm
            catalog={catalog.data}
            onClose={() => setCreating(false)}
            onSaved={(c) => {
              setCreating(false);
              select(c.client_id);
            }}
          />
        )}
      </AnimatePresence>
    </div>
  );
}
