import { useQuery } from "@tanstack/react-query";
import clsx from "clsx";
import { motion } from "framer-motion";
import { useState } from "react";

import { EventFeed } from "../components/topology/EventFeed";
import { FabricMap } from "../components/topology/FabricMap";
import { FaultPanel } from "../components/topology/FaultPanel";
import { ProbeChart } from "../components/topology/ProbeChart";
import { Badge, Kpi, Panel, StatusDot, type Tone } from "../components/ui";
import { api, type Fault, type LinkInfo, type SwitchInfo, type Topology as Topo } from "../lib/api";

function bps(v: number): string {
  if (v >= 1e6) return `${(v / 1e6).toFixed(1)} Mb/s`;
  if (v >= 1e3) return `${(v / 1e3).toFixed(1)} kb/s`;
  return `${Math.round(v)} b/s`;
}

const PATHS = [
  { key: "t1->t2", label: "t1 → t2 (core)", routed: false },
  { key: "u1->web1", label: "u1 → web1 (via r1)", routed: true },
  { key: "ext1->web1", label: "ext1 → web1 (via r1)", routed: true },
];

const STATUS_TONE: Record<Topo["controller_status"], Tone> = { online: "ok", stale: "pending", offline: "incident" };

function Legend() {
  const item = (style: string, label: string) => (
    <span className="flex items-center gap-1.5">
      <span className={clsx("inline-block h-0 w-6 border-t-2", style)} />
      {label}
    </span>
  );
  return (
    <div className="flex flex-wrap items-center gap-4 text-[11px] text-ink-3">
      {item("border-brand", "watched path")}
      {item("border-ok/60", "carrying traffic")}
      {item("border-dashed border-slate-400", "standby")}
      {item("border-dashed border-pending", "hold-down")}
      {item("border-dashed border-incident", "down")}
    </div>
  );
}

function portPeer(t: Topo, sw: string, port: number): string {
  const link = t.links?.find(
    (l) => (l.a.switch === sw && l.a.port === port) || (l.b.switch === sw && l.b.port === port),
  );
  if (link) {
    const peer = link.a.switch === sw ? link.b : link.a;
    return `${peer.switch}:${peer.port}${link.state === "disabled" ? " (disabled)" : ""}`;
  }
  const host = t.hosts?.find((h) => h.switch === sw && h.port === port);
  if (host) return host.name;
  return sw === "s2" && port === 3 ? "r1 trunk" : "—";
}

function SwitchDetail({ sw, topo }: { sw: SwitchInfo; topo: Topo }) {
  return (
    <div className="space-y-3 text-sm">
      <div className="flex items-center justify-between">
        <span className="font-mono text-lg font-semibold">{sw.name}</span>
        <Badge tone={sw.connected ? "ok" : "incident"}>{sw.connected ? "CONNECTED" : "DOWN"}</Badge>
      </div>
      <dl className="grid grid-cols-2 gap-x-3 gap-y-1 text-xs">
        <dt className="text-ink-3">DPID</dt>
        <dd className="font-mono">{sw.dpid}</dd>
        <dt className="text-ink-3">Telemetry</dt>
        <dd>{sw.telemetry}</dd>
        <dt className="text-ink-3">Flows</dt>
        <dd className="font-mono">
          {Object.entries(sw.flows)
            .map(([k, v]) => `${k} ${v}`)
            .join(" · ") || "—"}
        </dd>
        <dt className="text-ink-3">Port audit</dt>
        <dd>
          {sw.port_audit && !sw.port_audit.missing.length && !sw.port_audit.unexpected.length
            ? "matches inventory"
            : sw.port_audit
              ? `missing ${sw.port_audit.missing.join(",") || "—"} · extra ${sw.port_audit.unexpected.join(",") || "—"}`
              : "—"}
        </dd>
      </dl>
      <table className="w-full text-xs">
        <thead className="text-left text-ink-3">
          <tr>
            <th className="py-1 font-medium">Port</th>
            <th className="font-medium">Peer</th>
            <th className="font-medium">State</th>
            <th className="text-right font-medium">RX</th>
            <th className="text-right font-medium">TX</th>
          </tr>
        </thead>
        <tbody className="font-mono">
          {sw.ports.map((p) => (
            <tr key={p.no} className="border-t border-line">
              <td className="py-1">{p.no}</td>
              <td className="text-ink-2">{portPeer(topo, sw.name, p.no)}</td>
              <td className={p.up ? "text-ok" : "text-incident"}>{p.up ? "up" : "down"}</td>
              <td className="text-right">{bps(p.rx_bps)}</td>
              <td className="text-right">{bps(p.tx_bps)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function LinkDetail({ link }: { link: LinkInfo }) {
  const tone: Tone = link.state === "up" ? "ok" : link.state === "down" ? "incident" : "pending";
  return (
    <div className="space-y-2 text-sm">
      <div className="flex items-center justify-between">
        <span className="font-mono text-lg font-semibold">{link.id}</span>
        <Badge tone={tone}>{link.state.toUpperCase()}</Badge>
      </div>
      <dl className="grid grid-cols-2 gap-x-3 gap-y-1 text-xs">
        <dt className="text-ink-3">Endpoints</dt>
        <dd className="font-mono">
          {link.a.switch}:{link.a.port} ↔ {link.b.switch}:{link.b.port}
        </dd>
        <dt className="text-ink-3">Cost</dt>
        <dd className="font-mono">{link.cost}</dd>
        <dt className="text-ink-3">Role</dt>
        <dd>{link.in_use ? "carrying forwarding trees" : "standby"}</dd>
        <dt className="text-ink-3">Throughput</dt>
        <dd className="font-mono">{bps(link.bps)}</dd>
      </dl>
    </div>
  );
}

function FaultHistory({ faults }: { faults: Fault[] }) {
  if (!faults.length) return <p className="text-sm text-ink-3">No fault injected yet.</p>;
  return (
    <table className="w-full text-xs">
      <thead className="text-left text-ink-3">
        <tr>
          <th className="py-1 font-medium">Fault</th>
          <th className="font-medium">By</th>
          <th className="text-right font-medium">Lost</th>
          <th className="text-right font-medium">Outage</th>
        </tr>
      </thead>
      <tbody>
        {[...faults].reverse().map((f) => (
          <tr key={f.id} className="border-t border-line">
            <td className="py-1.5">
              <span className="font-mono font-semibold">{f.target}</span>{" "}
              <span className="text-ink-3">{f.kind.replace("_", " ")}</span>
              {!f.restored_at && (
                <Badge tone="incident">
                  <StatusDot tone="incident" pulse /> active
                </Badge>
              )}
            </td>
            <td className="text-ink-2">{f.actor}</td>
            {f.impact && f.impact.sent > 0 ? (
              <>
                <td className="text-right font-mono">{`${f.impact.lost}/${f.impact.sent}`}</td>
                <td className={clsx("text-right font-mono", f.impact.lost ? "text-pending" : "text-ok")}>
                  {`${f.impact.outage_ms} ms`}
                </td>
              </>
            ) : (
              <td colSpan={2} className="text-right text-[11px] text-ink-3" title="Older than the 10-minute probe buffer">
                out of window
              </td>
            )}
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function summarize(t: Topo) {
  const sw = t.switches ?? [];
  const links = (t.links ?? []).filter((l) => l.state !== "disabled");
  const path = t.paths?.["t1->t2"];
  return {
    switchesUp: sw.filter((s) => s.connected).length,
    switches: sw.length,
    linksUp: links.filter((l) => l.state === "up").length,
    links: links.length,
    path: path ? path.map((h) => h.switch).join(" → ") : "unreachable",
    viaBackup: !!path?.some((h) => h.switch === "s6"),
    flowMods: t.controller?.counters.flow_mods ?? 0,
  };
}

export function Topology() {
  const me = useQuery({ queryKey: ["me"], queryFn: api.me });
  const topo = useQuery({ queryKey: ["topology"], queryFn: api.topology, refetchInterval: 2000 });
  const audit = useQuery({ queryKey: ["audit"], queryFn: api.audit, refetchInterval: 10_000 });
  const [selected, setSelected] = useState<string | null>("s0");
  const [pathKey, setPathKey] = useState("t1->t2");

  const t = topo.data;
  const s = t ? summarize(t) : null;
  const selSwitch = t?.switches?.find((x) => x.name === selected);
  const selLink = t?.links?.find((x) => x.id === selected);

  return (
    <div className="space-y-6">
      <motion.div
        initial={{ opacity: 0, y: 6 }}
        animate={{ opacity: 1, y: 0 }}
        className="flex flex-wrap items-end justify-between gap-4"
      >
        <div>
          <p className="label">Network · Phases 1–2</p>
          <h1 className="mt-1 text-2xl font-semibold tracking-tight">Live topology</h1>
          <p className="mt-1 max-w-2xl text-sm text-ink-2">
            Seven Open vSwitch bridges driven by the OS-Ken controller over OpenFlow 1.3. Paths are
            precomputed shortest-path trees: core <span className="font-mono">s0</span> is preferred
            (cost 1), <span className="font-mono">s6</span> takes over on failure (cost 10).
          </p>
        </div>
        {t && (
          <div className="flex flex-wrap gap-2">
            <Badge tone={STATUS_TONE[t.controller_status]}>
              <StatusDot tone={STATUS_TONE[t.controller_status]} pulse={t.controller_status === "online"} />
              Controller {t.controller_status}
            </Badge>
            <Badge tone={t.lab_status === "online" ? "ok" : "incident"}>Lab agent {t.lab_status}</Badge>
          </div>
        )}
      </motion.div>

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Kpi
          label="Switches connected"
          tone={s && s.switchesUp === s.switches ? "ok" : "incident"}
          value={s ? `${s.switchesUp} / ${s.switches}` : "…"}
          hint="OpenFlow 1.3 · fail-mode secure"
        />
        <Kpi
          label="Inter-switch links up"
          tone={s && s.linksUp === s.links ? "ok" : "pending"}
          value={s ? `${s.linksUp} / ${s.links}` : "…"}
          hint="Dual-homed access layer"
        />
        <Kpi
          label="Path t1 → t2"
          tone={s?.viaBackup ? "pending" : s?.path === "unreachable" ? "incident" : "ok"}
          value={<span className="text-xl">{s?.path ?? "…"}</span>}
          hint={s?.viaBackup ? "Failover: routed via backup core" : "Preferred core"}
        />
        <Kpi
          label="Flow-mods sent"
          tone="info"
          value={s ? s.flowMods.toLocaleString() : "…"}
          hint={t?.controller ? `hold-down ${t.controller.hold_down_s}s · diff-based updates` : undefined}
        />
      </div>

      {topo.isError && <Panel>Unable to load the topology: {(topo.error as Error).message}</Panel>}

      {t?.switches && (
        <>
          <Panel
            title={
              <span className="flex items-center gap-3">
                Fabric
                <span className="flex rounded-lg bg-surface-3 p-0.5 text-[11px] font-medium">
                  {PATHS.map((p) => (
                    <button
                      key={p.key}
                      type="button"
                      onClick={() => setPathKey(p.key)}
                      className={clsx(
                        "rounded-md px-2.5 py-1 transition-colors",
                        pathKey === p.key ? "bg-surface text-ink shadow-sm" : "text-ink-3 hover:text-ink",
                      )}
                    >
                      {p.label}
                    </button>
                  ))}
                </span>
              </span>
            }
            action={<Legend />}
          >
            <FabricMap topo={t} pathKey={pathKey} selected={selected} onSelect={setSelected} />
            <p className="mt-2 font-mono text-[11px] text-ink-3">
              {pathKey}: {(t.paths?.[pathKey] ?? []).map((h) => h.switch).join(" → ") || "unreachable"}
              {PATHS.find((p) => p.key === pathKey)?.routed && "  (hairpin on s2 through r1, then filtered by nftables)"}
            </p>
          </Panel>
          <div className="grid gap-6 xl:grid-cols-3">
            <Panel title="Selection">
              {selSwitch ? (
                <SwitchDetail sw={selSwitch} topo={t} />
              ) : selLink ? (
                <LinkDetail link={selLink} />
              ) : (
                <p className="text-sm text-ink-3">Click a switch or a link on the map.</p>
              )}
            </Panel>
            <Panel title="Fault injection">
              <FaultPanel topo={t} canOperate={me.data?.role === "operator"} />
            </Panel>
            <Panel title="Measured fault impact">
              <FaultHistory faults={t.lab?.faults ?? []} />
            </Panel>
            <Panel title="Continuous probe · core reachability" className="xl:col-span-2">
              <ProbeChart />
            </Panel>
            <Panel title="Audit trail">
              {audit.data?.length ? (
                <ul className="space-y-2 text-xs">
                  {audit.data.slice(0, 10).map((a) => (
                    <li key={a.ts + a.action} className="flex items-baseline justify-between gap-2">
                      <span>
                        <span className="font-semibold">{a.actor}</span>{" "}
                        <span className="font-mono text-ink-2">{a.action}</span>{" "}
                        <span className="font-mono">{a.target}</span>
                      </span>
                      <span className="font-mono text-[10px] text-ink-3">{a.ts.slice(11, 19)}</span>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="text-sm text-ink-3">No operator action recorded yet.</p>
              )}
            </Panel>
            <Panel title="Controller events" className="xl:col-span-3">
              <EventFeed events={t.events ?? []} />
            </Panel>
          </div>
        </>
      )}
    </div>
  );
}
