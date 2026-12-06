import { useQuery } from "@tanstack/react-query";
import clsx from "clsx";
import ReactECharts from "echarts-for-react";
import { motion } from "framer-motion";
import { useMemo, useState } from "react";

import { Badge, Kpi, Panel, StatusDot, type Tone } from "../components/ui";
import { api, type SwitchInfo, type Telemetry, type Topology } from "../lib/api";

const FRESH_TONE: Record<SwitchInfo["telemetry"], Tone> = { fresh: "ok", stale: "pending", offline: "incident" };
const PALETTE = ["#0d9488", "#6366f1", "#d97706", "#2563eb", "#db2777", "#16a34a", "#7c3aed"];

function bps(v: number | null | undefined): string {
  if (v === null || v === undefined) return "—";
  if (v >= 1e9) return `${(v / 1e9).toFixed(2)} Gb/s`;
  if (v >= 1e6) return `${(v / 1e6).toFixed(2)} Mb/s`;
  if (v >= 1e3) return `${(v / 1e3).toFixed(1)} kb/s`;
  return `${v.toFixed(0)} b/s`;
}

const num = (v: number | undefined) => (v === undefined ? "—" : v.toLocaleString());

function ThroughputChart({ t, field }: { t: Telemetry; field: "series" | "mirror" }) {
  const option = useMemo(() => {
    const source: Record<string, number[][]> = field === "series" ? t.series : t.mirror;
    const entries = Object.entries(source).sort(([a], [b]) => a.localeCompare(b));
    return {
      animation: false,
      useUTC: true, // same clock as the tables (UTC)
      grid: { left: 64, right: 12, top: 28, bottom: 24 },
      legend: { top: 0, textStyle: { fontSize: 10, color: "#64748b" }, itemWidth: 12, itemHeight: 8 },
      tooltip: { trigger: "axis", valueFormatter: (v: number) => bps(v) },
      xAxis: { type: "time", splitNumber: field === "mirror" ? 4 : 10, axisLabel: { color: "#64748b", fontSize: 10, hideOverlap: true }, axisLine: { lineStyle: { color: "#cbd4e1" } } },
      yAxis: {
        type: "value",
        axisLabel: { color: "#64748b", fontSize: 10, formatter: (v: number) => bps(v) },
        splitLine: { lineStyle: { color: "#eef2f7" } },
      },
      series: entries.map(([sw, pts], i) => ({
        name: field === "series" ? sw : `${sw} → mir-${sw}`,
        type: "line",
        showSymbol: false,
        lineStyle: { width: 1.4 },
        itemStyle: { color: PALETTE[i % PALETTE.length] },
        // tx of all forwarding ports = what the switch delivered
        data: pts.map((p) => [p[0]! * 1000, field === "series" ? p[2] : p[1]]),
      })),
    };
  }, [t, field]);
  return <ReactECharts option={option} style={{ height: 240 }} notMerge />;
}

function portLink(topo: Topology, sw: string, no: number) {
  return topo.links?.find((l) => (l.a.switch === sw && l.a.port === no) || (l.b.switch === sw && l.b.port === no));
}

function portPeer(topo: Topology, sw: string, no: number): string {
  const link = topo.links?.find((l) => (l.a.switch === sw && l.a.port === no) || (l.b.switch === sw && l.b.port === no));
  if (link) {
    const other = link.a.switch === sw ? link.b : link.a;
    return `${other.switch}:${other.port}`;
  }
  const host = topo.hosts?.find((h) => h.switch === sw && h.port === no);
  if (host) return host.name;
  return "";
}

function SwitchPorts({ sw, topo }: { sw: SwitchInfo; topo: Topology }) {
  return (
    <table className="w-full text-xs">
      <thead>
        <tr className="text-left text-[10px] uppercase tracking-wider text-ink-3">
          {["Port", "Kind", "Peer", "State", "RX", "TX", "RX pkts", "TX pkts", "Drops", "Errors"].map((h) => (
            <th key={h} className="pb-1.5 pr-2 font-semibold">
              {h}
            </th>
          ))}
        </tr>
      </thead>
      <tbody>
        {sw.ports.map((p) => (
          <tr key={p.no} className="border-t border-line">
            <td className="py-1 pr-2 font-mono">{p.no}</td>
            <td className="py-1 pr-2">{p.kind ?? "—"}</td>
            <td className="py-1 pr-2 font-mono">{p.kind === "mirror" ? `GRE → VM2` : portPeer(topo, sw.name, p.no) || (p.kind === "router" ? "r1 (trunk)" : "—")}</td>
            <td className="py-1 pr-2">
              {!p.up && portLink(topo, sw.name, p.no)?.state === "disabled" ? (
                <span className="text-ink-3" title="link disabled in the inventory (optional core interconnect)">
                  <StatusDot tone="neutral" /> disabled
                </span>
              ) : (
                <>
                  <StatusDot tone={p.up ? "ok" : "incident"} /> {p.up ? "up" : "down"}
                </>
              )}
            </td>
            <td className="py-1 pr-2 font-mono">{bps(p.rx_bps)}</td>
            <td className="py-1 pr-2 font-mono">{bps(p.tx_bps)}</td>
            <td className="py-1 pr-2 font-mono">{num(p.rx_packets)}</td>
            <td className="py-1 pr-2 font-mono">{num(p.tx_packets)}</td>
            <td className={clsx("py-1 pr-2 font-mono", (p.rx_dropped ?? 0) + (p.tx_dropped ?? 0) > 0 && "text-pending")}>
              {num((p.rx_dropped ?? 0) + (p.tx_dropped ?? 0))}
            </td>
            <td className="py-1 font-mono">{num((p.rx_errors ?? 0) + (p.tx_errors ?? 0))}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

const OWNERS = ["forwarding", "arp", "security", "monitoring", "mitigation", "test", "table_miss", "foreign"];

export function NetworkTraffic() {
  const topo = useQuery({ queryKey: ["topology"], queryFn: api.topology, refetchInterval: 2000 });
  const [minutes, setMinutes] = useState(30);
  const tele = useQuery({ queryKey: ["telemetry", minutes], queryFn: () => api.telemetry(minutes), refetchInterval: 10_000 });
  const [selected, setSelected] = useState("s0");
  const t = topo.data;
  const switches = t?.switches ?? [];
  const fresh = switches.filter((s) => s.telemetry === "fresh").length;
  const sel = switches.find((s) => s.name === selected);
  const totalRules = switches.reduce((a, s) => a + Object.values(s.flows ?? {}).reduce((x, y) => x + y, 0), 0);
  const edgeTx = switches
    .flatMap((s) => s.ports.filter((p) => p.kind === "host" || p.kind === "router"))
    .reduce((a, p) => a + p.tx_bps, 0);
  const drops = tele.data?.drops.reduce((a, d) => a + d.rx + d.tx, 0) ?? 0;

  return (
    <div className="space-y-6">
      <motion.div initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }}>
        <p className="label">Telemetry · Phase 4</p>
        <h1 className="mt-1 text-2xl font-semibold tracking-tight">OpenFlow &amp; traffic</h1>
        <p className="mt-1 max-w-3xl text-sm text-ink-2">
          The controller polls PortStats and FlowStats from every switch every 5 s (multipart replies, counter resets
          clamped). A switch whose last sample is older than 2.5 intervals is STALE, and OFFLINE when disconnected. The
          collector keeps 24 h of history. These are OpenFlow counters: they are independent from the packet copies sent
          to the IDS.
        </p>
      </motion.div>

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Kpi
          label="Telemetry freshness"
          tone={switches.length && fresh === switches.length ? "ok" : "pending"}
          value={t?.switches ? `${fresh} / ${switches.length} fresh` : "…"}
          hint={`polled every ${5} s · stale after 12.5 s`}
        />
        <Kpi label="Delivered to hosts and r1" tone="info" value={<span className="text-xl">{bps(edgeTx)}</span>} hint="sum of access and trunk port TX" />
        <Kpi label="OpenFlow rules installed" tone="info" value={totalRules.toLocaleString()} hint="all tables, all switches (FlowStats)" />
        <Kpi label={`Port drops · ${minutes} min`} tone={drops ? "pending" : "ok"} value={drops.toLocaleString()} hint="rx + tx dropped counters" />
      </div>

      <Panel
        title="Throughput per switch (TX of forwarding ports)"
        action={
          <span className="flex rounded-lg bg-surface-3 p-0.5 text-[11px] font-medium">
            {[15, 60, 360, 1440].map((m) => (
              <button
                key={m}
                type="button"
                onClick={() => setMinutes(m)}
                className={clsx("rounded-md px-2.5 py-1", minutes === m ? "bg-surface text-ink shadow-sm" : "text-ink-3 hover:text-ink")}
              >
                {m < 60 ? `${m} min` : `${m / 60} h`}
              </button>
            ))}
          </span>
        }
      >
        {tele.data ? <ThroughputChart t={tele.data} field="series" /> : <p className="text-sm text-ink-3">{tele.isError ? (tele.error as Error).message : "Loading…"}</p>}
      </Panel>

      <Panel title="Switches">
        <div className="overflow-x-auto">
          <table className="w-full min-w-[900px] text-xs">
            <thead>
              <tr className="text-left text-[10px] uppercase tracking-wider text-ink-3">
                {["Switch", "DPID", "Role", "Telemetry", "Last sample (UTC)", "Ports up", "Rules by subsystem", "Packets matched (T0 / T10)"].map((h) => (
                  <th key={h} className="pb-1.5 pr-3 font-semibold">
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {switches.map((s) => (
                <tr
                  key={s.name}
                  onClick={() => setSelected(s.name)}
                  className={clsx("cursor-pointer border-t border-line hover:bg-surface-3", selected === s.name && "bg-surface-3")}
                >
                  <td className="py-1.5 pr-3 font-mono font-semibold">{s.name}</td>
                  <td className="py-1.5 pr-3 font-mono text-ink-3">{s.dpid}</td>
                  <td className="py-1.5 pr-3">{s.role}</td>
                  <td className="py-1.5 pr-3">
                    <Badge tone={FRESH_TONE[s.telemetry]}>
                      <StatusDot tone={FRESH_TONE[s.telemetry]} pulse={s.telemetry === "fresh"} />
                      {s.telemetry}
                    </Badge>
                  </td>
                  <td className="py-1.5 pr-3 font-mono">
                    {s.stats_observed_at?.slice(11, 23) ?? "—"}
                    {s.stats_age_s != null && <span className="text-ink-3"> ({s.stats_age_s.toFixed(1)} s)</span>}
                  </td>
                  <td className="py-1.5 pr-3 font-mono">
                    {s.ports.filter((p) => p.up).length}/{s.ports.length}
                  </td>
                  <td className="py-1.5 pr-3">
                    {OWNERS.filter((o) => s.flows?.[o]).map((o) => (
                      <span key={o} className="mr-1.5 whitespace-nowrap">
                        <span className="text-ink-3">{o}</span> <span className="font-mono">{s.flows[o]}</span>
                      </span>
                    ))}
                  </td>
                  <td className="py-1.5 font-mono">
                    {num(s.flow_stats?.["table:0"]?.packets)} / {num(s.flow_stats?.["table:10"]?.packets)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>

      <div className="grid gap-6 xl:grid-cols-5">
        <Panel title={`Ports · ${selected}`} className="xl:col-span-3">
          {sel && t ? <SwitchPorts sw={sel} topo={t} /> : <p className="text-sm text-ink-3">Select a switch.</p>}
        </Panel>
        <Panel title="Mirror volume to the IDS (GRE)" className="xl:col-span-2">
          {tele.data ? <ThroughputChart t={tele.data} field="mirror" /> : <p className="text-sm text-ink-3">Loading…</p>}
          <p className="mt-2 text-[11px] text-ink-3">
            TX of the mirror tunnel port on each core. When <span className="font-mono">s0</span> fails, the copies move to{" "}
            <span className="font-mono">s6</span> together with the traffic.
          </p>
        </Panel>
      </div>
    </div>
  );
}
