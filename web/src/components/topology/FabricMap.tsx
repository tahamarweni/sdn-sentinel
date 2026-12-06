import {
  Background,
  BackgroundVariant,
  Controls,
  Handle,
  MarkerType,
  Position,
  ReactFlow,
  type Edge,
  type Node,
  type NodeProps,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import clsx from "clsx";
import { Router } from "lucide-react";
import { useMemo } from "react";

import type { HostInfo, LinkInfo, SwitchInfo, Topology, ZoneInfo } from "../../lib/api";

// ------------------------------------------------------------------ layout
const ACCESS_X = (i: number) => i * 236;
const CORE_POS: Record<string, { x: number; y: number }> = {
  s0: { x: ACCESS_X(1) - 10, y: 0 },
  s6: { x: ACCESS_X(3) + 10, y: 0 },
};
const ACCESS_Y = 200;
const ZONE_Y = 340;

type ZoneTone = { ring: string; chip: string; dot: string };
const NEUTRAL_TONE: ZoneTone = { ring: "border-slate-200", chip: "bg-slate-100 text-slate-700", dot: "bg-slate-500" };

export const ZONE_TONE: Record<string, ZoneTone> = {
  USERS: { ring: "border-sky-200", chip: "bg-sky-50 text-sky-800", dot: "bg-sky-500" },
  SERVERS: { ring: "border-violet-200", chip: "bg-violet-50 text-violet-800", dot: "bg-violet-500" },
  DMZ: { ring: "border-amber-200", chip: "bg-amber-50 text-amber-800", dot: "bg-amber-500" },
  ADMIN: { ring: "border-emerald-200", chip: "bg-emerald-50 text-emerald-800", dot: "bg-emerald-500" },
  EXTERNAL: { ring: "border-rose-200", chip: "bg-rose-50 text-rose-800", dot: "bg-rose-500" },
  TEST: { ring: "border-slate-200", chip: "bg-slate-100 text-slate-700", dot: "bg-slate-500" },
};

// ------------------------------------------------------------------ nodes
type SwitchData = { sw: SwitchInfo; selected: boolean; onPath: boolean };
type ZoneData = { zone: ZoneInfo; hosts: HostInfo[]; router: boolean; selectedHost?: string };

function fmtFlows(flows: Record<string, number>): number {
  return Object.values(flows).reduce((a, b) => a + b, 0);
}

function SwitchNode({ data }: NodeProps<Node<SwitchData>>) {
  const { sw, selected, onPath } = data;
  const down = !sw.connected;
  return (
    <div
      className={clsx(
        "w-[168px] rounded-xl border bg-surface px-3.5 py-3 shadow-[var(--shadow-card)] transition-all",
        down && "border-incident/60 bg-incident-dim/50",
        !down && onPath && "border-brand/70 ring-2 ring-brand/15",
        !down && !onPath && "border-line-strong",
        selected && "ring-2 ring-info/40",
      )}
    >
      <Handle type="target" position={Position.Top} className="!size-1.5 !border-0 !bg-line-strong" />
      <div className="flex items-center justify-between">
        <span className="font-mono text-[15px] font-semibold text-ink">{sw.name}</span>
        <span
          className={clsx(
            "rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wider",
            sw.role === "core" ? "bg-ink text-white" : "bg-surface-3 text-ink-2",
          )}
        >
          {sw.role}
        </span>
      </div>
      <p className="mt-0.5 truncate text-[11px] text-ink-3">{sw.description}</p>
      <div className="mt-2 flex items-center justify-between text-[11px]">
        <span className={clsx("flex items-center gap-1.5 font-medium", down ? "text-incident" : "text-ok")}>
          <span className={clsx("size-2 rounded-full", down ? "bg-incident" : "bg-ok")} />
          {down ? "DOWN" : "connected"}
        </span>
        <span className="font-mono text-ink-3">{down ? "—" : `${fmtFlows(sw.flows)} flows`}</span>
      </div>
      <Handle type="source" position={Position.Bottom} className="!size-1.5 !border-0 !bg-line-strong" />
    </div>
  );
}

function ZoneNode({ data }: NodeProps<Node<ZoneData>>) {
  const { zone, hosts, router, selectedHost } = data;
  const tone = ZONE_TONE[zone.name] ?? NEUTRAL_TONE;
  return (
    <div className={clsx("w-[200px] rounded-xl border-2 border-dashed bg-surface/90 p-2.5", tone.ring)}>
      <Handle type="target" position={Position.Top} className="!size-1.5 !border-0 !bg-line-strong" />
      <div className={clsx("flex items-center justify-between rounded-md px-2 py-1", tone.chip)}>
        <span className="text-[11px] font-bold tracking-wide">{zone.name}</span>
        <span className="font-mono text-[10px]">VLAN {zone.vlan}</span>
      </div>
      <p className="mt-1 px-1 font-mono text-[10px] text-ink-3">
        {zone.subnet}
        {zone.simulated && " · simulated"}
      </p>
      <ul className="mt-1.5 space-y-1">
        {hosts.map((h) => (
          <li
            key={h.name}
            className={clsx(
              "flex items-center justify-between rounded-md px-2 py-1 text-[11px]",
              selectedHost === h.name ? "bg-brand/10 ring-1 ring-brand/40" : "bg-surface-2",
            )}
          >
            <span className="flex items-center gap-1.5">
              <span className={clsx("size-1.5 rounded-full", h.attached ? ZONE_TONE[h.zone]?.dot ?? "bg-ok" : "bg-incident")} />
              <span className="font-mono font-semibold text-ink">{h.name}</span>
            </span>
            <span className="flex items-center gap-1 font-mono text-ink-3">
              {h.zone === "TEST" && (
                <span className="rounded bg-slate-200 px-1 text-[9px] font-semibold text-slate-700">PROBE</span>
              )}
              {h.ip}
            </span>
          </li>
        ))}
        {router && (
          <li className="flex items-center justify-between rounded-md border border-dashed border-line-strong px-2 py-1 text-[11px] text-ink-3">
            <span className="flex items-center gap-1.5 font-mono font-semibold">
              <Router className="size-3" /> r1
            </span>
            <span>802.1Q trunk</span>
          </li>
        )}
      </ul>
    </div>
  );
}


const nodeTypes = { switch: SwitchNode, zone: ZoneNode };

// ------------------------------------------------------------------ edges
export function linksOnPath(topo: Topology, key: string): Set<string> {
  const hops = topo.paths?.[key];
  const out = new Set<string>();
  if (!hops || !topo.links) return out;
  for (let i = 0; i < hops.length - 1; i++) {
    const a = hops[i]!.switch;
    const b = hops[i + 1]!.switch;
    const lk = topo.links.find(
      (l) => (l.a.switch === a && l.b.switch === b) || (l.a.switch === b && l.b.switch === a),
    );
    if (lk) out.add(lk.id);
  }
  return out;
}

function edgeStyle(link: LinkInfo, onPath: boolean): Partial<Edge> {
  if (link.state === "disabled")
    return { style: { stroke: "#cbd4e1", strokeWidth: 1, strokeDasharray: "2 6", opacity: 0.6 } };
  if (link.state === "down")
    return { style: { stroke: "#be123c", strokeWidth: 2, strokeDasharray: "6 5" }, animated: false };
  if (link.state === "settling")
    return { style: { stroke: "#b45309", strokeWidth: 2, strokeDasharray: "4 4" } };
  if (onPath)
    return {
      style: { stroke: "#0d9488", strokeWidth: 3.5 },
      animated: true,
      markerEnd: { type: MarkerType.ArrowClosed, color: "#0d9488", width: 14, height: 14 },
    };
  if (link.in_use) return { style: { stroke: "#0f766e", strokeWidth: 2, opacity: 0.55 } };
  return { style: { stroke: "#94a3b8", strokeWidth: 1.5, strokeDasharray: "5 5" } };
}

// ------------------------------------------------------------------ component
export function FabricMap({
  topo,
  pathKey,
  selected,
  onSelect,
}: {
  topo: Topology;
  pathKey: string;
  selected: string | null;
  onSelect: (id: string) => void;
}) {
  const { nodes, edges } = useMemo(() => {
    const switches = topo.switches ?? [];
    const access = switches.filter((s) => s.role === "access");
    const pathLinks = linksOnPath(topo, pathKey);
    const pathSwitches = new Set((topo.paths?.[pathKey] ?? []).map((h) => h.switch));
    const nodes: Node[] = [];
    for (const sw of switches) {
      const idx = access.findIndex((a) => a.name === sw.name);
      const position = sw.role === "core" ? CORE_POS[sw.name] ?? { x: 0, y: 0 } : { x: ACCESS_X(idx), y: ACCESS_Y };
      nodes.push({
        id: sw.name,
        type: "switch",
        position,
        data: { sw, selected: selected === sw.name, onPath: pathSwitches.has(sw.name) },
        draggable: false,
      });
    }
    const hosts = topo.hosts ?? [];
    access.forEach((sw, idx) => {
      const zones = (topo.zones ?? []).filter((z) => z.access_switch === sw.name);
      for (const zone of zones) {
        const zoneHosts = hosts.filter(
          (h) => h.switch === sw.name && (h.zone === zone.name || topo.zones?.find((z) => z.name === h.zone)?.diagnostic),
        );
        nodes.push({
          id: `zone-${zone.name}`,
          type: "zone",
          position: { x: ACCESS_X(idx) - 16, y: ZONE_Y },
          data: { zone, hosts: zoneHosts, router: sw.name === "s2" },
          draggable: false,
        });
      }
    });

    const edges: Edge[] = (topo.links ?? []).map((l) => {
      const core = topo.switches?.find((s) => s.name === l.a.switch)?.role === "core" ? l.a : l.b;
      const acc = core === l.a ? l.b : l.a;
      return {
        id: l.id,
        source: core.switch,
        target: acc.switch,
        type: "straight",
        ...edgeStyle(l, pathLinks.has(l.id)),
        ...(l.a.switch === "s0" && l.b.switch === "s6" ? { hidden: true } : {}),
      };
    });
    for (const n of nodes.filter((n) => n.type === "zone")) {
      const sw = (n.data as ZoneData).zone.access_switch!;
      edges.push({
        id: `${sw}-${n.id}`,
        source: sw,
        target: n.id,
        type: "straight",
        style: { stroke: "#cbd4e1", strokeWidth: 1.5 },
      });
    }
    return { nodes, edges };
  }, [topo, pathKey, selected]);

  return (
    <div className="h-[600px] w-full overflow-hidden rounded-lg border border-line bg-surface-2">
      <ReactFlow
        nodes={nodes}
        edges={edges}
        nodeTypes={nodeTypes}
        fitView
        fitViewOptions={{ padding: 0.08 }}
        proOptions={{ hideAttribution: true }}
        nodesConnectable={false}
        elementsSelectable
        onNodeClick={(_, n) => n.type === "switch" && onSelect(n.id)}
        onEdgeClick={(_, e) => !e.id.includes("zone") && onSelect(e.id)}
        minZoom={0.4}
        maxZoom={1.6}
      >
        <Background variant={BackgroundVariant.Dots} gap={18} size={1} color="#d5dce6" />
        <Controls showInteractive={false} position="bottom-right" />
      </ReactFlow>
    </div>
  );
}
