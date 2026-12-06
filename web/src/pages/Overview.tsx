import { useQuery } from "@tanstack/react-query";
import { motion } from "framer-motion";
import { ArrowUpRight, CircleDashed } from "lucide-react";
import { Link } from "react-router-dom";

import { Badge, Kpi, Panel, StatusDot } from "../components/ui";
import { api } from "../lib/api";
import { MODULES } from "../modules";

function formatUptime(s: number): string {
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  return h > 0 ? `${h}h ${m}m` : `${m}m ${Math.floor(s % 60)}s`;
}

export function Overview() {
  const me = useQuery({ queryKey: ["me"], queryFn: api.me });
  const platform = useQuery({ queryKey: ["platform"], queryFn: api.platform, refetchInterval: 10_000 });
  const topo = useQuery({ queryKey: ["topology"], queryFn: api.topology, refetchInterval: 5000 });
  const sw = topo.data?.switches ?? [];
  const up = sw.filter((x) => x.connected).length;
  const path = topo.data?.paths?.["t1->t2"]?.map((h) => h.switch).join(" → ");
  const liveCount = MODULES.filter((m) => m.live).length;

  return (
    <div className="space-y-8">
      <motion.div initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.35 }}>
        <p className="label">Overview</p>
        <h1 className="mt-1 text-2xl font-semibold tracking-tight">
          Welcome{me.data ? `, ${me.data.username}` : ""}
        </h1>
        <p className="mt-1 max-w-2xl text-sm text-ink-2">
          Segmented, self-healing SDN with an integrated SOC. Every figure on this platform comes from
          live services or recorded experiments — nothing is simulated without a <Badge>DEMO</Badge> label.
        </p>
      </motion.div>

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Kpi
          label="API"
          tone={platform.data ? "ok" : platform.isError ? "incident" : "pending"}
          value={platform.data ? "Online" : platform.isError ? "Down" : "…"}
          hint={platform.data ? `uptime ${formatUptime(platform.data.uptime_s)}` : undefined}
        />
        <Kpi
          label="SDN fabric"
          tone={!sw.length ? "pending" : up === sw.length ? "ok" : "incident"}
          value={sw.length ? `${up} / ${sw.length} switches` : topo.isError ? "Unavailable" : "…"}
          hint={path ? `t1 → t2 via ${path}` : `controller ${topo.data?.controller_status ?? "…"}`}
        />
        <Kpi label="Modules live" tone="ml" value={`${liveCount} / ${MODULES.length}`} hint="Delivered phase by phase" />
        <Kpi
          label="Your access"
          tone={me.data?.role === "operator" ? "ok" : "info"}
          value={me.data ? (me.data.role === "operator" ? "Operator" : "Viewer") : "…"}
          hint={me.data?.role === "operator" ? "Can approve actions and run scenarios" : "Read-only"}
        />
      </div>

      <Panel title="Platform modules" action={<span className="text-xs text-ink-3">Build phase shown for modules not yet live</span>}>
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-4">
          {MODULES.filter((m) => m.id !== "overview").map((m, i) => (
            <motion.div
              key={m.id}
              initial={{ opacity: 0, y: 8 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ delay: 0.04 * i, duration: 0.3 }}
            >
              <Link
                to={m.path}
                className="group flex h-full flex-col rounded-lg border border-line bg-surface-2 p-4 transition-all hover:-translate-y-0.5 hover:border-line-strong hover:bg-surface hover:shadow-[var(--shadow-raised)]"
              >
                <div className="flex items-center justify-between">
                  <m.icon className="size-5 text-ink-2" />
                  {m.live ? (
                    <Badge tone="ok"><StatusDot tone="ok" /> LIVE</Badge>
                  ) : (
                    <Badge><CircleDashed className="size-3" /> PHASE {m.phase}</Badge>
                  )}
                </div>
                <p className="mt-3 flex items-center gap-1 text-sm font-semibold text-ink">
                  {m.title}
                  <ArrowUpRight className="size-3.5 opacity-0 transition-opacity group-hover:opacity-70" />
                </p>
                <p className="mt-1 text-xs leading-relaxed text-ink-3">{m.summary}</p>
              </Link>
            </motion.div>
          ))}
        </div>
      </Panel>
    </div>
  );
}
