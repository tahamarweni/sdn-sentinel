import { useQuery } from "@tanstack/react-query";
import ReactECharts from "echarts-for-react";
import { useMemo } from "react";

import { api } from "../../lib/api";
import { Badge, StatusDot } from "../ui";

/** Live RTT of the continuous t1 -> t2 probe (5 samples/s); lost samples in red. */
export function ProbeChart({ name = "core", seconds = 120 }: { name?: string; seconds?: number }) {
  const q = useQuery({
    queryKey: ["probe", name, seconds],
    queryFn: () => api.probe(name, seconds),
    refetchInterval: 2000,
  });

  const option = useMemo(() => {
    const series = q.data?.series ?? [];
    const rtt = series.map(([t, v]) => [t * 1000, v]);
    const lost = series.filter(([, v]) => v === null).map(([t]) => [t * 1000, 0]);
    return {
      animation: false,
      grid: { left: 44, right: 12, top: 14, bottom: 26 },
      tooltip: {
        trigger: "axis",
        valueFormatter: (v: number | null) => (v === null || v === undefined ? "lost" : `${v.toFixed(3)} ms`),
      },
      xAxis: {
        type: "time",
        axisLine: { lineStyle: { color: "#cbd4e1" } },
        axisLabel: { color: "#64748b", fontSize: 10, hideOverlap: true },
        splitLine: { show: false },
      },
      yAxis: {
        type: "value",
        name: "ms",
        nameTextStyle: { color: "#64748b", fontSize: 10 },
        axisLabel: { color: "#64748b", fontSize: 10 },
        splitLine: { lineStyle: { color: "#eef2f7" } },
      },
      series: [
        {
          name: "RTT",
          type: "line",
          data: rtt,
          showSymbol: false,
          connectNulls: false,
          lineStyle: { color: "#0d9488", width: 1.5 },
          areaStyle: { color: "rgba(13,148,136,0.08)" },
        },
        {
          name: "Lost",
          type: "scatter",
          data: lost,
          symbolSize: 7,
          itemStyle: { color: "#be123c" },
        },
      ],
    };
  }, [q.data]);

  const s = q.data?.summary;
  return (
    <div>
      <div className="mb-2 flex flex-wrap items-center gap-2 text-xs text-ink-2">
        {s ? (
          <>
            <Badge tone={s.reachable ? "ok" : "incident"}>
              <StatusDot tone={s.reachable ? "ok" : "incident"} pulse={s.reachable} />
              {s.src} → {s.dst} {s.reachable ? "reachable" : "unreachable"}
            </Badge>
            <span className="font-mono">avg {s.avg_rtt_30s_ms?.toFixed(3) ?? "—"} ms</span>
            <span className="text-ink-3">·</span>
            <span className="font-mono">loss {s.loss_30s_pct ?? "—"}% (30 s)</span>
            <span className="text-ink-3">·</span>
            <span>{Math.round(1 / s.interval_s)} probes/s</span>
          </>
        ) : (
          <span className="text-ink-3">{q.isError ? "Probe unavailable" : "Loading probe…"}</span>
        )}
      </div>
      <ReactECharts option={option} style={{ height: 180 }} notMerge lazyUpdate />
    </div>
  );
}
