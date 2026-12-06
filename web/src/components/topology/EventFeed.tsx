import clsx from "clsx";
import { AnimatePresence, motion } from "framer-motion";

import type { NetEvent } from "../../lib/api";

const SEVERITY: Record<NetEvent["severity"], string> = {
  info: "bg-info",
  warning: "bg-pending",
  critical: "bg-incident",
};

function time(ts: string): string {
  return ts.slice(11, 23);
}

/** Controller event timeline, newest first. */
export function EventFeed({ events, limit = 14 }: { events: NetEvent[]; limit?: number }) {
  const items = [...events].reverse().slice(0, limit);
  if (!items.length) return <p className="text-sm text-ink-3">No events yet.</p>;
  return (
    <ol className="relative space-y-3 border-l border-line pl-4">
      <AnimatePresence initial={false}>
        {items.map((e) => (
          <motion.li
            key={`${e.ts}-${e.kind}-${e.message}`}
            initial={{ opacity: 0, x: -6 }}
            animate={{ opacity: 1, x: 0 }}
            className="relative"
          >
            <span
              className={clsx(
                "absolute -left-[21px] top-1.5 size-2.5 rounded-full ring-4 ring-surface",
                SEVERITY[e.severity],
              )}
            />
            <div className="flex items-baseline justify-between gap-2">
              <span className="font-mono text-[11px] font-semibold text-ink">{e.kind}</span>
              <span className="font-mono text-[10px] text-ink-3">{time(e.ts)}</span>
            </div>
            <p className="text-xs text-ink-2">{e.message}</p>
            {e.since_detect_ms !== undefined && (
              <p className="mt-0.5 text-[11px] font-medium text-ok">
                rerouted {e.since_detect_ms} ms after detection · {e.flow_changes} rules
              </p>
            )}
            {e.paths &&
              Object.entries(e.paths).slice(0, 1).map(([k, v]) => (
                <p key={k} className="mt-0.5 font-mono text-[10px] text-ink-3">
                  {k}: {v.before.join("→") || "none"} ⇒ {v.after.join("→") || "none"}
                </p>
              ))}
          </motion.li>
        ))}
      </AnimatePresence>
    </ol>
  );
}
