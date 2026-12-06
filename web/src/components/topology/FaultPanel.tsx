import { useMutation, useQueryClient } from "@tanstack/react-query";
import clsx from "clsx";
import { Lock, Power, PowerOff, Unplug } from "lucide-react";
import { useState } from "react";

import { api, type Topology } from "../../lib/api";

type Pending = { kind: "link" | "switch"; id: string; state: "up" | "down" } | null;

/** Operator-only fault injection. Every action is confirmed, then audited server-side. */
export function FaultPanel({ topo, canOperate }: { topo: Topology; canOperate: boolean }) {
  const qc = useQueryClient();
  const [pending, setPending] = useState<Pending>(null);
  const [error, setError] = useState<string | null>(null);

  const run = useMutation({
    mutationFn: (p: NonNullable<Pending>) =>
      p.kind === "link" ? api.setLink(p.id, p.state) : api.setSwitch(p.id, p.state),
    onSuccess: () => {
      setError(null);
      void qc.invalidateQueries({ queryKey: ["topology"] });
      void qc.invalidateQueries({ queryKey: ["audit"] });
    },
    onError: (e: Error) => setError(e.message),
    onSettled: () => setPending(null),
  });

  if (!canOperate) {
    return (
      <div className="flex items-start gap-3 rounded-lg bg-surface-2 p-4 text-sm text-ink-2">
        <Lock className="mt-0.5 size-4 shrink-0 text-ink-3" />
        <p>
          Fault injection is reserved for <strong>operators</strong>. Your session is read-only: you see
          every failure, reroute and measurement live as operators trigger them.
        </p>
      </div>
    );
  }

  const lab = topo.lab;
  const links = (topo.links ?? []).filter((l) => l.state !== "disabled");
  const switches = topo.switches ?? [];

  const confirm = (p: NonNullable<Pending>) => setPending(p);

  return (
    <div className="space-y-4">
      <div>
        <p className="label mb-2">Switches</p>
        <div className="grid grid-cols-4 gap-2">
          {switches.map((s) => {
            const up = lab?.switches[s.name] ?? s.connected;
            return (
              <button
                key={s.name}
                type="button"
                disabled={run.isPending}
                onClick={() => confirm({ kind: "switch", id: s.name, state: up ? "down" : "up" })}
                className={clsx(
                  "flex items-center justify-center gap-1.5 rounded-md border px-2 py-1.5 font-mono text-xs font-semibold transition-colors",
                  up
                    ? "border-line-strong bg-surface text-ink hover:border-incident/50 hover:text-incident"
                    : "border-incident/40 bg-incident-dim text-incident hover:bg-incident/15",
                )}
                title={up ? `Fail ${s.name}` : `Restore ${s.name}`}
              >
                {up ? <Power className="size-3" /> : <PowerOff className="size-3" />}
                {s.name}
              </button>
            );
          })}
        </div>
      </div>
      <div>
        <p className="label mb-2">Links</p>
        <div className="grid grid-cols-2 gap-2">
          {links.map((l) => {
            const up = lab?.links[l.id] ?? l.state !== "down";
            return (
              <button
                key={l.id}
                type="button"
                disabled={run.isPending}
                onClick={() => confirm({ kind: "link", id: l.id, state: up ? "down" : "up" })}
                className={clsx(
                  "flex items-center justify-between rounded-md border px-2.5 py-1.5 font-mono text-xs transition-colors",
                  up
                    ? "border-line bg-surface text-ink-2 hover:border-incident/50 hover:text-incident"
                    : "border-incident/40 bg-incident-dim text-incident",
                )}
              >
                <span className="flex items-center gap-1.5">
                  <Unplug className="size-3" />
                  {l.id}
                </span>
                <span className="text-[10px]">{up ? "cut" : "restore"}</span>
              </button>
            );
          })}
        </div>
      </div>

      {pending && (
        <div className="rounded-lg border border-pending/40 bg-pending-dim/60 p-3 text-sm">
          <p className="text-ink">
            {pending.state === "down" ? "Inject failure on " : "Restore "}
            <strong className="font-mono">{pending.id}</strong>?{" "}
            {pending.kind === "switch" && pending.state === "down" && (
              <span className="text-ink-2">
                All its ports go down and it loses the controller (non-destructive).
              </span>
            )}
          </p>
          <div className="mt-2 flex gap-2">
            <button
              type="button"
              onClick={() => run.mutate(pending)}
              disabled={run.isPending}
              className="rounded-md bg-ink px-3 py-1.5 text-xs font-semibold text-white hover:bg-ink-2"
            >
              {run.isPending ? "Applying…" : "Confirm"}
            </button>
            <button
              type="button"
              onClick={() => setPending(null)}
              className="rounded-md border border-line-strong bg-surface px-3 py-1.5 text-xs font-semibold text-ink-2"
            >
              Cancel
            </button>
          </div>
        </div>
      )}
      {error && <p className="text-xs text-incident">{error}</p>}
      <p className="text-[11px] text-ink-3">Every action is recorded in the audit trail with your identity.</p>
    </div>
  );
}
