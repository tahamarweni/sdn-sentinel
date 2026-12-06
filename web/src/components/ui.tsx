import clsx from "clsx";
import type { ReactNode } from "react";

export type Tone = "ok" | "pending" | "incident" | "ml" | "info" | "neutral";

const toneClasses: Record<Tone, string> = {
  ok: "bg-ok-dim text-ok ring-ok/20",
  pending: "bg-pending-dim text-pending ring-pending/20",
  incident: "bg-incident-dim text-incident ring-incident/20",
  ml: "bg-ml-dim text-ml ring-ml/20",
  info: "bg-info-dim text-info ring-info/20",
  neutral: "bg-surface-3 text-ink-2 ring-line-strong",
};

export function Badge({ tone = "neutral", children }: { tone?: Tone; children: ReactNode }) {
  return (
    <span
      className={clsx(
        "inline-flex items-center gap-1.5 rounded-md px-2 py-0.5 text-[11px] font-semibold tracking-wide ring-1 ring-inset",
        toneClasses[tone],
      )}
    >
      {children}
    </span>
  );
}

const dotColor: Record<Tone, string> = {
  ok: "bg-ok",
  pending: "bg-pending",
  incident: "bg-incident",
  ml: "bg-ml",
  info: "bg-info",
  neutral: "bg-ink-3",
};

export function StatusDot({ tone, pulse = false }: { tone: Tone; pulse?: boolean }) {
  return (
    <span className="relative inline-flex size-2.5">
      {pulse && (
        <span
          className={clsx("absolute inset-0 rounded-full", dotColor[tone])}
          style={{ animation: "pulse-ring 1.8s ease-out infinite" }}
        />
      )}
      <span className={clsx("relative inline-flex size-2.5 rounded-full", dotColor[tone])} />
    </span>
  );
}

export function Panel({
  title,
  action,
  children,
  className,
}: {
  title?: ReactNode;
  action?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={clsx("panel", className)}>
      {title && (
        <header className="panel-header">
          <h2 className="text-sm font-semibold text-ink">{title}</h2>
          {action}
        </header>
      )}
      <div className="p-5">{children}</div>
    </section>
  );
}

export function Kpi({
  label,
  value,
  hint,
  tone = "neutral",
}: {
  label: string;
  value: ReactNode;
  hint?: ReactNode;
  tone?: Tone;
}) {
  return (
    <div className="panel relative overflow-hidden p-5">
      <div
        className={clsx("absolute inset-x-0 top-0 h-px", {
          "bg-gradient-to-r from-transparent via-ok/70 to-transparent": tone === "ok",
          "bg-gradient-to-r from-transparent via-pending/70 to-transparent": tone === "pending",
          "bg-gradient-to-r from-transparent via-incident/70 to-transparent": tone === "incident",
          "bg-gradient-to-r from-transparent via-ml/70 to-transparent": tone === "ml",
          "bg-gradient-to-r from-transparent via-info/70 to-transparent": tone === "info",
          "bg-gradient-to-r from-transparent via-line-strong to-transparent": tone === "neutral",
        })}
      />
      <p className="label">{label}</p>
      <p className="mt-2 font-mono text-2xl font-semibold tabular-nums text-ink">{value}</p>
      {hint && <p className="mt-1 text-xs text-ink-3">{hint}</p>}
    </div>
  );
}
