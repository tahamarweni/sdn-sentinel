import { useQuery } from "@tanstack/react-query";
import clsx from "clsx";
import { LogOut, ShieldCheck } from "lucide-react";
import type { ReactNode } from "react";
import { NavLink } from "react-router-dom";

import { api, type Principal } from "../lib/api";
import { MODULES } from "../modules";
import { Badge, StatusDot } from "./ui";

function Brand() {
  return (
    <div className="flex items-center gap-3 px-5 py-5">
      <img src="/favicon.svg" alt="" className="size-8" />
      <div className="leading-tight">
        <p className="text-sm font-semibold tracking-tight text-ink">SDN Sentinel</p>
        <p className="text-[11px] text-ink-3">Security Operations</p>
      </div>
    </div>
  );
}

function Sidebar() {
  // Pending approvals are visible from every page (spec 8.4: visual notification).
  const pending = useQuery({
    queryKey: ["incidents", "badge"],
    queryFn: () => api.incidents("open"),
    refetchInterval: 5000,
    select: (d) => d.counts.pending_approval,
  });
  return (
    <aside className="hidden w-64 shrink-0 flex-col border-r border-line bg-surface lg:flex">
      <Brand />
      <nav className="flex-1 space-y-0.5 px-3" aria-label="Modules">
        {MODULES.map((m) => (
          <NavLink
            key={m.id}
            to={m.path}
            end={m.path === "/"}
            className={({ isActive }) =>
              clsx(
                "group flex items-center gap-3 rounded-lg px-3 py-2 text-sm transition-colors",
                isActive
                  ? "bg-ok-dim/60 font-medium text-ok shadow-[inset_2px_0_0_var(--color-brand)]"
                  : "text-ink-2 hover:bg-surface-3 hover:text-ink",
              )
            }
          >
            <m.icon className="size-4 shrink-0 opacity-80" />
            <span className="flex-1">{m.title}</span>
            {!m.live && <span className="text-[10px] font-medium text-ink-3">P{m.phase}</span>}
            {m.id === "incidents" && !!pending.data && (
              <span
                aria-label={`${pending.data} pending approval`}
                className="rounded-full bg-pending px-1.5 text-[10px] font-bold text-white"
              >
                {pending.data}
              </span>
            )}
          </NavLink>
        ))}
      </nav>
      <div className="m-3 rounded-lg border border-line bg-surface-2 p-3 text-[11px] leading-relaxed text-ink-3">
        <div className="mb-1 flex items-center gap-1.5 font-semibold text-ink-2">
          <ShieldCheck className="size-3.5 text-ok" /> Zero-trust access
        </div>
        TLS · Cognito SSO · role-based access. Lab servers have no public IP.
      </div>
    </aside>
  );
}

function UserMenu({ me, logoutUrl }: { me: Principal; logoutUrl?: string }) {
  return (
    <div className="flex items-center gap-3">
      <Badge tone={me.role === "operator" ? "ok" : "info"}>
        {me.role === "operator" ? "OPERATOR" : "VIEWER · READ-ONLY"}
      </Badge>
      <div className="hidden text-right leading-tight sm:block">
        <p className="text-sm font-medium text-ink">{me.username}</p>
        <p className="text-[11px] text-ink-3">{me.groups.join(", ")}</p>
      </div>
      <div className="grid size-9 place-items-center rounded-full bg-ok-dim font-semibold uppercase text-ok ring-1 ring-ok/20">
        {me.username.slice(0, 2)}
      </div>
      {logoutUrl && (
        <a
          href={logoutUrl}
          className="rounded-lg p-2 text-ink-3 transition-colors hover:bg-surface-2 hover:text-incident"
          title="Sign out"
          aria-label="Sign out"
        >
          <LogOut className="size-4" />
        </a>
      )}
    </div>
  );
}

export function Layout({ children }: { children: ReactNode }) {
  const me = useQuery({ queryKey: ["me"], queryFn: api.me, staleTime: 60_000 });
  const platform = useQuery({ queryKey: ["platform"], queryFn: api.platform, refetchInterval: 10_000 });

  return (
    <div className="flex h-full">
      <Sidebar />
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex h-16 shrink-0 items-center justify-between gap-4 border-b border-line bg-surface/90 px-6 backdrop-blur">
          <div className="flex items-center gap-2 text-sm text-ink-2">
            <StatusDot tone={platform.isError ? "incident" : platform.data ? "ok" : "pending"} pulse={!!platform.data} />
            <span>
              {platform.isError ? "API unreachable" : platform.data ? "Platform online" : "Connecting…"}
            </span>
            {platform.data && (
              <span className="hidden font-mono text-xs text-ink-3 md:inline">
                · v{platform.data.version} · {platform.data.environment}
              </span>
            )}
          </div>
          {me.data && <UserMenu me={me.data} logoutUrl={platform.data?.logout_url} />}
        </header>
        <main className="grid-bg min-h-0 flex-1 overflow-y-auto">
          <div className="mx-auto max-w-[1500px] px-6 py-8">{children}</div>
        </main>
      </div>
    </div>
  );
}
