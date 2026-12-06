import { useQuery } from "@tanstack/react-query";
import clsx from "clsx";
import { AnimatePresence, motion } from "framer-motion";
import type { LucideIcon } from "lucide-react";
import {
  ArrowLeft,
  ArrowRight,
  BookOpen,
  ChevronLeft,
  ChevronRight,
  Clock,
  Compass,
  Download,
  ExternalLink,
  FileJson,
  FileText,
  Images,
  Layers,
  ListTree,
  Maximize2,
  Printer,
  Scale,
  Search,
  TextSearch,
  Wrench,
  X,
} from "lucide-react";
import { useEffect, useMemo, useRef, useState, type MouseEvent as ReactMouseEvent, type ReactNode } from "react";
import { Link, useLocation, useNavigate, useParams, useSearchParams } from "react-router-dom";

import { Badge, Kpi, Panel } from "../components/ui";
import { api, ApiError, type DocAsset, type DocMeta, type DocSearchResult } from "../lib/api";

// Documentation module (phase 7). Everything here is served by the API from the
// release that is running: documents rendered server-side, figures, screenshots
// and the evidence files behind every number in the reports.

const CATEGORY_ICON: Record<string, LucideIcon> = { start: Compass, design: Layers, operations: Wrench, decisions: Scale };

function fmtBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(n < 10 * 1024 ? 1 : 0)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

function fmtDate(iso: string): string {
  return new Date(iso).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" });
}

function useDebounced<T>(value: T, ms: number): T {
  const [v, setV] = useState(value);
  useEffect(() => {
    const t = setTimeout(() => setV(value), ms);
    return () => clearTimeout(t);
  }, [value, ms]);
  return v;
}

function usePageTitle(title: string | undefined) {
  useEffect(() => {
    const previous = document.title;
    if (title) document.title = `${title} · SDN Sentinel`;
    return () => {
      document.title = previous;
    };
  }, [title]);
}

function Highlight({ text, query }: { text: string; query: string }) {
  const terms = query.split(/\s+/).filter((t) => t.length > 1);
  if (!terms.length) return <>{text}</>;
  const re = new RegExp(`(${terms.map((t) => t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|")})`, "gi");
  return (
    <>
      {text.split(re).map((part, i) =>
        i % 2 ? (
          <mark key={i} className="doc-mark">
            {part}
          </mark>
        ) : (
          part
        ),
      )}
    </>
  );
}

// ------------------------------------------------------------------ search box
function SearchBox({ value, onChange, onSubmit, compact = false }: { value: string; onChange: (v: string) => void; onSubmit?: () => void; compact?: boolean }) {
  const ref = useRef<HTMLInputElement>(null);
  useEffect(() => {
    // "/" focuses the search from anywhere on the page, as in most documentation sites.
    const onKey = (e: KeyboardEvent) => {
      const t = e.target as HTMLElement;
      if (e.key === "/" && !["INPUT", "TEXTAREA", "SELECT"].includes(t.tagName) && !t.isContentEditable) {
        e.preventDefault();
        ref.current?.focus();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);
  return (
    <form
      role="search"
      onSubmit={(e) => {
        e.preventDefault();
        onSubmit?.();
      }}
      className={clsx("relative", compact ? "w-full sm:w-72" : "w-full")}
    >
      <Search className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-ink-3" />
      <input
        ref={ref}
        type="search"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder="Search the documentation"
        aria-label="Search the documentation"
        className={clsx(
          "w-full rounded-lg border border-line bg-surface pl-9 pr-10 text-sm text-ink shadow-[var(--shadow-card)] outline-none transition placeholder:text-ink-3 focus:border-brand focus:ring-2 focus:ring-brand/20",
          compact ? "h-9" : "h-11",
        )}
      />
      <kbd className="pointer-events-none absolute right-3 top-1/2 -translate-y-1/2 rounded border border-line bg-surface-2 px-1.5 font-mono text-[11px] text-ink-3">
        /
      </kbd>
    </form>
  );
}

// ------------------------------------------------------------------ lightbox
function Lightbox({ items, index, onIndex, onClose }: { items: DocAsset[]; index: number; onIndex: (i: number) => void; onClose: () => void }) {
  const item = items[index];
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
      if (e.key === "ArrowRight" && index < items.length - 1) onIndex(index + 1);
      if (e.key === "ArrowLeft" && index > 0) onIndex(index - 1);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [index, items.length, onClose, onIndex]);
  if (!item) return null;
  return (
    <motion.div
      className="fixed inset-0 z-50 flex flex-col bg-ink/85 backdrop-blur-sm"
      initial={{ opacity: 0 }}
      animate={{ opacity: 1 }}
      exit={{ opacity: 0 }}
      role="dialog"
      aria-modal="true"
      aria-label={item.title}
      onClick={onClose}
    >
      <div className="flex items-center justify-between gap-4 px-6 py-4 text-white" onClick={(e) => e.stopPropagation()}>
        <div className="min-w-0">
          <p className="truncate text-sm font-semibold">{item.title}</p>
          {item.caption && <p className="truncate text-xs text-white/70">{item.caption}</p>}
        </div>
        <div className="flex shrink-0 items-center gap-2">
          {items.length > 1 && (
            <span className="font-mono text-xs text-white/70">
              {index + 1} / {items.length}
            </span>
          )}
          <a href={item.url} target="_blank" rel="noreferrer" className="rounded-lg p-2 text-white/80 hover:bg-white/10 hover:text-white" title="Open full size">
            <Maximize2 className="size-4" />
          </a>
          <button type="button" onClick={onClose} className="rounded-lg p-2 text-white/80 hover:bg-white/10 hover:text-white" aria-label="Close">
            <X className="size-5" />
          </button>
        </div>
      </div>
      <div className="relative flex min-h-0 flex-1 items-center justify-center px-16 pb-8">
        {index > 0 && (
          <button
            type="button"
            aria-label="Previous"
            onClick={(e) => {
              e.stopPropagation();
              onIndex(index - 1);
            }}
            className="absolute left-4 rounded-full bg-white/10 p-2.5 text-white hover:bg-white/20"
          >
            <ChevronLeft className="size-6" />
          </button>
        )}
        <motion.img
          key={item.url}
          src={item.url}
          alt={item.title}
          initial={{ opacity: 0, scale: 0.98 }}
          animate={{ opacity: 1, scale: 1 }}
          transition={{ duration: 0.18 }}
          className="max-h-full max-w-full rounded-lg bg-white object-contain shadow-2xl"
          onClick={(e) => e.stopPropagation()}
        />
        {index < items.length - 1 && (
          <button
            type="button"
            aria-label="Next"
            onClick={(e) => {
              e.stopPropagation();
              onIndex(index + 1);
            }}
            className="absolute right-4 rounded-full bg-white/10 p-2.5 text-white hover:bg-white/20"
          >
            <ChevronRight className="size-6" />
          </button>
        )}
      </div>
    </motion.div>
  );
}

function useLightbox() {
  const [state, setState] = useState<{ items: DocAsset[]; index: number } | null>(null);
  const node = (
    <AnimatePresence>
      {state && (
        <Lightbox
          items={state.items}
          index={state.index}
          onIndex={(index) => setState((s) => (s ? { ...s, index } : s))}
          onClose={() => setState(null)}
        />
      )}
    </AnimatePresence>
  );
  return { open: (items: DocAsset[], index: number) => setState({ items, index }), node };
}

// ------------------------------------------------------------------ hub pieces
function DocCard({ doc, featured = false }: { doc: DocMeta; featured?: boolean }) {
  const Icon = CATEGORY_ICON[doc.category] ?? FileText;
  return (
    <Link
      to={`/docs/${doc.id}`}
      className={clsx(
        "panel group flex flex-col p-5 transition hover:-translate-y-0.5 hover:border-brand/40 hover:shadow-[var(--shadow-raised)]",
        featured && "relative overflow-hidden",
      )}
    >
      {featured && <div className="absolute inset-x-0 top-0 h-0.5 bg-gradient-to-r from-brand/0 via-brand to-brand/0" />}
      <div className="flex items-start gap-3">
        <span className={clsx("grid size-9 shrink-0 place-items-center rounded-lg", featured ? "bg-ok-dim text-ok" : "bg-surface-3 text-ink-2")}>
          <Icon className="size-4.5" />
        </span>
        <div className="min-w-0">
          <h3 className="font-semibold leading-snug text-ink group-hover:text-ok">{doc.title}</h3>
          <p className="mt-1 line-clamp-3 text-sm leading-relaxed text-ink-2">{doc.summary}</p>
        </div>
      </div>
      <div className="mt-auto flex flex-wrap items-center gap-x-4 gap-y-1 pt-4 text-xs text-ink-3">
        <span className="inline-flex items-center gap-1">
          <Clock className="size-3.5" />
          {doc.reading_min} min read
        </span>
        <span className="inline-flex items-center gap-1">
          <ListTree className="size-3.5" />
          {doc.sections} sections
        </span>
        <span>Updated {fmtDate(doc.updated_at)}</span>
        <ArrowRight className="ml-auto size-4 text-ink-3 transition group-hover:translate-x-0.5 group-hover:text-ok" />
      </div>
    </Link>
  );
}

function Gallery({ items, kind, onOpen }: { items: DocAsset[]; kind: "diagrams" | "screenshots"; onOpen: (i: number) => void }) {
  return (
    <div className={clsx("grid gap-4", kind === "diagrams" ? "sm:grid-cols-2 xl:grid-cols-3" : "sm:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-4")}>
      {items.map((it, i) => (
        <button
          key={it.name}
          type="button"
          onClick={() => onOpen(i)}
          className="group overflow-hidden rounded-xl border border-line bg-surface text-left shadow-[var(--shadow-card)] transition hover:-translate-y-0.5 hover:border-brand/40 hover:shadow-[var(--shadow-raised)]"
        >
          <div className={clsx("relative overflow-hidden border-b border-line bg-white", kind === "diagrams" ? "aspect-[16/10]" : "aspect-[16/10]")}>
            <img
              src={it.url}
              alt={it.title}
              loading="lazy"
              className={clsx("size-full transition duration-300 group-hover:scale-[1.02]", kind === "diagrams" ? "object-contain p-2" : "object-cover object-top")}
            />
            <span className="absolute right-2 top-2 rounded-md bg-ink/70 p-1.5 text-white opacity-0 transition group-hover:opacity-100">
              <Maximize2 className="size-3.5" />
            </span>
          </div>
          <div className="p-3.5">
            <p className="text-sm font-semibold text-ink">{it.title}</p>
            {it.caption && <p className="mt-0.5 line-clamp-2 text-xs leading-relaxed text-ink-3">{it.caption}</p>}
          </div>
        </button>
      ))}
    </div>
  );
}

function SearchResults({ query }: { query: string }) {
  const q = useQuery({
    queryKey: ["doc-search", query],
    queryFn: () => api.docSearch(query),
    enabled: query.trim().length >= 2,
    staleTime: 60_000,
  });
  const groups = useMemo(() => {
    const out = new Map<string, { title: string; hits: DocSearchResult[] }>();
    for (const r of q.data?.results ?? []) {
      const g = out.get(r.doc_id) ?? { title: r.doc_title, hits: [] };
      g.hits.push(r);
      out.set(r.doc_id, g);
    }
    return [...out.entries()];
  }, [q.data]);
  if (query.trim().length < 2) return <p className="text-sm text-ink-3">Type at least two characters.</p>;
  return (
    <Panel
      title={
        <span className="inline-flex items-center gap-2">
          <TextSearch className="size-4 text-ok" /> Results for “{query}”
        </span>
      }
      action={q.data && <Badge tone={q.data.total ? "ok" : "neutral"}>{q.data.total >= 40 ? "40+" : q.data.total} matches</Badge>}
    >
      {q.isLoading && <p className="text-sm text-ink-3">Searching…</p>}
      {q.data && !q.data.total && <p className="text-sm text-ink-3">No section mentions every word of this search. Try fewer or different words.</p>}
      <div className="space-y-6">
        {groups.map(([docId, g]) => (
          <div key={docId}>
            <Link to={`/docs/${docId}`} className="inline-flex items-center gap-2 text-sm font-semibold text-ink hover:text-ok">
              <FileText className="size-4 text-ink-3" />
              {g.title}
            </Link>
            <ul className="mt-2 space-y-1.5 border-l border-line pl-4">
              {g.hits.map((r, i) => (
                <li key={i}>
                  <Link to={`/docs/${r.doc_id}${r.anchor ? `#${r.anchor}` : ""}`} className="block rounded-lg px-3 py-2 transition hover:bg-surface-2">
                    <p className="text-xs font-semibold text-ok">{r.section}</p>
                    <p className="mt-0.5 text-sm leading-relaxed text-ink-2">
                      <Highlight text={r.snippet} query={query} />
                    </p>
                  </Link>
                </li>
              ))}
            </ul>
          </div>
        ))}
      </div>
    </Panel>
  );
}

function SectionTitle({ id, icon: Icon, title, hint }: { id?: string; icon: LucideIcon; title: string; hint?: ReactNode }) {
  return (
    <div id={id} className="mb-3 flex scroll-mt-6 flex-wrap items-end justify-between gap-2">
      <h2 className="inline-flex items-center gap-2 text-base font-semibold text-ink">
        <Icon className="size-4.5 text-ok" />
        {title}
      </h2>
      {hint && <p className="text-xs text-ink-3">{hint}</p>}
    </div>
  );
}

// ------------------------------------------------------------------ hub
export function Documentation() {
  const [params, setParams] = useSearchParams();
  const [input, setInput] = useState(params.get("q") ?? "");
  const query = useDebounced(input.trim(), 250);
  const index = useQuery({ queryKey: ["docs"], queryFn: api.docs, staleTime: 60_000 });
  const coverage = useQuery({ queryKey: ["coverage"], queryFn: api.coverage, refetchInterval: 60_000 });
  const platform = useQuery({ queryKey: ["platform"], queryFn: api.platform });
  const lightbox = useLightbox();
  const location = useLocation();
  usePageTitle("Documentation");

  useEffect(() => {
    const current = params.get("q") ?? "";
    if (query === current) return;
    const next = new URLSearchParams(params);
    if (query) next.set("q", query);
    else next.delete("q");
    setParams(next, { replace: true });
  }, [query, params, setParams]);

  useEffect(() => {
    if (!location.hash || !index.data) return;
    document.getElementById(location.hash.slice(1))?.scrollIntoView({ behavior: "smooth", block: "start" });
  }, [location.hash, index.data]);

  const d = index.data;
  const cov = coverage.data;
  const validated = cov ? cov.scenarios.filter((s) => s.status === "validated").length : null;
  const evidenceBytes = d?.evidence.reduce((n, e) => n + e.bytes, 0) ?? 0;

  return (
    <div className="space-y-8">
      <motion.div initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} className="flex flex-wrap items-end justify-between gap-6">
        <div className="max-w-3xl">
          <p className="label">Platform · Phase 7</p>
          <h1 className="mt-1 text-2xl font-semibold tracking-tight">Documentation</h1>
          <p className="mt-1 text-sm text-ink-2">
            The reports, design documents, figures and evidence shipped with this release
            {platform.data && <span className="font-mono"> (v{platform.data.version})</span>}, so what you read always matches the code that is running.
            Every document is searchable and every number links back to its evidence file.
          </p>
        </div>
        <div className="w-full max-w-md">
          <SearchBox value={input} onChange={setInput} />
        </div>
      </motion.div>

      {index.isError && <Panel>Documentation is unavailable: {(index.error as Error).message}</Panel>}

      {query ? (
        <SearchResults query={query} />
      ) : (
        <>
          <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <Kpi label="Documents" value={d ? d.totals.documents : "…"} hint={d ? `${d.totals.reading_min} min of reading · ${d.totals.words.toLocaleString("en")} words` : " "} tone="ok" />
            <Kpi
              label="Scenario coverage"
              value={cov && validated !== null ? `${validated} / ${cov.scenarios.length}` : "…"}
              hint={cov ? (validated === cov.scenarios.length ? "all scenarios validated by evidence" : "see the Architecture page") : " "}
              tone={cov && validated === cov.scenarios.length ? "ok" : "pending"}
            />
            <Kpi label="Figures" value={d ? d.diagrams.length + d.screenshots.length : "…"} hint={d ? `${d.diagrams.length} architecture diagrams · ${d.screenshots.length} screenshots` : " "} tone="info" />
            <Kpi label="Evidence files" value={d ? d.evidence.length : "…"} hint={d ? `${fmtBytes(evidenceBytes)} of recorded results` : " "} tone="ml" />
          </div>

          {d?.categories.map((cat) => (
            <section key={cat.id} id={cat.id === "decisions" ? "decisions" : cat.id}>
              <SectionTitle icon={CATEGORY_ICON[cat.id] ?? FileText} title={cat.title} hint={cat.id === "start" ? "Recommended reading order: overview, final report, demo guide" : undefined} />
              <div className={clsx("grid gap-4", cat.id === "start" ? "lg:grid-cols-3" : "md:grid-cols-2 xl:grid-cols-3")}>
                {cat.documents.map((doc) => (
                  <DocCard key={doc.id} doc={doc} featured={cat.id === "start"} />
                ))}
              </div>
            </section>
          ))}

          {d && d.diagrams.length > 0 && (
            <section id="diagrams">
              <SectionTitle icon={Layers} title="Architecture diagrams" hint="Click to enlarge · ← → to browse" />
              <Gallery items={d.diagrams} kind="diagrams" onOpen={(i) => lightbox.open(d.diagrams, i)} />
            </section>
          )}

          {d && d.screenshots.length > 0 && (
            <section id="screenshots">
              <SectionTitle icon={Images} title="Platform screenshots" hint="Captured from this platform" />
              <Gallery items={d.screenshots} kind="screenshots" onOpen={(i) => lightbox.open(d.screenshots, i)} />
            </section>
          )}

          {d && d.evidence.length > 0 && (
            <section id="evidence">
              <SectionTitle icon={FileJson} title="Evidence files" hint="The recorded results behind every figure in the reports" />
              <div className="panel overflow-x-auto">
                <table className="w-full text-sm">
                  <thead>
                    <tr className="border-b border-line text-left">
                      <th className="label px-5 py-3">File</th>
                      <th className="label px-5 py-3">Content</th>
                      <th className="label px-5 py-3 text-right">Size</th>
                      <th className="label px-5 py-3">Recorded</th>
                      <th className="px-5 py-3" />
                    </tr>
                  </thead>
                  <tbody>
                    {d.evidence.map((e) => (
                      <tr key={e.name} className="border-b border-line/70 last:border-0 hover:bg-surface-2">
                        <td className="px-5 py-2.5 font-mono text-xs text-ink">{e.name}</td>
                        <td className="px-5 py-2.5 text-ink-2">{e.description || "—"}</td>
                        <td className="px-5 py-2.5 text-right font-mono text-xs tabular-nums text-ink-3">{fmtBytes(e.bytes)}</td>
                        <td className="whitespace-nowrap px-5 py-2.5 text-xs text-ink-3">{fmtDate(e.updated_at)}</td>
                        <td className="whitespace-nowrap px-5 py-2.5 text-right">
                          {!e.name.endsWith(".gz") && (
                            <a href={e.url} target="_blank" rel="noreferrer" className="mr-3 text-xs font-medium text-ok hover:underline">
                              View
                            </a>
                          )}
                          <a href={`${e.url}?download=1`} className="inline-flex items-center gap-1 text-xs font-medium text-ink-2 hover:text-ok" aria-label={`Download ${e.name}`}>
                            <Download className="size-3.5" /> Download
                          </a>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          )}

          {d?.repo_url && (
            <p className="text-center text-xs text-ink-3">
              Source code and the same documents on{" "}
              <a href={d.repo_url} target="_blank" rel="noreferrer" className="font-medium text-ok hover:underline">
                GitHub
              </a>
              .
            </p>
          )}
        </>
      )}
      {lightbox.node}
    </div>
  );
}

// ------------------------------------------------------------------ reader
function enhance(article: HTMLElement) {
  // Code blocks: language label and copy button.
  article.querySelectorAll("pre").forEach((pre) => {
    if (pre.parentElement?.classList.contains("doc-code")) return;
    const code = pre.querySelector("code");
    const lang = code?.className.match(/language-(\S+)/)?.[1] ?? "text";
    const wrap = document.createElement("div");
    wrap.className = "doc-code";
    const bar = document.createElement("div");
    bar.className = "doc-codebar";
    const label = document.createElement("span");
    label.textContent = lang;
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "doc-copy";
    btn.textContent = "Copy";
    btn.addEventListener("click", () => {
      void navigator.clipboard?.writeText(code?.textContent ?? "").then(() => {
        btn.textContent = "Copied";
        setTimeout(() => (btn.textContent = "Copy"), 1500);
      });
    });
    bar.append(label, btn);
    pre.replaceWith(wrap);
    wrap.append(bar, pre);
  });
  // Headings: a permalink that appears on hover.
  article.querySelectorAll<HTMLElement>("h2[id], h3[id], h4[id]").forEach((h) => {
    if (h.querySelector(".doc-anchor")) return;
    const a = document.createElement("a");
    a.className = "doc-anchor";
    a.href = `#${h.id}`;
    a.textContent = "#";
    a.setAttribute("aria-label", `Link to “${h.textContent ?? ""}”`);
    h.append(a);
  });
  // Evidence and repository links open in a new tab.
  article.querySelectorAll<HTMLAnchorElement>('a[href^="/api/"]').forEach((a) => {
    a.target = "_blank";
    a.rel = "noreferrer";
  });
}

export function DocReader() {
  const { id = "" } = useParams();
  const navigate = useNavigate();
  const location = useLocation();
  const doc = useQuery({ queryKey: ["doc", id], queryFn: () => api.doc(id), retry: (n, e) => !(e instanceof ApiError && e.status === 404) && n < 2 });
  const index = useQuery({ queryKey: ["docs"], queryFn: api.docs, staleTime: 60_000 });
  const articleRef = useRef<HTMLDivElement>(null);
  const [active, setActive] = useState("");
  const [progress, setProgress] = useState(0);
  const [search, setSearch] = useState("");
  const lightbox = useLightbox();
  const page = doc.data;
  usePageTitle(page?.title);

  const scrollTo = (anchor: string, smooth = true) => {
    const target = document.getElementById(anchor);
    if (target) target.scrollIntoView({ behavior: smooth ? "smooth" : "auto", block: "start" });
  };

  // Enhance the rendered document, then go to the requested section (or the top).
  useEffect(() => {
    const el = articleRef.current;
    if (!el || !page) return;
    enhance(el);
    const main = el.closest("main");
    if (location.hash) requestAnimationFrame(() => scrollTo(decodeURIComponent(location.hash.slice(1)), false));
    else main?.scrollTo({ top: 0 });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [page?.id, page?.html]);

  useEffect(() => {
    if (page && location.hash) scrollTo(decodeURIComponent(location.hash.slice(1)));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [location.hash]);

  // Scroll-spy for the outline and the reading progress bar.
  useEffect(() => {
    const el = articleRef.current;
    const main = el?.closest("main");
    if (!el || !main || !page) return;
    let frame = 0;
    const update = () => {
      frame = 0;
      const top = main.getBoundingClientRect().top;
      let current = "";
      el.querySelectorAll<HTMLElement>("h2[id], h3[id]").forEach((h) => {
        if (h.getBoundingClientRect().top - top <= 96) current = h.id;
      });
      setActive(current);
      const rect = el.getBoundingClientRect();
      const total = rect.height - main.clientHeight;
      setProgress(total > 0 ? Math.min(1, Math.max(0, (top - rect.top) / total)) : 1);
    };
    const onScroll = () => {
      if (!frame) frame = requestAnimationFrame(update);
    };
    update();
    main.addEventListener("scroll", onScroll, { passive: true });
    return () => {
      main.removeEventListener("scroll", onScroll);
      if (frame) cancelAnimationFrame(frame);
    };
  }, [page]);

  const onArticleClick = (e: ReactMouseEvent<HTMLDivElement>) => {
    const target = e.target as HTMLElement;
    const img = target.closest("img");
    if (img && !img.closest("a")) {
      lightbox.open([{ name: img.src, title: img.alt || page?.title || "Figure", caption: page?.title ?? "", url: img.src, bytes: 0 }], 0);
      return;
    }
    const a = target.closest("a");
    if (!a || e.metaKey || e.ctrlKey || e.shiftKey || e.button !== 0) return;
    const href = a.getAttribute("href") ?? "";
    if (href.startsWith("#")) {
      e.preventDefault();
      if (a.classList.contains("doc-anchor")) void navigator.clipboard?.writeText(`${window.location.origin}/docs/${id}${href}`);
      navigate({ hash: href }, { replace: true });
    } else if (href.startsWith("/docs")) {
      e.preventDefault();
      navigate(href);
    }
  };

  if (doc.isError) {
    const missing = doc.error instanceof ApiError && doc.error.status === 404;
    return (
      <div className="mx-auto max-w-xl py-16 text-center">
        <BookOpen className="mx-auto size-10 text-ink-3" />
        <h1 className="mt-4 text-xl font-semibold">{missing ? "Document not found" : "Documentation unavailable"}</h1>
        <p className="mt-2 text-sm text-ink-2">{missing ? "This document is not part of the running release." : (doc.error as Error).message}</p>
        <Link to="/docs" className="mt-6 inline-flex items-center gap-2 text-sm font-medium text-ok hover:underline">
          <ArrowLeft className="size-4" /> All documentation
        </Link>
      </div>
    );
  }

  return (
    <div className="doc-reader">
      <div className="doc-progress no-print" style={{ transform: `scaleX(${progress})` }} aria-hidden />

      <div className="no-print mb-5 flex flex-wrap items-center justify-between gap-3">
        <nav aria-label="Breadcrumb" className="flex min-w-0 items-center gap-1.5 text-sm text-ink-3">
          <Link to="/docs" className="inline-flex items-center gap-1.5 hover:text-ok">
            <BookOpen className="size-4" /> Documentation
          </Link>
          {page && (
            <>
              <ChevronRight className="size-3.5" />
              <Link to={`/docs#${page.category}`} className="hover:text-ok">
                {page.category_title}
              </Link>
              <ChevronRight className="size-3.5" />
              <span className="truncate text-ink-2">{page.title}</span>
            </>
          )}
        </nav>
        <div className="flex w-full items-center gap-2 sm:w-auto">
          {index.data && (
            <select
              value={id}
              onChange={(e) => navigate(`/docs/${e.target.value}`)}
              aria-label="Go to document"
              className="h-9 max-w-56 rounded-lg border border-line bg-surface px-2 text-sm text-ink-2 outline-none focus:border-brand"
            >
              {index.data.categories.map((c) => (
                <optgroup key={c.id} label={c.title}>
                  {c.documents.map((d) => (
                    <option key={d.id} value={d.id}>
                      {d.title}
                    </option>
                  ))}
                </optgroup>
              ))}
            </select>
          )}
          <SearchBox compact value={search} onChange={setSearch} onSubmit={() => search.trim() && navigate(`/docs?q=${encodeURIComponent(search.trim())}`)} />
        </div>
      </div>

      <div className="grid gap-8 xl:grid-cols-[minmax(0,1fr)_260px]">
        <article className="panel min-w-0 px-6 py-8 sm:px-10 lg:px-14">
          {!page ? (
            <div className="space-y-3" aria-busy="true">
              <div className="h-8 w-2/3 animate-pulse rounded bg-surface-3" />
              <div className="h-4 w-1/2 animate-pulse rounded bg-surface-3" />
              <div className="mt-8 h-64 animate-pulse rounded bg-surface-2" />
            </div>
          ) : (
            <>
              <header className="border-b border-line pb-6">
                <Badge tone="ok">{page.category_title}</Badge>
                <h1 className="mt-3 text-3xl font-semibold leading-tight tracking-tight text-ink">{page.title}</h1>
                <p className="mt-2 max-w-3xl text-base leading-relaxed text-ink-2">{page.summary}</p>
                <div className="mt-4 flex flex-wrap items-center gap-x-5 gap-y-2 text-xs text-ink-3">
                  <span className="inline-flex items-center gap-1.5">
                    <Clock className="size-3.5" /> {page.reading_min} min read · {page.words.toLocaleString("en")} words
                  </span>
                  <span>Updated {fmtDate(page.updated_at)}</span>
                  <span className="font-mono">{page.path}</span>
                  <span className="no-print ml-auto flex items-center gap-1">
                    <a href={`/api/v1/docs/${page.id}/source`} className="doc-action" title="Download the Markdown source">
                      <Download className="size-3.5" /> Markdown
                    </a>
                    <button type="button" onClick={() => window.print()} className="doc-action" title="Print or save as PDF">
                      <Printer className="size-3.5" /> Print / PDF
                    </button>
                    {page.source_url && (
                      <a href={page.source_url} target="_blank" rel="noreferrer" className="doc-action" title="View on GitHub">
                        <ExternalLink className="size-3.5" /> GitHub
                      </a>
                    )}
                  </span>
                </div>
              </header>
              <div ref={articleRef} className="doc-prose mt-6" onClick={onArticleClick} dangerouslySetInnerHTML={{ __html: page.html }} />
              <nav className="no-print mt-12 grid gap-3 border-t border-line pt-6 sm:grid-cols-2" aria-label="Reading order">
                {page.previous ? (
                  <Link to={`/docs/${page.previous.id}`} className="group rounded-xl border border-line p-4 transition hover:border-brand/40 hover:bg-surface-2">
                    <p className="inline-flex items-center gap-1 text-xs text-ink-3">
                      <ArrowLeft className="size-3.5" /> Previous
                    </p>
                    <p className="mt-1 font-medium text-ink group-hover:text-ok">{page.previous.title}</p>
                  </Link>
                ) : (
                  <span />
                )}
                {page.next && (
                  <Link to={`/docs/${page.next.id}`} className="group rounded-xl border border-line p-4 text-right transition hover:border-brand/40 hover:bg-surface-2">
                    <p className="inline-flex items-center gap-1 text-xs text-ink-3">
                      Next <ArrowRight className="size-3.5" />
                    </p>
                    <p className="mt-1 font-medium text-ink group-hover:text-ok">{page.next.title}</p>
                  </Link>
                )}
              </nav>
            </>
          )}
        </article>

        <aside className="no-print hidden xl:block">
          <div className="sticky top-6 space-y-4">
            {page && page.headings.length > 0 && (
              <div className="panel p-4">
                <p className="label mb-2 flex items-center gap-1.5">
                  <ListTree className="size-3.5" /> On this page
                </p>
                <ol className="max-h-[60vh] space-y-0.5 overflow-y-auto text-[13px]">
                  {page.headings.map((h) => (
                    <li key={h.anchor}>
                      <a
                        href={`#${h.anchor}`}
                        onClick={(e) => {
                          e.preventDefault();
                          navigate({ hash: h.anchor }, { replace: true });
                        }}
                        className={clsx(
                          "block rounded-md py-1 pr-2 leading-snug transition-colors",
                          h.level === 3 ? "pl-5" : "pl-2",
                          active === h.anchor ? "bg-ok-dim/60 font-medium text-ok" : "text-ink-2 hover:bg-surface-2 hover:text-ink",
                        )}
                      >
                        {h.text}
                      </a>
                    </li>
                  ))}
                </ol>
              </div>
            )}
            <div className="rounded-xl border border-line bg-surface-2 p-4 text-xs leading-relaxed text-ink-3">
              Served from the running release. Links to <span className="font-mono">reports/</span> open the recorded evidence; links to
              code open the repository.
            </div>
          </div>
        </aside>
      </div>
      {lightbox.node}
    </div>
  );
}
