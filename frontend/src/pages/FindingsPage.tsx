import { useEffect, useState } from "react";
import { Link, useOutletContext, useParams, useSearchParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { api, exportUrl, PAGE_SIZE, type FindingRow } from "../lib/api";
import { BandBadge, KevBadge, SeverityBadge, label } from "../components/Badges";
import { FindingDrawer } from "../components/FindingDrawer";
import { isEditableElement, useShortcuts } from "../lib/shortcuts";

function useIsMobile() {
  const [isMobile, setIsMobile] = useState(() =>
    typeof window !== "undefined" && window.matchMedia ? window.matchMedia("(max-width: 767px)").matches : false
  );
  useEffect(() => {
    if (typeof window === "undefined" || !window.matchMedia) return;
    const mq = window.matchMedia("(max-width: 767px)");
    const onChange = (e: MediaQueryListEvent) => setIsMobile(e.matches);
    mq.addEventListener?.("change", onChange) ?? mq.addListener?.(onChange);
    return () => {
      mq.removeEventListener?.("change", onChange) ?? mq.removeListener?.(onChange);
    };
  }, []);
  return isMobile;
}

const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const CATEGORIES = ["dependency", "sast", "secret", "iac"];
const FILTER_KEYS = ["q", "severity", "category", "scanner", "status", "fix", "kev", "sort"];

const COLUMNS = [
  { id: "id", label: "ID", mandatory: true },
  { id: "finding", label: "Finding", mandatory: true },
  { id: "priority", label: "Priority", mandatory: false },
  { id: "source", label: "Source", mandatory: false },
  { id: "location", label: "Location / package", mandatory: false },
  { id: "threat", label: "Threat signal", mandatory: false },
  { id: "fix", label: "Fix", mandatory: false },
  { id: "status", label: "Status", mandatory: false },
] as const;

export function FindingsPage() {
  const { scanId = "" } = useParams();
  const outletCtx = useOutletContext();
  const isStandalone = !outletCtx;
  const isMobile = useIsMobile();
  const [sp, setSp] = useSearchParams();
  const page = Math.max(1, Number(sp.get("page") ?? 1));
  const open = sp.get("finding");

  // Column visibility & density state
  const [visibleCols, setVisibleCols] = useState<Record<string, boolean>>({
    id: true,
    finding: true,
    priority: true,
    source: true,
    location: true,
    threat: true,
    fix: true,
    status: true,
  });
  const [density, setDensity] = useState<"comfortable" | "compact">("comfortable");
  const [showColMenu, setShowColMenu] = useState(false);
  const [focusedRow, setFocusedRow] = useState<number | null>(null);
  const { enabled: shortcutsEnabled } = useShortcuts();

  const toggleCol = (colId: string) => {
    setVisibleCols((prev) => ({ ...prev, [colId]: !prev[colId] }));
  };

  const update = (fn: (n: URLSearchParams) => void, resetPage = true) => {
    const n = new URLSearchParams(sp);
    fn(n);
    if (resetPage) n.delete("page");
    setSp(n, { replace: true });
  };

  const toggle = (key: string, value: string) =>
    update((n) => {
      const cur = n.getAll(key);
      n.delete(key);
      (cur.includes(value) ? cur.filter((v) => v !== value) : [...cur, value]).forEach((v) => n.append(key, v));
    });

  const setOne = (key: string, value: string) => update((n) => (value ? n.set(key, value) : n.delete(key)));

  const clearAll = () => setSp(new URLSearchParams(open ? { finding: open } : {}), { replace: true });

  const apiQs = new URLSearchParams();
  FILTER_KEYS.forEach((k) => sp.getAll(k).forEach((v) => apiQs.append(k, v)));
  apiQs.set("limit", String(PAGE_SIZE));
  apiQs.set("offset", String((page - 1) * PAGE_SIZE));

  const list = useQuery({
    queryKey: ["findings", scanId, apiQs.toString()],
    queryFn: () => api.findings(scanId, apiQs.toString()),
  });
  const scan = useQuery({ queryKey: ["scan", scanId], queryFn: () => api.getScan(scanId) });
  const sum = useQuery({ queryKey: ["summary", scanId], queryFn: () => api.summary(scanId) });

  const filtered = FILTER_KEYS.some((k) => k !== "sort" && sp.has(k));
  const total = list.data?.total ?? 0;
  const pages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  const feeds = scan.data?.feed_info;
  const feedProblem = [feeds?.kev, feeds?.epss].some((f) => f && ["stale", "unavailable"].includes(f.status));

  const openDrawer = (id: string) => update((n) => n.set("finding", id), false);
  const closeDrawer = () => update((n) => n.delete("finding"), false);

  // Removable filter chips
  const activeChips: { key: string; val: string; label: string }[] = [];
  if (sp.get("q")) activeChips.push({ key: "q", val: sp.get("q")!, label: `Search: "${sp.get("q")}"` });
  if (sp.get("scanner")) activeChips.push({ key: "scanner", val: sp.get("scanner")!, label: `Scanner: ${sp.get("scanner")}` });
  if (sp.get("status")) activeChips.push({ key: "status", val: sp.get("status")!, label: `Status: ${label(sp.get("status")!)}` });
  if (sp.get("fix")) activeChips.push({ key: "fix", val: sp.get("fix")!, label: `Fix: ${sp.get("fix") === "available" ? "Available" : "No known fix"}` });
  if (sp.get("kev") === "true") activeChips.push({ key: "kev", val: "true", label: "KEV: Known exploited" });
  sp.getAll("severity").forEach((sev) => activeChips.push({ key: "severity", val: sev, label: `Severity: ${label(sev)}` }));
  sp.getAll("category").forEach((cat) => activeChips.push({ key: "category", val: cat, label: `Category: ${label(cat)}` }));

  // Finding navigation indices
  const items: FindingRow[] = list.data?.items ?? [];
  const openIndex = items.findIndex((f) => f.id === open);
  const hasPrev = openIndex > 0;
  const hasNext = openIndex >= 0 && openIndex < items.length - 1;
  const onPrev = () => {
    if (hasPrev) openDrawer(items[openIndex - 1].id);
  };
  const onNext = () => {
    if (hasNext) openDrawer(items[openIndex + 1].id);
  };

  const cellPadding = density === "compact" ? "px-2 py-1.5 text-xs" : "px-3 py-2.5 text-[13px]";

  return (
    <div className="space-y-4">
      {isStandalone && (
        <nav aria-label="Breadcrumb" className="text-sm text-ink-2">
          <Link to="/projects" className="underline">Projects</Link> /{" "}
          <Link to={`/scans/${scanId}`} className="underline">Scan</Link> / Findings
        </nav>
      )}

      {/* Page Header & Export Controls */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-2xl font-semibold text-ink">Findings</h1>
          <p className="text-xs text-ink-2">
            Prioritized security findings inventory across all scanners
          </p>
        </div>
        <div className="flex items-center gap-3 text-sm">
          <span className="text-ink-2 text-xs">Export all findings:</span>
          {(["csv", "sarif", "json"] as const).map((f) => (
            <a key={f} href={exportUrl(scanId, f)} download className="text-brand underline font-mono text-xs">
              {f.toUpperCase()}
            </a>
          ))}
        </div>
      </div>

      {scan.data?.state === "partial" && (
        <p role="status" className="rounded-xl bg-sev-medium-bg p-3 text-xs text-sev-medium">
          Partial scan: some scanners did not finish, so this list is incomplete. See the scan page for coverage.
        </p>
      )}
      {feedProblem && (
        <p role="status" className="rounded-xl bg-sev-medium-bg p-3 text-xs text-sev-medium">
          Threat feeds are stale or unavailable (EPSS: {feeds?.epss?.status ?? "n/a"}, KEV: {feeds?.kev?.status ?? "n/a"}). Missing values show as N/A, never as zero.
        </p>
      )}

      {/* Filter and Control Bar */}
      <div className="space-y-3 rounded-xl border border-line bg-surface p-3.5">
        <div className="flex flex-wrap items-end gap-3">
          <div>
            <label htmlFor="q" className="mb-1 block text-xs font-medium text-ink-2">Search</label>
            <input
              id="q"
              data-shortcut-search
              defaultValue={sp.get("q") ?? ""}
              key={sp.get("q") ?? ""}
              placeholder="Title, CVE, package, file…"
              onKeyDown={(e) => e.key === "Enter" && setOne("q", e.currentTarget.value.trim())}
              onBlur={(e) => e.currentTarget.value.trim() !== (sp.get("q") ?? "") && setOne("q", e.currentTarget.value.trim())}
              className="w-56 rounded-md border border-line bg-surface px-2.5 py-1.5 text-xs text-ink focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
            />
          </div>

          <div>
            <label htmlFor="scanner" className="mb-1 block text-xs font-medium text-ink-2">Scanner</label>
            <select
              id="scanner"
              value={sp.get("scanner") ?? ""}
              onChange={(e) => setOne("scanner", e.target.value)}
              className="rounded-md border border-line bg-surface px-2 py-1.5 text-xs text-ink focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
            >
              <option value="">All scanners</option>
              {Object.keys(sum.data?.by_scanner ?? {}).map((s) => (
                <option key={s} value={s}>{s}</option>
              ))}
            </select>
          </div>

          <div>
            <label htmlFor="status" className="mb-1 block text-xs font-medium text-ink-2">Status</label>
            <select
              id="status"
              value={sp.get("status") ?? ""}
              onChange={(e) => setOne("status", e.target.value)}
              className="rounded-md border border-line bg-surface px-2 py-1.5 text-xs text-ink focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
            >
              <option value="">All statuses</option>
              {["open", "acknowledged", "accepted_risk", "resolved", "false_positive"].map((s) => (
                <option key={s} value={s}>{label(s)}</option>
              ))}
            </select>
          </div>

          <div>
            <label htmlFor="fix" className="mb-1 block text-xs font-medium text-ink-2">Fix</label>
            <select
              id="fix"
              value={sp.get("fix") ?? ""}
              onChange={(e) => setOne("fix", e.target.value)}
              className="rounded-md border border-line bg-surface px-2 py-1.5 text-xs text-ink focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
            >
              <option value="">Any</option>
              <option value="available">Fix available</option>
              <option value="none">No known fix</option>
            </select>
          </div>

          <div>
            <label htmlFor="sort" className="mb-1 block text-xs font-medium text-ink-2">Sort</label>
            <select
              id="sort"
              value={sp.get("sort") ?? "priority"}
              onChange={(e) => setOne("sort", e.target.value === "priority" ? "" : e.target.value)}
              className="rounded-md border border-line bg-surface px-2 py-1.5 text-xs text-ink focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
            >
              <option value="priority">Priority</option>
              <option value="severity">Severity</option>
              <option value="title">Title</option>
            </select>
          </div>

          {/* Table display density & column visibility controls */}
          <div className="ml-auto flex items-center gap-2">
            {/* Density toggle */}
            <div className="flex items-center rounded-lg border border-line p-0.5 text-xs" role="group" aria-label="Table density">
              <button
                type="button"
                onClick={() => setDensity("comfortable")}
                aria-pressed={density === "comfortable"}
                className={`rounded px-2 py-1 font-medium ${
                  density === "comfortable" ? "bg-subtle text-ink font-semibold shadow-xs" : "text-ink-2 hover:text-ink"
                }`}
              >
                Comfortable
              </button>
              <button
                type="button"
                onClick={() => setDensity("compact")}
                aria-pressed={density === "compact"}
                className={`rounded px-2 py-1 font-medium ${
                  density === "compact" ? "bg-subtle text-ink font-semibold shadow-xs" : "text-ink-2 hover:text-ink"
                }`}
              >
                Compact
              </button>
            </div>

            {/* Column chooser */}
            <div className="relative">
              <button
                type="button"
                onClick={() => setShowColMenu(!showColMenu)}
                className="rounded-md border border-line bg-surface px-2.5 py-1.5 text-xs font-medium text-ink hover:bg-subtle"
                aria-expanded={showColMenu}
                aria-label="Customize columns"
              >
                Columns ▾
              </button>
              {showColMenu && (
                <div className="absolute right-0 top-full mt-1 z-30 w-44 rounded-md border border-line bg-surface p-2 shadow-lg text-xs space-y-1">
                  <p className="font-semibold text-ink px-1 pb-1 border-b border-line">Visible columns</p>
                  {COLUMNS.map((col) => (
                    <label key={col.id} className="flex items-center gap-2 px-1 py-1 text-ink hover:bg-subtle rounded cursor-pointer">
                      <input
                        type="checkbox"
                        checked={visibleCols[col.id]}
                        disabled={col.mandatory}
                        onChange={() => toggleCol(col.id)}
                        className="rounded border-line"
                      />
                      <span>{col.label}</span>
                    </label>
                  ))}
                  <button
                    type="button"
                    onClick={() => setShowColMenu(false)}
                    className="mt-1 w-full text-center py-1 text-xs text-brand border-t border-line hover:underline"
                  >
                    Done
                  </button>
                </div>
              )}
            </div>
          </div>
        </div>

        {/* Quick filter pills with counts */}
        <div className="flex flex-wrap items-center gap-x-6 gap-y-2 border-t border-line/60 pt-2.5" role="group" aria-label="Quick filters">
          {[
            ["severity", SEVERITIES, sum.data?.by_severity],
            ["category", CATEGORIES, sum.data?.by_category],
          ].map(([key, values, counts]) => (
            <div key={key as string} className="flex flex-wrap items-center gap-1.5">
              <span className="text-xs font-medium text-ink-2">{label(key as string)}</span>
              {(values as string[]).map((v) => {
                const on = sp.getAll(key as string).includes(v);
                return (
                  <button
                    key={v}
                    aria-pressed={on}
                    onClick={() => toggle(key as string, v)}
                    className={`rounded-md border px-2 py-1 text-xs transition-colors ${
                      on ? "border-brand bg-brand text-white" : "border-line bg-surface text-ink hover:bg-subtle"
                    }`}
                  >
                    {label(v)}{" "}
                    <span className="opacity-70">
                      {(counts as Record<string, number> | undefined)?.[v] ?? 0}
                    </span>
                  </button>
                );
              })}
            </div>
          ))}

          <button
            aria-pressed={sp.get("kev") === "true"}
            onClick={() => setOne("kev", sp.get("kev") === "true" ? "" : "true")}
            className={`rounded-md border px-2 py-1 text-xs transition-colors ${
              sp.get("kev") === "true" ? "border-brand bg-brand text-white" : "border-line bg-surface text-ink hover:bg-subtle"
            }`}
          >
            Known exploited (KEV) <span className="opacity-70">{sum.data?.kev ?? 0}</span>
          </button>

          {filtered && (
            <button
              onClick={clearAll}
              className="text-xs text-brand underline font-medium"
            >
              Clear filters
            </button>
          )}
        </div>

        {/* Active Filter Chips & Result Counter */}
        {activeChips.length > 0 && (
          <div className="flex flex-wrap items-center gap-2 border-t border-line/60 pt-2 text-xs">
            <span className="text-ink-2 font-medium">Active filters:</span>
            {activeChips.map((chip, idx) => (
              <span
                key={`${chip.key}-${chip.val}-${idx}`}
                className="inline-flex items-center gap-1 rounded-md bg-subtle border border-line px-2 py-0.5 text-xs text-ink"
              >
                <span>{chip.label}</span>
                <button
                  type="button"
                  onClick={() => {
                    if (chip.key === "severity" || chip.key === "category") {
                      toggle(chip.key, chip.val);
                    } else {
                      setOne(chip.key, "");
                    }
                  }}
                  className="rounded px-0.5 text-ink-2 hover:text-ink focus-visible:outline focus-visible:outline-1 focus-visible:outline-brand"
                  aria-label={`Remove filter ${chip.label}`}
                >
                  ×
                </button>
              </span>
            ))}
            <button
              onClick={clearAll}
              className="text-xs font-medium text-brand hover:underline"
            >
              Clear all
            </button>
            <span className="ml-auto text-ink-2 text-xs">
              <strong className="font-semibold text-ink">{total}</strong> {total === 1 ? "finding" : "findings"} match filters
            </span>
          </div>
        )}
      </div>

      {/* Query Status / Empty States */}
      {list.isError && (
        <div role="alert" className="rounded-xl border border-sev-critical/30 bg-sev-critical-bg p-4 text-sev-critical">
          <p className="font-medium">{(list.error as Error).message}</p>
          <button onClick={() => list.refetch()} className="mt-2 font-medium text-brand underline text-xs">
            Retry loading findings
          </button>
        </div>
      )}

      {list.isLoading && <p className="text-ink-2 text-sm">Loading findings…</p>}

      {list.data && total === 0 && (
        <div className="rounded-xl border border-dashed border-line p-8 text-center text-ink-2">
          {filtered ? "No findings match these filters." : "No findings were reported by the scanners that ran."}
          {!filtered && (
            <p className="mt-1 text-xs">
              That is not proof the repository is secure: check the coverage table on the scan page.
            </p>
          )}
        </div>
      )}

      {/* Findings Listing: Desktop Table & Mobile Cards */}
      {!!items.length && (
        <>
          {/* Mobile Stacked Finding Cards (< 768px) */}
          {isMobile ? (
            <div className="space-y-3">
              {items.map((f) => (
                <div key={f.id} className="rounded-xl border border-line bg-surface p-3.5 space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-1.5">
                      <span className="font-mono text-xs text-ink-2">{f.display_id}</span>
                      <SeverityBadge value={f.severity} />
                      {f.kev_status === true && <KevBadge />}
                    </div>
                    <div className="flex items-center gap-1.5">
                      <BandBadge band={f.score_band} />
                      <span className="rounded bg-subtle px-1.5 py-0.5 font-mono text-xs text-ink font-medium">
                        {f.score ?? "N/A"}
                      </span>
                    </div>
                  </div>

                  <div>
                    <button
                      onClick={() => openDrawer(f.id)}
                      className="text-left font-medium text-sm text-brand underline hover:text-brand/80"
                    >
                      {f.title}
                    </button>
                  </div>

                  <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-ink-2 font-mono">
                    {f.package_name && <span>Pkg: {f.package_name}@{f.installed_version ?? "?"}</span>}
                    {!f.package_name && f.file_path && <span>File: {f.file_path}{f.line_start ? `:${f.line_start}` : ""}</span>}
                  </div>

                  <div className="flex items-center justify-between border-t border-line/60 pt-2 text-xs">
                    <span className="text-ink-2">
                      Fix: <span className="font-mono font-medium text-ink">{f.fixed_version ?? "No fix known"}</span>
                    </span>
                    <span className="font-medium text-ink">{label(f.status)}</span>
                  </div>
                </div>
              ))}
            </div>
          ) : (
            /* Desktop Table (>= 768px) */
            <div
              className="overflow-x-auto rounded-xl border border-line bg-surface focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
              tabIndex={0}
              role="region"
              aria-label="Findings table"
              onKeyDown={(e) => {
                if (!shortcutsEnabled || items.length === 0 || isEditableElement(e.target)) return;
                if (e.key === "j") {
                  e.preventDefault();
                  setFocusedRow((prev) => (prev === null ? 0 : Math.min(items.length - 1, prev + 1)));
                } else if (e.key === "k") {
                  e.preventDefault();
                  setFocusedRow((prev) => (prev === null ? 0 : Math.max(0, prev - 1)));
                } else if (e.key === "Enter" && focusedRow !== null && e.target === e.currentTarget && items[focusedRow]) {
                  e.preventDefault();
                  openDrawer(items[focusedRow].id);
                }
              }}
            >
              <table className="w-full min-w-[960px] text-left">
                <thead className="sticky top-0 z-10 border-b border-line bg-subtle text-ink-2 text-xs font-medium">
                  <tr>
                    {visibleCols.id && <th scope="col" className="px-3 py-2 font-medium">ID</th>}
                    {visibleCols.finding && <th scope="col" className="px-3 py-2 font-medium">Finding</th>}
                    {visibleCols.priority && <th scope="col" className="px-3 py-2 font-medium">Priority</th>}
                    {visibleCols.source && <th scope="col" className="px-3 py-2 font-medium">Source</th>}
                    {visibleCols.location && <th scope="col" className="px-3 py-2 font-medium">Location / package</th>}
                    {visibleCols.threat && <th scope="col" className="px-3 py-2 font-medium">Threat signal</th>}
                    {visibleCols.fix && <th scope="col" className="px-3 py-2 font-medium">Fix</th>}
                    {visibleCols.status && <th scope="col" className="px-3 py-2 font-medium">Status</th>}
                  </tr>
                </thead>
                <tbody className="divide-y divide-line/60">
                  {items.map((f, idx) => (
                    <tr
                      key={f.id}
                      data-focused={focusedRow === idx ? "true" : undefined}
                      className={`align-top hover:bg-subtle transition-colors ${
                        open === f.id || focusedRow === idx ? "bg-subtle" : ""
                      } ${focusedRow === idx ? "ring-2 ring-inset ring-brand" : ""}`}
                    >
                      {visibleCols.id && (
                        <td className={`${cellPadding} font-mono text-xs text-ink-2`}>
                          {f.display_id}
                        </td>
                      )}
                      {visibleCols.finding && (
                        <td className={`max-w-[340px] ${cellPadding}`}>
                          <button
                            onClick={() => openDrawer(f.id)}
                            className="text-left font-medium text-brand underline hover:text-brand/80"
                          >
                            {f.title}
                          </button>
                          <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-ink-2">
                            <SeverityBadge value={f.severity} />
                            <span>{label(f.category)}</span>
                            {(f.cve_id ?? f.osv_id) && (
                              <span className="font-mono text-[11px]">{f.cve_id ?? f.osv_id}</span>
                            )}
                          </div>
                        </td>
                      )}
                      {visibleCols.priority && (
                        <td className={cellPadding}>
                          <div className="flex items-center gap-1.5">
                            <BandBadge band={f.score_band} />
                            <span className="font-mono font-medium">{f.score ?? "N/A"}</span>
                          </div>
                        </td>
                      )}
                      {visibleCols.source && (
                        <td className={cellPadding}>
                          <div className="font-medium text-ink">{f.scanner_name}</div>
                          <div className="font-mono text-xs text-ink-2">{f.scanner_version ?? ""}</div>
                        </td>
                      )}
                      {visibleCols.location && (
                        <td className={`${cellPadding} font-mono text-xs break-all max-w-[220px]`}>
                          {f.package_name
                            ? `${f.package_name}@${f.installed_version ?? "?"}`
                            : f.file_path
                              ? `${f.file_path}${f.line_start ? `:${f.line_start}` : ""}`
                              : "N/A"}
                        </td>
                      )}
                      {visibleCols.threat && (
                        <td className={cellPadding}>
                          {f.cve_id ? (
                            <div className="space-y-1">
                              {f.kev_status === true && <KevBadge />}
                              <div className="text-xs text-ink-2">
                                {f.epss_probability != null
                                  ? `EPSS ${(f.epss_probability * 100).toFixed(2)}% (${f.epss_date})`
                                  : "EPSS N/A"}
                              </div>
                            </div>
                          ) : (
                            "N/A"
                          )}
                        </td>
                      )}
                      {visibleCols.fix && (
                        <td className={`${cellPadding} font-mono text-xs`}>
                          {f.fixed_version ?? "No fix known"}
                        </td>
                      )}
                      {visibleCols.status && (
                        <td className={cellPadding}>
                          <span className="font-medium">{label(f.status)}</span>
                        </td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {/* Pagination */}
          <div className="flex items-center justify-between text-sm pt-1">
            <span className="text-xs text-ink-2" aria-live="polite">
              {(page - 1) * PAGE_SIZE + 1}–{Math.min(page * PAGE_SIZE, total)} of {total}
            </span>
            <div className="flex gap-2">
              <button
                disabled={page <= 1}
                onClick={() => update((n) => n.set("page", String(page - 1)), false)}
                className="rounded-md border border-line bg-surface px-3 py-1 text-xs font-medium text-ink hover:bg-subtle disabled:opacity-50"
              >
                Previous
              </button>
              <button
                disabled={page >= pages}
                onClick={() => update((n) => n.set("page", String(page + 1)), false)}
                className="rounded-md border border-line bg-surface px-3 py-1 text-xs font-medium text-ink hover:bg-subtle disabled:opacity-50"
              >
                Next
              </button>
            </div>
          </div>
        </>
      )}

      {/* Finding Detail Drawer */}
      {open && (
        <FindingDrawer
          id={open}
          onClose={closeDrawer}
          onOpen={openDrawer}
          hasPrev={hasPrev}
          hasNext={hasNext}
          onPrev={onPrev}
          onNext={onNext}
          currentIndex={openIndex >= 0 ? openIndex : undefined}
          totalCount={items.length}
        />
      )}
    </div>
  );
}
