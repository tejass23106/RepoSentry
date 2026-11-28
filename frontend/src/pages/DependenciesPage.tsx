import { lazy, Suspense, useMemo, useState } from "react";
import { Link, useOutletContext, useParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { api, type GraphNode } from "../lib/api";
import { FindingDrawer } from "../components/FindingDrawer";
import { SeverityBadge, label } from "../components/Badges";
import { buildDependencyPaths } from "../lib/graphLayout";

const DependencyGraph = lazy(() =>
  import("../components/DependencyGraph").then((m) => ({ default: m.DependencyGraph }))
);
const narrow = () => typeof window !== "undefined" && window.matchMedia?.("(max-width: 767px)").matches;

export function DependenciesPage() {
  const { scanId = "" } = useParams();
  const outletCtx = useOutletContext();
  const isStandalone = !outletCtx;
  const [q, setQ] = useState("");
  const [vulnOnly, setVulnOnly] = useState(true);
  const [view, setView] = useState<"graph" | "list">(narrow() ? "list" : "graph");
  const [selected, setSelected] = useState<string | null>(null);
  const [finding, setFinding] = useState<string | null>(null);
  const [matchIdx, setMatchIdx] = useState(0);

  const qs = new URLSearchParams({
    vulnerable_only: String(vulnOnly),
    limit: "150",
    ...(q ? { q } : {}),
  }).toString();

  const g = useQuery({ queryKey: ["deps", scanId, qs], queryFn: () => api.dependencies(scanId, qs) });

  const pkgs = useMemo(
    () => (g.data?.nodes ?? []).filter((n): n is Extract<GraphNode, { kind: "package" }> => n.kind === "package"),
    [g.data]
  );
  const advisories = useMemo(
    () => (g.data?.nodes ?? []).filter((n): n is Extract<GraphNode, { kind: "advisory" }> => n.kind === "advisory"),
    [g.data]
  );
  const advFor = (pkgId: string) =>
    (g.data?.edges ?? [])
      .filter((e) => e.type === "affected_by" && e.source === pkgId)
      .map((e) => advisories.find((a) => a.id === e.target))
      .filter(Boolean) as typeof advisories;

  const matchingPkgs = useMemo(() => {
    const needle = q.trim().toLowerCase();
    if (!needle) return [];
    return pkgs.filter((p) => p.name.toLowerCase().includes(needle));
  }, [pkgs, q]);

  const sel = pkgs.find((p) => p.id === selected);
  const selPaths = useMemo(
    () => (sel && g.data ? buildDependencyPaths(sel.id, g.data.nodes, g.data.edges) : []),
    [sel, g.data]
  );

  const onSelect = (n: GraphNode) => (n.kind === "advisory" ? setFinding(n.finding_id) : setSelected(n.id));

  const selectNextMatch = () => {
    if (matchingPkgs.length === 0) return;
    const next = matchingPkgs[matchIdx % matchingPkgs.length];
    setSelected(next.id);
    setMatchIdx((i) => (i + 1) % matchingPkgs.length);
  };

  return (
    <div className="space-y-4">
      {isStandalone && (
        <nav aria-label="Breadcrumb" className="text-sm text-ink-2">
          <Link to="/projects" className="underline">Projects</Link> /{" "}
          <Link to={`/scans/${scanId}`} className="underline">Scan</Link> / Dependencies
        </nav>
      )}

      <div className="space-y-1">
        <h1 className="text-2xl font-semibold text-ink">Dependencies</h1>
        <p className="text-[13px] text-ink-2">
          Inspect package dependency paths and associated advisories. Graph highlighting does not imply that
          unmarked packages are free from risk.
        </p>
      </div>

      {/* Controls Bar */}
      <div className="flex flex-wrap items-end justify-between gap-4 rounded-xl border border-line bg-surface p-3">
        <div className="flex flex-wrap items-end gap-3">
          <div>
            <label htmlFor="dq" className="mb-1 block text-xs font-medium text-ink-2">
              Search packages
            </label>
            <div className="flex items-center gap-1.5">
              <input
                id="dq"
                data-shortcut-search
                value={q}
                onChange={(e) => {
                  setQ(e.target.value);
                  setMatchIdx(0);
                }}
                placeholder="Package name…"
                className="w-48 max-w-full rounded-md border border-line bg-surface px-2.5 py-1.5 text-sm text-ink focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand sm:w-56"
              />
              {q && (
                <button
                  type="button"
                  onClick={() => {
                    setQ("");
                    setMatchIdx(0);
                  }}
                  className="rounded-md border border-line bg-surface px-2.5 py-1.5 text-xs text-ink-2 hover:bg-subtle focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
                >
                  Clear search
                </button>
              )}
              {q && matchingPkgs.length > 0 && (
                <button
                  type="button"
                  onClick={selectNextMatch}
                  className="rounded-md border border-line bg-subtle px-2.5 py-1.5 text-xs font-medium text-brand hover:bg-surface focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
                >
                  Select match ({matchingPkgs.length})
                </button>
              )}
            </div>
          </div>

          <label className="flex items-center gap-2 py-1.5 text-sm text-ink">
            <input
              type="checkbox"
              checked={vulnOnly}
              onChange={(e) => setVulnOnly(e.target.checked)}
              className="h-4 w-4 rounded border-line"
            />
            Vulnerable packages and the paths to them
          </label>
        </div>

        <div role="group" aria-label="View" className="flex gap-1">
          {(["graph", "list"] as const).map((v) => (
            <button
              key={v}
              type="button"
              aria-pressed={view === v}
              onClick={() => setView(v)}
              className={`rounded-md border px-3 py-1.5 text-sm focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand ${
                view === v ? "border-brand bg-brand text-white" : "border-line bg-surface text-ink hover:bg-subtle"
              }`}
            >
              {label(v)}
            </button>
          ))}
        </div>
      </div>

      {g.isError && (
        <div role="alert" className="rounded-xl border border-line bg-surface p-4">
          <p className="text-sm text-sev-critical">{(g.error as Error).message}</p>
          <button
            onClick={() => g.refetch()}
            className="mt-2 text-sm font-medium text-brand underline focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
          >
            Retry
          </button>
        </div>
      )}

      {g.isLoading && <p className="text-sm text-ink-2">Loading dependencies…</p>}

      {g.data && (
        <p className="text-[13px] text-ink-2" aria-live="polite">
          Showing {pkgs.length} of {g.data.total_packages} packages ({g.data.total_vulnerable_packages} with findings).
          {g.data.truncated && " The result is capped: narrow the search to see the rest."}
        </p>
      )}

      {g.data && pkgs.length === 0 && (
        <div className="rounded-xl border border-dashed border-line bg-surface p-8 text-center text-sm text-ink-2">
          {g.data.total_packages === 0
            ? "No dependency data for this scan. Only npm lockfiles and pinned requirements files are read, so other ecosystems show here only when they have findings."
            : "No packages match the current search or filter."}
        </div>
      )}

      {g.data && pkgs.length > 0 && view === "graph" && (
        <Suspense fallback={<p className="text-sm text-ink-2">Loading graph…</p>}>
          <DependencyGraph
            nodes={g.data.nodes}
            edges={g.data.edges}
            selected={selected}
            onSelect={onSelect}
            onClearSelection={() => setSelected(null)}
            searchQuery={q}
          />
        </Suspense>
      )}

      {g.data && pkgs.length > 0 && (view === "list" || sel) && (
        <div className={view === "graph" ? "" : "space-y-3"}>
          {view === "list" && (
            <div
              tabIndex={0}
              aria-label="Packages in the dependency subgraph"
              className="overflow-x-auto rounded-xl border border-line bg-surface focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
            >
              <table className="w-full min-w-[640px] text-left text-[13px]">
                <caption className="sr-only">Packages in the dependency subgraph</caption>
                <thead className="border-b border-line bg-subtle text-ink-2">
                  <tr>
                    {["Package", "Direct?", "Scope", "Findings", "Highest score", "Actions"].map((h) => (
                      <th key={h} scope="col" className="px-3 py-2 font-medium">
                        {h}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {pkgs.map((p) => (
                    <tr
                      key={p.id}
                      aria-selected={p.id === selected}
                      className={`border-b border-line last:border-0 ${p.id === selected ? "bg-subtle" : "hover:bg-subtle/40"}`}
                    >
                      <td className="px-3 py-2 font-mono text-xs text-ink">
                        {p.name}@{p.version}
                      </td>
                      <td className="px-3 py-2">{p.directness ? label(p.directness) : "Unknown"}</td>
                      <td className="px-3 py-2">{p.scope ? label(p.scope) : "Unknown"}</td>
                      <td className="px-3 py-2 font-mono">{p.finding_count}</td>
                      <td className="px-3 py-2 font-mono">{p.max_score ?? "N/A"}</td>
                      <td className="px-3 py-2">
                        <button
                          type="button"
                          onClick={() => setSelected(p.id === selected ? null : p.id)}
                          className="text-brand underline focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
                          aria-label={`${p.id === selected ? "Hide" : "Show"} findings for ${p.name}`}
                        >
                          {p.id === selected ? "Hide findings" : "Show findings"}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {/* Selected Node Details Panel */}
          {sel && (
            <section
              aria-label={`Findings for ${sel.name}`}
              className="space-y-3 rounded-xl border border-line bg-surface p-4 text-[13px]"
            >
              <div className="flex flex-wrap items-start justify-between gap-2 border-b border-line pb-3">
                <div>
                  <h2 className="text-base font-semibold text-ink">
                    {sel.name}@{sel.version}
                  </h2>
                  <p className="mt-0.5 text-xs text-ink-2">
                    {[
                      sel.ecosystem || "Unknown ecosystem",
                      sel.directness ? label(sel.directness) : "Unknown directness",
                      sel.scope ? `${label(sel.scope)} dependency` : "Unknown scope",
                      sel.manifest_path || "N/A",
                    ].join(" · ")}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => setSelected(null)}
                  className="rounded-md border border-line bg-surface px-2.5 py-1 text-xs text-ink hover:bg-subtle focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
                >
                  Clear selection
                </button>
              </div>

              <dl className="grid grid-cols-2 gap-3 text-xs sm:grid-cols-4">
                <div>
                  <dt className="text-ink-2">Directness</dt>
                  <dd className="font-medium text-ink">{sel.directness ? label(sel.directness) : "Unknown"}</dd>
                </div>
                <div>
                  <dt className="text-ink-2">Scope</dt>
                  <dd className="font-medium text-ink">{sel.scope ? label(sel.scope) : "Unknown"}</dd>
                </div>
                <div>
                  <dt className="text-ink-2">Highest priority</dt>
                  <dd className="font-mono font-medium text-ink">{sel.max_score ?? "N/A"}</dd>
                </div>
                <div>
                  <dt className="text-ink-2">Manifest</dt>
                  <dd className="truncate font-mono text-ink" title={sel.manifest_path}>
                    {sel.manifest_path || "N/A"}
                  </dd>
                </div>
              </dl>

              {/* Dependency Paths to Root */}
              <div className="space-y-1.5">
                <h3 className="text-xs font-semibold uppercase tracking-wide text-ink-2">
                  Dependency paths to root
                </h3>
                {selPaths.length === 0 ? (
                  <p className="text-xs text-ink-2">Not available</p>
                ) : (
                  <ul className="space-y-1 font-mono text-xs text-ink">
                    {selPaths.map((chain, i) => (
                      <li key={i} className="rounded bg-subtle px-2.5 py-1 break-all">
                        {chain.length === 1 ? `${chain[0]} (direct / root)` : chain.join(" → ")}
                      </li>
                    ))}
                  </ul>
                )}
              </div>

              {/* Associated Security Findings */}
              <div className="space-y-1.5">
                <h3 className="text-xs font-semibold uppercase tracking-wide text-ink-2">
                  Associated findings ({advFor(sel.id).length})
                </h3>
                {advFor(sel.id).length === 0 ? (
                  <p className="text-xs text-ink-2">No findings on this package.</p>
                ) : (
                  <ul className="space-y-1.5">
                    {advFor(sel.id).map((a) => (
                      <li key={a.id} className="flex flex-wrap items-center gap-2">
                        <SeverityBadge value={a.severity} />
                        <button
                          type="button"
                          onClick={() => setFinding(a.finding_id)}
                          className="font-mono text-brand underline focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
                        >
                          {a.label}
                        </button>
                        <span className="text-xs text-ink-2">priority {a.score ?? "N/A"}</span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </section>
          )}
        </div>
      )}

      {finding && <FindingDrawer id={finding} onClose={() => setFinding(null)} onOpen={setFinding} />}
    </div>
  );
}
