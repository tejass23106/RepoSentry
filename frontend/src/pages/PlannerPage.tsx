import { useEffect, useMemo, useState } from "react";
import { Link, useOutletContext, useParams } from "react-router-dom";
import { useMutation, useQuery } from "@tanstack/react-query";
import { api, ApiError, planExportUrl, type Candidate, type Plan } from "../lib/api";
import { CompatBadge, SeverityBadge, label } from "../components/Badges";

export const ALGO_LABEL: Record<string, string> = {
  cpsat: "Optimizer (CP-SAT)",
  greedy: "Greedy baseline",
  finding_first: "Finding-by-finding baseline",
};

/** Never calls a plan "best": only the solver status can say a plan is proven optimal. */
export function statusLabel(p: Plan): string {
  if (p.fallback) return `Solver gave no usable result (${p.solver_status.toLowerCase()}); greedy plan shown`;
  return (
    ({
      OPTIMAL: "Optimal",
      FEASIBLE: "Feasible, not proven optimal",
      HEURISTIC: "Heuristic (no optimality claim)",
      INFEASIBLE: "Infeasible",
      UNKNOWN: "Unknown",
      ERROR: "Solver error",
    } as Record<string, string>)[p.solver_status] ?? p.solver_status
  );
}

export function comparison(plans: Plan[]): string | null {
  const o = plans.find((p) => p.algorithm === "cpsat"),
    g = plans.find((p) => p.algorithm === "greedy");
  if (!o || !g) return null;
  const diff = Math.round((o.risk_covered - g.risk_covered) * 10) / 10;
  const base =
    diff > 0
      ? `The optimizer covers ${diff} more risk points than the greedy baseline at this budget.`
      : diff === 0
      ? "The optimizer and the greedy baseline cover the same risk at this budget."
      : `The optimizer covers ${-diff} fewer risk points than the greedy baseline at this budget.`;
  return o.solver_status === "OPTIMAL" ? base : `${base} The optimizer result is ${statusLabel(o).toLowerCase()}.`;
}

const cleanText = (t?: string | null) =>
  t ? t.replace(/\bbest combination\b/gi, "highest-scoring combination").replace(/\bbest\b/gi, "selected") : "";

function useIsMobile(breakpoint = 768) {
  const [isMobile, setIsMobile] = useState(
    typeof window !== "undefined" ? window.innerWidth < breakpoint : false
  );
  useEffect(() => {
    const onResize = () => setIsMobile(window.innerWidth < breakpoint);
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, [breakpoint]);
  return isMobile;
}

const pct = (value: number, total: number) =>
  total > 0 ? Math.min(100, Math.max(0, Math.round((value / total) * 100))) : 0;

export function PlannerPage() {
  const { scanId = "" } = useParams();
  const outletCtx = useOutletContext();
  const isStandalone = !outletCtx;
  const isMobile = useIsMobile();

  const [budget, setBudget] = useState("10");
  const [consistentOnly, setConsistentOnly] = useState(false);
  const [budgetError, setBudgetError] = useState<string | null>(null);
  const [show, setShow] = useState<string>("cpsat");
  const [policyId, setPolicyId] = useState("");
  const [candSearch, setCandSearch] = useState("");
  const [candCompatFilter, setCandCompatFilter] = useState<string>("all");
  const [exclusionFilter, setExclusionFilter] = useState<string>("all");

  const policies = useQuery({ queryKey: ["policies"], queryFn: api.policies, retry: false });
  const scanInfo = useQuery({ queryKey: ["scan", scanId], queryFn: () => api.getScan(scanId), retry: false });
  const cands = useQuery({ queryKey: ["candidates", scanId], queryFn: () => api.candidates(scanId) });

  const run = useMutation({
    mutationFn: (b: number) =>
      api.createPlans(scanId, {
        budget: b,
        algorithm: "all",
        only_constraint_consistent: consistentOnly,
        ...(policyId ? { policy_id: policyId } : {}),
      }),
    onSuccess: () => {
      setShow("cpsat");
      setExclusionFilter("all");
    },
  });

  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    const n = Number(budget);
    if (budget.trim() === "" || !Number.isInteger(n) || n < 0 || n > 1000) {
      setBudgetError("Enter a whole number of effort units from 0 to 1000.");
      return;
    }
    setBudgetError(null);
    run.mutate(n);
  };

  const allCandidates = cands.data?.candidates ?? [];
  const filteredCandidates = useMemo(() => {
    const q = candSearch.trim().toLowerCase();
    return allCandidates.filter((c: Candidate) => {
      if (candCompatFilter !== "all" && c.compatibility !== candCompatFilter) return false;
      if (!q) return true;
      return (
        c.package_name.toLowerCase().includes(q) ||
        c.manifest_path.toLowerCase().includes(q) ||
        c.covered_findings.some((f) => f.display_id.toLowerCase().includes(q))
      );
    });
  }, [allCandidates, candSearch, candCompatFilter]);

  const plans = run.data?.plans ?? [];
  const current = plans.find((p) => p.algorithm === show) ?? plans[0];
  const grouped = current
    ? current.excluded.reduce<Record<string, number>>((m, x) => ({ ...m, [x.reason]: (m[x.reason] ?? 0) + 1 }), {})
    : {};
  const filteredExclusions = useMemo(() => {
    if (!current) return [];
    if (exclusionFilter === "all") return current.excluded;
    return current.excluded.filter((x) => x.reason === exclusionFilter);
  }, [current, exclusionFilter]);

  const planDiff = useMemo(() => {
    const opt = plans.find((p) => p.algorithm === "cpsat");
    const grd = plans.find((p) => p.algorithm === "greedy");
    if (!opt || !grd) return null;
    const optIds = new Set(opt.actions.map((a) => a.action_id));
    const grdIds = new Set(grd.actions.map((a) => a.action_id));
    return {
      onlyOpt: opt.actions.filter((a) => !grdIds.has(a.action_id)),
      onlyGrd: grd.actions.filter((a) => !optIds.has(a.action_id)),
      both: opt.actions.filter((a) => grdIds.has(a.action_id)),
    };
  }, [plans]);

  const summary = comparison(plans);
  const runError = run.error instanceof ApiError ? run.error.message : run.error ? "Something went wrong." : null;
  const activePolicyName =
    policies.data?.find((p) => p.id === policyId)?.name ??
    (scanInfo.data?.policy_snapshot ? `Same as scan (${scanInfo.data.policy_snapshot.name})` : "Scan default");

  const cpsatPlan = plans.find((p) => p.algorithm === "cpsat");
  const greedyPlan = plans.find((p) => p.algorithm === "greedy");

  return (
    <div className="space-y-6">
      {isStandalone && (
        <nav aria-label="Breadcrumb" className="text-sm text-ink-2">
          <Link to="/projects" className="underline">Projects</Link> /{" "}
          <Link to={`/scans/${scanId}`} className="underline">Scan</Link> / Remediation
        </nav>
      )}

      <div className="space-y-1">
        <h1 className="text-2xl font-semibold text-ink">Remediation planner</h1>
        <p className="max-w-3xl text-[13px] text-ink-2">
          Suggested package updates only. Nothing is applied. A listed fixed version does not prove an update is
          compatible, and no build or test is run.
        </p>
      </div>

      {/* 3-Stage Stepper Navigation */}
      <nav aria-label="Planner stages" className="grid grid-cols-1 gap-2 sm:grid-cols-3">
        <a
          href="#cand"
          className="flex items-center justify-between rounded-lg border border-line bg-surface px-3 py-2 text-xs hover:bg-subtle focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
        >
          <span className="font-medium text-ink">
            <span className="mr-1.5 font-mono text-brand">1.</span>Candidates
          </span>
          <span className="font-mono text-ink-2">
            {cands.isLoading ? "…" : `${allCandidates.length} available`}
          </span>
        </a>
        <a
          href="#gen"
          className="flex items-center justify-between rounded-lg border border-line bg-surface px-3 py-2 text-xs hover:bg-subtle focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
        >
          <span className="font-medium text-ink">
            <span className="mr-1.5 font-mono text-brand">2.</span>Configure
          </span>
          <span className="font-mono text-ink-2">Budget {budget || "—"}</span>
        </a>
        <a
          href="#cmp"
          className="flex items-center justify-between rounded-lg border border-line bg-surface px-3 py-2 text-xs hover:bg-subtle focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
        >
          <span className="font-medium text-ink">
            <span className="mr-1.5 font-mono text-brand">3.</span>Compare
          </span>
          <span className="font-mono text-ink-2">
            {plans.length > 0 ? `${plans.length} plans` : "Not run"}
          </span>
        </a>
      </nav>

      {/* Sticky Summary Bar */}
      <div
        role="region"
        aria-label="Planner summary"
        className="sticky top-0 z-10 rounded-xl border border-line bg-surface/95 px-4 py-2.5 shadow-xs backdrop-blur-xs"
      >
        <div className="grid grid-cols-2 gap-x-4 gap-y-2 text-xs sm:grid-cols-4">
          <div>
            <div className="text-ink-2">Selected candidates</div>
            <div className="font-mono font-medium text-ink">
              {current ? `${current.action_count} of ${allCandidates.length}` : "Not available"}
            </div>
          </div>
          <div>
            <div className="text-ink-2">Total relative effort</div>
            <div className="font-mono font-medium text-ink">
              {current ? `${current.total_effort} / ${current.budget} units` : "Not available"}
            </div>
          </div>
          <div>
            <div className="text-ink-2">Expected risk reduction</div>
            <div className="font-mono font-medium text-ink">
              {current ? `${current.risk_covered} / ${current.risk_total} pts` : "Not available"}
            </div>
          </div>
          <div>
            <div className="text-ink-2">Planning status</div>
            <div className="font-medium text-ink">
              {run.isPending ? "Solving…" : current ? statusLabel(current) : "Not generated"}
            </div>
          </div>
        </div>
      </div>

      {/* STEP 1: CANDIDATES */}
      <section id="cand-section" aria-labelledby="cand" className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <div className="font-mono text-[11px] font-semibold uppercase tracking-wider text-brand">Step 1</div>
            <h2 id="cand" className="text-base font-semibold text-ink">
              Candidate updates
            </h2>
            <p className="text-xs text-ink-2">
              Advisory-stated target versions for vulnerable dependencies in this scan.
            </p>
          </div>
          {allCandidates.length > 0 && (
            <span className="font-mono text-xs text-ink-2">
              Showing {filteredCandidates.length} of {allCandidates.length}
            </span>
          )}
        </div>

        {cands.isError && (
          <div role="alert" className="rounded-xl border border-line bg-surface p-4">
            <p className="text-sm text-sev-critical">{(cands.error as Error).message}</p>
            <button
              onClick={() => cands.refetch()}
              className="mt-2 text-sm font-medium text-brand underline focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
            >
              Retry
            </button>
          </div>
        )}

        {cands.isLoading && (
          <div className="space-y-2">
            <p className="text-sm text-ink-2">Loading candidates…</p>
            <div className="h-24 w-full animate-pulse rounded-xl bg-subtle" />
          </div>
        )}

        {cands.data && allCandidates.length === 0 && (
          <div className="rounded-xl border border-dashed border-line bg-surface p-6 text-center text-sm text-ink-2">
            No updates are proposed: no dependency finding has an advisory-stated fixed version. RepoSentry never
            guesses a "safe" version.
          </div>
        )}

        {allCandidates.length > 0 && (
          <>
            <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
              <div className="flex-1">
                <label htmlFor="cand-search" className="sr-only">
                  Filter candidates
                </label>
                <input
                  id="cand-search"
                  value={candSearch}
                  onChange={(e) => setCandSearch(e.target.value)}
                  placeholder="Filter by package, manifest, or finding ID…"
                  className="w-full rounded-md border border-line bg-surface px-3 py-1.5 text-xs text-ink focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
                />
              </div>
              <div>
                <label htmlFor="cand-compat" className="sr-only">
                  Filter by compatibility
                </label>
                <select
                  id="cand-compat"
                  value={candCompatFilter}
                  onChange={(e) => setCandCompatFilter(e.target.value)}
                  className="w-full rounded-md border border-line bg-surface px-2.5 py-1.5 text-xs text-ink sm:w-auto focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
                >
                  <option value="all">All compatibility states</option>
                  <option value="constraint_consistent">Filter: Constraint-consistent</option>
                  <option value="major_review">Filter: Major review</option>
                  <option value="conflict">Filter: Conflict</option>
                  <option value="unknown">Filter: Unknown</option>
                </select>
              </div>
            </div>

            {filteredCandidates.length === 0 ? (
              <div className="rounded-xl border border-dashed border-line bg-surface p-6 text-center text-xs text-ink-2">
                No candidate updates match the current filter.
              </div>
            ) : isMobile ? (
              <div className="space-y-3">
                {filteredCandidates.map((c) => (
                  <div key={c.action_id} className="space-y-2 rounded-xl border border-line bg-surface p-3.5 text-xs">
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <div className="font-medium text-ink break-words">{c.package_name}</div>
                        <div className="font-mono text-[11px] text-ink-2 break-all">{c.manifest_path}</div>
                      </div>
                      <CompatBadge value={c.compatibility} />
                    </div>
                    <div className="font-mono text-ink">
                      {c.current_version} → {c.target_version}{" "}
                      <span className="text-ink-2">({label(c.update_class)})</span>
                    </div>
                    <p className="text-ink-2">{c.compatibility_evidence}</p>
                    <div className="flex flex-wrap items-center justify-between gap-2 border-t border-line pt-2 font-mono">
                      <span>Risk: {c.covered_risk}</span>
                      <span>Relative effort: {c.effort_units}</span>
                      <span>Findings: {c.covered_findings.length}</span>
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              <div
                tabIndex={0}
                aria-label="Candidate updates table"
                className="overflow-x-auto rounded-xl border border-line bg-surface focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
              >
                <table className="w-full min-w-[860px] text-left text-[13px]">
                  <thead className="border-b border-line bg-subtle text-ink-2">
                    <tr>
                      {[
                        "Package",
                        "Update",
                        "Class",
                        "Compatibility",
                        "Findings covered",
                        "Risk",
                        "Relative effort at scan",
                      ].map((h) => (
                        <th key={h} scope="col" className="px-3 py-2 font-medium">
                          {h}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {filteredCandidates.map((c) => (
                      <tr key={c.action_id} className="border-b border-line align-top last:border-0 hover:bg-subtle/40">
                        <td className="px-3 py-2">
                          <div className="font-medium text-ink">{c.package_name}</div>
                          <div className="font-mono text-xs text-ink-2">{c.manifest_path}</div>
                        </td>
                        <td className="px-3 py-2 font-mono text-xs">
                          {c.current_version} → {c.target_version}
                        </td>
                        <td className="px-3 py-2">{label(c.update_class)}</td>
                        <td className="max-w-[300px] px-3 py-2">
                          <CompatBadge value={c.compatibility} />
                          <div className="mt-1 text-xs text-ink-2">{c.compatibility_evidence}</div>
                        </td>
                        <td className="px-3 py-2">
                          {c.covered_findings.length}
                          <div className="font-mono text-xs text-ink-2">
                            {c.covered_findings.map((f) => f.display_id).join(" ")}
                          </div>
                        </td>
                        <td className="px-3 py-2 font-mono">{c.covered_risk}</td>
                        <td className="px-3 py-2 font-mono">{c.effort_units}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </>
        )}

        {!!cands.data?.no_fix_findings.length && (
          <details className="rounded-xl border border-line bg-surface p-3 text-[13px]">
            <summary className="cursor-pointer font-medium text-ink">
              {cands.data.no_fix_findings.length} finding(s) with no known fix
            </summary>
            <ul className="mt-2 space-y-1 text-xs">
              {cands.data.no_fix_findings.map((f) => (
                <li key={f.id}>
                  <span className="font-mono text-ink-2">{f.display_id}</span>{" "}
                  <span className="font-medium">{f.package}:</span> {f.title}
                </li>
              ))}
            </ul>
          </details>
        )}
      </section>

      {/* STEP 2: CONFIGURE */}
      <section aria-labelledby="gen" className="space-y-3">
        <div>
          <div className="font-mono text-[11px] font-semibold uppercase tracking-wider text-brand">Step 2</div>
          <h2 id="gen" className="text-base font-semibold text-ink">
            Generate plans
          </h2>
          <p className="text-xs text-ink-2">
            Configure your relative effort budget and solver constraints, then run both the CP-SAT optimizer and greedy
            baseline on identical inputs.
          </p>
        </div>

        <form onSubmit={submit} noValidate className="grid gap-4 rounded-xl border border-line bg-surface p-4 lg:grid-cols-3">
          <div className="space-y-4 lg:col-span-2">
            <div>
              <label htmlFor="budget" className="mb-1 block text-sm font-medium text-ink">
                Effort budget (units)
              </label>
              <div className="flex flex-wrap items-center gap-2">
                <input
                  id="budget"
                  inputMode="numeric"
                  value={budget}
                  onChange={(e) => setBudget(e.target.value)}
                  aria-invalid={!!budgetError}
                  aria-describedby="budget-help budget-error"
                  className="w-28 rounded-md border border-line bg-surface px-2.5 py-1.5 font-mono text-sm text-ink focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
                />
                <div className="flex flex-wrap gap-1.5" role="group" aria-label="Quick budget values">
                  {[4, 10, 20, 50].map((v) => (
                    <button
                      key={v}
                      type="button"
                      onClick={() => {
                        setBudget(String(v));
                        setBudgetError(null);
                      }}
                      className={`rounded-md border px-2 py-1 font-mono text-xs ${
                        budget === String(v)
                          ? "border-brand bg-subtle font-medium text-brand"
                          : "border-line bg-surface text-ink-2 hover:bg-subtle"
                      }`}
                    >
                      {v}
                    </button>
                  ))}
                </div>
              </div>
              <p id="budget-help" className="mt-1 text-xs text-ink-2">
                Effort units are relative estimates (patch 1, minor 2, major 5, conflict 8), not promised engineering
                hours.
              </p>
              {budgetError && (
                <p id="budget-error" role="alert" className="mt-1 text-sm text-sev-critical">
                  {budgetError}
                </p>
              )}
            </div>

            {!!policies.data?.length && (
              <div>
                <label htmlFor="policy" className="mb-1 block text-sm font-medium text-ink">
                  Policy
                </label>
                <select
                  id="policy"
                  value={policyId}
                  onChange={(e) => setPolicyId(e.target.value)}
                  className="max-w-full rounded-md border border-line bg-surface px-2.5 py-1.5 text-sm text-ink focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
                >
                  <option value="">
                    Same as this scan{scanInfo.data?.policy_snapshot ? ` (${scanInfo.data.policy_snapshot.name})` : ""}
                  </option>
                  {policies.data.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name}
                      {p.is_default ? " (default)" : ""}
                    </option>
                  ))}
                </select>
                <p className="mt-1 text-xs text-ink-2">
                  A policy sets the effort classes, excluded packages and the consistent-only switch for this plan.
                  Scoring weights were fixed when the scan ran.
                </p>
              </div>
            )}

            <label className="flex items-center gap-2 text-sm text-ink">
              <input
                type="checkbox"
                checked={consistentOnly}
                onChange={(e) => setConsistentOnly(e.target.checked)}
                className="h-4 w-4 rounded border-line"
              />
              Only include constraint-consistent updates
            </label>
          </div>

          {/* Configuration Summary & Run */}
          <div className="flex flex-col justify-between gap-4 rounded-lg border border-line bg-subtle/50 p-3.5">
            <div className="space-y-2 text-xs">
              <div className="font-semibold text-ink">Configuration summary</div>
              <dl className="space-y-1.5 text-ink-2">
                <div className="flex justify-between gap-2">
                  <dt>Relative effort budget</dt>
                  <dd className="font-mono font-medium text-ink">{budget.trim() || "N/A"} units</dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt>Policy</dt>
                  <dd className="truncate font-medium text-ink">{activePolicyName}</dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt>Constraint-consistent only</dt>
                  <dd className="font-mono font-medium text-ink">{consistentOnly ? "Yes" : "No"}</dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt>Candidate updates</dt>
                  <dd className="font-mono font-medium text-ink">{allCandidates.length}</dd>
                </div>
              </dl>
            </div>

            <div className="space-y-2">
              <button
                type="submit"
                disabled={run.isPending}
                className="w-full rounded-md bg-brand px-4 py-2 text-sm font-medium text-white hover:bg-brand/90 disabled:opacity-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
              >
                {run.isPending ? "Solving…" : "Generate plans"}
              </button>
              {runError && (
                <p role="alert" className="text-xs text-sev-critical">
                  {runError}
                </p>
              )}
            </div>
          </div>
        </form>
      </section>

      {/* STEP 3: COMPARE */}
      <div aria-live="polite">
        {plans.length > 0 && (
          <section aria-labelledby="cmp" className="space-y-4">
            <div>
              <div className="font-mono text-[11px] font-semibold uppercase tracking-wider text-brand">Step 3</div>
              <h2 id="cmp" className="text-base font-semibold text-ink">
                Plan comparison
              </h2>
              {summary && <p className="mt-1 text-[13px] text-ink">{summary}</p>}
            </div>

            {/* Visual Side-by-Side Comparison Bars (Optimizer vs Greedy) */}
            {cpsatPlan && greedyPlan && (
              <div className="grid gap-3 md:grid-cols-2">
                {[cpsatPlan, greedyPlan].map((p) => (
                  <div key={p.id} className="space-y-2.5 rounded-xl border border-line bg-surface p-4">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="text-sm font-semibold text-ink">{ALGO_LABEL[p.algorithm]}</div>
                      <span className="rounded-md bg-subtle px-2 py-0.5 text-xs font-medium text-ink-2">
                        {statusLabel(p)}
                      </span>
                    </div>

                    <div className="space-y-2 text-xs">
                      <div>
                        <div className="mb-1 flex justify-between text-ink-2">
                          <span>Risk covered</span>
                          <span className="font-mono text-ink">
                            {p.risk_covered} / {p.risk_total} ({pct(p.risk_covered, p.risk_total)}%)
                          </span>
                        </div>
                        <div className="h-2 w-full overflow-hidden rounded-full bg-subtle">
                          <div
                            className="h-full bg-brand transition-all duration-base"
                            style={{ width: `${pct(p.risk_covered, p.risk_total)}%` }}
                          />
                        </div>
                      </div>

                      <div>
                        <div className="mb-1 flex justify-between text-ink-2">
                          <span>Findings covered</span>
                          <span className="font-mono text-ink">
                            {p.findings_covered} / {p.findings_total} ({pct(p.findings_covered, p.findings_total)}%)
                          </span>
                        </div>
                        <div className="h-2 w-full overflow-hidden rounded-full bg-subtle">
                          <div
                            className="h-full bg-sev-low transition-all duration-base"
                            style={{ width: `${pct(p.findings_covered, p.findings_total)}%` }}
                          />
                        </div>
                      </div>

                      <div>
                        <div className="mb-1 flex justify-between text-ink-2">
                          <span>Relative effort used</span>
                          <span className="font-mono text-ink">
                            {p.total_effort} / {p.budget} ({pct(p.total_effort, p.budget)}%)
                          </span>
                        </div>
                        <div className="h-2 w-full overflow-hidden rounded-full bg-subtle">
                          <div
                            className="h-full bg-ink-2 transition-all duration-base"
                            style={{ width: `${pct(p.total_effort, p.budget)}%` }}
                          />
                        </div>
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            )}

            {/* Accessible Text/Table Equivalent */}
            <div
              tabIndex={0}
              aria-label="Plan comparison table"
              className="overflow-x-auto rounded-xl border border-line bg-surface focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
            >
              <table className="w-full min-w-[760px] text-left text-[13px]">
                <caption className="sr-only">Plans for the same findings, candidates and budget</caption>
                <thead className="border-b border-line bg-subtle text-ink-2">
                  <tr>
                    {[
                      "Algorithm",
                      "Status",
                      "Updates",
                      "Effort used",
                      "Findings covered",
                      "Risk covered",
                      "Risk per effort",
                    ].map((h) => (
                      <th key={h} scope="col" className="px-3 py-2 font-medium">
                        {h}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {plans.map((p) => (
                    <tr key={p.id} className="border-b border-line last:border-0">
                      <td className="px-3 py-2 font-medium text-ink">{ALGO_LABEL[p.algorithm]}</td>
                      <td className="px-3 py-2">{statusLabel(p)}</td>
                      <td className="px-3 py-2">{p.action_count}</td>
                      <td className="px-3 py-2 font-mono">
                        {p.total_effort} / {p.budget}
                      </td>
                      <td className="px-3 py-2 font-mono">
                        {p.findings_covered} / {p.findings_total}
                      </td>
                      <td className="px-3 py-2 font-mono">
                        {p.risk_covered} / {p.risk_total}
                      </td>
                      <td className="px-3 py-2 font-mono">{p.risk_per_effort ?? "N/A"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {/* Plan Difference Breakdown */}
            {planDiff && (
              <div className="rounded-xl border border-line bg-surface p-4 space-y-3">
                <h3 className="text-sm font-semibold text-ink">Plan differences (Optimizer vs Greedy)</h3>
                <div className="grid gap-3 md:grid-cols-3 text-xs">
                  <div className="rounded-lg border border-line bg-subtle/40 p-3">
                    <div className="mb-1.5 font-medium text-ink">
                      Selected only by optimizer ({planDiff.onlyOpt.length})
                    </div>
                    {planDiff.onlyOpt.length === 0 ? (
                      <p className="text-ink-2">None</p>
                    ) : (
                      <ul className="space-y-1 font-mono text-ink-2">
                        {planDiff.onlyOpt.map((a) => (
                          <li key={a.action_id}>
                            {a.package_name} ({a.current_version} → {a.target_version})
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>

                  <div className="rounded-lg border border-line bg-subtle/40 p-3">
                    <div className="mb-1.5 font-medium text-ink">
                      Selected only by greedy ({planDiff.onlyGrd.length})
                    </div>
                    {planDiff.onlyGrd.length === 0 ? (
                      <p className="text-ink-2">None</p>
                    ) : (
                      <ul className="space-y-1 font-mono text-ink-2">
                        {planDiff.onlyGrd.map((a) => (
                          <li key={a.action_id}>
                            {a.package_name} ({a.current_version} → {a.target_version})
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>

                  <div className="rounded-lg border border-line bg-subtle/40 p-3">
                    <div className="mb-1.5 font-medium text-ink">
                      Selected by both ({planDiff.both.length})
                    </div>
                    {planDiff.both.length === 0 ? (
                      <p className="text-ink-2">None</p>
                    ) : (
                      <ul className="space-y-1 font-mono text-ink-2">
                        {planDiff.both.map((a) => (
                          <li key={a.action_id}>
                            {a.package_name} ({a.current_version} → {a.target_version})
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                </div>
              </div>
            )}

            {/* Plan Selector */}
            <div role="group" aria-label="Plan to inspect" className="flex flex-wrap gap-2">
              {plans.map((p) => (
                <button
                  key={p.id}
                  aria-pressed={current?.id === p.id}
                  onClick={() => {
                    setShow(p.algorithm);
                    setExclusionFilter("all");
                  }}
                  className={`rounded-md border px-3 py-1.5 text-sm focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand ${
                    current?.id === p.id
                      ? "border-brand bg-brand text-white"
                      : "border-line bg-surface text-ink hover:bg-subtle"
                  }`}
                >
                  {ALGO_LABEL[p.algorithm]}
                </button>
              ))}
            </div>

            {/* Inspected Plan Details */}
            {current && (
              <div className="space-y-4 rounded-xl border border-line bg-surface p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="text-base font-semibold text-ink">
                    {ALGO_LABEL[current.algorithm]}: {statusLabel(current)}
                  </h3>
                  <div className="flex items-center gap-3 text-sm">
                    <span className="text-ink-2">Export plan:</span>
                    <a href={planExportUrl(current.id, "json")} download className="text-brand underline">
                      JSON
                    </a>
                    <a href={planExportUrl(current.id, "csv")} download className="text-brand underline">
                      CSV
                    </a>
                  </div>
                </div>

                {current.actions.length === 0 ? (
                  <p className="text-[13px] text-ink-2">No updates were selected within this budget.</p>
                ) : (
                  <ol className="space-y-3 text-[13px]">
                    {current.actions.map((a) => (
                      <li key={a.action_id} className="rounded-lg bg-subtle p-3">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-medium text-ink">
                            {a.order}. {a.package_name}
                          </span>
                          <span className="font-mono text-xs">
                            {a.current_version} → {a.target_version}
                          </span>
                          <CompatBadge value={a.compatibility} />
                          <span className="text-ink-2">relative effort {a.effort_units}</span>
                        </div>
                        <p className="mt-1 text-ink">{cleanText(a.selection_reason)}</p>
                        <p className="mt-1 text-xs text-ink-2">{a.compatibility_evidence}</p>
                        <ul className="mt-1.5 space-y-0.5 text-xs">
                          {a.covered_findings.map((f) => (
                            <li key={f.id} className="flex flex-wrap items-center gap-2">
                              <SeverityBadge value={f.severity} />
                              <Link
                                to={`/scans/${scanId}/findings?finding=${f.id}`}
                                className="inline-flex min-h-6 items-center font-mono text-brand underline"
                              >
                                {f.display_id}
                              </Link>
                              <span className="text-ink-2">{f.title}</span>
                            </li>
                          ))}
                        </ul>
                      </li>
                    ))}
                  </ol>
                )}

                {/* Exclusions Grouped & Filterable */}
                <div className="space-y-2 border-t border-line pt-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h4 className="text-sm font-semibold text-ink">Not selected</h4>
                    <p className="text-xs text-ink-2">
                      {Object.entries(grouped)
                        .map(([r, n]) => `${n} ${label(r).toLowerCase()}`)
                        .join(", ") || "Nothing was excluded."}
                    </p>
                  </div>

                  {current.excluded.length > 0 && (
                    <>
                      <div className="flex flex-wrap gap-1.5" role="group" aria-label="Filter exclusions by reason">
                        <button
                          type="button"
                          aria-pressed={exclusionFilter === "all"}
                          onClick={() => setExclusionFilter("all")}
                          className={`rounded-md border px-2.5 py-1 text-xs ${
                            exclusionFilter === "all"
                              ? "border-brand bg-brand text-white"
                              : "border-line bg-surface text-ink-2 hover:bg-subtle"
                          }`}
                        >
                          All ({current.excluded.length})
                        </button>
                        {Object.entries(grouped).map(([reason, count]) => (
                          <button
                            key={reason}
                            type="button"
                            aria-pressed={exclusionFilter === reason}
                            onClick={() => setExclusionFilter(reason)}
                            className={`rounded-md border px-2.5 py-1 text-xs ${
                              exclusionFilter === reason
                                ? "border-brand bg-brand text-white"
                                : "border-line bg-surface text-ink-2 hover:bg-subtle"
                            }`}
                          >
                            {label(reason)} ({count})
                          </button>
                        ))}
                      </div>

                      <div
                        tabIndex={0}
                        aria-label="Excluded candidates table"
                        className="max-h-72 overflow-auto rounded-lg border border-line focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
                      >
                        <table className="w-full text-left text-xs">
                          <thead className="sticky top-0 bg-subtle text-ink-2">
                            <tr>
                              <th scope="col" className="px-2.5 py-1.5 font-medium">
                                Item
                              </th>
                              <th scope="col" className="px-2.5 py-1.5 font-medium">
                                Reason
                              </th>
                              <th scope="col" className="px-2.5 py-1.5 font-medium">
                                Detail
                              </th>
                            </tr>
                          </thead>
                          <tbody>
                            {filteredExclusions.slice(0, 200).map((x, i) => (
                              <tr key={`${x.display_id}-${i}`} className="border-t border-line align-top">
                                <td className="px-2.5 py-1.5">
                                  <span className="font-mono">{x.display_id}</span> {x.label}
                                </td>
                                <td className="px-2.5 py-1.5">{label(x.reason)}</td>
                                <td className="px-2.5 py-1.5 text-ink-2">{cleanText(x.detail)}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </>
                  )}
                </div>

                <details className="text-xs text-ink-2">
                  <summary className="cursor-pointer font-medium text-ink">How this was computed</summary>
                  <p className="mt-2">
                    Model {current.scoring_model_version ?? "N/A"}. Runtime {current.runtime_ms} ms. Seed{" "}
                    {String(current.settings.seed)}, {String(current.settings.workers)} worker, OR-Tools{" "}
                    {String(current.settings.ortools_version)}. Findings counted: open or acknowledged dependency
                    findings with a score ({String(current.settings.findings_triaged_out)} triaged out).
                  </p>
                  <ul className="mt-2 list-disc pl-5">
                    {current.limitations.map((l) => (
                      <li key={l}>{l}</li>
                    ))}
                  </ul>
                </details>
              </div>
            )}
          </section>
        )}
      </div>
    </div>
  );
}
