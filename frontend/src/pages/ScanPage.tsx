import { useState } from "react";
import { Link, useOutletContext, useParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Printer } from "lucide-react";
import { api, exportUrl, type FindingRow, type Project, type Scan, type Summary } from "../lib/api";
import { StatusBadge } from "../components/StatusBadge";
import { BandBadge, KevBadge, SeverityBadge, label } from "../components/Badges";
import { Button } from "../components/ui/Button";

// PRD 8.4-B: deterministic stage list, no fabricated percentages.
const STAGES = [
  { id: "queued", label: "Queued" },
  { id: "acquiring", label: "Acquiring repository" },
  { id: "scanning", label: "Scanner execution" },
  { id: "normalization", label: "Normalization" },
  { id: "enrichment", label: "Enrichment (EPSS, KEV)" },
  { id: "prioritization", label: "Prioritization" },
  { id: "remediation", label: "Dependency graph and update candidates" },
  { id: "finalized", label: "Finalization" },
];
const TOOLS = ["semgrep", "osv-scanner", "gitleaks", "trivy"];
const TERMINAL = ["complete", "partial", "failed", "cancelled"];

const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
const CATEGORIES = ["dependency", "sast", "secret", "iac"] as const;

const CATEGORY_NAMES: Record<string, string> = {
  dependency: "Dependencies",
  sast: "Static Analysis (SAST)",
  secret: "Secret Detection",
  iac: "Infrastructure as Code",
};

export function ScanPage() {
  const { scanId = "" } = useParams();
  const outletCtx = useOutletContext<{ scan: Scan; project?: Project } | null>();
  const qc = useQueryClient();

  const scan = useQuery({
    queryKey: ["scan", scanId],
    queryFn: () => api.getScan(scanId),
    refetchInterval: (q) => (q.state.data && TERMINAL.includes(q.state.data.state) ? false : 2000),
  });

  const isStandalone = !outletCtx?.scan;
  const finished = !!scan.data && (scan.data.state === "complete" || scan.data.state === "partial");

  const sum = useQuery({
    queryKey: ["summary", scanId],
    queryFn: () => api.summary(scanId),
    enabled: finished,
  });

  const topFindings = useQuery({
    queryKey: ["findings-top", scanId],
    queryFn: () => api.findings(scanId, "limit=5"),
    enabled: finished,
  });

  const matrixFindings = useQuery({
    queryKey: ["findings-matrix", scanId],
    queryFn: () => api.findings(scanId, "limit=200"),
    enabled: finished,
  });

  const cancel = useMutation({
    mutationFn: () => api.cancelScan(scanId),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["scan", scanId] });
      qc.invalidateQueries({ queryKey: ["projects"] });
    },
  });

  const rescan = useMutation({
    mutationFn: (projectId: string) => api.createScan(projectId),
    onSuccess: (data) => {
      qc.invalidateQueries({ queryKey: ["projects"] });
      window.location.href = `/scans/${data.scan_id}`;
    },
  });

  if (scan.isError && isStandalone) return <p role="alert">{(scan.error as Error).message}</p>;
  if (!scan.data) return <p className="text-ink-2">Loading scan…</p>;

  const s = scan.data;
  const current = STAGES.findIndex((x) => x.id === s.stage);
  const byTool = Object.fromEntries(s.tools.map((t) => [t.tool_name, t]));
  const missing = TOOLS.filter((t) => !byTool[t] || ["failed", "timed_out", "skipped"].includes(byTool[t].status));
  const feedProblem = [s.feed_info?.kev, s.feed_info?.epss].some((f) => f && ["stale", "unavailable"].includes(f.status));
  const isRunning = s.state === "queued" || s.state === "running";

  const topItems: FindingRow[] = Array.isArray(topFindings.data?.items) ? topFindings.data.items : [];
  const matrixItems: FindingRow[] = Array.isArray(matrixFindings.data?.items) ? matrixFindings.data.items : [];

  return (
    <div className="space-y-6">
      {/* Standalone fallback header for isolated component tests */}
      {isStandalone && (
        <>
          <nav aria-label="Breadcrumb" className="text-sm text-ink-2">
            <Link to="/projects" className="underline">Projects</Link> / Scan
          </nav>
          <div className="flex flex-wrap items-center gap-3">
            <h1 className="text-2xl font-semibold">Scan</h1>
            <StatusBadge state={s.state} />
            {isRunning && (
              <button
                onClick={() => cancel.mutate()}
                disabled={cancel.isPending || s.cancel_requested}
                className="rounded-md border border-line bg-surface px-3 py-1 text-sm disabled:opacity-60"
              >
                {s.cancel_requested ? "Cancelling…" : "Cancel scan"}
              </button>
            )}
            {!isRunning && (
              <button
                onClick={() => rescan.mutate(s.project_id)}
                disabled={rescan.isPending}
                className="rounded-md border border-line bg-surface px-3 py-1 text-sm disabled:opacity-60"
              >
                {rescan.isPending ? "Starting…" : "Re-scan"}
              </button>
            )}
          </div>
          {cancel.isError && <p role="alert" className="text-sm text-sev-critical">{(cancel.error as Error).message}</p>}
          {rescan.isError && <p role="alert" className="text-sm text-sev-critical">{(rescan.error as Error).message}</p>}
          {s.cancel_requested && isRunning && (
            <p role="status" className="text-sm text-ink-2">
              Cancel requested. The scan stops at the next safe point and any running scanner is stopped.
            </p>
          )}
          <dl className="grid max-w-xl grid-cols-[8rem_1fr] gap-y-2 rounded-xl border border-line bg-surface p-4 text-[13px]">
            <dt className="text-ink-2">Commit</dt><dd className="font-mono break-all">{s.commit_sha ?? "N/A"}</dd>
            <dt className="text-ink-2">Branch</dt><dd className="font-mono">{s.branch ?? "N/A"}</dd>
            <dt className="text-ink-2">Started</dt><dd>{s.started_at ? new Date(s.started_at).toLocaleString() : "N/A"}</dd>
            <dt className="text-ink-2">Finished</dt><dd>{s.finished_at ? new Date(s.finished_at).toLocaleString() : "N/A"}</dd>
          </dl>
          {finished && (
            <nav aria-label="Scan sections" className="flex max-w-3xl flex-wrap items-center gap-x-5 gap-y-2 text-sm">
              <Link to={`/scans/${scanId}/findings`} className="font-medium text-brand underline">Findings</Link>
              <Link to={`/scans/${scanId}/dependencies`} className="font-medium text-brand underline">Dependencies</Link>
              <Link to={`/scans/${scanId}/remediation`} className="font-medium text-brand underline">Remediation planner</Link>
              <div className="flex items-center gap-2">
                <span className="text-xs text-ink-2">Export:</span>
                {(["pdf", "json", "csv", "sarif", "sbom"] as const).map((f) => (
                  <a key={f} href={exportUrl(scanId, f)} download className="text-brand underline">{f.toUpperCase()}</a>
                ))}
              </div>
            </nav>
          )}
        </>
      )}

      {/* Prominent Banners for Incomplete / Failed / Cancelled / Feed Problems (Standalone fallback) */}
      {isStandalone && s.state === "failed" && (
        <div role="alert" className="rounded-xl border border-sev-critical/30 bg-sev-critical-bg p-4 text-sev-critical">
          <p className="font-semibold">{s.error_code ?? "SCAN_FAILED"}</p>
          <p className="text-xs">{s.sanitized_error ?? "Every scanner failed. See the coverage table below."}</p>
        </div>
      )}

      {isStandalone && s.state === "partial" && (
        <div role="status" className="rounded-xl border border-sev-medium/30 bg-sev-medium-bg p-4 text-sev-medium">
          <p className="font-semibold">Partial scan</p>
          <p className="text-xs">
            Partial scan. {missing.join(", ")} did not complete, so those categories are not covered. Results from the other scanners are still valid.
          </p>
        </div>
      )}

      {isStandalone && s.state === "cancelled" && (
        <div role="status" className="rounded-xl border border-line bg-info-bg p-4 text-info">
          This scan was cancelled. No findings were produced, and scanners that had not run are not covered.
        </div>
      )}

      {isStandalone && feedProblem && (
        <div role="status" className="rounded-xl border border-sev-medium/30 bg-sev-medium-bg p-3 text-xs text-sev-medium">
          <p className="font-semibold">Threat feeds are stale or unavailable</p>
          <p className="mt-0.5">
            Threat feeds are stale or unavailable (EPSS: {s.feed_info?.epss?.status ?? "N/A"}, KEV: {s.feed_info?.kev?.status ?? "N/A"}).
            Exploitation data may be missing or out of date, and is shown as N/A rather than zero.
          </p>
        </div>
      )}

      {/* Main Scan Overview Content (When complete or partial with data) */}
      {finished && sum.data && (
        <>
          {/* Summary Metric Tiles */}
          <FindingTiles sum={sum.data} scanId={scanId} />

          {/* Workbench Grid: Main Analysis & Diagnostics */}
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
            {/* Left 2 Columns: Visualizations & Actionable Prioritized Findings */}
            <div className="space-y-6 lg:col-span-2">
              <SeverityCategoryVisualization
                sum={sum.data}
                items={matrixItems}
                scanId={scanId}
              />
              <TopPriorityActions
                items={topItems}
                scanId={scanId}
                totalFindings={sum.data.total}
              />
            </div>

            {/* Right Column: Execution Metadata, Coverage & Pipeline Stepper */}
            <div className="space-y-6 lg:col-span-1">
              <ScannerCoveragePanel byTool={byTool} />
              <PipelineStagesStepper stages={STAGES} current={current} state={s.state} />
              <QuickActionsCard
                scanId={scanId}
                projectId={s.project_id}
                isRunning={isRunning}
                cancelRequested={s.cancel_requested}
                onCancel={() => cancel.mutate()}
                onRescan={() => rescan.mutate(s.project_id)}
                isCancelPending={cancel.isPending}
                isRescanPending={rescan.isPending}
              />
            </div>
          </div>
        </>
      )}

      {/* Running / Queued State Stepper & Status */}
      {isRunning && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          <PipelineStagesStepper stages={STAGES} current={current} state={s.state} />
          <ScannerCoveragePanel byTool={byTool} />
        </div>
      )}

      {/* ---------------------------------------------------------------- */}
      {/* PRINT-ONLY REPORT — hidden on screen, visible in print           */}
      {/* ---------------------------------------------------------------- */}
      {finished && sum.data && (
        <div className="print-only" aria-hidden="true">
          <div style={{ marginBottom: "1.5rem" }}>
            <h1 style={{ fontSize: "1.5rem", fontWeight: 700, margin: 0 }}>
              RepoSentry — Scan Report
            </h1>
            <p style={{ marginTop: "0.25rem", fontSize: "0.85rem", color: "#555" }}>
              Generated: {new Date().toLocaleString()}
            </p>
          </div>

          <table style={{ borderCollapse: "collapse", width: "100%", fontSize: "0.8rem", marginBottom: "1.5rem" }}>
            <tbody>
              <tr>
                <td style={{ fontWeight: 600, paddingRight: "1rem", paddingBottom: "0.3rem", color: "#555" }}>Scan ID</td>
                <td style={{ fontFamily: "monospace", paddingBottom: "0.3rem" }}>{scanId}</td>
              </tr>
              <tr>
                <td style={{ fontWeight: 600, paddingRight: "1rem", paddingBottom: "0.3rem", color: "#555" }}>Status</td>
                <td style={{ paddingBottom: "0.3rem", textTransform: "capitalize" }}>{s.state}</td>
              </tr>
              {s.branch && (
                <tr>
                  <td style={{ fontWeight: 600, paddingRight: "1rem", paddingBottom: "0.3rem", color: "#555" }}>Branch</td>
                  <td style={{ fontFamily: "monospace", paddingBottom: "0.3rem" }}>{s.branch}</td>
                </tr>
              )}
              {s.commit_sha && (
                <tr>
                  <td style={{ fontWeight: 600, paddingRight: "1rem", paddingBottom: "0.3rem", color: "#555" }}>Commit</td>
                  <td style={{ fontFamily: "monospace", paddingBottom: "0.3rem" }}>{s.commit_sha}</td>
                </tr>
              )}
              {s.started_at && (
                <tr>
                  <td style={{ fontWeight: 600, paddingRight: "1rem", paddingBottom: "0.3rem", color: "#555" }}>Started</td>
                  <td style={{ paddingBottom: "0.3rem" }}>{new Date(s.started_at).toLocaleString()}</td>
                </tr>
              )}
              {s.finished_at && (
                <tr>
                  <td style={{ fontWeight: 600, paddingRight: "1rem", paddingBottom: "0.3rem", color: "#555" }}>Finished</td>
                  <td style={{ paddingBottom: "0.3rem" }}>{new Date(s.finished_at).toLocaleString()}</td>
                </tr>
              )}
            </tbody>
          </table>

          <h2 style={{ fontSize: "1rem", fontWeight: 600, borderBottom: "1px solid #ccc", paddingBottom: "0.3rem", marginBottom: "0.75rem" }}>
            Severity Summary
          </h2>
          <table style={{ borderCollapse: "collapse", width: "100%", fontSize: "0.8rem", marginBottom: "1.5rem" }}>
            <thead>
              <tr style={{ borderBottom: "1px solid #ccc" }}>
                <th style={{ textAlign: "left", paddingBottom: "0.4rem", fontWeight: 600 }}>Severity</th>
                <th style={{ textAlign: "right", paddingBottom: "0.4rem", fontWeight: 600 }}>Count</th>
              </tr>
            </thead>
            <tbody>
              {SEVERITIES.map((sev) => (
                <tr key={sev} style={{ borderBottom: "1px solid #eee" }}>
                  <td style={{ padding: "0.3rem 0", textTransform: "capitalize" }}>{sev}</td>
                  <td style={{ textAlign: "right", fontFamily: "monospace", padding: "0.3rem 0" }}>
                    {sum.data.by_severity[sev] ?? 0}
                  </td>
                </tr>
              ))}
              <tr style={{ borderTop: "2px solid #ccc", fontWeight: 700 }}>
                <td style={{ padding: "0.3rem 0" }}>Total</td>
                <td style={{ textAlign: "right", fontFamily: "monospace", padding: "0.3rem 0" }}>{sum.data.total}</td>
              </tr>
            </tbody>
          </table>

          <h2 style={{ fontSize: "1rem", fontWeight: 600, borderBottom: "1px solid #ccc", paddingBottom: "0.3rem", marginBottom: "0.75rem" }}>
            Scanner Coverage
          </h2>
          <table style={{ borderCollapse: "collapse", width: "100%", fontSize: "0.8rem", marginBottom: "1.5rem" }}>
            <thead>
              <tr style={{ borderBottom: "1px solid #ccc" }}>
                <th style={{ textAlign: "left", paddingBottom: "0.4rem", fontWeight: 600 }}>Scanner</th>
                <th style={{ textAlign: "left", paddingBottom: "0.4rem", fontWeight: 600 }}>Status</th>
                <th style={{ textAlign: "right", paddingBottom: "0.4rem", fontWeight: 600 }}>Findings</th>
              </tr>
            </thead>
            <tbody>
              {TOOLS.map((name) => {
                const t = s.tools.find((x) => x.tool_name === name);
                return (
                  <tr key={name} style={{ borderBottom: "1px solid #eee" }}>
                    <td style={{ fontFamily: "monospace", padding: "0.3rem 0" }}>{name}</td>
                    <td style={{ padding: "0.3rem 0", textTransform: "capitalize" }}>
                      {t ? t.status : "Not run"}
                    </td>
                    <td style={{ textAlign: "right", fontFamily: "monospace", padding: "0.3rem 0" }}>
                      {t?.finding_count ?? "N/A"}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>

          {topItems.length > 0 && (
            <>
              <h2 style={{ fontSize: "1rem", fontWeight: 600, borderBottom: "1px solid #ccc", paddingBottom: "0.3rem", marginBottom: "0.75rem" }}>
                Top Priority Findings
              </h2>
              <table style={{ borderCollapse: "collapse", width: "100%", fontSize: "0.78rem", marginBottom: "1.5rem" }}>
                <thead>
                  <tr style={{ borderBottom: "1px solid #ccc" }}>
                    <th style={{ textAlign: "left", paddingBottom: "0.4rem", fontWeight: 600 }}>Severity</th>
                    <th style={{ textAlign: "left", paddingBottom: "0.4rem", fontWeight: 600 }}>Title / ID</th>
                    <th style={{ textAlign: "left", paddingBottom: "0.4rem", fontWeight: 600 }}>Category</th>
                  </tr>
                </thead>
                <tbody>
                  {topItems.map((f) => (
                    <tr key={f.id} style={{ borderBottom: "1px solid #eee" }}>
                      <td style={{ padding: "0.3rem 0.5rem 0.3rem 0", textTransform: "capitalize", fontWeight: 600 }}>
                        {f.severity}
                      </td>
                      <td style={{ padding: "0.3rem 0.5rem 0.3rem 0", fontFamily: "monospace", fontSize: "0.75rem" }}>
                        {f.title || f.cve_id || f.id}
                      </td>
                      <td style={{ padding: "0.3rem 0", textTransform: "capitalize" }}>{f.category}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </>
          )}

          {s.state === "partial" && (
            <div style={{ background: "#fff8e1", border: "1px solid #f0a500", borderRadius: 4, padding: "0.75rem", marginBottom: "1rem", fontSize: "0.8rem" }}>
              <strong>Partial scan:</strong> Some scanners did not complete. Results from completed scanners are still valid, but coverage is incomplete.
            </div>
          )}

          {s.state === "failed" && (
            <div style={{ background: "#fff0f0", border: "1px solid #c00", borderRadius: 4, padding: "0.75rem", marginBottom: "1rem", fontSize: "0.8rem" }}>
              <strong>Scan failed:</strong> {s.sanitized_error ?? "Every scanner failed. Findings may be incomplete or absent."}
            </div>
          )}

          <div style={{ marginTop: "2rem", borderTop: "1px solid #ccc", paddingTop: "1rem", fontSize: "0.75rem", color: "#666" }}>
            <strong>Disclaimer:</strong> This report is generated from automated scanner output and does not certify that this repository is free from vulnerabilities.
            Automated tools have inherent limitations and may produce false positives or miss certain vulnerability classes.
            Results should be reviewed by qualified personnel.
          </div>
        </div>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// 2.A: Clickable Summary Metrics
// ---------------------------------------------------------------------------
function FindingTiles({ sum, scanId }: { sum: Summary; scanId: string }) {
  const tiles = [
    {
      label: "Open findings",
      value: sum.open,
      qs: "status=open",
      hint: "Awaiting triage",
    },
    {
      label: "Critical / High",
      value: sum.critical_high,
      qs: "severity=critical&severity=high",
      hint: "Immediate attention",
      highlight: sum.critical_high > 0 ? "text-sev-critical" : "text-ink",
    },
    {
      label: "Fix available",
      value: sum.fix_available,
      qs: "fix=available",
      hint: "Actionable upgrade",
    },
    {
      label: "Known exploited (KEV)",
      value: sum.kev,
      qs: "kev=true",
      hint: "CISA active catalog",
      highlight: sum.kev > 0 ? "text-sev-critical" : "text-ink",
    },
  ];

  return (
    <section aria-label="Findings summary" className="space-y-2">
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        {tiles.map((t) => (
          <Link
            key={t.label}
            to={`/scans/${scanId}/findings?${t.qs}`}
            className="group rounded-xl border border-line bg-surface p-4 transition-all hover:border-ink-2/30 hover:bg-subtle focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
          >
            <div className={`font-mono text-2xl font-bold tracking-tight ${t.highlight || "text-ink"}`}>
              {t.value}
            </div>
            <div className="mt-1 text-xs font-medium text-ink">{t.label}</div>
            <div className="mt-0.5 text-[11px] text-ink-2">{t.hint}</div>
          </Link>
        ))}
      </div>
      <div className="flex items-center justify-between text-xs text-ink-2 pt-1">
        <span>Total deduplicated findings: <strong className="font-semibold text-ink">{sum.total}</strong></span>
        <Link
          to={`/scans/${scanId}/findings`}
          className="font-medium text-brand hover:underline"
        >
          View all findings inventory →
        </Link>
      </div>
    </section>
  );
}

// ---------------------------------------------------------------------------
// 2.B: Severity & Category Visualization (Stacked Bars + Table Equivalent)
// ---------------------------------------------------------------------------
function SeverityCategoryVisualization({
  sum,
  items,
  scanId,
}: {
  sum: Summary;
  items: FindingRow[];
  scanId: string;
}) {
  const [viewMode, setViewMode] = useState<"chart" | "table">("chart");

  // Compute category x severity counts
  const matrix: Record<string, Record<string, number>> = {};
  for (const cat of CATEGORIES) {
    matrix[cat] = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  }
  for (const f of items) {
    if (matrix[f.category] && matrix[f.category][f.severity] !== undefined) {
      matrix[f.category][f.severity]++;
    }
  }

  const sevColors: Record<string, { bg: string; text: string }> = {
    critical: { bg: "bg-sev-critical", text: "text-sev-critical" },
    high: { bg: "bg-sev-high", text: "text-sev-high" },
    medium: { bg: "bg-sev-medium", text: "text-sev-medium" },
    low: { bg: "bg-sev-low", text: "text-sev-low" },
    info: { bg: "bg-sev-info", text: "text-info" },
  };

  return (
    <section aria-labelledby="distribution-heading" className="rounded-xl border border-line bg-surface p-4">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line pb-3">
        <div>
          <h2 id="distribution-heading" className="text-base font-semibold text-ink">
            Severity & category distribution
          </h2>
          <p className="text-xs text-ink-2">
            Findings breakdown across security domains
          </p>
        </div>
        <div className="flex items-center gap-1 rounded-lg border border-line p-0.5 text-xs">
          <button
            type="button"
            onClick={() => setViewMode("chart")}
            aria-pressed={viewMode === "chart"}
            className={`rounded px-2.5 py-1 font-medium transition-colors ${
              viewMode === "chart" ? "bg-subtle font-semibold text-ink shadow-xs" : "text-ink-2 hover:text-ink"
            }`}
          >
            Bars
          </button>
          <button
            type="button"
            onClick={() => setViewMode("table")}
            aria-pressed={viewMode === "table"}
            className={`rounded px-2.5 py-1 font-medium transition-colors ${
              viewMode === "table" ? "bg-subtle font-semibold text-ink shadow-xs" : "text-ink-2 hover:text-ink"
            }`}
          >
            Data table
          </button>
        </div>
      </div>

      {/* Legend with text labels and exact counts */}
      <div className="mt-3 flex flex-wrap items-center gap-4 text-xs">
        {SEVERITIES.map((sev) => {
          const count = sum.by_severity[sev] ?? 0;
          return (
            <Link
              key={sev}
              to={`/scans/${scanId}/findings?severity=${sev}`}
              className="flex items-center gap-1.5 hover:underline"
            >
              <span className={`inline-block h-2.5 w-2.5 rounded-xs ${sevColors[sev].bg}`} aria-hidden="true" />
              <span className="font-medium capitalize text-ink">{sev}:</span>
              <span className="font-mono text-ink-2">{count}</span>
            </Link>
          );
        })}
      </div>

      {viewMode === "chart" ? (
        <div className="mt-4 space-y-3.5">
          {CATEGORIES.map((cat) => {
            const catTotal = sum.by_category[cat] ?? 0;
            return (
              <div key={cat} className="space-y-1">
                <div className="flex items-center justify-between text-xs">
                  <Link
                    to={`/scans/${scanId}/findings?category=${cat}`}
                    className="font-medium text-ink hover:text-brand hover:underline"
                  >
                    {CATEGORY_NAMES[cat]}
                  </Link>
                  <span className="font-mono text-ink-2">
                    {catTotal} {catTotal === 1 ? "finding" : "findings"}
                  </span>
                </div>

                {/* Stacked bar visualization */}
                <div
                  className="flex h-3 w-full overflow-hidden rounded bg-subtle"
                  aria-hidden="true"
                >
                  {catTotal === 0 ? (
                    <div className="h-full w-full bg-subtle" />
                  ) : (
                    SEVERITIES.map((sev) => {
                      const count = matrix[cat]?.[sev] ?? 0;
                      if (count === 0) return null;
                      const pct = (count / catTotal) * 100;
                      return (
                        <span
                          key={sev}
                          style={{ width: `${pct}%` }}
                          title={`${count} ${sev} in ${CATEGORY_NAMES[cat]}`}
                          className={`h-full ${sevColors[sev].bg}`}
                        />
                      );
                    })
                  )}
                </div>
              </div>
            );
          })}
        </div>
      ) : null}

      {/* Accessible Table Equivalent (Always in DOM or active in table view) */}
      <div
        className={`overflow-x-auto focus-visible:outline focus-visible:outline-1 focus-visible:outline-brand ${
          viewMode === "chart" ? "mt-4 border-t border-line pt-4" : "mt-4"
        }`}
        tabIndex={0}
        role="region"
        aria-label="Severity and category distribution table"
      >
        <table className="w-full text-left text-xs">
          <caption className="sr-only">Findings count by security category and severity</caption>
          <thead className="border-b border-line text-ink-2">
            <tr>
              <th scope="col" className="py-2 pr-3 font-medium">Category</th>
              {SEVERITIES.map((sev) => (
                <th key={sev} scope="col" className={`py-2 px-2 text-right font-medium capitalize ${sevColors[sev].text}`}>
                  {sev}
                </th>
              ))}
              <th scope="col" className="py-2 pl-3 text-right font-medium text-ink">Total</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-line/60">
            {CATEGORIES.map((cat) => {
              const catTotal = sum.by_category[cat] ?? 0;
              return (
                <tr key={cat} className="hover:bg-subtle/50">
                  <td className="py-2 pr-3 font-medium text-ink">
                    <Link to={`/scans/${scanId}/findings?category=${cat}`} className="hover:text-brand hover:underline">
                      {CATEGORY_NAMES[cat]}
                    </Link>
                  </td>
                  {SEVERITIES.map((sev) => {
                    const count = matrix[cat]?.[sev] ?? 0;
                    return (
                      <td key={sev} className="py-2 px-2 text-right font-mono">
                        {count > 0 ? (
                          <Link
                            to={`/scans/${scanId}/findings?category=${cat}&severity=${sev}`}
                            className="font-medium text-brand hover:underline"
                          >
                            {count}
                          </Link>
                        ) : (
                          <span className="text-ink-2/40">—</span>
                        )}
                      </td>
                    );
                  })}
                  <td className="py-2 pl-3 text-right font-mono font-medium text-ink">
                    {catTotal > 0 ? (
                      <Link to={`/scans/${scanId}/findings?category=${cat}`} className="text-brand hover:underline">
                        {catTotal}
                      </Link>
                    ) : (
                      <span className="text-ink-2/40">0</span>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
          <tfoot className="border-t-2 border-line font-medium text-ink">
            <tr>
              <td className="py-2 pr-3 font-semibold">Total</td>
              {SEVERITIES.map((sev) => {
                const count = sum.by_severity[sev] ?? 0;
                return (
                  <td key={sev} className="py-2 px-2 text-right font-mono font-semibold">
                    {count > 0 ? (
                      <Link to={`/scans/${scanId}/findings?severity=${sev}`} className="text-brand hover:underline">
                        {count}
                      </Link>
                    ) : (
                      <span className="text-ink-2/40">0</span>
                    )}
                  </td>
                );
              })}
              <td className="py-2 pl-3 text-right font-mono font-bold">
                <Link to={`/scans/${scanId}/findings`} className="text-brand hover:underline">
                  {sum.total}
                </Link>
              </td>
            </tr>
          </tfoot>
        </table>
      </div>
    </section>
  );
}

// ---------------------------------------------------------------------------
// 2.C: Top Priority Actions (5 Highest-Risk Findings)
// ---------------------------------------------------------------------------
function TopPriorityActions({
  items,
  scanId,
  totalFindings,
}: {
  items: FindingRow[];
  scanId: string;
  totalFindings: number;
}) {
  return (
    <section aria-labelledby="top-priorities-heading" className="rounded-xl border border-line bg-surface p-4">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line pb-3">
        <div>
          <h2 id="top-priorities-heading" className="text-base font-semibold text-ink">
            Top priority actions
          </h2>
          <p className="text-xs text-ink-2">
            Highest-priority findings scored under active policy
          </p>
        </div>
        <Link
          to={`/scans/${scanId}/findings`}
          className="text-xs font-medium text-brand hover:underline"
        >
          View all {totalFindings} findings →
        </Link>
      </div>

      {items.length === 0 ? (
        <p className="py-6 text-center text-xs text-ink-2">
          No open findings requiring action in this scan.
        </p>
      ) : (
        <ol className="divide-y divide-line/70">
          {items.map((f, idx) => (
            <li key={f.id} className="py-3 first:pt-3 last:pb-0">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="font-mono text-xs font-semibold text-ink-2">
                    #{idx + 1}
                  </span>
                  <SeverityBadge value={f.severity} />
                  {f.score != null && (
                    <span className="rounded bg-subtle px-1.5 py-0.5 font-mono text-xs font-medium text-ink">
                      Score {f.score.toFixed(1)}
                    </span>
                  )}
                  {f.score_band && <BandBadge band={f.score_band} />}
                  {f.kev_status && <KevBadge />}
                  <span className="rounded bg-subtle px-1.5 py-0.5 font-mono text-[11px] text-ink-2 uppercase">
                    {f.category}
                  </span>
                </div>
                <Link
                  to={`/scans/${scanId}/findings?finding=${f.id}`}
                  className="text-xs font-medium text-brand hover:underline"
                >
                  Inspect details →
                </Link>
              </div>

              {/* Title & Display ID */}
              <div className="mt-1.5">
                <Link
                  to={`/scans/${scanId}/findings?finding=${f.id}`}
                  className="text-sm font-medium text-ink hover:text-brand"
                >
                  <span className="mr-1.5 font-mono text-xs text-ink-2">
                    {f.display_id}
                  </span>
                  {f.title}
                </Link>
              </div>

              {/* Component or Target File */}
              <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-xs text-ink-2">
                {f.package_name && (
                  <span>
                    Package: <strong className="font-semibold text-ink">{f.package_name}</strong>
                    {f.installed_version && ` @ ${f.installed_version}`}
                  </span>
                )}
                {f.fixed_version && (
                  <span className="text-sev-low font-medium">
                    Upgrade fix: {f.fixed_version}
                  </span>
                )}
                {!f.package_name && f.file_path && (
                  <span className="truncate max-w-md">
                    File: {f.file_path}{f.line_start != null ? `:${f.line_start}` : ""}
                  </span>
                )}
              </div>

              {/* Explanation of why it matters */}
              <p className="mt-1 text-xs text-ink-2">
                {whyItMatters(f)}
              </p>
            </li>
          ))}
        </ol>
      )}
    </section>
  );
}

function whyItMatters(f: FindingRow): string {
  const reasons: string[] = [];
  if (f.kev_status) {
    reasons.push("Known exploited vulnerability in CISA KEV catalog");
  }
  if (f.epss_probability != null && f.epss_probability > 0.05) {
    reasons.push(`${(f.epss_probability * 100).toFixed(1)}% exploitation probability (EPSS)`);
  }
  if (f.severity === "critical" || f.severity === "high") {
    reasons.push(`High impact ${f.severity} severity rating`);
  }
  if (f.fixed_version) {
    reasons.push(`Remediation path available via upgrade to ${f.fixed_version}`);
  } else {
    reasons.push("No direct automated version upgrade available");
  }
  return reasons.join(" • ");
}

// ---------------------------------------------------------------------------
// 2.D: Scanner Coverage Table
// ---------------------------------------------------------------------------
function ScannerCoveragePanel({ byTool }: { byTool: Record<string, Scan["tools"][number]> }) {
  return (
    <section aria-labelledby="coverage-heading" className="rounded-xl border border-line bg-surface p-4">
      <div className="border-b border-line pb-2 mb-3">
        <h2 id="coverage-heading" className="text-base font-semibold text-ink">
          Scanner coverage
        </h2>
        <p className="text-xs text-ink-2">
          A repository isn't fully scanned just because it was downloaded. This table shows what actually ran.
        </p>
      </div>

      <div
        className="overflow-x-auto focus-visible:outline focus-visible:outline-1 focus-visible:outline-brand"
        tabIndex={0}
        role="region"
        aria-label="Scanner coverage table"
      >
        <table className="w-full text-left text-xs">
          <thead className="border-b border-line text-ink-2">
            <tr>
              <th scope="col" className="py-1.5 pr-3 font-medium">Scanner</th>
              <th scope="col" className="py-1.5 pr-3 font-medium">State</th>
              <th scope="col" className="py-1.5 pr-3 font-medium text-right">Findings</th>
              <th scope="col" className="py-1.5 pr-3 font-medium text-right">Duration</th>
              <th scope="col" className="py-1.5 font-medium">Note</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-line/50">
            {TOOLS.map((name) => {
              const t = byTool[name];
              const hasRun = !!t;
              return (
                <tr key={name} className="align-top">
                  <td className="py-2 pr-3">
                    <div className="font-mono font-medium text-ink">{name}</div>
                    <div className="font-mono text-[11px] text-ink-2">
                      {t?.tool_version ? `v${t.tool_version}` : "Version N/A"}
                    </div>
                  </td>
                  <td className="py-2 pr-3">
                    {hasRun ? <StatusBadge state={t.status} /> : <span className="text-ink-2">Not run</span>}
                  </td>
                  <td className="py-2 pr-3 text-right font-mono">
                    {t?.finding_count != null ? t.finding_count : "N/A"}
                  </td>
                  <td className="py-2 pr-3 text-right font-mono">
                    {t?.duration_ms != null ? `${(t.duration_ms / 1000).toFixed(1)} s` : "N/A"}
                  </td>
                  <td className="py-2 text-ink-2 text-xs">
                    {t?.sanitized_error ?? ""}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      <p className="mt-3 text-xs text-ink-2">
        Counts here are raw scanner detections. The findings inventory deduplicates overlapping results across tools.
      </p>
    </section>
  );
}

// ---------------------------------------------------------------------------
// 2.E: Pipeline Stages Stepper (Text-First)
// ---------------------------------------------------------------------------
function PipelineStagesStepper({
  stages,
  current,
  state,
}: {
  stages: typeof STAGES;
  current: number;
  state: string;
}) {
  return (
    <section aria-labelledby="stages-heading" className="rounded-xl border border-line bg-surface p-4">
      <div className="border-b border-line pb-2 mb-3">
        <h2 id="stages-heading" className="text-base font-semibold text-ink">
          Pipeline stages
        </h2>
        <p className="text-xs text-ink-2">
          Sequential execution flow through verification stages
        </p>
      </div>

      <ol aria-label="Scan pipeline stages" className="space-y-1.5 text-xs">
        {stages.map((st, i) => {
          let stageLabel = "Waiting";
          let stageClass = "text-ink-2";

          if (state === "complete") {
            stageLabel = "Done";
            stageClass = "text-sev-low font-medium";
          } else if (state === "partial") {
            stageLabel = i <= current ? "Done" : "Skipped";
            stageClass = i <= current ? "text-sev-low font-medium" : "text-ink-2";
          } else if (state === "cancelled") {
            if (i < current) {
              stageLabel = "Done";
              stageClass = "text-sev-low font-medium";
            } else if (i === current) {
              stageLabel = "Cancelled";
              stageClass = "text-info font-medium";
            } else {
              stageLabel = "Skipped";
              stageClass = "text-ink-2";
            }
          } else if (state === "failed") {
            if (i < current) {
              stageLabel = "Done";
              stageClass = "text-sev-low font-medium";
            } else if (i === current) {
              stageLabel = "Failed";
              stageClass = "text-sev-critical font-medium";
            } else {
              stageLabel = "Skipped";
              stageClass = "text-ink-2";
            }
          } else {
            // running / queued
            if (i < current) {
              stageLabel = "Done";
              stageClass = "text-sev-low font-medium";
            } else if (i === current) {
              stageLabel = "In progress";
              stageClass = "text-sev-medium font-medium";
            } else {
              stageLabel = "Waiting";
              stageClass = "text-ink-2";
            }
          }

          const isActive = i === current && (state === "running" || state === "queued");

          return (
            <li
              key={st.id}
              className={`flex items-center justify-between rounded-lg px-2.5 py-1.5 transition-colors ${
                isActive ? "bg-subtle border border-line" : ""
              }`}
            >
              <div className="flex items-center gap-2">
                <span className="font-mono text-[11px] text-ink-2 w-4">
                  {i + 1}.
                </span>
                <span className="font-medium text-ink">{st.label}</span>
              </div>
              <span className={stageClass}>{stageLabel}</span>
            </li>
          );
        })}
      </ol>
    </section>
  );
}

// ---------------------------------------------------------------------------
// 2.G: Quick Actions Card (Re-scan, Cancel, Export)
// ---------------------------------------------------------------------------
function QuickActionsCard({
  scanId,
  projectId,
  isRunning,
  cancelRequested,
  onCancel,
  onRescan,
  isCancelPending,
  isRescanPending,
}: {
  scanId: string;
  projectId: string;
  isRunning: boolean;
  cancelRequested: boolean;
  onCancel: () => void;
  onRescan: () => void;
  isCancelPending: boolean;
  isRescanPending: boolean;
}) {
  return (
    <section aria-labelledby="actions-heading" className="rounded-xl border border-line bg-surface p-4">
      <h2 id="actions-heading" className="text-base font-semibold text-ink border-b border-line pb-2 mb-3">
        Quick actions
      </h2>

      <div className="space-y-3">
        {isRunning ? (
          <Button
            variant="secondary"
            className="w-full justify-center"
            onClick={onCancel}
            disabled={isCancelPending || cancelRequested}
          >
            {cancelRequested ? "Cancelling…" : "Cancel running scan"}
          </Button>
        ) : (
          <Button
            variant="secondary"
            className="w-full justify-center"
            onClick={onRescan}
            disabled={isRescanPending}
          >
            {isRescanPending ? "Starting re-scan…" : "Re-scan repository"}
          </Button>
        )}

        <div className="rounded-lg bg-subtle p-3 text-xs text-ink-2">
          <p className="font-medium text-ink mb-1">Export scan report</p>
          <p className="mb-2">Download complete findings and metadata in standard compliance formats:</p>
          <div className="flex flex-wrap gap-2">
            {(["pdf", "json", "csv", "sarif", "sbom"] as const).map((fmt) => (
              <a
                key={fmt}
                href={exportUrl(scanId, fmt)}
                download
                className="rounded border border-line bg-surface px-2 py-0.5 font-mono text-brand hover:bg-subtle focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
              >
                {fmt.toUpperCase()}
              </a>
            ))}
          </div>
        </div>

        {!isRunning && (
          <div className="border-t border-line pt-3">
            <button
              type="button"
              onClick={() => window.print()}
              className="no-print flex w-full items-center justify-center gap-2 rounded-md border border-line bg-surface px-3 py-2 text-xs font-medium text-ink hover:bg-subtle focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
            >
              <Printer size={14} aria-hidden="true" />
              Print Report
            </button>
            <p className="mt-1.5 text-[11px] text-ink-2">
              Prints scan metadata, severity summary, scanner coverage, and top findings. Does not certify any security status.
            </p>
          </div>
        )}
      </div>
    </section>
  );
}
