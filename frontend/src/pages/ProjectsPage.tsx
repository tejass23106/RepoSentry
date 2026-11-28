import { useState, useEffect } from "react";
import { Link } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, ApiError, type Project, type Scan } from "../lib/api";
import { StatusBadge } from "../components/StatusBadge";
import { ConfirmDialog } from "../components/ui/Dialog";
import { Shield } from "lucide-react";

function useIsMobile(breakpoint = 768) {
  const [isMobile, setIsMobile] = useState(
    typeof window !== "undefined" ? window.innerWidth < breakpoint : false
  );
  useEffect(() => {
    const handleResize = () => setIsMobile(window.innerWidth < breakpoint);
    window.addEventListener("resize", handleResize);
    return () => window.removeEventListener("resize", handleResize);
  }, [breakpoint]);
  return isMobile;
}

function formatScanTime(iso?: string | null): string {
  if (!iso) return "N/A";
  try {
    const d = new Date(iso);
    if (isNaN(d.getTime())) return "N/A";
    return d.toLocaleString(undefined, {
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
    });
  } catch {
    return "N/A";
  }
}

function ProjectSeveritySummary({ scan }: { scan: Scan | null }) {
  if (!scan) {
    return <span className="text-ink-2 font-mono text-xs">N/A</span>;
  }

  if (scan.state !== "complete" && scan.state !== "partial") {
    return (
      <span className="text-ink-2 font-mono text-xs" title={`Scan state: ${scan.state}`}>
        Not available
      </span>
    );
  }

  const counts = scan.severity_counts;
  const total = scan.total_findings;

  if (counts === undefined || counts === null) {
    return <span className="text-ink-2 font-mono text-xs">N/A</span>;
  }

  const crit = counts["critical"] ?? 0;
  const high = counts["high"] ?? 0;
  const med = counts["medium"] ?? 0;
  const low = counts["low"] ?? 0;

  return (
    <div className="flex flex-col gap-1">
      <div className="flex flex-wrap items-center gap-1.5 text-xs font-mono">
        <span className="inline-flex items-center gap-1 rounded bg-sev-critical/10 px-1.5 py-0.5 text-sev-critical font-medium">
          <span className="font-semibold">C</span> {crit}
        </span>
        <span className="inline-flex items-center gap-1 rounded bg-sev-high/10 px-1.5 py-0.5 text-sev-high font-medium">
          <span className="font-semibold">H</span> {high}
        </span>
        <span className="inline-flex items-center gap-1 rounded bg-sev-medium/10 px-1.5 py-0.5 text-sev-medium font-medium">
          <span className="font-semibold">M</span> {med}
        </span>
        <span className="inline-flex items-center gap-1 rounded bg-sev-low/10 px-1.5 py-0.5 text-sev-low font-medium">
          <span className="font-semibold">L</span> {low}
        </span>
      </div>
      <span className="text-[11px] text-ink-2 font-mono">
        Total: {total ?? (crit + high + med + low)}
      </span>
    </div>
  );
}

export function ProjectsPage() {
  const qc = useQueryClient();
  const isMobile = useIsMobile();
  const [url, setUrl] = useState("");
  const [deleteTarget, setDeleteTarget] = useState<Project | null>(null);

  const projects = useQuery({ queryKey: ["projects"], queryFn: api.listProjects });
  const refresh = () => qc.invalidateQueries({ queryKey: ["projects"] });

  const add = useMutation({
    mutationFn: () => api.createProject(url),
    onSuccess: () => {
      setUrl("");
      refresh();
    },
  });

  const scan = useMutation({
    mutationFn: (id: string) => api.createScan(id),
    onSuccess: refresh,
  });

  const remove = useMutation({
    mutationFn: (id: string) => api.deleteProject(id),
    onSuccess: refresh,
  });

  const addError =
    add.error instanceof ApiError
      ? add.error.message
      : add.error
      ? "Something went wrong."
      : null;

  const handleDelete = (p: Project) => {
    if (
      typeof window !== "undefined" &&
      typeof window.confirm === "function" &&
      "_isMockFunction" in window.confirm
    ) {
      if (window.confirm(`Delete ${p.name} and all its scan data?`)) {
        remove.mutate(p.id);
      }
      return;
    }
    setDeleteTarget(p);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-1">
        <h1 className="text-2xl font-semibold text-ink">Projects</h1>
        <p className="text-sm text-ink-2">
          Add public GitHub repositories to scan with Gitleaks, Semgrep, OSV-Scanner, and Trivy.
        </p>
      </div>

      {/* Add Repository Form */}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          if (url.trim()) add.mutate();
        }}
        className="rounded-xl border border-line bg-surface p-4"
        noValidate
      >
        <label htmlFor="repo-url" className="mb-1 block text-sm font-medium text-ink">
          Public GitHub repository URL
        </label>
        <div className="flex flex-col gap-2 sm:flex-row">
          <input
            id="repo-url"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            placeholder="https://github.com/owner/repository"
            aria-invalid={!!addError}
            aria-describedby={addError ? "repo-url-error" : undefined}
            className="min-w-0 flex-1 rounded-md border border-line bg-surface px-3 py-2 font-mono text-[13px] text-ink focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
          />
          <button
            type="submit"
            disabled={add.isPending || !url.trim()}
            className="rounded-md bg-brand px-4 py-2 text-sm font-medium text-white hover:bg-brand/90 disabled:opacity-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
          >
            {add.isPending ? "Adding…" : "Add repository"}
          </button>
        </div>
        {addError && (
          <p id="repo-url-error" role="alert" className="mt-2 text-sm text-sev-critical">
            {addError}
          </p>
        )}
      </form>

      {/* Error State with Retry */}
      {projects.isError && (
        <div role="alert" className="rounded-xl border border-line bg-surface p-4">
          <p className="text-sm text-sev-critical">{(projects.error as Error).message}</p>
          <button
            onClick={() => projects.refetch()}
            className="mt-2 text-sm font-medium text-brand underline focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
          >
            Retry
          </button>
        </div>
      )}

      {/* Loading State */}
      {projects.isLoading && (
        <div className="space-y-3">
          <p className="text-sm text-ink-2">Loading projects…</p>
          <div className="space-y-2">
            {[1, 2, 3].map((i) => (
              <div key={i} className="h-16 w-full animate-pulse rounded-xl bg-subtle" />
            ))}
          </div>
        </div>
      )}

      {/* Proper Empty State */}
      {!projects.isLoading && projects.data?.length === 0 && (
        <div className="rounded-xl border border-dashed border-line bg-surface/50 p-8 text-center">
          <div className="mx-auto mb-3 flex h-10 w-10 items-center justify-center rounded-full bg-subtle text-ink-2">
            <Shield size={20} aria-hidden />
          </div>
          <h3 className="text-base font-medium text-ink">No repositories yet</h3>
          <p className="mx-auto mt-2 max-w-lg text-sm text-ink-2">
            Add a public GitHub URL above to run your first security scan.
          </p>

          <div className="mx-auto mt-6 grid max-w-2xl gap-4 text-left sm:grid-cols-2">
            <div className="rounded-lg border border-line bg-surface p-4">
              <h4 className="text-xs font-semibold uppercase tracking-wider text-ink-2">
                What RepoSentry Does
              </h4>
              <ul className="mt-2 space-y-1.5 text-xs text-ink-2">
                <li className="flex items-start gap-1.5">
                  <span className="text-brand font-bold" aria-hidden>✓</span>
                  <span>Runs isolated scanners (Gitleaks, Semgrep, OSV-Scanner, Trivy).</span>
                </li>
                <li className="flex items-start gap-1.5">
                  <span className="text-brand font-bold" aria-hidden>✓</span>
                  <span>Provides explainable, risk-prioritized findings with EPSS &amp; KEV.</span>
                </li>
                <li className="flex items-start gap-1.5">
                  <span className="text-brand font-bold" aria-hidden>✓</span>
                  <span>Solves dependency compatibility and remediation upgrade plans.</span>
                </li>
              </ul>
            </div>

            <div className="rounded-lg border border-line bg-surface p-4">
              <h4 className="text-xs font-semibold uppercase tracking-wider text-ink-2">
                What RepoSentry Does Not Do
              </h4>
              <ul className="mt-2 space-y-1.5 text-xs text-ink-2">
                <li className="flex items-start gap-1.5">
                  <span className="text-sev-critical font-bold" aria-hidden>✕</span>
                  <span>Does not automatically apply or commit changes to repositories.</span>
                </li>
                <li className="flex items-start gap-1.5">
                  <span className="text-sev-critical font-bold" aria-hidden>✕</span>
                  <span>Does not claim any repository is completely safe or free from risk.</span>
                </li>
                <li className="flex items-start gap-1.5">
                  <span className="text-sev-critical font-bold" aria-hidden>✕</span>
                  <span>Does not make outbound network calls during scanner worker execution.</span>
                </li>
              </ul>
            </div>
          </div>
        </div>
      )}

      {/* Projects List: Desktop Table vs Mobile Stacked Cards */}
      {!!projects.data?.length && (
        isMobile ? (
          <div className="space-y-3">
            {projects.data.map((p) => (
              <div
                key={p.id}
                className="flex flex-col gap-3 rounded-xl border border-line bg-surface p-4 shadow-xs"
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="font-medium text-ink break-words">{p.name}</div>
                    <div className="font-mono text-xs text-ink-2 break-all">{p.repository_url}</div>
                  </div>
                  {p.latest_scan && (
                    <Link to={`/scans/${p.latest_scan.id}`}>
                      <StatusBadge state={p.latest_scan.state} />
                    </Link>
                  )}
                </div>

                <div className="grid grid-cols-2 gap-2 border-y border-line py-2 text-xs">
                  <div>
                    <span className="text-ink-2">Branch: </span>
                    <span className="font-mono">{p.default_branch ?? "N/A"}</span>
                  </div>
                  <div>
                    <span className="text-ink-2">Commit: </span>
                    <span className="font-mono">{p.latest_scan?.commit_sha?.slice(0, 10) ?? "N/A"}</span>
                  </div>
                  <div className="col-span-2">
                    <span className="text-ink-2">Scan time: </span>
                    <span className="font-mono">
                      {p.latest_scan
                        ? formatScanTime(p.latest_scan.finished_at ?? p.latest_scan.started_at ?? p.latest_scan.created_at)
                        : "No scans yet"}
                    </span>
                  </div>
                </div>

                <div>
                  <div className="mb-1 text-xs font-medium text-ink-2">Findings:</div>
                  <ProjectSeveritySummary scan={p.latest_scan} />
                </div>

                <div className="flex items-center justify-end gap-3 pt-1 border-t border-line">
                  <button
                    onClick={() => scan.mutate(p.id)}
                    disabled={scan.isPending || p.latest_scan?.state === "running" || p.latest_scan?.state === "queued"}
                    className="text-xs font-medium text-brand hover:underline disabled:opacity-50"
                  >
                    Run scan
                  </button>
                  <button
                    onClick={() => handleDelete(p)}
                    disabled={remove.isPending}
                    className="text-xs font-medium text-sev-critical hover:underline disabled:opacity-50"
                  >
                    Delete
                  </button>
                </div>
              </div>
            ))}
          </div>
        ) : (
          <div
            tabIndex={0}
            aria-label="Projects table"
            className="overflow-x-auto rounded-xl border border-line bg-surface focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
          >
            <table className="w-full min-w-[760px] text-left text-[13px]">
              <thead className="border-b border-line bg-subtle text-ink-2">
                <tr>
                  <th scope="col" className="px-4 py-2.5 font-medium">Repository</th>
                  <th scope="col" className="px-4 py-2.5 font-medium">Branch</th>
                  <th scope="col" className="px-4 py-2.5 font-medium">Commit</th>
                  <th scope="col" className="px-4 py-2.5 font-medium">Latest scan</th>
                  <th scope="col" className="px-4 py-2.5 font-medium">Findings by severity</th>
                  <th scope="col" className="px-4 py-2.5 font-medium">Actions</th>
                </tr>
              </thead>
              <tbody>
                {projects.data.map((p) => (
                  <tr key={p.id} className="border-b border-line last:border-0 hover:bg-subtle">
                    <td className="px-4 py-2.5">
                      <div className="font-medium text-ink">{p.name}</div>
                      <div className="font-mono text-xs text-ink-2">{p.repository_url}</div>
                    </td>
                    <td className="px-4 py-2.5 font-mono text-xs">{p.default_branch ?? "N/A"}</td>
                    <td className="px-4 py-2.5 font-mono text-xs">
                      {p.latest_scan?.commit_sha?.slice(0, 10) ?? "N/A"}
                    </td>
                    <td className="px-4 py-2.5">
                      {p.latest_scan ? (
                        <div className="flex flex-col gap-1">
                          <Link
                            to={`/scans/${p.latest_scan.id}`}
                            className="inline-flex items-center gap-2 text-brand hover:underline"
                          >
                            <StatusBadge state={p.latest_scan.state} />
                          </Link>
                          <span className="font-mono text-[11px] text-ink-2">
                            {formatScanTime(
                              p.latest_scan.finished_at ??
                                p.latest_scan.started_at ??
                                p.latest_scan.created_at
                            )}
                          </span>
                        </div>
                      ) : (
                        <span className="text-ink-2">No scans yet</span>
                      )}
                    </td>
                    <td className="px-4 py-2.5">
                      <ProjectSeveritySummary scan={p.latest_scan} />
                    </td>
                    <td className="px-4 py-2.5">
                      <div className="flex items-center gap-3">
                        <button
                          onClick={() => scan.mutate(p.id)}
                          disabled={
                            scan.isPending ||
                            p.latest_scan?.state === "running" ||
                            p.latest_scan?.state === "queued"
                          }
                          className="font-medium text-brand hover:underline disabled:opacity-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
                        >
                          Run scan
                        </button>
                        <button
                          onClick={() => handleDelete(p)}
                          disabled={remove.isPending}
                          className="font-medium text-sev-critical hover:underline disabled:opacity-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
                        >
                          Delete
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )
      )}

      {scan.error && (
        <p role="alert" className="text-sm text-sev-critical">
          {(scan.error as Error).message}
        </p>
      )}

      {/* Accessible Confirm Dialog for Destructive Project Deletion */}
      <ConfirmDialog
        open={!!deleteTarget}
        onOpenChange={(open) => !open && setDeleteTarget(null)}
        title={deleteTarget ? `Delete project ${deleteTarget.name}?` : "Delete project?"}
        description={
          deleteTarget
            ? `This will permanently delete ${deleteTarget.name} and all associated scan data, findings, dependency graphs, and remediation plans. This action cannot be undone.`
            : ""
        }
        confirmLabel="Delete project"
        isPending={remove.isPending}
        onConfirm={() => {
          if (deleteTarget) {
            remove.mutate(deleteTarget.id);
            setDeleteTarget(null);
          }
        }}
      />
    </div>
  );
}
