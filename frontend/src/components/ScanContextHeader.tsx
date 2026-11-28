import { useMutation, useQueryClient } from "@tanstack/react-query";
import { api, type Project, type Scan } from "../lib/api";
import { StatusBadge } from "./StatusBadge";
import { CopyButton } from "./ui/CopyButton";
import { Button } from "./ui/Button";

const TOOLS = ["semgrep", "osv-scanner", "gitleaks", "trivy"];

export interface ScanContextHeaderProps {
  scan: Scan;
  project?: Project;
}

export function ScanContextHeader({ scan: s, project }: ScanContextHeaderProps) {
  const qc = useQueryClient();
  const cancel = useMutation({
    mutationFn: () => api.cancelScan(s.id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["scan", s.id] });
      qc.invalidateQueries({ queryKey: ["projects"] });
    },
  });

  const rescan = useMutation({
    mutationFn: () => api.createScan(s.project_id),
    onSuccess: (data) => {
      qc.invalidateQueries({ queryKey: ["projects"] });
      window.location.href = `/scans/${data.scan_id}`;
    },
  });

  const byTool = Object.fromEntries(s.tools.map((t) => [t.tool_name, t]));
  const missing = TOOLS.filter((t) => !byTool[t] || ["failed", "timed_out", "skipped"].includes(byTool[t].status));
  const feedProblem = [s.feed_info?.kev, s.feed_info?.epss].some((f) => f && ["stale", "unavailable"].includes(f.status));
  const isRunningOrQueued = s.state === "queued" || s.state === "running";

  const repoName = project?.name || (project?.repository_url ? project.repository_url.replace(/^https?:\/\/github\.com\//, "") : null);

  return (
    <header className="space-y-4 rounded-xl border border-line bg-surface p-4 text-[13px]">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-3">
          <h1 className="text-xl font-semibold text-ink">
            {repoName ? repoName : "Repository Scan"}
          </h1>
          <StatusBadge state={s.state} />
        </div>

        <div className="no-print flex flex-wrap items-center gap-2">
          {isRunningOrQueued && (
            <Button
              variant="secondary"
              size="sm"
              onClick={() => cancel.mutate()}
              disabled={cancel.isPending || s.cancel_requested}
            >
              {s.cancel_requested ? "Cancelling…" : "Cancel scan"}
            </Button>
          )}

          {!isRunningOrQueued && (
            <Button
              variant="secondary"
              size="sm"
              onClick={() => rescan.mutate()}
              disabled={rescan.isPending}
            >
              {rescan.isPending ? "Starting…" : "Re-scan"}
            </Button>
          )}
        </div>
      </div>

      {cancel.isError && (
        <p role="alert" className="text-sm text-sev-critical">
          {(cancel.error as Error).message}
        </p>
      )}

      {rescan.isError && (
        <p role="alert" className="text-sm text-sev-critical">
          {(rescan.error as Error).message}
        </p>
      )}

      {s.cancel_requested && isRunningOrQueued && (
        <p role="status" className="rounded-md bg-subtle p-2 text-xs text-ink-2">
          Cancel requested. The scan stops at the next safe point and any running scanner is stopped.
        </p>
      )}

      {/* Commit, Branch, Timestamps Metadata */}
      <dl className="grid grid-cols-2 gap-x-4 gap-y-2 sm:grid-cols-4 border-t border-line pt-3">
        <div>
          <dt className="text-xs text-ink-2">Commit</dt>
          <dd className="mt-0.5 flex items-center gap-1 font-mono text-xs">
            {s.commit_sha ? (
              <>
                <span>{s.commit_sha.slice(0, 10)}</span>
                <CopyButton value={s.commit_sha} aria-label="Copy full commit SHA" />
              </>
            ) : (
              "N/A"
            )}
          </dd>
        </div>

        <div>
          <dt className="text-xs text-ink-2">Branch</dt>
          <dd className="mt-0.5 font-mono text-xs">{s.branch ?? "N/A"}</dd>
        </div>

        <div>
          <dt className="text-xs text-ink-2">Started</dt>
          <dd className="mt-0.5 text-xs">
            {s.started_at ? new Date(s.started_at).toLocaleString() : "N/A"}
          </dd>
        </div>

        <div>
          <dt className="text-xs text-ink-2">Finished</dt>
          <dd className="mt-0.5 text-xs">
            {s.finished_at ? new Date(s.finished_at).toLocaleString() : "N/A"}
          </dd>
        </div>
      </dl>

      {/* Prominent Banners for Failure / Partial / Cancelled / Feed Problems */}
      {s.state === "failed" && (
        <div role="alert" className="rounded-lg border border-sev-critical/30 bg-sev-critical-bg p-3 text-sev-critical">
          <p className="font-semibold">{s.error_code ?? "SCAN_FAILED"}</p>
          <p className="text-xs">{s.sanitized_error ?? "Every scanner failed. See the coverage table for details."}</p>
        </div>
      )}

      {s.state === "partial" && (
        <div role="status" className="rounded-lg border border-sev-medium/30 bg-sev-medium-bg p-3 text-sev-medium">
          <p className="font-semibold">Partial scan</p>
          <p className="text-xs">
            {missing.join(", ")} did not complete, so those categories are not covered. Results from other scanners are still valid.
          </p>
        </div>
      )}

      {s.state === "cancelled" && (
        <div role="status" className="rounded-lg border border-line bg-info-bg p-3 text-info">
          This scan was cancelled. No findings were produced, and scanners that had not run are not covered.
        </div>
      )}

      {feedProblem && (
        <div role="status" className="rounded-lg border border-sev-medium/30 bg-sev-medium-bg p-3 text-xs text-sev-medium">
          Threat feeds are stale or unavailable (EPSS: {s.feed_info.epss?.status ?? "N/A"}, KEV: {s.feed_info.kev?.status ?? "N/A"}).
          Exploitation data may be missing or out of date, and is shown as N/A rather than zero.
        </div>
      )}
    </header>
  );
}
