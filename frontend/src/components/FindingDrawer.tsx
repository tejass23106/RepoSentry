import { useEffect, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, FindingDetail, TRIAGE } from "../lib/api";
import { BandBadge, KevBadge, SeverityBadge, label } from "./Badges";
import { CopyButton } from "./ui/CopyButton";
import { useToast } from "./ui/Toast";

const GUIDANCE: Record<string, string[]> = {
  dependency: [
    "Read the changelog for the fixed version.",
    "Update the manifest and regenerate the lockfile.",
    "Run your own build and tests before merging.",
  ],
  secret: [
    "Revoke or rotate the credential first; deleting it from the code is not enough.",
    "Check the provider's logs for misuse.",
    "Remove it from history only after rotation.",
  ],
  sast: [
    "Confirm the flagged code path is reachable in your app.",
    "Fix the pattern or document why it is safe.",
    "Mark as false positive here if it is not a real issue.",
  ],
  iac: [
    "Apply the scanner's suggested resolution.",
    "Re-run the configuration check after the change.",
  ],
};

function Section({ id, title, children }: { id?: string; title: string; children: React.ReactNode }) {
  return (
    <section id={id} className="border-t border-line pt-3">
      <h3 className="mb-2 text-base font-semibold text-ink">{title}</h3>
      {children}
    </section>
  );
}

function Threat({ f }: { f: FindingDetail }) {
  const feeds = f.feed_info;
  return (
    <dl className="grid grid-cols-[6rem_1fr] gap-y-1 text-[13px]">
      <dt className="text-ink-2">CVSS</dt>
      <dd>
        {f.cvss_vector ? (
          <>
            <span className="font-mono">{f.cvss_score ?? "not scored"}</span>{" "}
            {f.cvss_version && `(v${f.cvss_version})`}
            <div className="break-all font-mono text-xs text-ink-2">{f.cvss_vector}</div>
          </>
        ) : (
          "N/A"
        )}
      </dd>
      <dt className="text-ink-2">EPSS</dt>
      <dd>
        {f.epss_probability != null
          ? `${(f.epss_probability * 100).toFixed(2)}% chance of exploitation in the next 30 days, as of ${f.epss_date}` +
            (f.epss_percentile != null ? ` (percentile ${(f.epss_percentile * 100).toFixed(0)})` : "")
          : f.cve_id
            ? feeds?.epss?.status === "unavailable"
              ? "Unknown: EPSS feed unavailable"
              : "Not available"
            : "Not applicable (no CVE)"}
      </dd>
      <dt className="text-ink-2">CISA KEV</dt>
      <dd>
        {f.kev_status === true ? (
          <span className="inline-flex items-center gap-2">
            <KevBadge /> Listed as known exploited (catalog {f.kev_catalog_date})
          </span>
        ) : f.kev_status === false ? (
          `Not in the KEV catalog dated ${f.kev_catalog_date}`
        ) : f.cve_id ? (
          "Unknown: KEV feed unavailable"
        ) : (
          "Not applicable (no CVE)"
        )}
      </dd>
    </dl>
  );
}

export interface FindingDrawerProps {
  id: string;
  onClose: () => void;
  onOpen?: (id: string) => void;
  onPrev?: () => void;
  onNext?: () => void;
  hasPrev?: boolean;
  hasNext?: boolean;
  currentIndex?: number;
  totalCount?: number;
}

export function FindingDrawer({
  id,
  onClose,
  onOpen,
  onPrev,
  onNext,
  hasPrev,
  hasNext,
  currentIndex,
  totalCount,
}: FindingDrawerProps) {
  const qc = useQueryClient();
  const { toast } = useToast();
  const drawerRef = useRef<HTMLElement>(null);
  const closeRef = useRef<HTMLButtonElement>(null);
  const triggerRef = useRef<HTMLElement | null>(null);

  const q = useQuery({ queryKey: ["finding", id], queryFn: () => api.finding(id) });
  const [status, setStatus] = useState("open");
  const [note, setNote] = useState("");
  const f = q.data;

  // Capture trigger element on mount to restore focus on close
  useEffect(() => {
    triggerRef.current = document.activeElement as HTMLElement;
    return () => {
      triggerRef.current?.focus();
    };
  }, []);

  // Initial focus on close button when finding changes
  useEffect(() => {
    closeRef.current?.focus();
  }, [id]);

  // Sync triage fields when finding data arrives
  useEffect(() => {
    if (f) {
      setStatus(f.status);
      setNote(f.triage_note ?? "");
    }
  }, [f?.id, f?.status, f?.triage_note]);

  // Trap focus and handle Escape to close
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.stopPropagation();
        onClose();
        return;
      }

      if (e.key === "Tab" && drawerRef.current) {
        const focusables = Array.from(
          drawerRef.current.querySelectorAll<HTMLElement>(
            'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
          )
        ).filter((el) => el.offsetParent !== null);

        if (focusables.length === 0) return;
        const first = focusables[0];
        const last = focusables[focusables.length - 1];

        if (e.shiftKey && document.activeElement === first) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && document.activeElement === last) {
          e.preventDefault();
          first.focus();
        }
      }
    };

    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [onClose]);

  // Optimistic triage mutation with rollback and toast announcement
  const save = useMutation({
    mutationFn: () => api.triage(id, status, note),
    onMutate: async () => {
      await qc.cancelQueries({ queryKey: ["finding", id] });
      await qc.cancelQueries({ queryKey: ["findings"] });

      const previousFinding = qc.getQueryData<FindingDetail>(["finding", id]);
      const previousFindingsQueries = qc.getQueriesData({ queryKey: ["findings"] });

      // Optimistically update finding detail
      if (previousFinding) {
        qc.setQueryData(["finding", id], {
          ...previousFinding,
          status,
          triage_note: note,
        });
      }

      // Optimistically update finding in findings list queries
      qc.setQueriesData({ queryKey: ["findings"] }, (old: any) => {
        if (!old || !Array.isArray(old.items)) return old;
        return {
          ...old,
          items: old.items.map((item: any) =>
            item.id === id ? { ...item, status } : item
          ),
        };
      });

      toast({
        title: "Triage status updated",
        description: `Finding marked as ${label(status)}. Scanner output is unchanged.`,
        variant: "success",
      });

      return { previousFinding, previousFindingsQueries };
    },
    onError: (err, _vars, context) => {
      if (context?.previousFinding) {
        qc.setQueryData(["finding", id], context.previousFinding);
      }
      if (context?.previousFindingsQueries) {
        for (const [key, data] of context.previousFindingsQueries) {
          qc.setQueryData(key, data);
        }
      }
      toast({
        title: "Failed to update triage status",
        description: (err as Error).message || "An unexpected error occurred.",
        variant: "error",
      });
    },
    onSuccess: (data) => {
      qc.setQueryData(["finding", id], data);
      qc.invalidateQueries({ queryKey: ["findings"] });
      qc.invalidateQueries({ queryKey: ["summary"] });
    },
  });

  const where = f?.package_name
    ? `${f.package_name}@${f.installed_version ?? "?"}${f.manifest_path ? ` in ${f.manifest_path}` : ""}`
    : f?.file_path
      ? `${f.file_path}${f.line_start ? `:${f.line_start}${f.line_end && f.line_end !== f.line_start ? `-${f.line_end}` : ""}` : ""}`
      : "N/A";

  const comps = f?.score_breakdown.components;

  return (
    <>
      {/* Background scrim */}
      <div
        className="fixed inset-0 z-40 bg-black/40 backdrop-blur-xs transition-opacity"
        onClick={onClose}
        aria-hidden="true"
      />

      {/* Modal drawer */}
      <aside
        ref={drawerRef}
        role="dialog"
        aria-labelledby="drawer-title"
        aria-modal="true"
        className="fixed inset-y-0 right-0 z-50 flex w-full flex-col border-l border-line bg-surface shadow-2xl md:w-[480px] lg:w-[540px]"
      >
        {/* Sticky Header */}
        <header className="sticky top-0 z-10 flex flex-col gap-2.5 border-b border-line bg-surface p-4">
          <div className="flex items-center justify-between gap-3">
            {/* Previous / Next Navigation */}
            <div className="flex items-center gap-1.5 text-xs">
              {hasPrev !== undefined && onPrev && (
                <button
                  type="button"
                  disabled={!hasPrev}
                  onClick={onPrev}
                  className="rounded-md border border-line px-2 py-1 text-ink hover:bg-subtle disabled:opacity-40"
                  aria-label="Previous finding"
                >
                  <span aria-hidden="true">← </span>Previous finding
                </button>
              )}
              {hasNext !== undefined && onNext && (
                <button
                  type="button"
                  disabled={!hasNext}
                  onClick={onNext}
                  className="rounded-md border border-line px-2 py-1 text-ink hover:bg-subtle disabled:opacity-40"
                  aria-label="Next finding"
                >
                  Next finding<span aria-hidden="true"> →</span>
                </button>
              )}
              {currentIndex !== undefined && totalCount !== undefined && (
                <span className="ml-1 font-mono text-[11px] text-ink-2">
                  {currentIndex + 1} of {totalCount}
                </span>
              )}
            </div>

            <button
              ref={closeRef}
              onClick={onClose}
              className="rounded-md border border-line px-2.5 py-1 text-sm font-medium hover:bg-subtle focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
            >
              Close
            </button>
          </div>

          <div>
            <h2 id="drawer-title" className="text-base font-semibold leading-tight text-ink">
              {f?.title ?? "Finding"}
            </h2>
            {f && (
              <div className="mt-2 flex flex-wrap items-center gap-2">
                <BandBadge band={f.score_band} />
                <span className="font-mono text-xs font-semibold">{f.score ?? "N/A"}</span>
                <SeverityBadge value={f.severity} />
                <span className="text-xs text-ink-2 font-mono uppercase">{label(f.category)}</span>
                <span className="font-mono text-xs text-ink-2">{f.display_id}</span>
                <CopyButton value={f.display_id} aria-label="Copy finding ID" />
              </div>
            )}
          </div>

          {/* Quick section jumps */}
          <nav aria-label="Finding sections" className="flex items-center gap-2 overflow-x-auto pt-1 text-xs text-ink-2">
            <a href="#why-it-matters" className="whitespace-nowrap hover:text-ink hover:underline">Overview</a>
            <span>·</span>
            <a href="#location" className="whitespace-nowrap hover:text-ink hover:underline">Location</a>
            <span>·</span>
            <a href="#why-this-priority" className="whitespace-nowrap hover:text-ink hover:underline">Priority</a>
            <span>·</span>
            <a href="#threat-intel" className="whitespace-nowrap hover:text-ink hover:underline">Threat</a>
            <span>·</span>
            <a href="#evidence" className="whitespace-nowrap hover:text-ink hover:underline">Evidence</a>
            <span>·</span>
            <a href="#remediation" className="whitespace-nowrap hover:text-ink hover:underline">Remediation</a>
            <span>·</span>
            <a href="#triage" className="whitespace-nowrap hover:text-ink hover:underline">Triage</a>
          </nav>
        </header>

        {/* Scrollable Content Body */}
        <div className="flex-1 overflow-y-auto p-4 space-y-4 text-[13px]">
          {q.isLoading && <p className="text-ink-2">Loading…</p>}
          {q.isError && <p role="alert" className="text-sev-critical">{(q.error as Error).message}</p>}

          {f && (
            <>
              <Section id="why-it-matters" title="Why it matters">
                <p className="whitespace-pre-line text-ink">{f.description ?? "No description provided by the source."}</p>
                <p className="mt-1 text-xs text-ink-2">
                  Source: {f.scanner_name} {f.scanner_version ?? ""}. Severity{" "}
                  {f.severity_source === "category_default"
                    ? "is a RepoSentry category default (the scanner gives none)"
                    : `from ${f.severity_source === "cvss" ? "CVSS vector" : "scanner"}`}
                  {f.source_severity ? ` (scanner said ${f.source_severity})` : ""}.
                </p>
                {f.cve_id && (
                  <div className="mt-2 flex items-center gap-1.5 text-xs font-mono">
                    <span className="text-ink-2">CVE:</span>
                    <span className="font-semibold text-ink">{f.cve_id}</span>
                    <CopyButton value={f.cve_id} aria-label="Copy CVE ID" />
                  </div>
                )}
              </Section>

              <Section id="location" title="Location">
                <div className="flex items-center justify-between gap-2">
                  <p className="break-all font-mono text-ink">{where}</p>
                </div>
                {f.package_purl && (
                  <div className="mt-1 flex items-center gap-1.5 break-all font-mono text-xs text-ink-2">
                    <span>{f.package_purl}</span>
                    <CopyButton value={f.package_purl} aria-label="Copy package PURL" />
                  </div>
                )}
                {f.dependency_paths.length > 0 && (
                  <div className="mt-2 text-xs">
                    <div className="text-ink-2">Dependency path{f.dependency_paths.length > 1 ? "s" : ""}</div>
                    {f.dependency_paths.map((p, i) => (
                      <div key={i} className="break-all font-mono text-ink mt-0.5">
                        {p.join(" → ")}
                      </div>
                    ))}
                  </div>
                )}
                {(f.dependency_scope || f.directness) && (
                  <p className="mt-1 text-xs text-ink-2">
                    {[f.dependency_scope && `${f.dependency_scope} dependency`, f.directness]
                      .filter(Boolean)
                      .join(", ")}{" "}
                    (from lockfile)
                  </p>
                )}
              </Section>

              <Section id="why-this-priority" title="Why this priority?">
                {/* Visual contribution bar */}
                {comps && (
                  <div className="mb-3 space-y-1.5 rounded-lg bg-subtle p-3">
                    <div className="flex items-center justify-between text-xs">
                      <span className="font-medium text-ink">Score contribution breakdown</span>
                      <span className="font-mono text-xs font-semibold text-ink">
                        Score {f.score ?? f.score_breakdown.raw_score ?? "N/A"}
                      </span>
                    </div>
                    <div className="flex h-3 w-full overflow-hidden rounded bg-line" aria-hidden="true">
                      {Object.entries(comps).map(([k, c]) => {
                        if (!c.available || !c.contribution) return null;
                        const pct = Math.max(5, Math.min(100, (c.contribution / (f.score || 100)) * 100));
                        const color =
                          k === "impact"
                            ? "bg-sev-high"
                            : k === "threat"
                              ? "bg-sev-critical"
                              : k === "context"
                                ? "bg-brand"
                                : "bg-ink-2";
                        return (
                          <span
                            key={k}
                            style={{ width: `${pct}%` }}
                            title={`${label(k)}: adds ${c.contribution}`}
                            className={`h-full ${color}`}
                          />
                        );
                      })}
                    </div>
                    <div className="flex flex-wrap items-center gap-3 pt-1 text-[11px] text-ink-2">
                      {Object.entries(comps).map(([k, c]) => {
                        const color =
                          k === "impact"
                            ? "bg-sev-high"
                            : k === "threat"
                              ? "bg-sev-critical"
                              : k === "context"
                                ? "bg-brand"
                                : "bg-ink-2";
                        return (
                          <span key={k} className="flex items-center gap-1">
                            <span className={`h-2 w-2 rounded-xs ${color}`} aria-hidden="true" />
                            <span>{label(k)}</span>
                            <span className="font-mono">({c.contribution ?? "N/A"})</span>
                          </span>
                        );
                      })}
                    </div>
                  </div>
                )}

                {/* Accessible text/table equivalent */}
                <table className="w-full text-left text-xs">
                  <thead className="text-ink-2">
                    <tr>
                      <th scope="col" className="py-1 pr-2 font-medium">Factor</th>
                      <th scope="col" className="py-1 pr-2 font-medium">Value</th>
                      <th scope="col" className="py-1 pr-2 font-medium">Weight</th>
                      <th scope="col" className="py-1 font-medium">Adds</th>
                    </tr>
                  </thead>
                  <tbody>
                    {comps &&
                      Object.entries(comps).map(([k, c]) => (
                        <tr key={k} className="border-t border-line align-top">
                          <td className="py-1 pr-2">
                            <div className="font-medium">{label(k)}</div>
                            <div className="text-ink-2">{c.source}</div>
                          </td>
                          <td className="py-1 pr-2">{c.available ? c.value : "Not available"}</td>
                          <td className="py-1 pr-2">
                            {c.available ? `${(c.effective_weight * 100).toFixed(0)}%` : "N/A"}
                          </td>
                          <td className="py-1">{c.contribution ?? "N/A"}</td>
                        </tr>
                      ))}
                  </tbody>
                </table>

                {f.score_breakdown.kev_floor_applied && (
                  <p className="mt-2 text-ink">
                    KEV override: this CVE is in the KEV catalog, so the score is raised to at least 85 (raw score{" "}
                    {f.score_breakdown.raw_score ?? "N/A"}).
                  </p>
                )}
                {f.score_breakdown.flags?.incomplete_context && (
                  <p className="mt-2 text-ink-2">
                    Incomplete context: exposure and reachability are unknown, and are not assumed to be safe.
                  </p>
                )}
                <p className="mt-2 text-xs text-ink-2">
                  Model {f.scoring_model_version}. A heuristic for sorting, not a probability of compromise. Missing
                  factors are left out and the remaining weights are rescaled.
                </p>
              </Section>

              {f.related.length > 0 && (
                <Section title="Possibly related">
                  <p className="mb-1 text-xs text-ink-2">
                    Kept as separate findings: RepoSentry could not be certain these are the same issue.
                  </p>
                  <ul className="space-y-1">
                    {f.related.map((r) => (
                      <li key={r.id} className="text-xs">
                        <div className="flex flex-wrap items-center gap-2">
                          <SeverityBadge value={r.severity} />
                          {onOpen ? (
                            <button
                              onClick={() => onOpen(r.id)}
                              className="inline-flex min-h-6 items-center font-mono text-brand underline"
                            >
                              {r.display_id}
                            </button>
                          ) : (
                            <span className="font-mono">{r.display_id}</span>
                          )}
                          <span>{r.title}</span>
                        </div>
                        <div className="text-ink-2">{r.reason}</div>
                      </li>
                    ))}
                  </ul>
                </Section>
              )}

              <Section id="threat-intel" title="Threat intelligence">
                <Threat f={f} />
              </Section>

              <Section id="evidence" title="Evidence">
                <ul className="space-y-2">
                  {f.evidence.map((e, i) => (
                    <li key={i} className="rounded-md bg-subtle p-2">
                      <div className="font-medium text-ink">
                        {e.source}
                        {e.rule_id ? <span className="font-mono text-xs text-ink-2"> · {e.rule_id}</span> : null}
                      </div>
                      {e.location && <div className="break-all font-mono text-xs text-ink-2">{e.location}</div>}
                      {e.redacted_snippet && (
                        <pre className="mt-1 overflow-x-auto whitespace-pre-wrap font-mono text-xs text-ink">
                          {e.redacted_snippet}
                        </pre>
                      )}
                      {e.source_url && /^https:\/\//.test(e.source_url) && (
                        <a
                          href={e.source_url}
                          target="_blank"
                          rel="noreferrer noopener"
                          className="mt-1 inline-block text-xs text-brand underline"
                        >
                          Advisory / reference
                        </a>
                      )}
                    </li>
                  ))}
                </ul>
              </Section>

              <Section id="remediation" title="Remediation">
                <p>
                  Fix: <span className="font-mono font-medium text-ink">{f.fixed_version ?? "No fix known"}</span>
                </p>
                {f.affected_range && <p className="text-xs text-ink-2">Affected: {f.affected_range}</p>}
                {f.fixed_version && (
                  <p className="text-xs text-ink-2">
                    A listed fixed version does not prove the update is compatible. Compatibility labels arrive with the
                    remediation planner.
                  </p>
                )}
                <ul className="mt-2 list-disc pl-5">
                  {(GUIDANCE[f.category] ?? []).map((g) => (
                    <li key={g}>{g}</li>
                  ))}
                </ul>
              </Section>

              <Section id="triage" title="Triage (local only)">
                <label htmlFor="triage-status" className="mb-1 block font-medium text-ink">
                  Status
                </label>
                <select
                  id="triage-status"
                  value={status}
                  onChange={(e) => setStatus(e.target.value)}
                  className="mb-2 w-full rounded-md border border-line bg-surface px-2 py-1.5 text-sm"
                >
                  {TRIAGE.map((t) => (
                    <option key={t} value={t}>
                      {label(t)}
                    </option>
                  ))}
                </select>

                <label htmlFor="triage-note" className="mb-1 block font-medium text-ink">
                  Note
                </label>
                <textarea
                  id="triage-note"
                  value={note}
                  maxLength={1000}
                  onChange={(e) => setNote(e.target.value)}
                  rows={2}
                  className="mb-2 w-full rounded-md border border-line bg-surface px-2 py-1.5 text-sm"
                />

                <button
                  onClick={() => save.mutate()}
                  disabled={save.isPending}
                  className="rounded-md bg-brand px-3 py-1.5 text-sm font-medium text-white hover:bg-brand/90 disabled:opacity-50"
                >
                  Save status
                </button>

                {save.isError && (
                  <p role="alert" className="mt-1 text-sm text-sev-critical">
                    {(save.error as Error).message}
                  </p>
                )}
                {save.isSuccess && (
                  <p role="status" className="mt-1 text-xs text-ink-2">
                    Saved. Scanner output is unchanged.
                  </p>
                )}
              </Section>
            </>
          )}
        </div>
      </aside>
    </>
  );
}
