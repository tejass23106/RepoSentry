// State is always shown as text, never colour alone (PRD 8.6).
const styles: Record<string, string> = {
  queued: "bg-info-bg text-info",
  running: "bg-sev-medium-bg text-sev-medium",
  complete: "bg-sev-low-bg text-sev-low",
  partial: "bg-sev-medium-bg text-sev-medium",
  completed: "bg-sev-low-bg text-sev-low",
  timed_out: "bg-sev-critical-bg text-sev-critical",
  skipped: "bg-info-bg text-info",
  failed: "bg-sev-critical-bg text-sev-critical",
  cancelled: "bg-info-bg text-info",
};
const labels: Record<string, string> = {
  queued: "Queued", running: "Running", complete: "Complete", partial: "Partial", failed: "Failed", cancelled: "Cancelled",
  completed: "Completed", timed_out: "Timed out", skipped: "Skipped",
};

export function StatusBadge({ state }: { state: string }) {
  return (
    <span className={`inline-block rounded-md px-2 py-0.5 text-xs font-medium ${styles[state] ?? styles.queued}`}>
      {labels[state] ?? state}
    </span>
  );
}
