// Severity, priority band and status are always text labels, never colour alone (PRD 8.6).
const sev: Record<string, string> = {
  critical: "bg-sev-critical-bg text-sev-critical", high: "bg-sev-high-bg text-sev-high",
  medium: "bg-sev-medium-bg text-sev-medium", low: "bg-sev-low-bg text-sev-low",
  info: "bg-info-bg text-info", unknown: "bg-info-bg text-info",
};
const base = "inline-block rounded-md px-2 py-0.5 text-xs font-medium whitespace-nowrap";

const ACRONYMS: Record<string, string> = { sast: "SAST", iac: "IaC" };
export const label = (s: string) => ACRONYMS[s] ?? s.replace(/_/g, " ").replace(/^./, (c) => c.toUpperCase());

export function SeverityBadge({ value }: { value: string }) {
  return <span className={`${base} ${sev[value] ?? sev.unknown}`}>{label(value)}</span>;
}
export function BandBadge({ band }: { band: string | null }) {
  return <span className={`${base} ${sev[(band ?? "").toLowerCase()] ?? sev.unknown}`}>{band ?? "Unscored"}</span>;
}
export function KevBadge() {
  return <span className={`${base} bg-sev-critical-bg text-sev-critical`}>KEV</span>;
}

const compat: Record<string, [string, string]> = {
  constraint_consistent: ["Constraint-consistent", "bg-sev-low-bg text-sev-low"],
  major_review: ["Major change: review", "bg-sev-medium-bg text-sev-medium"],
  conflict: ["Conflict", "bg-sev-critical-bg text-sev-critical"],
  unknown: ["Unknown", "bg-info-bg text-info"],
};
// Compatibility is a text label with evidence beside it. It never means "builds" or "tests pass".
export function CompatBadge({ value }: { value: string }) {
  const [text, cls] = compat[value] ?? compat.unknown;
  return <span className={`${base} ${cls}`}>{text}</span>;
}
