import { NavLink, useLocation } from "react-router-dom";
import { exportUrl } from "../lib/api";

const EXPORT_FORMATS = ["pdf", "json", "csv", "sarif", "sbom"] as const;

export function ScanTabs({ scanId, finished }: { scanId: string; finished: boolean }) {
  const location = useLocation();
  const showExports = finished && !location.pathname.endsWith("/remediation");

  const tabs = [
    { to: `/scans/${scanId}`, label: "Overview", end: true },
    { to: `/scans/${scanId}/findings`, label: "Findings", end: false },
    { to: `/scans/${scanId}/dependencies`, label: "Dependencies", end: false },
    { to: `/scans/${scanId}/remediation`, label: "Remediation", end: false },
    { to: `/scans/${scanId}/reports`, label: "Reports", end: false },
  ];

  return (
    <nav
      aria-label="Scan sections"
      className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between border-b border-line pb-2"
    >
      {/* Primary section tabs */}
      <div className="flex flex-wrap items-center gap-1 sm:gap-2">
        {tabs.map((tab) => (
          <NavLink
            key={tab.to}
            to={tab.to}
            end={tab.end}
            className={({ isActive }) =>
              `rounded-md px-3 py-1.5 text-sm font-medium transition-colors ${
                isActive
                  ? "bg-brand text-white shadow-sm"
                  : "text-ink hover:bg-subtle"
              }`
            }
          >
            {tab.label}
          </NavLink>
        ))}
      </div>

      {/* Export downloads (accessible directly in one click where appropriate) */}
      {showExports && (
        <div className="flex flex-wrap items-center gap-1.5 text-xs">
          <span className="text-ink-2 mr-1">Export:</span>
          {EXPORT_FORMATS.map((fmt) => (
            <a
              key={fmt}
              href={exportUrl(scanId, fmt)}
              download
              className="rounded border border-line bg-surface px-2 py-1 font-mono text-brand hover:bg-subtle focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
            >
              {fmt.toUpperCase()}
            </a>
          ))}
        </div>
      )}
    </nav>
  );
}
