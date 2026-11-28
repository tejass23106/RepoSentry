import { Link, Outlet, useLocation, useParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { api } from "../lib/api";
import { Breadcrumbs } from "./Breadcrumbs";
import { ScanContextHeader } from "./ScanContextHeader";
import { ScanTabs } from "./ScanTabs";

const TERMINAL = ["complete", "partial", "failed", "cancelled"];

export function ScanLayout() {
  const { scanId = "" } = useParams();
  const location = useLocation();

  const scan = useQuery({
    queryKey: ["scan", scanId],
    queryFn: () => api.getScan(scanId),
    refetchInterval: (q) => (q.state.data && TERMINAL.includes(q.state.data.state) ? false : 2000),
  });

  const projects = useQuery({
    queryKey: ["projects"],
    queryFn: api.listProjects,
    staleTime: 60_000,
  });

  if (scan.isError) {
    return (
      <div className="space-y-4">
        <Breadcrumbs items={[{ label: "Projects", to: "/projects" }, { label: "Scan" }]} />
        <div role="alert" className="rounded-xl border border-line bg-surface p-4 text-sev-critical">
          {(scan.error as Error).message}
        </div>
      </div>
    );
  }

  if (!scan.data) {
    return (
      <div className="space-y-4">
        <Breadcrumbs items={[{ label: "Projects", to: "/projects" }, { label: "Scan" }]} />
        <p className="text-sm text-ink-2">Loading scan context…</p>
      </div>
    );
  }

  const s = scan.data;
  const project = projects.data?.find((p) => p.id === s.project_id);
  const finished = s.state === "complete" || s.state === "partial";

  // Determine active section for breadcrumb
  let sectionLabel: string | null = null;
  if (location.pathname.endsWith("/findings")) {
    sectionLabel = "Findings";
  } else if (location.pathname.endsWith("/dependencies")) {
    sectionLabel = "Dependencies";
  } else if (location.pathname.endsWith("/remediation")) {
    sectionLabel = "Remediation";
  } else if (location.pathname.endsWith("/reports")) {
    sectionLabel = "Reports";
  }

  const breadcrumbItems = [
    { label: "Projects", to: "/projects" },
    { label: project?.name ?? "Repository", to: "/projects" },
    { label: "Scan", to: sectionLabel ? `/scans/${scanId}` : undefined },
    ...(sectionLabel ? [{ label: sectionLabel }] : []),
  ];

  return (
    <div className="space-y-6">
      <Breadcrumbs items={breadcrumbItems} />
      <ScanContextHeader scan={s} project={project} />
      <ScanTabs scanId={scanId} finished={finished} />
      <div>
        <Outlet context={{ scan: s, project }} />
      </div>
    </div>
  );
}
