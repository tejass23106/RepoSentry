import { screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { Breadcrumbs } from "../components/Breadcrumbs";
import { ScanContextHeader } from "../components/ScanContextHeader";
import { ScanTabs } from "../components/ScanTabs";
import { renderAt } from "./utils";

const mockScan = (over = {}) => ({
  id: "s1",
  project_id: "p1",
  commit_sha: "abcdef1234567890abcdef1234567890abcdef12",
  branch: "main",
  state: "complete" as const,
  stage: "finalized",
  cancel_requested: false,
  tool_coverage: {},
  tools: [
    { tool_name: "semgrep", tool_version: "1.0", status: "completed" as const, exit_code: 0, duration_ms: 1200, finding_count: 5, error_code: null, sanitized_error: null },
  ],
  feed_info: {},
  error_code: null,
  sanitized_error: null,
  created_at: "2026-11-20T10:00:00Z",
  started_at: "2026-11-20T10:00:05Z",
  finished_at: "2026-11-20T10:01:00Z",
  ...over,
});

const mockProject = {
  id: "p1",
  name: "acme/repo",
  provider: "github",
  repository_url: "https://github.com/acme/repo",
  default_branch: "main",
  created_at: "2026-11-20T09:00:00Z",
  latest_scan: null,
};

describe("S2: Breadcrumbs", () => {
  it("renders hierarchical trail with links", () => {
    renderAt("/test", "/test", (
      <Breadcrumbs
        items={[
          { label: "Projects", to: "/projects" },
          { label: "acme/repo", to: "/projects" },
          { label: "Scan", to: "/scans/s1" },
          { label: "Findings" },
        ]}
      />
    ));

    const nav = screen.getByRole("navigation", { name: "Breadcrumb" });
    expect(nav).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Projects" })).toHaveAttribute("href", "/projects");
    expect(screen.getByRole("link", { name: "acme/repo" })).toHaveAttribute("href", "/projects");
    expect(screen.getByRole("link", { name: "Scan" })).toHaveAttribute("href", "/scans/s1");
    expect(screen.getByText("Findings")).toBeInTheDocument();
  });
});

describe("S2: ScanContextHeader", () => {
  it("renders repository, branch, short commit, status badge and timestamps", () => {
    renderAt("/scans/s1", "/scans/:scanId", (
      <ScanContextHeader scan={mockScan()} project={mockProject} />
    ));

    expect(screen.getByRole("heading", { level: 1, name: "acme/repo" })).toBeInTheDocument();
    expect(screen.getByText("abcdef1234")).toBeInTheDocument();
    expect(screen.getByText("main")).toBeInTheDocument();
    expect(screen.getByText("Complete")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Copy full commit SHA" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Re-scan" })).toBeInTheDocument();
  });

  it("renders prominent banner for partial scans", () => {
    renderAt("/scans/s1", "/scans/:scanId", (
      <ScanContextHeader scan={mockScan({ state: "partial" })} project={mockProject} />
    ));

    expect(screen.getByRole("status")).toHaveTextContent(/Partial scan/);
  });

  it("renders prominent banner for failed scans", () => {
    renderAt("/scans/s1", "/scans/:scanId", (
      <ScanContextHeader scan={mockScan({ state: "failed", error_code: "EXEC_ERROR", sanitized_error: "Process failed" })} project={mockProject} />
    ));

    expect(screen.getByRole("alert")).toHaveTextContent("EXEC_ERROR");
  });
});

describe("S2: ScanTabs", () => {
  it("renders all five scan sections and export links when finished", () => {
    renderAt("/scans/s1", "/scans/:scanId", (
      <ScanTabs scanId="s1" finished={true} />
    ));

    const nav = screen.getByRole("navigation", { name: "Scan sections" });
    expect(nav).toBeInTheDocument();

    expect(screen.getByRole("link", { name: "Overview" })).toHaveAttribute("href", "/scans/s1");
    expect(screen.getByRole("link", { name: "Findings" })).toHaveAttribute("href", "/scans/s1/findings");
    expect(screen.getByRole("link", { name: "Dependencies" })).toHaveAttribute("href", "/scans/s1/dependencies");
    expect(screen.getByRole("link", { name: "Remediation" })).toHaveAttribute("href", "/scans/s1/remediation");
    expect(screen.getByRole("link", { name: "Reports" })).toHaveAttribute("href", "/scans/s1/reports");

    for (const fmt of ["PDF", "JSON", "CSV", "SARIF", "SBOM"]) {
      expect(screen.getByRole("link", { name: fmt })).toHaveAttribute("href", `/api/v1/scans/s1/export?format=${fmt.toLowerCase()}`);
    }
  });
});
