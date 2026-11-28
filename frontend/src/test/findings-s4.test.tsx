import { fireEvent, screen, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { FindingsPage } from "../pages/FindingsPage";
import { mockApi, renderAt } from "./utils";

const ROW_1 = {
  id: "f1",
  display_id: "RS-AAA111",
  category: "dependency",
  title: "First Vulnerability in lodash",
  severity: "critical",
  source_severity: "CRITICAL",
  score: 95.0,
  score_band: "Critical",
  scanner_name: "osv-scanner",
  scanner_version: "2.0.0",
  package_name: "lodash",
  installed_version: "4.17.15",
  file_path: null,
  manifest_path: "package-lock.json",
  line_start: null,
  cve_id: "CVE-2020-8203",
  osv_id: "GHSA-1",
  epss_probability: 0.75,
  epss_date: "2026-11-20",
  kev_status: true,
  fixed_version: "4.17.19",
  status: "open",
};

const ROW_2 = {
  id: "f2",
  display_id: "RS-BBB222",
  category: "sast",
  title: "SQL Injection in auth",
  severity: "high",
  source_severity: "HIGH",
  score: 82.0,
  score_band: "High",
  scanner_name: "semgrep",
  scanner_version: "1.0.0",
  package_name: null,
  installed_version: null,
  file_path: "src/auth.py",
  manifest_path: null,
  line_start: 42,
  cve_id: null,
  osv_id: null,
  epss_probability: null,
  epss_date: null,
  kev_status: null,
  fixed_version: null,
  status: "open",
};

const DETAIL_1 = {
  ...ROW_1,
  scan_id: "s1",
  description: "Prototype pollution allows code execution",
  severity_source: "cvss",
  cwe_ids: ["CWE-1321"],
  ecosystem: "npm",
  package_purl: "pkg:npm/lodash@4.17.15",
  line_end: null,
  cvss_score: 9.8,
  cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
  cvss_version: "3.1",
  epss_percentile: 0.98,
  kev_catalog_date: "2024-01-02",
  affected_range: "introduced 0, fixed 4.17.19",
  confidence: "high",
  reachability: "reachable",
  dependency_scope: "prod",
  directness: "direct",
  scoring_model_version: "reposentry-heuristic@1.0.0",
  score_computed_at: "2026-11-20T12:00:00Z",
  score_breakdown: {
    components: {
      impact: { value: 98, source: "CVSS 3.1", weight: 0.35, effective_weight: 0.5, contribution: 49, available: true },
      threat: { value: 75, source: "EPSS 75%", weight: 0.3, effective_weight: 0.5, contribution: 38, available: true },
    },
    raw_score: 87,
    kev_floor_applied: true,
    flags: { incomplete_context: false, missing_components: [] },
  },
  evidence: [
    {
      source: "osv-scanner",
      source_url: "https://osv.dev/vulnerability/GHSA-1",
      rule_id: "GHSA-1",
      location: "package-lock.json",
      redacted_snippet: '"lodash": "4.17.15"',
      raw_ref: null,
    },
  ],
  triage_note: null,
  feed_info: { epss: { status: "ok" }, kev: { status: "ok" } },
  dependency_paths: [["app@1.0.0", "lodash@4.17.15"]],
  related: [],
};

const DETAIL_2 = {
  ...ROW_2,
  scan_id: "s1",
  description: "Unsanitized user input in query",
  severity_source: "scanner",
  cwe_ids: ["CWE-89"],
  ecosystem: null,
  package_purl: null,
  line_end: 45,
  cvss_score: null,
  cvss_vector: null,
  cvss_version: null,
  epss_percentile: null,
  kev_catalog_date: null,
  affected_range: null,
  confidence: "high",
  reachability: "reachable",
  dependency_scope: null,
  directness: null,
  scoring_model_version: "reposentry-heuristic@1.0.0",
  score_computed_at: "2026-11-20T12:00:00Z",
  score_breakdown: {
    components: {
      impact: { value: 80, source: "SAST heuristic", weight: 0.35, effective_weight: 1, contribution: 80, available: true },
    },
    raw_score: 80,
    kev_floor_applied: false,
    flags: { incomplete_context: false, missing_components: [] },
  },
  evidence: [],
  triage_note: null,
  feed_info: { epss: { status: "not_needed" }, kev: { status: "not_needed" } },
  dependency_paths: [],
  related: [],
};

const routes: [string, unknown][] = [
  [
    "/findings/summary",
    {
      total: 2,
      open: 2,
      critical_high: 2,
      fix_available: 1,
      kev: 1,
      by_severity: { critical: 1, high: 1 },
      by_category: { dependency: 1, sast: 1 },
      by_scanner: { "osv-scanner": 1, semgrep: 1 },
      by_status: { open: 2 },
    },
  ],
  ["/findings/f2/triage", { ...DETAIL_2, status: "accepted_risk", triage_note: "Approved by SecOps" }],
  ["/findings/f1/triage", { ...DETAIL_1, status: "acknowledged", triage_note: "Reviewing patch" }],
  ["/findings/f2", DETAIL_2],
  ["/findings/f1", DETAIL_1],
  ["/findings?", { items: [ROW_1, ROW_2], total: 2, limit: 25, offset: 0 }],
  ["/scans/s1", { id: "s1", state: "complete", feed_info: { epss: { status: "ok" }, kev: { status: "ok" } }, tools: [] }],
];

const open = (search = "") =>
  renderAt(`/scans/s1/findings${search}`, "/scans/:scanId/findings", <FindingsPage />);

describe("FindingsPage S4 Improvements", () => {
  it("renders density controls and switches table density", async () => {
    mockApi(routes);
    open();
    const compactBtn = await screen.findByRole("button", { name: "Compact" });
    const comfortableBtn = screen.getByRole("button", { name: "Comfortable" });
    expect(comfortableBtn).toHaveAttribute("aria-pressed", "true");
    expect(compactBtn).toHaveAttribute("aria-pressed", "false");

    fireEvent.click(compactBtn);
    expect(compactBtn).toHaveAttribute("aria-pressed", "true");
    expect(comfortableBtn).toHaveAttribute("aria-pressed", "false");
  });

  it("toggles column visibility with the column chooser", async () => {
    mockApi(routes);
    open();
    const colMenuBtn = await screen.findByRole("button", { name: "Customize columns" });
    fireEvent.click(colMenuBtn);

    // Should show column checkboxes
    const threatColCheckbox = screen.getByLabelText("Threat signal");
    expect(threatColCheckbox).toBeChecked();

    // Toggle off "Threat signal"
    fireEvent.click(threatColCheckbox);
    expect(threatColCheckbox).not.toBeChecked();

    // Verify "Threat signal" column header is removed from table
    expect(screen.queryByRole("columnheader", { name: "Threat signal" })).toBeNull();
  });

  it("displays removable active filter chips and clears them with Clear all", async () => {
    mockApi(routes);
    open("?severity=critical&status=open");
    // Verify chips are present
    expect(await screen.findByText('Severity: Critical')).toBeInTheDocument();
    expect(screen.getByText('Status: Open')).toBeInTheDocument();

    // Clear all
    const clearAllBtn = screen.getByRole("button", { name: "Clear all" });
    fireEvent.click(clearAllBtn);

    // Active filters section should disappear
    await waitFor(() => {
      expect(screen.queryByText('Severity: Critical')).toBeNull();
    });
  });

  it("supports Previous and Next navigation inside FindingDrawer", async () => {
    mockApi(routes);
    open("?finding=f1");
    const dialog = await screen.findByRole("dialog");
    expect(dialog).toBeInTheDocument();
    expect(await screen.findByRole("heading", { name: "First Vulnerability in lodash" })).toBeInTheDocument();

    // Next button should be enabled, Prev should be disabled (at index 0 of 2)
    const nextBtn = await screen.findByRole("button", { name: "Next finding" });
    const prevBtn = screen.getByRole("button", { name: "Previous finding" });
    expect(prevBtn).toBeDisabled();
    expect(nextBtn).toBeEnabled();

    // Click Next -> switches to finding f2
    fireEvent.click(nextBtn);
    expect(await screen.findByRole("heading", { name: "SQL Injection in auth" })).toBeInTheDocument();
  });

  it("displays visual score contribution breakdown bar in FindingDrawer", async () => {
    mockApi(routes);
    open("?finding=f1");
    expect(await screen.findByRole("dialog")).toBeInTheDocument();
    expect(await screen.findByText("Score contribution breakdown")).toBeInTheDocument();
    expect(screen.getByText("Why this priority?")).toBeInTheDocument();
  });

  it("provides copy buttons for finding IDs and CVEs in FindingDrawer", async () => {
    mockApi(routes);
    open("?finding=f1");
    expect(await screen.findByRole("dialog")).toBeInTheDocument();
    expect(await screen.findByRole("button", { name: "Copy finding ID" })).toBeInTheDocument();
    expect(await screen.findByRole("button", { name: "Copy CVE ID" })).toBeInTheDocument();
  });

  it("updates triage status optimistically and shows toast confirmation", async () => {
    mockApi(routes);
    open("?finding=f1");
    expect(await screen.findByRole("dialog")).toBeInTheDocument();

    const statusSelect = screen.getByLabelText("Status");
    fireEvent.change(statusSelect, { target: { value: "acknowledged" } });

    const noteInput = screen.getByLabelText("Note");
    fireEvent.change(noteInput, { target: { value: "Reviewing patch" } });

    const saveBtn = screen.getByRole("button", { name: "Save status" });
    fireEvent.click(saveBtn);

    // Status message is displayed
    expect(await screen.findByText("Saved. Scanner output is unchanged.")).toBeInTheDocument();
  });
});
