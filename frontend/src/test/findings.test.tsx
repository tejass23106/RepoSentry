import { fireEvent, screen, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { FindingsPage } from "../pages/FindingsPage";
import { mockApi, renderAt } from "./utils";

const ROW = { id: "f1", display_id: "RS-ABCD1234", category: "dependency", title: "Prototype Pollution in lodash", severity: "high", source_severity: "HIGH",
  score: 83.7, score_band: "High", scanner_name: "osv-scanner", scanner_version: "2.0.0", package_name: "lodash", installed_version: "4.17.15",
  file_path: null, manifest_path: "package-lock.json", line_start: null, cve_id: "CVE-2020-8203", osv_id: "GHSA-x", epss_probability: null, epss_date: null,
  kev_status: null, fixed_version: "4.17.19", status: "open" };
const DETAIL = { ...ROW, scan_id: "s1", description: "bad <b>things</b>", severity_source: "cvss", cwe_ids: [], ecosystem: "npm", package_purl: null, line_end: null,
  cvss_score: 7.4, cvss_vector: "CVSS:3.1/AV:N", cvss_version: "3.1", epss_percentile: null, kev_catalog_date: null, affected_range: null, confidence: "unknown",
  reachability: "unknown", dependency_scope: null, directness: null, scoring_model_version: "reposentry-heuristic@1.0.0", score_computed_at: null,
  score_breakdown: { components: { impact: { value: 74, source: "CVSS 3.1", weight: 0.35, effective_weight: 1, contribution: 74, available: true },
    threat: { value: null, source: "EPSS not available", weight: 0.3, effective_weight: 0, contribution: null, available: false } }, raw_score: 74, kev_floor_applied: false,
    flags: { incomplete_context: true, missing_components: ["threat"] } },
  evidence: [{ source: "osv-scanner", source_url: "javascript:alert(1)", rule_id: "GHSA-x", location: "package-lock.json", redacted_snippet: "<img src=x onerror=alert(1)>", raw_ref: null }],
  triage_note: null, feed_info: { epss: { status: "unavailable" }, kev: { status: "unavailable" } }, dependency_paths: [["foo@1.0.0", "lodash@4.17.15"]],
  related: [{ id: "f2", display_id: "RS-OTHER222", title: "Same issue on another copy", severity: "high", reason: "Same advisory on another version of this package (4.17.20)." }] };

const routes: [string, unknown][] = [
  ["/findings/summary", { total: 1, open: 1, critical_high: 1, fix_available: 1, kev: 0, by_severity: { high: 1 }, by_category: { dependency: 1 }, by_scanner: { "osv-scanner": 1 }, by_status: { open: 1 } }],
  ["/findings/f2", { ...DETAIL, id: "f2", title: "Same issue on another copy", display_id: "RS-OTHER222", related: [] }],
  ["/findings/f1", DETAIL],
  ["/findings?", { items: [ROW], total: 1, limit: 25, offset: 0 }],
  ["/scans/s1", { id: "s1", state: "complete", feed_info: { epss: { status: "unavailable" }, kev: { status: "unavailable" } }, tools: [] }],
];
const open = () => renderAt("/scans/s1/findings", "/scans/:scanId/findings", <FindingsPage />);

describe("FindingsPage", () => {
  it("opens details from a real button (not only a clickable row) and closes on Escape", async () => {
    mockApi(routes);
    open();
    const title = await screen.findByRole("button", { name: "Prototype Pollution in lodash" });
    title.focus();
    expect(title).toHaveFocus();
    fireEvent.click(title);
    const dialog = await screen.findByRole("dialog");
    await screen.findByText("Why this priority?");
    expect(dialog).toHaveTextContent("Why this priority?");
    expect(await screen.findByText("Close")).toHaveFocus();
    fireEvent.keyDown(window, { key: "Escape" });
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  });

  it("shows missing values as Not available / N/A, never zero, and explains uncertainty", async () => {
    mockApi(routes);
    open();
    fireEvent.click(await screen.findByRole("button", { name: "Prototype Pollution in lodash" }));
    const dialog = await screen.findByRole("dialog");
    await screen.findByText("Why this priority?");
    expect(dialog).toHaveTextContent("Not available");
    expect(dialog).toHaveTextContent("Unknown: EPSS feed unavailable");
    expect(dialog).toHaveTextContent("Unknown: KEV feed unavailable");
    expect(dialog).toHaveTextContent(/exposure and reachability are unknown, and are not assumed to be safe/);
    expect(dialog).toHaveTextContent("foo@1.0.0 → lodash@4.17.15");
    expect(screen.getAllByText("EPSS N/A").length).toBeGreaterThan(0);
  });

  it("renders hostile text as inert text and never makes a javascript: link", async () => {
    mockApi(routes);
    open();
    fireEvent.click(await screen.findByRole("button", { name: "Prototype Pollution in lodash" }));
    const dialog = await screen.findByRole("dialog");
    await screen.findByText("Why this priority?");
    expect(dialog.querySelector("img")).toBeNull();
    expect(dialog.querySelector("b")).toBeNull();
    expect(dialog).toHaveTextContent("<img src=x onerror=alert(1)>");
    expect(dialog.querySelector('a[href^="javascript"]')).toBeNull();
    expect(screen.queryByRole("link", { name: /Advisory/ })).toBeNull();
  });

  it("lists possibly-related findings with the reason and opens one from the drawer", async () => {
    mockApi(routes);
    open();
    fireEvent.click(await screen.findByRole("button", { name: "Prototype Pollution in lodash" }));
    const dialog = await screen.findByRole("dialog");
    await screen.findByText("Possibly related");
    expect(dialog).toHaveTextContent("Kept as separate findings");
    expect(dialog).toHaveTextContent("Same advisory on another version of this package (4.17.20).");
    fireEvent.click(screen.getByRole("button", { name: "RS-OTHER222" }));
    await waitFor(() => expect(screen.getByRole("dialog")).toHaveTextContent("Same issue on another copy"));
    expect(screen.queryByText("Possibly related")).toBeNull();
  });

  it("warns that threat feeds are unavailable", async () => {
    mockApi(routes);
    open();
    expect(await screen.findByText(/Threat feeds are stale or unavailable/)).toBeInTheDocument();
  });

  it("offers quick filters as toggle buttons with counts and export links", async () => {
    mockApi(routes);
    open();
    const high = await screen.findByRole("button", { name: /High 1/ });
    expect(high).toHaveAttribute("aria-pressed", "false");
    fireEvent.click(high);
    await waitFor(() => expect(screen.getByRole("button", { name: /High 1/ })).toHaveAttribute("aria-pressed", "true"));
    expect(screen.getByRole("link", { name: "SARIF" })).toHaveAttribute("href", "/api/v1/scans/s1/export?format=sarif");
  });
});
