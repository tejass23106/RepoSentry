import { fireEvent, screen, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { ScanPage } from "../pages/ScanPage";
import { mockApi, renderAt } from "./utils";

const scan = (over = {}) => ({ id: "s1", project_id: "p1", state: "running", stage: "scanning", commit_sha: "a".repeat(40), branch: "main", cancel_requested: false,
  tool_coverage: {}, tools: [], feed_info: {}, error_code: null, sanitized_error: null, created_at: "2026-11-17T00:00:00Z", started_at: "2026-11-17T00:00:01Z", finished_at: null, ...over });
const open = () => renderAt("/scans/s1", "/scans/:scanId", <ScanPage />);

describe("ScanPage cancellation", () => {
  it("offers Cancel on a running scan, posts to the API, and then shows that cancelling is under way", async () => {
    let cancelled = false;
    const calls = mockApi([["/scans/s1/cancel", () => { cancelled = true; return { scan_id: "s1", state: "running", cancel_requested: true }; }],
      ["/scans/s1", () => scan({ cancel_requested: cancelled })]]);
    open();
    fireEvent.click(await screen.findByRole("button", { name: "Cancel scan" }));
    await waitFor(() => expect(screen.getByRole("button", { name: "Cancelling…" })).toBeDisabled());
    expect(calls.filter((c) => c.init?.method === "POST").map((c) => c.url)).toEqual(["/api/v1/scans/s1/cancel"]);
    expect(screen.getByRole("status")).toHaveTextContent(/stops at the next safe point/);
  });

  it("says plainly that a cancelled scan has no findings and hides the cancel and export controls", async () => {
    mockApi([["/scans/s1", () => scan({ state: "cancelled", stage: "scanning", cancel_requested: true, finished_at: "2026-11-17T00:01:00Z" })]]);
    open();
    expect(await screen.findByText(/This scan was cancelled\. No findings were produced/)).toBeInTheDocument();
    expect(screen.getByText("Cancelled")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Cancel/ })).toBeNull();
    expect(screen.queryByRole("link", { name: "PDF" })).toBeNull();
  });

  it("offers the PDF report once a scan has finished, and no cancel button", async () => {
    mockApi([["/findings/summary", { total: 0, open: 0, critical_high: 0, fix_available: 0, kev: 0, by_severity: {}, by_category: {}, by_scanner: {}, by_status: {} }],
      ["/scans/s1", () => scan({ state: "complete", stage: "finalized" })]]);
    open();
    expect(await screen.findByRole("link", { name: "PDF" })).toHaveAttribute("href", "/api/v1/scans/s1/export?format=pdf");
    expect(screen.queryByRole("button", { name: "Cancel scan" })).toBeNull();
  });
});
