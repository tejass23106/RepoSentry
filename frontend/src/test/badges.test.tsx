import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { BandBadge, CompatBadge, KevBadge, SeverityBadge } from "../components/Badges";
import { StatusBadge } from "../components/StatusBadge";

describe("status is never colour-only", () => {
  it.each([["critical", "Critical"], ["high", "High"], ["medium", "Medium"], ["low", "Low"], ["info", "Info"], ["unknown", "Unknown"]])(
    "severity %s shows the word", (v, text) => { render(<SeverityBadge value={v} />); expect(screen.getByText(text)).toBeInTheDocument(); });
  it.each([["Critical"], ["High"], ["Medium"], ["Low"], ["Unscored"]])("band %s", (b) => {
    render(<BandBadge band={b} />); expect(screen.getByText(b)).toBeInTheDocument();
  });
  it("null band reads Unscored", () => { render(<BandBadge band={null} />); expect(screen.getByText("Unscored")).toBeInTheDocument(); });
  it.each([["constraint_consistent", "Constraint-consistent"], ["major_review", "Major change: review"], ["conflict", "Conflict"], ["unknown", "Unknown"], ["weird", "Unknown"]])(
    "compatibility %s", (v, text) => { render(<CompatBadge value={v} />); expect(screen.getByText(text)).toBeInTheDocument(); });
  it.each([["queued", "Queued"], ["running", "Running"], ["complete", "Complete"], ["partial", "Partial"], ["failed", "Failed"],
    ["completed", "Completed"], ["timed_out", "Timed out"], ["skipped", "Skipped"]])("scan state %s", (v, text) => {
    render(<StatusBadge state={v} />); expect(screen.getByText(text)).toBeInTheDocument();
  });
  it("KEV badge is labelled", () => { render(<KevBadge />); expect(screen.getByText("KEV")).toBeInTheDocument(); });
});
