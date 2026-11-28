import { fireEvent, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { PlannerPage } from "../pages/PlannerPage";
import type { Plan } from "../lib/api";
import { mockApi, renderAt } from "./utils";

const cov1 = { id: "f1", display_id: "RS-1", title: "Proto pollution", score: 80, severity: "high" };
const cov2 = { id: "f2", display_id: "RS-2", title: "ReDoS", score: 50, severity: "medium" };

const CANDS = {
  candidates: [
    {
      action_id: "a1",
      display_id: "AC-1",
      package_name: "lodash",
      ecosystem: "npm",
      manifest_path: "package-lock.json",
      directness: "direct",
      current_version: "4.17.15",
      target_version: "4.17.21",
      update_class: "patch",
      compatibility: "constraint_consistent",
      compatibility_evidence: "Satisfies range. Not a build or test result.",
      effort_units: 1,
      covered_findings: [cov1],
      covered_risk: 80,
    },
    {
      action_id: "a2",
      display_id: "AC-2",
      package_name: "axios",
      ecosystem: "npm",
      manifest_path: "package-lock.json",
      directness: "direct",
      current_version: "0.21.0",
      target_version: "1.6.0",
      update_class: "major",
      compatibility: "major_review",
      compatibility_evidence: "Crosses major version.",
      effort_units: 5,
      covered_findings: [cov2],
      covered_risk: 50,
    },
  ],
  no_fix_findings: [],
};

const actionLodash = {
  order: 1,
  action_id: "a1",
  display_id: "AC-1",
  package_name: "lodash",
  ecosystem: "npm",
  manifest_path: "package-lock.json",
  current_version: "4.17.15",
  target_version: "4.17.21",
  update_class: "patch",
  compatibility: "constraint_consistent" as const,
  compatibility_evidence: "ok",
  effort_units: 1,
  selection_reason: "Resolves 1 finding.",
  marginal_risk: 80,
  unique_risk: 80,
  covered_findings: [cov1],
};

const actionAxios = {
  order: 1,
  action_id: "a2",
  display_id: "AC-2",
  package_name: "axios",
  ecosystem: "npm",
  manifest_path: "package-lock.json",
  current_version: "0.21.0",
  target_version: "1.6.0",
  update_class: "major",
  compatibility: "major_review" as const,
  compatibility_evidence: "ok",
  effort_units: 5,
  selection_reason: "Resolves 1 finding.",
  marginal_risk: 50,
  unique_risk: 50,
  covered_findings: [cov2],
};

const plansResp = {
  plans: [
    {
      id: "p-opt",
      scan_id: "s1",
      algorithm: "cpsat",
      budget: 6,
      solver_status: "OPTIMAL",
      fallback: null,
      total_effort: 6,
      risk_covered: 130,
      risk_total: 130,
      risk_per_effort: 21.7,
      findings_covered: 2,
      findings_total: 2,
      action_count: 2,
      runtime_ms: 4,
      scoring_model_version: "1.0.0",
      settings: { seed: 1, workers: 1, ortools_version: "9.x", findings_triaged_out: 0 },
      excluded: [
        { kind: "action", display_id: "AC-3", label: "debug 2.0 -> 4.0", reason: "over_budget", detail: "Needs 8 units." },
        { kind: "action", display_id: "AC-4", label: "react 17 -> 18", reason: "excluded_by_policy", detail: "Excluded by policy." },
      ],
      limitations: [],
      actions: [actionLodash, actionAxios],
      created_at: "2026-11-28T00:00:00Z",
    } as Plan,
    {
      id: "p-grd",
      scan_id: "s1",
      algorithm: "greedy",
      budget: 6,
      solver_status: "HEURISTIC",
      fallback: null,
      total_effort: 1,
      risk_covered: 80,
      risk_total: 130,
      risk_per_effort: 80,
      findings_covered: 1,
      findings_total: 2,
      action_count: 1,
      runtime_ms: 1,
      scoring_model_version: "1.0.0",
      settings: { seed: 1, workers: 1, ortools_version: "9.x", findings_triaged_out: 0 },
      excluded: [],
      limitations: [],
      actions: [actionLodash],
      created_at: "2026-11-28T00:00:00Z",
    } as Plan,
  ],
};

const open = () => renderAt("/scans/s1/remediation", "/scans/:scanId/remediation", <PlannerPage />);

describe("PlannerPage S6", () => {
  it("filters candidates by package search and compatibility", async () => {
    mockApi([["remediation-candidates", CANDS]]);
    open();

    expect(await screen.findByText("lodash")).toBeInTheDocument();
    expect(screen.getByText("axios")).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Filter candidates"), { target: { value: "axios" } });
    expect(screen.queryByText("lodash")).toBeNull();
    expect(screen.getByText("axios")).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Filter candidates"), { target: { value: "" } });
    fireEvent.change(screen.getByLabelText("Filter by compatibility"), { target: { value: "constraint_consistent" } });
    expect(screen.getByText("lodash")).toBeInTheDocument();
    expect(screen.queryByText("axios")).toBeNull();
  });

  it("updates sticky summary, shows plan differences, and filters exclusions by reason", async () => {
    mockApi([
      ["remediation-plans", plansResp],
      ["remediation-candidates", CANDS],
    ]);
    open();

    expect(await screen.findByText("lodash")).toBeInTheDocument();

    // Before generating plans, sticky summary shows Not available / Not generated
    const summaryRegion = screen.getByRole("region", { name: "Planner summary" });
    expect(summaryRegion).toHaveTextContent("Not generated");

    // Use quick budget preset
    fireEvent.click(screen.getByRole("button", { name: "20" }));
    expect((screen.getByLabelText(/Effort budget/) as HTMLInputElement).value).toBe("20");

    fireEvent.click(screen.getByRole("button", { name: "Generate plans" }));
    await screen.findByText("Plan comparison");

    // Sticky summary updated with actual plan values
    expect(summaryRegion).toHaveTextContent("2 of 2");
    expect(summaryRegion).toHaveTextContent("6 / 6 units");
    expect(summaryRegion).toHaveTextContent("130 / 130 pts");
    expect(summaryRegion).toHaveTextContent("Optimal");

    // Plan differences section
    expect(screen.getByText("Selected only by optimizer (1)")).toBeInTheDocument();
    expect(screen.getByText("Selected only by greedy (0)")).toBeInTheDocument();
    expect(screen.getByText("Selected by both (1)")).toBeInTheDocument();

    // Exclusion reason filter chips
    expect(screen.getByText("debug 2.0 -> 4.0")).toBeInTheDocument();
    expect(screen.getByText("react 17 -> 18")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Over budget \(1\)/i }));
    expect(screen.getByText("debug 2.0 -> 4.0")).toBeInTheDocument();
    expect(screen.queryByText("react 17 -> 18")).toBeNull();
  });
});
