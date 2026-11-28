import { fireEvent, screen, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { PlannerPage, comparison, statusLabel } from "../pages/PlannerPage";
import type { Plan } from "../lib/api";
import { mockApi, renderAt } from "./utils";

const cov = { id: "f1", display_id: "RS-AAAA1111", title: "Prototype pollution", score: 80, severity: "high" };
const CANDS = { candidates: [{ action_id: "a1", display_id: "AC-1", package_name: "lodash", ecosystem: "npm", manifest_path: "package-lock.json",
  directness: "direct", current_version: "4.17.15", target_version: "4.17.21", update_class: "patch", compatibility: "constraint_consistent",
  compatibility_evidence: "4.17.21 satisfies all 1 declared range(s). This is not a build or test result.", effort_units: 1, covered_findings: [cov], covered_risk: 80 }],
  no_fix_findings: [{ id: "f9", display_id: "RS-9", title: "left-pad bug", score: 70, package: "left-pad@1.3.0" }] };

const plan = (algorithm: Plan["algorithm"], over: Partial<Plan> = {}): Plan => ({
  id: `p-${algorithm}`, scan_id: "s1", algorithm, budget: 4, solver_status: algorithm === "cpsat" ? "FEASIBLE" : "HEURISTIC", fallback: null,
  total_effort: 1, risk_covered: algorithm === "cpsat" ? 90 : 80, risk_total: 150, risk_per_effort: 90, findings_covered: 1, findings_total: 2,
  action_count: 1, runtime_ms: 5, scoring_model_version: "reposentry-heuristic@1.0.0",
  settings: { seed: 1, workers: 1, ortools_version: "9.x", findings_triaged_out: 0 },
  excluded: [{ kind: "action", display_id: "AC-2", label: "axios 0.21.0 -> 1.6.0", reason: "over_budget", detail: "Needs 8 effort units; the budget is 4." }],
  limitations: ["Effort units are relative heuristics, not engineering hours."],
  actions: [{ order: 1, action_id: "a1", display_id: "AC-1", package_name: "lodash", ecosystem: "npm", manifest_path: "package-lock.json",
    current_version: "4.17.15", target_version: "4.17.21", update_class: "patch", compatibility: "constraint_consistent",
    compatibility_evidence: "ok", effort_units: 1, selection_reason: "Resolves 1 finding(s).", marginal_risk: 8, unique_risk: 8, covered_findings: [cov] }],
  created_at: "2026-11-16T00:00:00Z", ...over });

const open = () => renderAt("/scans/s1/remediation", "/scans/:scanId/remediation", <PlannerPage />);

describe("PlannerPage", () => {
  it("lists candidates with compatibility evidence and the no-fix findings", async () => {
    mockApi([["remediation-candidates", CANDS]]);
    open();
    expect(await screen.findByText("Constraint-consistent")).toBeInTheDocument();
    expect(screen.getByText(/4\.17\.15 → 4\.17\.21/)).toBeInTheDocument();
    expect(screen.getByText(/not a build or test result/)).toBeInTheDocument();
    expect(screen.getByText(/1 finding\(s\) with no known fix/)).toBeInTheDocument();
    expect(screen.getByText(/not promised engineering hours/)).toBeInTheDocument();
  });

  it("explains an empty candidate list instead of inventing a version", async () => {
    mockApi([["remediation-candidates", { candidates: [], no_fix_findings: [] }]]);
    open();
    expect(await screen.findByText(/never guesses a "safe" version/)).toBeInTheDocument();
  });

  it.each(["", "-3", "2.5", "abc", "1001"])("rejects budget %j inline and does not call the API", async (value) => {
    const calls = mockApi([["remediation-candidates", CANDS]]);
    open();
    await screen.findByText("Constraint-consistent");
    fireEvent.change(screen.getByLabelText(/Effort budget/), { target: { value } });
    fireEvent.click(screen.getByRole("button", { name: "Generate plans" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/whole number/);
    expect(calls.some((c) => c.init?.method === "POST")).toBe(false);
  });

  it("posts the budget and policy, then compares all plans without calling any 'best'", async () => {
    const calls = mockApi([["remediation-plans", { plans: [plan("cpsat"), plan("greedy"), plan("finding_first")] }], ["remediation-candidates", CANDS]]);
    open();
    await screen.findByText("Constraint-consistent");
    fireEvent.change(screen.getByLabelText(/Effort budget/), { target: { value: "4" } });
    fireEvent.click(screen.getByLabelText(/Only include constraint-consistent/));
    fireEvent.click(screen.getByRole("button", { name: "Generate plans" }));
    await screen.findByText("Plan comparison");
    const post = calls.find((c) => c.init?.method === "POST")!;
    expect(JSON.parse(String(post.init!.body))).toEqual({ budget: 4, algorithm: "all", only_constraint_consistent: true });
    for (const name of ["Optimizer (CP-SAT)", "Greedy baseline", "Finding-by-finding baseline"]) expect(screen.getAllByText(name).length).toBeGreaterThan(0);
    expect(screen.getAllByText("Feasible, not proven optimal").length).toBeGreaterThan(0);
    expect(screen.queryByText(/^Optimal$/)).toBeNull();
    expect(screen.getByText(/covers 10 more risk points than the greedy baseline/)).toBeInTheDocument();
    expect(screen.getByText(/feasible, not proven optimal\./i)).toBeInTheDocument();
    expect(document.body.textContent).not.toMatch(/\bbest\b/i);
    expect(screen.getByText("Resolves 1 finding(s).")).toBeInTheDocument();
    expect(screen.getByText(/1 over budget/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "CSV" })).toHaveAttribute("href", "/api/v1/remediation-plans/p-cpsat/export?format=csv");
  });

  it("switches the inspected plan", async () => {
    mockApi([["remediation-plans", { plans: [plan("cpsat"), plan("greedy", { actions: [] })] }], ["remediation-candidates", CANDS]]);
    open();
    await screen.findByText("Constraint-consistent");
    fireEvent.click(screen.getByRole("button", { name: "Generate plans" }));
    await screen.findByText("Plan comparison");
    fireEvent.click(screen.getByRole("button", { name: "Greedy baseline" }));
    expect(await screen.findByText(/No updates were selected within this budget/)).toBeInTheDocument();
  });

  it("shows an API failure with the server's message", async () => {
    mockApi([["remediation-candidates", CANDS]]);
    open();
    await screen.findByText("Constraint-consistent");
    fireEvent.click(screen.getByRole("button", { name: "Generate plans" }));
    await waitFor(() => expect(screen.getByRole("alert")).toBeInTheDocument());
  });
});

describe("solver wording", () => {
  it.each([["OPTIMAL", "Optimal"], ["FEASIBLE", "Feasible, not proven optimal"], ["HEURISTIC", "Heuristic (no optimality claim)"], ["INFEASIBLE", "Infeasible"]])(
    "%s", (s, text) => expect(statusLabel(plan("cpsat", { solver_status: s }))).toBe(text));
  it("states a fallback honestly", () => {
    const t = statusLabel(plan("cpsat", { solver_status: "UNKNOWN", fallback: "greedy" }));
    expect(t).toMatch(/no usable result/); expect(t).toMatch(/greedy plan shown/); expect(t).not.toMatch(/optimal/i);
  });
  it("compares only when both plans exist and flags non-optimal results", () => {
    expect(comparison([plan("cpsat")])).toBeNull();
    expect(comparison([plan("cpsat", { solver_status: "OPTIMAL" }), plan("greedy")])).not.toMatch(/proven/);
    expect(comparison([plan("cpsat", { risk_covered: 80 }), plan("greedy")])).toMatch(/same risk/);
    expect(comparison([plan("cpsat", { risk_covered: 70 }), plan("greedy")])).toMatch(/10 fewer/);
  });
});

describe("PlannerPage policy picker", () => {
  const POL = [{ id: "p1", name: "Default", is_default: true }, { id: "p2", name: "Strict", is_default: false }];
  it("offers the scan's own policy first and sends policy_id only when another is chosen", async () => {
    const calls = mockApi([["remediation-plans", { plans: [plan("cpsat")] }], ["remediation-candidates", CANDS], ["/policies", POL],
      ["/scans/s1", { policy_snapshot: { name: "Default" } }]]);
    open();
    const select = await screen.findByLabelText("Policy");
    expect(select).toHaveDisplayValue("Same as this scan (Default)");
    expect(screen.getByRole("option", { name: "Strict" })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Generate plans" }));
    await screen.findByText("Plan comparison");
    expect(JSON.parse(String(calls.find((c) => c.init?.method === "POST")!.init!.body))).not.toHaveProperty("policy_id");
    fireEvent.change(select, { target: { value: "p2" } });
    fireEvent.click(screen.getByRole("button", { name: "Generate plans" }));
    await waitFor(() => expect(calls.filter((c) => c.init?.method === "POST")).toHaveLength(2));
    expect(JSON.parse(String(calls.filter((c) => c.init?.method === "POST")[1].init!.body)).policy_id).toBe("p2");
  });
});
