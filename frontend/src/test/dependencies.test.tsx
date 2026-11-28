import { fireEvent, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it } from "vitest";
import { DependenciesPage } from "../pages/DependenciesPage";
import { mockApi, renderAt, setNarrow } from "./utils";

const GRAPH = { total_packages: 3, total_vulnerable_packages: 1, truncated: false, nodes: [
  { id: "pkg:1", kind: "package", name: "foo", version: "1.0.0", ecosystem: "npm", directness: "direct", scope: "prod", manifest_path: "package-lock.json", finding_count: 0, max_score: null },
  { id: "pkg:2", kind: "package", name: "semver", version: "5.7.0", ecosystem: "npm", directness: "transitive", scope: "prod", manifest_path: "package-lock.json", finding_count: 1, max_score: 61.2 },
  { id: "adv:1", kind: "advisory", label: "CVE-2022-25883", finding_id: "f1", display_id: "RS-1", severity: "medium", score: 61.2 }],
  edges: [{ source: "pkg:1", target: "pkg:2", type: "depends_on", range: "^5.5.0" }, { source: "pkg:2", target: "adv:1", type: "affected_by", range: null }] };

const open = () => renderAt("/scans/s1/dependencies", "/scans/:scanId/dependencies", <DependenciesPage />);

describe("DependenciesPage list fallback", () => {
  beforeEach(() => setNarrow(true));

  it("defaults to the list on narrow screens and lists every package with text values", async () => {
    mockApi([["/dependencies", GRAPH]]);
    open();
    expect(await screen.findByRole("table", { name: /Packages in the dependency subgraph/ })).toBeInTheDocument();
    expect(screen.getByText("foo@1.0.0")).toBeInTheDocument();
    expect(screen.getByText("semver@5.7.0")).toBeInTheDocument();
    expect(screen.getByText(/Showing 2 of 3 packages \(1 with findings\)/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "List" })).toHaveAttribute("aria-pressed", "true");
  });

  it("is keyboard operable: findings open from real buttons", async () => {
    mockApi([["/dependencies", GRAPH]]);
    open();
    const btn = await screen.findByRole("button", { name: /Show findings for semver/ });
    btn.focus();
    expect(btn).toHaveFocus();
    fireEvent.click(btn);
    const section = await screen.findByRole("region", { name: "Findings for semver" });
    expect(section).toHaveTextContent("CVE-2022-25883");
    expect(screen.getByText("Medium")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "CVE-2022-25883" })).toBeInTheDocument();
  });

  it("explains an empty result and a capped result", async () => {
    mockApi([["/dependencies", { ...GRAPH, nodes: [], edges: [], total_packages: 0, total_vulnerable_packages: 0 }]]);
    open();
    expect(await screen.findByText(/Only npm lockfiles and pinned requirements files are read/)).toBeInTheDocument();
  });

  it("says when the result was capped", async () => {
    mockApi([["/dependencies", { ...GRAPH, truncated: true }]]);
    open();
    expect(await screen.findByText(/narrow the search to see the rest/)).toBeInTheDocument();
  });
});
