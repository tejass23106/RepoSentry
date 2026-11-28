import { fireEvent, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it } from "vitest";
import { DependenciesPage } from "../pages/DependenciesPage";
import { buildDependencyPaths, computeAncestorPath } from "../lib/graphLayout";
import type { GraphEdge, GraphNode } from "../lib/api";
import { mockApi, renderAt, setNarrow } from "./utils";

const NODES: GraphNode[] = [
  { id: "pkg:1", kind: "package", name: "foo", version: "1.0.0", ecosystem: "npm", directness: "direct", scope: "prod", manifest_path: "package-lock.json", finding_count: 0, max_score: null },
  { id: "pkg:2", kind: "package", name: "semver", version: "5.7.0", ecosystem: "npm", directness: "transitive", scope: "prod", manifest_path: "package-lock.json", finding_count: 1, max_score: 61.2 },
  { id: "pkg:3", kind: "package", name: "unrelated", version: "2.0.0", ecosystem: "npm", directness: "direct", scope: "dev", manifest_path: "package-lock.json", finding_count: 0, max_score: null },
  { id: "adv:1", kind: "advisory", label: "CVE-2022-25883", finding_id: "f1", display_id: "RS-1", severity: "medium", score: 61.2 },
];

const EDGES: GraphEdge[] = [
  { source: "pkg:1", target: "pkg:2", type: "depends_on", range: "^5.5.0" },
  { source: "pkg:2", target: "adv:1", type: "affected_by", range: null },
];

describe("graphLayout S7 path helpers", () => {
  it("computes ancestor path to root and attached advisories, excluding unrelated nodes", () => {
    const res = computeAncestorPath("pkg:2", NODES, EDGES);
    expect(res.nodeIds.has("pkg:2")).toBe(true);
    expect(res.nodeIds.has("pkg:1")).toBe(true);
    expect(res.nodeIds.has("adv:1")).toBe(true);
    expect(res.nodeIds.has("pkg:3")).toBe(false);
    expect(res.edgeIndices.has(0)).toBe(true);
    expect(res.edgeIndices.has(1)).toBe(true);

    const cleared = computeAncestorPath(null, NODES, EDGES);
    expect(cleared.nodeIds.size).toBe(0);
    expect(cleared.edgeIndices.size).toBe(0);
  });

  it("builds readable dependency paths from root to selected package", () => {
    expect(buildDependencyPaths("pkg:2", NODES, EDGES)).toEqual([["foo@1.0.0", "semver@5.7.0"]]);
    expect(buildDependencyPaths("pkg:1", NODES, EDGES)).toEqual([["foo@1.0.0"]]);
  });
});

describe("DependenciesPage S7", () => {
  beforeEach(() => setNarrow(true));

  it("shows dependency paths and metadata in details panel and supports Clear selection", async () => {
    mockApi([
      [
        "/dependencies",
        {
          total_packages: 3,
          total_vulnerable_packages: 1,
          truncated: false,
          nodes: NODES,
          edges: EDGES,
        },
      ],
    ]);
    renderAt("/scans/s1/dependencies", "/scans/:scanId/dependencies", <DependenciesPage />);

    const btn = await screen.findByRole("button", { name: /Show findings for semver/ });
    fireEvent.click(btn);

    const region = await screen.findByRole("region", { name: "Findings for semver" });
    expect(region).toHaveTextContent("foo@1.0.0 → semver@5.7.0");
    expect(region).toHaveTextContent("61.2");
    expect(region).toHaveTextContent("package-lock.json");

    fireEvent.click(screen.getByRole("button", { name: "Clear selection" }));
    expect(screen.queryByRole("region", { name: "Findings for semver" })).toBeNull();
  });

  it("supports keyboard match selection and Clear search", async () => {
    mockApi([
      [
        "/dependencies",
        {
          total_packages: 3,
          total_vulnerable_packages: 1,
          truncated: false,
          nodes: NODES,
          edges: EDGES,
        },
      ],
    ]);
    renderAt("/scans/s1/dependencies", "/scans/:scanId/dependencies", <DependenciesPage />);

    const input = await screen.findByLabelText("Search packages");
    fireEvent.change(input, { target: { value: "semver" } });

    const selectMatchBtn = await screen.findByRole("button", { name: /Select match \(1\)/ });
    fireEvent.click(selectMatchBtn);
    expect(await screen.findByRole("region", { name: "Findings for semver" })).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Clear search" }));
    expect((input as HTMLInputElement).value).toBe("");
  });
});
