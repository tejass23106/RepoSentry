import { describe, expect, it } from "vitest";
import type { GraphEdge, GraphNode } from "../lib/api";
import { COL, layout } from "../lib/graphLayout";

const pkg = (id: string, directness: string | null, n = 0): GraphNode => ({ id, kind: "package", name: id, version: "1", ecosystem: "npm", directness, scope: "prod", manifest_path: "p", finding_count: n, max_score: null });
const adv = (id: string): GraphNode => ({ id, kind: "advisory", label: id, finding_id: id, display_id: id, severity: "high", score: 1 });

describe("graph layout", () => {
  const nodes = [pkg("pkg:b", null), pkg("pkg:a", "direct"), pkg("pkg:c", null, 1), adv("adv:1")];
  const edges: GraphEdge[] = [
    { source: "pkg:a", target: "pkg:b", type: "depends_on", range: "^1" },
    { source: "pkg:b", target: "pkg:c", type: "depends_on", range: "^1" },
    { source: "pkg:c", target: "adv:1", type: "affected_by", range: null }];
  it("puts direct deps first and each hop one column right, advisories in a column after every package", () => {
    const p = layout(nodes, edges);
    expect([p["pkg:a"].x, p["pkg:b"].x, p["pkg:c"].x, p["adv:1"].x]).toEqual([0, COL, 2 * COL, 3 * COL]);
  });
  it("keeps advisories out of package columns even when their package is a direct dependency", () => {
    const p = layout([pkg("pkg:a", "direct", 1), pkg("pkg:b", null), adv("adv:1")], [
      { source: "pkg:a", target: "pkg:b", type: "depends_on", range: null }, { source: "pkg:a", target: "adv:1", type: "affected_by", range: null }]);
    expect(p["pkg:b"].x).toBe(COL);
    expect(p["adv:1"].x).toBe(2 * COL);
  });

  it("is deterministic and gives every node a position", () => {
    expect(layout(nodes, edges)).toEqual(layout([...nodes].reverse(), edges));
    expect(Object.keys(layout(nodes, edges)).sort()).toEqual(nodes.map((n) => n.id).sort());
  });
  it("survives cycles and orphan nodes", () => {
    const cyc: GraphEdge[] = [{ source: "pkg:a", target: "pkg:b", type: "depends_on", range: null }, { source: "pkg:b", target: "pkg:a", type: "depends_on", range: null }];
    const p = layout([pkg("pkg:a", "direct"), pkg("pkg:b", null), pkg("pkg:z", null)], cyc);
    expect(p["pkg:b"].x).toBe(COL);
    expect(p["pkg:z"]).toBeDefined();
  });

  it("orders each column by its parents so edges stay roughly straight", () => {
    const ns = [pkg("pkg:a", "direct"), pkg("pkg:b", "direct"), pkg("pkg:z-child-of-a", null), pkg("pkg:c-child-of-b", null)];
    const es: GraphEdge[] = [
      { source: "pkg:a", target: "pkg:z-child-of-a", type: "depends_on", range: null },
      { source: "pkg:b", target: "pkg:c-child-of-b", type: "depends_on", range: null }];
    const p = layout(ns, es);
    expect(p["pkg:a"].y).toBeLessThan(p["pkg:b"].y);
    expect(p["pkg:z-child-of-a"].y).toBeLessThan(p["pkg:c-child-of-b"].y);  // by parent order, not by name
  });
});
