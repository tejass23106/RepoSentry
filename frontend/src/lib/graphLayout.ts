import type { GraphEdge, GraphNode } from "./api";

export const COL = 270;
export const ROW = 64;

/** Layered left-to-right layout: direct dependencies first, each hop one column right, all advisories in the last column. */
export function layout(nodes: GraphNode[], edges: GraphEdge[]): Record<string, { x: number; y: number }> {
  const pkgs = nodes.filter((n) => n.kind === "package");
  const children: Record<string, string[]> = {};
  const hasParent = new Set<string>();
  for (const e of edges) {
    if (e.type !== "depends_on") continue;
    (children[e.source] ??= []).push(e.target);
    hasParent.add(e.target);
  }
  const depth: Record<string, number> = {};
  const queue = pkgs.filter((n) => n.kind === "package" && (n.directness === "direct" || !hasParent.has(n.id))).map((n) => n.id).sort();
  queue.forEach((id) => (depth[id] = 0));
  for (let i = 0; i < queue.length; i++) {
    for (const c of (children[queue[i]] ?? []).slice().sort()) {
      if (depth[c] === undefined) {
        depth[c] = depth[queue[i]] + 1;
        queue.push(c);
      }
    }
  }
  pkgs.forEach((n) => (depth[n.id] ??= 0));
  const lastPkgColumn = Math.max(0, ...pkgs.map((n) => depth[n.id]));
  for (const e of edges) if (e.type === "affected_by") depth[e.target] = lastPkgColumn + 1;  // advisories get their own column
  const columns: Record<number, string[]> = {};
  for (const n of nodes) (columns[depth[n.id] ?? 0] ??= []).push(n.id);
  const parentsOf: Record<string, string[]> = {};
  for (const e of edges) (parentsOf[e.target] ??= []).push(e.source);
  const pos: Record<string, { x: number; y: number }> = {};
  const rowOf: Record<string, number> = {};
  for (const d of Object.keys(columns).map(Number).sort((a, b) => a - b)) {
    // Order each column by the average row of its parents so edges run roughly straight (fewer crossings).
    const bary = (id: string) => {
      const ps = (parentsOf[id] ?? []).filter((p) => rowOf[p] !== undefined);
      return ps.length ? ps.reduce((sum, p) => sum + rowOf[p], 0) / ps.length : Number.POSITIVE_INFINITY;
    };
    columns[d].sort((a, b) => bary(a) - bary(b) || (a < b ? -1 : a > b ? 1 : 0)).forEach((id, i) => {
      rowOf[id] = i;
      pos[id] = { x: d * COL, y: i * ROW };
    });
  }
  return pos;
}

/** Computes the set of node IDs and edge indices on the dependency path from root/direct packages to `selectedId` (plus its advisories). */
export function computeAncestorPath(
  selectedId: string | null,
  nodes: GraphNode[],
  edges: GraphEdge[]
): { nodeIds: Set<string>; edgeIndices: Set<number> } {
  const nodeIds = new Set<string>();
  const edgeIndices = new Set<number>();
  if (!selectedId) return { nodeIds, edgeIndices };

  const incoming: Record<string, { source: string; idx: number }[]> = {};
  edges.forEach((e, idx) => {
    if (e.type === "depends_on") {
      (incoming[e.target] ??= []).push({ source: e.source, idx });
    }
  });

  // Walk backwards along depends_on edges from selectedId to root/direct packages
  const queue = [selectedId];
  nodeIds.add(selectedId);
  for (let i = 0; i < queue.length; i++) {
    const cur = queue[i];
    for (const prev of incoming[cur] ?? []) {
      edgeIndices.add(prev.idx);
      if (!nodeIds.has(prev.source)) {
        nodeIds.add(prev.source);
        queue.push(prev.source);
      }
    }
  }

  // Also include directly attached advisories for the selected package
  edges.forEach((e, idx) => {
    if (e.type === "affected_by" && e.source === selectedId && nodes.some((n) => n.id === e.target)) {
      nodeIds.add(e.target);
      edgeIndices.add(idx);
    }
  });

  return { nodeIds, edgeIndices };
}

/** Builds human-readable root-to-target dependency chains for the details panel. */
export function buildDependencyPaths(
  targetId: string,
  nodes: GraphNode[],
  edges: GraphEdge[],
  maxPaths = 5
): string[][] {
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const target = byId.get(targetId);
  if (!target || target.kind !== "package") return [];

  const parents: Record<string, string[]> = {};
  for (const e of edges) {
    if (e.type === "depends_on") (parents[e.target] ??= []).push(e.source);
  }

  const labelOf = (id: string) => {
    const n = byId.get(id);
    return n?.kind === "package" ? `${n.name}@${n.version}` : id;
  };

  const results: string[][] = [];
  const dfs = (cur: string, trail: string[], seen: Set<string>) => {
    if (results.length >= maxPaths) return;
    const ps = (parents[cur] ?? []).filter((p) => !seen.has(p));
    if (ps.length === 0) {
      results.push([...trail].reverse().map(labelOf));
      return;
    }
    for (const p of ps) {
      seen.add(p);
      trail.push(p);
      dfs(p, trail, seen);
      trail.pop();
      seen.delete(p);
    }
  };

  dfs(targetId, [targetId], new Set([targetId]));
  return results;
}
