import "@xyflow/react/dist/style.css";
import { useMemo, useState } from "react";
import { Background, Controls, MiniMap, Position, ReactFlow, type Edge, type Node, type ReactFlowInstance } from "@xyflow/react";
import type { GraphEdge, GraphNode } from "../lib/api";
import { label } from "./Badges";
import { computeAncestorPath, layout } from "../lib/graphLayout";

const SEV: Record<string, string> = {
  critical: "var(--color-sev-critical)",
  high: "var(--color-sev-high)",
  medium: "var(--color-sev-medium)",
  low: "var(--color-sev-low)",
};

export function DependencyGraph({
  nodes,
  edges,
  selected,
  onSelect,
  onClearSelection,
  searchQuery = "",
}: {
  nodes: GraphNode[];
  edges: GraphEdge[];
  selected: string | null;
  onSelect: (n: GraphNode) => void;
  onClearSelection?: () => void;
  searchQuery?: string;
}) {
  const [rfInstance, setRfInstance] = useState<ReactFlowInstance | null>(null);
  const pos = useMemo(() => layout(nodes, edges), [nodes, edges]);
  const { nodeIds: pathNodeIds, edgeIndices: pathEdgeIndices } = useMemo(
    () => computeAncestorPath(selected, nodes, edges),
    [selected, nodes, edges]
  );

  const q = searchQuery.trim().toLowerCase();

  const rf: Node[] = useMemo(
    () =>
      nodes.map((n) => {
        const isSelected = n.id === selected;
        const onPath = selected ? pathNodeIds.has(n.id) : true;
        const isMatch =
          q.length > 0 &&
          (n.kind === "package"
            ? n.name.toLowerCase().includes(q)
            : n.label.toLowerCase().includes(q) || n.display_id.toLowerCase().includes(q));

        const borderColor =
          n.kind === "advisory"
            ? SEV[n.severity] ?? "var(--color-line)"
            : isSelected
            ? "var(--color-brand)"
            : isMatch
            ? "var(--color-brand)"
            : n.finding_count
            ? "var(--color-sev-high)"
            : "var(--color-line)";

        const borderWidth = isSelected || n.kind === "advisory" || isMatch ? 2 : 1;

        return {
          id: n.id,
          position: pos[n.id] ?? { x: 0, y: 0 },
          draggable: false,
          selected: isSelected,
          sourcePosition: Position.Right,
          targetPosition: Position.Left,
          ariaLabel:
            n.kind === "package"
              ? `Package ${n.name} ${n.version}, ${n.directness ?? "unknown directness"}, ${n.finding_count} findings`
              : `Finding ${n.label}, ${n.severity}`,
          data: {
            label:
              n.kind === "package"
                ? `${n.name}@${n.version}${n.finding_count ? ` · ${n.finding_count} finding${n.finding_count > 1 ? "s" : ""}` : ""}`
                : `${n.label} · ${label(n.severity)}`,
          },
          style: {
            fontSize: 12,
            width: 220,
            background: isSelected ? "var(--color-subtle)" : "var(--color-surface)",
            color: "var(--color-ink)",
            padding: 6,
            borderRadius: 8,
            border: `${borderWidth}px ${n.kind === "package" && n.directness === "transitive" && !isSelected && !isMatch ? "dashed" : "solid"} ${borderColor}`,
            opacity: selected && !onPath && !isMatch ? 0.25 : 1,
          },
        };
      }),
    [nodes, pos, selected, pathNodeIds, q]
  );

  const re: Edge[] = useMemo(
    () =>
      edges.map((e, i) => {
        const onPath = selected ? pathEdgeIndices.has(i) : true;
        return {
          id: `${e.source}>${e.target}>${i}`,
          source: e.source,
          target: e.target,
          animated: false,
          type: e.type === "affected_by" ? "default" : "smoothstep",
          style: {
            stroke:
              selected && onPath
                ? e.type === "affected_by"
                  ? "var(--color-sev-high)"
                  : "var(--color-brand)"
                : e.type === "affected_by"
                ? "var(--color-sev-high)"
                : "var(--color-ink-2)",
            strokeWidth: selected && onPath ? 2 : 1,
            strokeDasharray: e.type === "affected_by" ? "4 3" : undefined,
            opacity: selected && !onPath ? 0.2 : 1,
          },
        };
      }),
    [edges, selected, pathEdgeIndices]
  );

  return (
    <div className="space-y-2">
      {/* Graph Toolbar & Legend */}
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-line bg-surface px-3 py-2 text-xs">
        <div className="flex flex-wrap items-center gap-3" aria-label="Graph legend">
          <span className="font-semibold text-ink">Legend:</span>
          <span className="inline-flex items-center gap-1.5 text-ink-2">
            <span className="inline-block h-3 w-4 rounded-xs border border-line bg-surface" aria-hidden="true" />
            Direct pkg
          </span>
          <span className="inline-flex items-center gap-1.5 text-ink-2">
            <span className="inline-block h-3 w-4 rounded-xs border border-dashed border-line bg-surface" aria-hidden="true" />
            Transitive pkg
          </span>
          <span className="inline-flex items-center gap-1.5 text-ink-2">
            <span className="inline-block h-3 w-4 rounded-xs border border-sev-high bg-surface" aria-hidden="true" />
            Vulnerable pkg
          </span>
          <span className="inline-flex items-center gap-1.5 text-ink-2">
            <span className="inline-block h-0.5 w-4 bg-ink-2" aria-hidden="true" />
            depends_on
          </span>
          <span className="inline-flex items-center gap-1.5 text-ink-2">
            <span className="inline-block h-0.5 w-4 border-t-2 border-dashed border-sev-high" aria-hidden="true" />
            affected_by
          </span>
          <span className="inline-flex items-center gap-1.5 text-ink-2">
            <span className="rounded bg-sev-critical-bg px-1.5 py-0.5 text-[11px] font-medium text-sev-critical">Critical</span>
            <span className="rounded bg-sev-high-bg px-1.5 py-0.5 text-[11px] font-medium text-sev-high">High</span>
            <span className="rounded bg-sev-medium-bg px-1.5 py-0.5 text-[11px] font-medium text-sev-medium">Medium</span>
            <span className="rounded bg-sev-low-bg px-1.5 py-0.5 text-[11px] font-medium text-sev-low">Low</span>
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Graph viewport controls">
          <button
            type="button"
            onClick={() => rfInstance?.zoomIn()}
            className="rounded-md border border-line bg-surface px-2 py-1 text-xs text-ink hover:bg-subtle focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
          >
            Zoom in
          </button>
          <button
            type="button"
            onClick={() => rfInstance?.zoomOut()}
            className="rounded-md border border-line bg-surface px-2 py-1 text-xs text-ink hover:bg-subtle focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
          >
            Zoom out
          </button>
          <button
            type="button"
            onClick={() => rfInstance?.fitView({ padding: 0.2 })}
            className="rounded-md border border-line bg-surface px-2 py-1 text-xs text-ink hover:bg-subtle focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
          >
            Fit to screen
          </button>
          <button
            type="button"
            onClick={() => {
              rfInstance?.fitView({ padding: 0.2 });
              onClearSelection?.();
            }}
            className="rounded-md border border-line bg-surface px-2 py-1 text-xs text-ink hover:bg-subtle focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
          >
            Reset view
          </button>
        </div>
      </div>

      {/* Graph Canvas */}
      <div
        className="h-[520px] rounded-xl border border-line bg-surface"
        role="group"
        aria-label="Dependency graph. A list view with the same information is available."
      >
        <ReactFlow
          nodes={rf}
          edges={re}
          fitView
          nodesDraggable={false}
          nodesConnectable={false}
          onInit={setRfInstance}
          onNodeClick={(_, n) => {
            const found = nodes.find((x) => x.id === n.id);
            if (found) onSelect(found);
          }}
          onPaneClick={() => onClearSelection?.()}
          minZoom={0.2}
        >
          <Background />
          <Controls showInteractive={false} />
          {nodes.length > 60 && <MiniMap pannable zoomable />}
        </ReactFlow>
      </div>

      {/* Keyboard Interaction Hint */}
      <p className="text-xs text-ink-2">
        Keyboard: Use <kbd className="rounded border border-line bg-subtle px-1 font-mono text-[11px]">Tab</kbd> to
        navigate graph controls and nodes,{" "}
        <kbd className="rounded border border-line bg-subtle px-1 font-mono text-[11px]">Enter</kbd> to select a node
        and highlight its path to root, or switch to <strong className="font-medium text-ink">List</strong> view for
        tabular keyboard inspection.
      </p>
    </div>
  );
}
