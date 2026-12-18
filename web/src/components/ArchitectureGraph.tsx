"use client";

import { useMemo, useState } from "react";
import type { FileSummary, Finding, LiveProbeSummary, RouteInfo, Severity } from "@/lib/types";

interface ArchitectureGraphProps {
  groups: Record<string, FileSummary[]>;
  routes: RouteInfo[];
  findings: Finding[];
  liveProbe: LiveProbeSummary | null;
}

interface GraphNode {
  key: string;
  label: string;
  x: number;
  y: number;
  files: FileSummary[];
  routesCount: number;
  findings: Finding[];
  worstSeverity: Severity | "clean";
}

const NODE_LAYOUT: Array<{ key: string; label: string; x: number; y: number }> = [
  { key: "frontend_ui", label: "Frontend UI", x: 16, y: 26 },
  { key: "api_routes", label: "API Routes", x: 196, y: 26 },
  { key: "auth", label: "Auth & Access", x: 376, y: 26 },
  { key: "database", label: "Database", x: 556, y: 26 },
  { key: "core_logic", label: "Core Logic", x: 196, y: 126 },
  { key: "background_jobs", label: "Workers & Jobs", x: 376, y: 126 },
  { key: "config_infra", label: "Config & Infra", x: 16, y: 126 },
  { key: "tests", label: "Tests", x: 556, y: 126 },
];

const SEV_COLOR: Record<Severity | "clean", { stroke: string; dot: string; text: string; badge: string }> = {
  critical: { stroke: "#e5484d", dot: "#e5484d", text: "text-[#e5484d]", badge: "Critical" },
  high: { stroke: "#e87a4a", dot: "#e87a4a", text: "text-[#e87a4a]", badge: "High risk" },
  medium: { stroke: "#d99a38", dot: "#d99a38", text: "text-[#d99a38]", badge: "Medium" },
  low: { stroke: "#71717a", dot: "#a1a1aa", text: "text-zinc-300", badge: "Low" },
  info: { stroke: "#52525b", dot: "#71717a", text: "text-zinc-400", badge: "Info" },
  clean: { stroke: "#10b981", dot: "#10b981", text: "text-[#4cc38a]", badge: "Clean" },
};

const SEV_PRIORITY: Record<Severity | "clean", number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
  clean: 5,
};

export function ArchitectureGraph({ groups, routes, findings, liveProbe }: ArchitectureGraphProps) {
  const nodes = useMemo<GraphNode[]>(() => {
    const active = findings.filter((f) => !f.false_positive);
    const result: GraphNode[] = [];

    for (const slot of NODE_LAYOUT) {
      const files = groups[slot.key] ?? [];
      if (files.length === 0) continue;
      const pathSet = new Set(files.map((f) => f.path));
      const matched = active.filter((f) => pathSet.has(f.file));
      const routesCount = routes.filter((r) => pathSet.has(r.file)).length;

      let worst: Severity | "clean" = "clean";
      for (const f of matched) {
        if (SEV_PRIORITY[f.severity] < SEV_PRIORITY[worst]) {
          worst = f.severity;
        }
      }

      result.push({
        key: slot.key,
        label: slot.label,
        x: slot.x,
        y: slot.y,
        files,
        routesCount,
        findings: matched,
        worstSeverity: worst,
      });
    }

    if (liveProbe) {
      const liveFindings = active.filter((f) => f.category === "live_security");
      let worst: Severity | "clean" = "clean";
      for (const f of liveFindings) {
        if (SEV_PRIORITY[f.severity] < SEV_PRIORITY[worst]) worst = f.severity;
      }
      result.push({
        key: "live_probe",
        label: "Live Deployment",
        x: 736,
        y: 26,
        files: [],
        routesCount: liveProbe.routes_checked,
        findings: liveFindings,
        worstSeverity: worst,
      });
    }

    return result;
  }, [groups, routes, findings, liveProbe]);

  const [selectedKey, setSelectedKey] = useState<string>("");
  const activeKey = nodes.some((n) => n.key === selectedKey) ? selectedKey : nodes[0]?.key ?? "";
  const selected = nodes.find((n) => n.key === activeKey) ?? null;

  if (nodes.length === 0) {
    return null;
  }

  const byKey = new Map(nodes.map((n) => [n.key, n]));
  const edges: Array<[string, string]> = [
    ["frontend_ui", "api_routes"],
    ["api_routes", "auth"],
    ["auth", "database"],
    ["api_routes", "core_logic"],
    ["core_logic", "database"],
    ["core_logic", "background_jobs"],
    ["config_infra", "api_routes"],
    ["api_routes", "live_probe"],
  ];

  const svgWidth = byKey.has("live_probe") ? 912 : 732;

  return (
    <div className="obsidian-card rounded-xl p-4 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h4 className="text-xs font-medium text-zinc-200">Interactive Subsystem &amp; Risk Graph</h4>
          <p className="text-xs text-zinc-500">
            Click any architectural layer to inspect its files and active security findings.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-3 text-[11px] text-zinc-400">
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-[#e5484d]" /> Critical
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-[#e87a4a]" /> High
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-[#d99a38]" /> Medium
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-[#10b981]" /> Clean
          </span>
        </div>
      </div>

      <div className="overflow-x-auto">
        <svg
          viewBox={`0 0 ${svgWidth} 214`}
          className="w-full min-w-[640px] h-auto select-none"
          role="img"
          aria-label="Interactive repository subsystem architecture graph"
        >
          <defs>
            <marker id="arch-arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="5" markerHeight="5" orient="auto-start-reverse">
              <path d="M 0 1 L 10 5 L 0 9 z" fill="rgba(161,161,170,0.45)" />
            </marker>
          </defs>

          {/* Flow edges */}
          {edges.map(([fromK, toK]) => {
            const a = byKey.get(fromK);
            const b = byKey.get(toK);
            if (!a || !b) return null;
            const x1 = a.x + (b.x > a.x ? 156 : 78);
            const y1 = a.y + (b.y > a.y && b.x === a.x ? 68 : 34);
            const x2 = b.x + (b.x > a.x ? -2 : 78);
            const y2 = b.y + (b.y > a.y && b.x === a.x ? -2 : 34);
            return (
              <line
                key={`${fromK}->${toK}`}
                x1={x1}
                y1={y1}
                x2={x2}
                y2={y2}
                stroke="rgba(255,255,255,0.16)"
                strokeWidth="1.4"
                strokeDasharray={toK === "live_probe" ? "4 3" : undefined}
                markerEnd="url(#arch-arrow)"
              />
            );
          })}

          {/* Subsystem nodes */}
          {nodes.map((node) => {
            const isSelected = node.key === activeKey;
            const sev = SEV_COLOR[node.worstSeverity];
            const subLabel =
              node.key === "live_probe"
                ? `${node.routesCount} routes · ${node.findings.length} issues`
                : `${node.files.length} files · ${node.findings.length} issues`;

            return (
              <g
                key={node.key}
                onClick={() => setSelectedKey(node.key)}
                className="cursor-pointer"
              >
                <rect
                  x={node.x}
                  y={node.y}
                  width={156}
                  height={68}
                  rx={10}
                  fill={isSelected ? "#17171c" : "#0b0b0e"}
                  stroke={isSelected ? "#ffffff" : "rgba(255,255,255,0.12)"}
                  strokeWidth={isSelected ? 2 : 1}
                />
                <rect x={node.x} y={node.y} width={4} height={68} rx={2} fill={sev.dot} />
                <circle cx={node.x + 140} cy={node.y + 18} r={4} fill={sev.dot} />
                <text
                  x={node.x + 14}
                  y={node.y + 27}
                  fill="#f4f4f5"
                  fontSize="12.5"
                  fontWeight="600"
                >
                  {node.label}
                </text>
                <text
                  x={node.x + 14}
                  y={node.y + 47}
                  fill="#a1a1aa"
                  fontSize="11.5"
                >
                  {subLabel}
                </text>
              </g>
            );
          })}
        </svg>
      </div>

      {/* Selected Node Inspector */}
      {selected && (
        <div className="rounded-lg border border-white/10 bg-[#08080a] p-3.5 text-xs space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <span
                className="h-2 w-2 rounded-full"
                style={{ backgroundColor: SEV_COLOR[selected.worstSeverity].dot }}
              />
              <span className="font-medium text-white">{selected.label}</span>
              <span className={`font-mono ${SEV_COLOR[selected.worstSeverity].text}`}>
                {SEV_COLOR[selected.worstSeverity].badge}
              </span>
            </div>
            <span className="font-mono text-zinc-500">
              {selected.files.length} files · {selected.findings.length} active findings
            </span>
          </div>

          {selected.files.length > 0 && (
            <div className="flex flex-wrap gap-1.5">
              {selected.files.slice(0, 8).map((fs) => (
                <code
                  key={fs.path}
                  className="rounded border border-white/10 bg-[#0e0e11] px-2 py-0.5 text-zinc-300"
                >
                  {fs.path}
                </code>
              ))}
              {selected.files.length > 8 && (
                <span className="text-zinc-500">+{selected.files.length - 8} more</span>
              )}
            </div>
          )}

          {selected.findings.length > 0 ? (
            <ul className="space-y-1 border-t border-white/10 pt-2">
              {selected.findings.slice(0, 4).map((f) => (
                <li key={f.id} className="flex flex-wrap items-center gap-2 text-zinc-300">
                  <span className={`font-mono uppercase ${SEV_COLOR[f.severity].text}`}>[{f.severity}]</span>
                  <span>{f.title}</span>
                  <code className="ml-auto text-zinc-500">
                    {f.file}:{f.line_start}
                  </code>
                </li>
              ))}
            </ul>
          ) : (
            <div className="text-zinc-500">No active security or reliability findings in this layer.</div>
          )}
        </div>
      )}
    </div>
  );
}
