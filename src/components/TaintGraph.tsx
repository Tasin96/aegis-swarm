import { useMemo } from 'react';
import type { TaintAnalysisResult, TaintNode } from '../core/types';

interface TaintGraphProps {
  readonly taint: TaintAnalysisResult;
}

interface PositionedNode extends TaintNode {
  x: number;
  y: number;
}

const COLUMN_X: Readonly<Record<TaintNode['kind'], number>> = {
  source: 98,
  transform: 356,
  llm: 618,
  tool: 882,
  sink: 1142,
};

const NODE_W = 168;
const NODE_H = 56;

function nodeColors(node: TaintNode): { border: string; bg: string; badge: string } {
  if (node.risk >= 0.72) {
    return { border: '#f43f5e', bg: 'rgba(244,63,94,0.14)', badge: '#fda4af' };
  }
  if (node.risk >= 0.42) {
    return { border: '#f59e0b', bg: 'rgba(245,158,11,0.13)', badge: '#fcd34d' };
  }
  return { border: '#10b981', bg: 'rgba(16,185,129,0.12)', badge: '#6ee7b7' };
}

export function TaintGraph({ taint }: TaintGraphProps) {
  const layout = useMemo(() => {
    const groups = new Map<TaintNode['kind'], TaintNode[]>();
    for (const node of taint.nodes) {
      const list = groups.get(node.kind) ?? [];
      list.push(node);
      groups.set(node.kind, list);
    }

    let maxPerCol = 1;
    for (const list of groups.values()) {
      if (list.length > maxPerCol) maxPerCol = list.length;
    }

    const height = Math.max(280, maxPerCol * 84 + 52);
    const width = 1244;
    const positioned = new Map<string, PositionedNode>();

    for (const [kind, list] of groups.entries()) {
      const x = COLUMN_X[kind];
      const usableH = height - 28;
      const spacing = usableH / (list.length + 1);
      list.forEach((node, idx) => {
        positioned.set(node.id, {
          ...node,
          x,
          y: 24 + spacing * (idx + 1),
        });
      });
    }

    return { width, height, positioned, list: Array.from(positioned.values()) };
  }, [taint.nodes]);

  if (taint.nodes.length === 0) {
    return (
      <div className="flex h-48 items-center justify-center rounded-xl border border-dashed border-slate-700/80 bg-slate-950/40 px-4 text-center text-sm text-slate-400">
        Taint &amp; Policy Agent is disabled. Enable it in Agent Policy to visualize attack paths.
      </div>
    );
  }

  return (
    <div className="overflow-x-auto rounded-xl border border-slate-800/90 bg-[#05080d]/90 p-3">
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2 px-1 text-[11px] text-slate-400">
        <div className="flex flex-wrap items-center gap-4">
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2 w-4 rounded-full bg-rose-500" /> Tainted Flow
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2 w-4 rounded-full bg-emerald-500" /> Guarded / Allowlisted
          </span>
        </div>
        <span className="font-mono text-slate-300">
          Reachable Sinks:{' '}
          <strong className={taint.reachableSinks.length > 0 ? 'text-rose-400' : 'text-emerald-400'}>
            {taint.reachableSinks.length}
          </strong>
        </span>
      </div>

      <svg
        viewBox={`0 0 ${layout.width} ${layout.height}`}
        className="w-full min-w-[820px]"
        role="img"
        aria-label={`Taint-flow graph showing ${taint.nodes.length} nodes and ${taint.reachableSinks.length} reachable sinks`}
      >
        <defs>
          <marker id="arrow-taint" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 1 L 10 5 L 0 9 z" fill="#f43f5e" />
          </marker>
          <marker id="arrow-safe" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 1 L 10 5 L 0 9 z" fill="#475569" />
          </marker>
          <marker id="arrow-guard" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 1 L 10 5 L 0 9 z" fill="#10b981" />
          </marker>
        </defs>

        {/* Stage headers */}
        {(
          [
            ['SOURCE', COLUMN_X.source],
            ['SANITIZER', COLUMN_X.transform],
            ['LLM CONTEXT', COLUMN_X.llm],
            ['TOOLS', COLUMN_X.tool],
            ['SINKS', COLUMN_X.sink],
          ] as const
        ).map(([title, x]) => (
          <text
            key={title}
            x={x}
            y={18}
            textAnchor="middle"
            fill="#94a3b8"
            fontSize="10.5"
            fontFamily="JetBrains Mono, monospace"
            fontWeight="600"
            letterSpacing="1.4"
          >
            {title}
          </text>
        ))}

        {/* Layer 1: Edge paths */}
        {taint.edges.map((edge, idx) => {
          const from = layout.positioned.get(edge.from);
          const to = layout.positioned.get(edge.to);
          if (!from || !to) return null;
          const x1 = from.x + NODE_W / 2;
          const y1 = from.y;
          const x2 = to.x - NODE_W / 2 - 4;
          const y2 = to.y;
          const mx = (x1 + x2) / 2;
          const isGuarded = /approval|allowlist|delimited/i.test(edge.label);
          const stroke = edge.tainted ? '#f43f5e' : isGuarded ? '#10b981' : '#475569';
          const marker = edge.tainted ? 'url(#arrow-taint)' : isGuarded ? 'url(#arrow-guard)' : 'url(#arrow-safe)';
          return (
            <path
              key={`path-${edge.from}-${edge.to}-${idx}`}
              d={`M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`}
              fill="none"
              stroke={stroke}
              strokeWidth={edge.tainted ? 2.4 : 1.7}
              strokeDasharray={edge.tainted ? '6 4' : undefined}
              opacity={edge.tainted ? 0.95 : 0.78}
              markerEnd={marker}
            />
          );
        })}

        {/* Layer 2: Node boxes */}
        {layout.list.map((node) => {
          const c = nodeColors(node);
          const labelShort = node.label.length > 22 ? `${node.label.slice(0, 21)}…` : node.label;
          const detailShort = node.detail.length > 26 ? `${node.detail.slice(0, 25)}…` : node.detail;
          return (
            <g key={node.id} transform={`translate(${node.x - NODE_W / 2}, ${node.y - NODE_H / 2})`}>
              <rect width={NODE_W} height={NODE_H} rx={10} fill="#0b1220" stroke={c.border} strokeWidth={1.6} />
              <rect width={NODE_W} height={NODE_H} rx={10} fill={c.bg} />
              <text
                x={11}
                y={23}
                fill="#f8fafc"
                fontSize="11.5"
                fontWeight="600"
                fontFamily="Inter, sans-serif"
              >
                {labelShort}
              </text>
              <text
                x={11}
                y={41}
                fill="#cbd5e1"
                fontSize="9.5"
                fontFamily="JetBrains Mono, monospace"
              >
                {detailShort}
              </text>
              <text
                x={NODE_W - 9}
                y={15}
                textAnchor="end"
                fill={c.badge}
                fontSize="9.5"
                fontWeight="700"
                fontFamily="JetBrains Mono, monospace"
              >
                {Math.round(node.risk * 100)}
              </text>
            </g>
          );
        })}

        {/* Layer 3: Opaque edge label pills rendered cleanly on top */}
        {taint.edges.map((edge, idx) => {
          const from = layout.positioned.get(edge.from);
          const to = layout.positioned.get(edge.to);
          if (!from || !to) return null;
          const x1 = from.x + NODE_W / 2;
          const x2 = to.x - NODE_W / 2 - 4;
          const mx = (x1 + x2) / 2;
          const my = (from.y + to.y) / 2;
          const isGuarded = /approval|allowlist|delimited/i.test(edge.label);
          const pillW = Math.min(84, Math.max(58, edge.label.length * 5.6 + 12));
          const textFill = edge.tainted ? '#fda4af' : isGuarded ? '#6ee7b7' : '#cbd5e1';
          const borderFill = edge.tainted ? 'rgba(244,63,94,0.45)' : isGuarded ? 'rgba(16,185,129,0.4)' : 'rgba(71,85,105,0.6)';
          return (
            <g key={`lbl-${edge.from}-${edge.to}-${idx}`} transform={`translate(${mx}, ${my})`}>
              <rect
                x={-pillW / 2}
                y={-9}
                width={pillW}
                height={18}
                rx={9}
                fill="#070c16"
                stroke={borderFill}
                strokeWidth={0.9}
              />
              <text
                x={0}
                y={3}
                textAnchor="middle"
                fill={textFill}
                fontSize="8.5"
                fontWeight="600"
                fontFamily="JetBrains Mono, monospace"
              >
                {edge.label.length > 14 ? `${edge.label.slice(0, 13)}…` : edge.label}
              </text>
            </g>
          );
        })}
      </svg>
    </div>
  );
}
