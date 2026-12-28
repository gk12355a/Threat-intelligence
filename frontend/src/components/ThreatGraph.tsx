import React, { useMemo, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  AlertTriangle,
  Bug,
  Crosshair,
  ExternalLink,
  Flag,
  Maximize2,
  Shield,
  Users,
  X,
  ZoomIn,
  ZoomOut,
} from 'lucide-react';
import type { GraphEdge, GraphNode } from '../lib/types';
import { normalizeVerdict, VERDICT_META, VerdictBadge } from './VerdictBadge';

interface ThreatGraphProps {
  nodes: GraphNode[];
  edges: GraphEdge[];
  truncated?: boolean;
  depth: 1 | 2;
  onDepthChange: (depth: 1 | 2) => void;
  loading?: boolean;
  rootNodeId?: string;
}

const NODE_STYLE: Record<string, { label: string; color: string; bg: string; chipCls: string }> = {
  IOC: {
    label: 'IOC',
    color: '#06b6d4',
    bg: '#083344',
    chipCls: 'border-cyan-500/40 bg-cyan-500/10 text-cyan-300',
  },
  MALWARE: {
    label: 'Malware',
    color: '#ef4444',
    bg: '#450a0a',
    chipCls: 'border-rose-500/40 bg-rose-500/10 text-rose-300',
  },
  CAMPAIGN: {
    label: 'Campaign',
    color: '#f59e0b',
    bg: '#451a03',
    chipCls: 'border-amber-500/40 bg-amber-500/10 text-amber-300',
  },
  ACTOR: {
    label: 'Actor',
    color: '#a855f7',
    bg: '#3b0764',
    chipCls: 'border-purple-500/40 bg-purple-500/10 text-purple-300',
  },
  MITRE: {
    label: 'MITRE',
    color: '#10b981',
    bg: '#022c22',
    chipCls: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300',
  },
};

function getNodeTypeKey(type?: string): string {
  const up = String(type || 'IOC').toUpperCase();
  if (NODE_STYLE[up]) return up;
  return 'IOC';
}

function getNodeIcon(typeKey: string) {
  switch (typeKey) {
    case 'MALWARE':
      return <Bug className="h-4 w-4 text-rose-300" />;
    case 'CAMPAIGN':
      return <Flag className="h-4 w-4 text-amber-300" />;
    case 'ACTOR':
      return <Users className="h-4 w-4 text-purple-300" />;
    case 'MITRE':
      return <Crosshair className="h-4 w-4 text-emerald-300" />;
    default:
      return <Shield className="h-4 w-4 text-cyan-300" />;
  }
}

function computePositions(
  nodes: GraphNode[],
  edges: GraphEdge[],
  rootNodeId?: string
): Map<string, { x: number; y: number }> {
  const positions = new Map<string, { x: number; y: number }>();
  if (nodes.length === 0) return positions;

  const cx = 460;
  const cy = 260;

  const root =
    (rootNodeId && nodes.find((n) => n.id === rootNodeId)) ||
    nodes.find((n) => getNodeTypeKey(n.type) === 'IOC') ||
    nodes[0];

  positions.set(root.id, { x: cx, y: cy });

  const adj = new Map<string, Set<string>>();
  for (const n of nodes) adj.set(n.id, new Set());
  for (const e of edges) {
    adj.get(e.source)?.add(e.target);
    adj.get(e.target)?.add(e.source);
  }

  // BFS rings from root
  const ringMap = new Map<string, number>();
  ringMap.set(root.id, 0);
  const queue: string[] = [root.id];
  while (queue.length > 0) {
    const curr = queue.shift()!;
    const dist = ringMap.get(curr) || 0;
    for (const nb of adj.get(curr) || []) {
      if (!ringMap.has(nb)) {
        ringMap.set(nb, Math.min(dist + 1, 2));
        queue.push(nb);
      }
    }
  }

  const ring1: GraphNode[] = [];
  const ring2: GraphNode[] = [];
  for (const n of nodes) {
    if (n.id === root.id) continue;
    const d = ringMap.get(n.id) ?? 2;
    if (d <= 1) ring1.push(n);
    else ring2.push(n);
  }

  const placeRing = (list: GraphNode[], rx: number, ry: number, offsetAngle = -Math.PI / 2) => {
    list.forEach((n, idx) => {
      const angle = offsetAngle + (2 * Math.PI * idx) / Math.max(1, list.length);
      positions.set(n.id, {
        x: cx + Math.cos(angle) * rx,
        y: cy + Math.sin(angle) * ry,
      });
    });
  };

  placeRing(ring1, Math.min(220, 145 + ring1.length * 10), Math.min(165, 115 + ring1.length * 7));
  placeRing(ring2, Math.min(390, 290 + ring2.length * 8), Math.min(225, 175 + ring2.length * 6), -Math.PI / 3);

  return positions;
}

export const ThreatGraph: React.FC<ThreatGraphProps> = ({
  nodes,
  edges,
  truncated = false,
  depth,
  onDepthChange,
  loading = false,
  rootNodeId,
}) => {
  const [hiddenTypes, setHiddenTypes] = useState<Set<string>>(new Set());
  const [selectedNode, setSelectedNode] = useState<GraphNode | null>(null);
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const dragRef = useRef<{ dragging: boolean; startX: number; startY: number; origX: number; origY: number }>({
    dragging: false,
    startX: 0,
    startY: 0,
    origX: 0,
    origY: 0,
  });

  const visibleNodes = useMemo(
    () => nodes.filter((n) => !hiddenTypes.has(getNodeTypeKey(n.type))),
    [nodes, hiddenTypes]
  );

  const visibleNodeIds = useMemo(() => new Set(visibleNodes.map((n) => n.id)), [visibleNodes]);

  const visibleEdges = useMemo(
    () => edges.filter((e) => visibleNodeIds.has(e.source) && visibleNodeIds.has(e.target)),
    [edges, visibleNodeIds]
  );

  const positions = useMemo(
    () => computePositions(nodes, edges, rootNodeId),
    [nodes, edges, rootNodeId]
  );

  const toggleType = (typeKey: string) => {
    setHiddenTypes((prev) => {
      const next = new Set(prev);
      if (next.has(typeKey)) next.delete(typeKey);
      else next.add(typeKey);
      return next;
    });
  };

  const resetView = () => {
    setZoom(1);
    setPan({ x: 0, y: 0 });
  };

  const countByType = useMemo(() => {
    const counts: Record<string, number> = {};
    for (const n of nodes) {
      const k = getNodeTypeKey(n.type);
      counts[k] = (counts[k] || 0) + 1;
    }
    return counts;
  }, [nodes]);

  const selectedEntityId =
    selectedNode?.entityId ??
    (selectedNode?.id && /^entity[:-](\d+)$/i.test(selectedNode.id)
      ? Number(selectedNode.id.split(/[:-]/)[1])
      : undefined);

  const selectedIocId =
    selectedNode?.iocId ??
    (selectedNode?.id && /^ioc[:-](\d+)$/i.test(selectedNode.id)
      ? Number(selectedNode.id.split(/[:-]/)[1])
      : undefined);

  return (
    <div className="soc-card overflow-hidden flex flex-col">
      {/* Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 border-b border-border bg-surface/60">
        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex rounded-lg border border-border bg-panel p-0.5 text-xs">
            <button
              type="button"
              onClick={() => onDepthChange(1)}
              className={`px-2.5 py-1 rounded-md font-medium transition ${
                depth === 1 ? 'bg-cyan-500/20 text-cyan-300' : 'text-slate-400 hover:text-white'
              }`}
            >
              Độ sâu 1
            </button>
            <button
              type="button"
              onClick={() => onDepthChange(2)}
              className={`px-2.5 py-1 rounded-md font-medium transition ${
                depth === 2 ? 'bg-cyan-500/20 text-cyan-300' : 'text-slate-400 hover:text-white'
              }`}
            >
              Độ sâu 2
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            {Object.entries(NODE_STYLE).map(([typeKey, style]) => {
              const count = countByType[typeKey] || 0;
              if (count === 0) return null;
              const hidden = hiddenTypes.has(typeKey);
              return (
                <button
                  key={typeKey}
                  type="button"
                  onClick={() => toggleType(typeKey)}
                  className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-medium transition ${
                    hidden
                      ? 'border-border bg-panel text-slate-500 line-through opacity-60'
                      : style.chipCls
                  }`}
                >
                  <span
                    className="h-2 w-2 rounded-full"
                    style={{ backgroundColor: hidden ? '#475569' : style.color }}
                  />
                  {style.label} ({count})
                </button>
              );
            })}
          </div>
        </div>

        <div className="flex items-center gap-1.5">
          {truncated && (
            <span className="inline-flex items-center gap-1 rounded-full border border-amber-500/40 bg-amber-500/15 px-2.5 py-0.5 text-[11px] text-amber-300">
              <AlertTriangle className="h-3 w-3" />
              Đã giới hạn 50 node
            </span>
          )}
          <button
            type="button"
            onClick={() => setZoom((z) => Math.max(0.45, Number((z - 0.15).toFixed(2))))}
            className="soc-btn-ghost p-1.5 border border-border rounded-lg"
            title="Thu nhỏ"
          >
            <ZoomOut className="h-3.5 w-3.5" />
          </button>
          <span className="w-11 text-center font-mono text-[11px] text-slate-300">
            {Math.round(zoom * 100)}%
          </span>
          <button
            type="button"
            onClick={() => setZoom((z) => Math.min(2.2, Number((z + 0.15).toFixed(2))))}
            className="soc-btn-ghost p-1.5 border border-border rounded-lg"
            title="Phóng to"
          >
            <ZoomIn className="h-3.5 w-3.5" />
          </button>
          <button
            type="button"
            onClick={resetView}
            className="soc-btn-ghost p-1.5 border border-border rounded-lg"
            title="Căn giữa / Đặt lại"
          >
            <Maximize2 className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>

      {/* Canvas + Detail Drawer */}
      <div className="relative flex flex-col lg:flex-row min-h-[460px] bg-canvas bg-grid-pattern overflow-hidden">
        <div
          className="relative flex-1 overflow-hidden select-none cursor-grab active:cursor-grabbing"
          onMouseDown={(e) => {
            dragRef.current = {
              dragging: true,
              startX: e.clientX,
              startY: e.clientY,
              origX: pan.x,
              origY: pan.y,
            };
          }}
          onMouseMove={(e) => {
            if (!dragRef.current.dragging) return;
            setPan({
              x: dragRef.current.origX + (e.clientX - dragRef.current.startX),
              y: dragRef.current.origY + (e.clientY - dragRef.current.startY),
            });
          }}
          onMouseUp={() => {
            dragRef.current.dragging = false;
          }}
          onMouseLeave={() => {
            dragRef.current.dragging = false;
          }}
        >
          {loading && (
            <div className="absolute inset-0 z-10 flex items-center justify-center bg-canvas/70 backdrop-blur-[1px] text-sm text-cyan-300">
              Đang tải đồ thị mối đe dọa...
            </div>
          )}

          {visibleNodes.length === 0 ? (
            <div className="flex h-[460px] items-center justify-center text-sm text-slate-500">
              Không có node nào phù hợp bộ lọc hiển thị.
            </div>
          ) : (
            <svg viewBox="0 0 920 520" className="w-full h-[460px]">
              <defs>
                <marker
                  id="arrow"
                  viewBox="0 0 10 10"
                  refX="30"
                  refY="5"
                  markerWidth="6"
                  markerHeight="6"
                  orient="auto-start-reverse"
                >
                  <path d="M 0 0 L 10 5 L 0 10 z" fill="#475569" />
                </marker>
              </defs>

              <g transform={`translate(${pan.x}, ${pan.y}) translate(460, 260) scale(${zoom}) translate(-460, -260)`}>
                {/* Edges */}
                {visibleEdges.map((edge, idx) => {
                  const p1 = positions.get(edge.source);
                  const p2 = positions.get(edge.target);
                  if (!p1 || !p2) return null;
                  const mx = (p1.x + p2.x) / 2;
                  const my = (p1.y + p2.y) / 2;
                  const edgeLabel = edge.label || edge.relationType || '';
                  return (
                    <g key={edge.id || `${edge.source}-${edge.target}-${idx}`}>
                      <line
                        x1={p1.x}
                        y1={p1.y}
                        x2={p2.x}
                        y2={p2.y}
                        stroke="#334155"
                        strokeWidth={1.6}
                        markerEnd="url(#arrow)"
                      />
                      {edgeLabel && (
                        <g transform={`translate(${mx}, ${my})`}>
                          <rect
                            x={-Math.min(60, edgeLabel.length * 3.3 + 8)}
                            y={-9}
                            width={Math.min(120, edgeLabel.length * 6.6 + 16)}
                            height={18}
                            rx={5}
                            fill="#0f172a"
                            stroke="#1e293b"
                          />
                          <text
                            textAnchor="middle"
                            dominantBaseline="central"
                            fill="#94a3b8"
                            fontSize={10}
                            fontFamily="JetBrains Mono, monospace"
                          >
                            {edgeLabel.length > 18 ? edgeLabel.slice(0, 17) + '…' : edgeLabel}
                          </text>
                        </g>
                      )}
                    </g>
                  );
                })}

                {/* Nodes */}
                {visibleNodes.map((node) => {
                  const p = positions.get(node.id);
                  if (!p) return null;
                  const typeKey = getNodeTypeKey(node.type);
                  const style = NODE_STYLE[typeKey];
                  const isRoot = rootNodeId === node.id;
                  const isSelected = selectedNode?.id === node.id;
                  const ringColor =
                    typeKey === 'IOC' && node.verdict
                      ? VERDICT_META[normalizeVerdict(node.verdict)].colorHex
                      : style.color;
                  const radius = isRoot ? 30 : 23;
                  const shortLabel =
                    node.label.length > 22 ? node.label.slice(0, 21) + '…' : node.label;

                  return (
                    <g
                      key={node.id}
                      transform={`translate(${p.x}, ${p.y})`}
                      className="cursor-pointer"
                      onClick={(e) => {
                        e.stopPropagation();
                        setSelectedNode(node);
                      }}
                    >
                      {(isSelected || isRoot) && (
                        <circle
                          r={radius + 6}
                          fill="transparent"
                          stroke={ringColor}
                          strokeOpacity={isSelected ? 0.85 : 0.35}
                          strokeWidth={isSelected ? 2.5 : 2}
                          strokeDasharray={isRoot && !isSelected ? '4 4' : undefined}
                        />
                      )}
                      <circle
                        r={radius}
                        fill={style.bg}
                        stroke={ringColor}
                        strokeWidth={isRoot ? 3 : 2}
                      />
                      <text
                        textAnchor="middle"
                        dominantBaseline="central"
                        fill="#f8fafc"
                        fontSize={typeKey === 'IOC' ? 10 : 9.5}
                        fontWeight={600}
                        fontFamily="JetBrains Mono, monospace"
                      >
                        {typeKey === 'MITRE'
                          ? node.label.split(' ')[0].slice(0, 6)
                          : typeKey.slice(0, 3)}
                      </text>
                      <g transform={`translate(0, ${radius + 14})`}>
                        <rect
                          x={-Math.min(78, shortLabel.length * 3.4 + 10)}
                          y={-9}
                          width={Math.min(156, shortLabel.length * 6.8 + 20)}
                          height={18}
                          rx={4}
                          fill="#070b14"
                          fillOpacity={0.92}
                          stroke="#1e293b"
                        />
                        <text
                          textAnchor="middle"
                          dominantBaseline="central"
                          fill="#e2e8f0"
                          fontSize={10.5}
                          fontFamily="JetBrains Mono, monospace"
                        >
                          {shortLabel}
                        </text>
                      </g>
                    </g>
                  );
                })}
              </g>
            </svg>
          )}
          <div className="pointer-events-none absolute bottom-3 left-3 text-[11px] text-slate-500 bg-panel/80 px-2.5 py-1 rounded-md border border-border">
            Kéo nền để di chuyển • Nhấn vào node để xem chi tiết
          </div>
        </div>

        {/* Right Detail Drawer */}
        {selectedNode && (
          <div className="w-full lg:w-80 border-t lg:border-t-0 lg:border-l border-border bg-panel p-4 flex flex-col gap-3 animate-fade-in">
            <div className="flex items-start justify-between gap-2">
              <div className="flex items-center gap-2 min-w-0">
                <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-border bg-surface">
                  {getNodeIcon(getNodeTypeKey(selectedNode.type))}
                </div>
                <div className="min-w-0">
                  <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                    {getNodeTypeKey(selectedNode.type)}
                  </div>
                  <div className="font-mono text-sm font-semibold text-white break-all">
                    {selectedNode.label}
                  </div>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setSelectedNode(null)}
                className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-white"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            {selectedNode.verdict && (
              <div className="flex items-center justify-between text-xs border-y border-border/60 py-2">
                <span className="text-slate-400">Phán quyết</span>
                <VerdictBadge verdict={selectedNode.verdict} />
              </div>
            )}

            {selectedNode.riskScore !== undefined && selectedNode.riskScore !== null && (
              <div className="flex items-center justify-between text-xs">
                <span className="text-slate-400">Risk Score</span>
                <span className="font-mono text-sm font-semibold text-slate-100">
                  {selectedNode.riskScore}/100
                </span>
              </div>
            )}

            {selectedNode.tactic && (
              <div className="flex items-center justify-between text-xs">
                <span className="text-slate-400">Tactic</span>
                <span className="text-emerald-300 font-medium">{selectedNode.tactic}</span>
              </div>
            )}

            {(selectedNode.summary || selectedNode.description) && (
              <p className="text-xs text-slate-300 leading-relaxed bg-surface/60 rounded-lg border border-border p-3">
                {selectedNode.summary || selectedNode.description}
              </p>
            )}

            <div className="mt-auto pt-2 flex flex-col gap-2">
              {getNodeTypeKey(selectedNode.type) === 'IOC' && selectedIocId && (
                <Link to={`/iocs/${selectedIocId}`} className="soc-btn-primary w-full text-xs">
                  <ExternalLink className="h-3.5 w-3.5" />
                  Mở chi tiết IOC
                </Link>
              )}
              {['MALWARE', 'CAMPAIGN', 'ACTOR'].includes(getNodeTypeKey(selectedNode.type)) && (
                <Link
                  to={selectedEntityId ? `/entities?focus=${selectedEntityId}` : '/entities'}
                  className="soc-btn-primary w-full text-xs"
                >
                  <ExternalLink className="h-3.5 w-3.5" />
                  Mở Thực thể CTI
                </Link>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
