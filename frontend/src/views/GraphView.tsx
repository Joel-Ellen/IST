import { useEffect, useMemo, useRef, useState } from 'react';
import { Button, Input, Select, Skeleton } from 'antd';
import { api } from '../api/client';
import {
  EmptyState, InlineNote, MonoId, PageHeading, Panel, StatusLabel,
} from '../components/Workspace';
import { formatNumber } from '../lib/format';

interface GraphNode {
  id: string;
  label: string;
  props: Record<string, unknown>;
}

interface GraphEdge {
  id: string;
  source: string;
  target: string;
  type: string;
  confidence: number;
  props: Record<string, unknown>;
}

interface GraphData {
  nodes: GraphNode[];
  edges: GraphEdge[];
}

const LABEL_COLORS: Record<string, string> = {
  Asset: '#2a78d6',
  Account: '#e87ba4',
  IPAddress: '#eda100',
  SwitchPort: '#6250d6',
  Space: '#1baf7a',
  NetworkSession: '#e34948',
  Organization: '#008300',
  Person: '#eb6834',
};

const LABEL_NAMES: Record<string, string> = {
  Asset: '资产',
  Account: '账号',
  IPAddress: 'IP 地址',
  SwitchPort: '接入端口',
  Space: '空间',
  NetworkSession: '网络会话',
  Organization: '组织',
  Person: '人员',
};

const LAYOUT_W = 920;
const LAYOUT_H = 560;

type ForcePoint = { x: number; y: number };
type ForceResult = { points: Map<string, ForcePoint>; w: number; h: number; iterations: number };

// 斥力计算是 O(n²)，180 轮在千节点子图上会长时间占满主线程。
// 迭代次数随规模下调，并在调用处让出一次事件循环，保证 loading 态先绘制。
function forceLayout(graph: GraphData, rootId: string): ForceResult {
  const w = LAYOUT_W;
  const h = LAYOUT_H;
  const cx = w / 2;
  const cy = h / 2;
  const points = new Map<string, ForcePoint>();
  const nodes = graph.nodes;
  if (!nodes.length) return { points, w, h, iterations: 0 };

  const indexOf = new Map(nodes.map((node, index) => [node.id, index]));
  const positions = nodes.map((_, index) => {
    const angle = (2 * Math.PI * index) / nodes.length;
    return { x: cx + 190 * Math.cos(angle), y: cy + 150 * Math.sin(angle) };
  });
  const rootIndex = indexOf.get(rootId.trim()) ?? 0;
  positions[rootIndex] = { x: cx, y: cy };

  const edges = graph.edges
    .map((edge) => [indexOf.get(edge.source), indexOf.get(edge.target)] as const)
    .filter((pair): pair is readonly [number, number] => pair[0] != null && pair[1] != null);

  const k = Math.sqrt((w * h) / Math.max(nodes.length, 1)) * 0.95;
  const iterations = nodes.length > 600 ? 30 : nodes.length > 250 ? 80 : 180;

  const displacement = positions.map(() => ({ x: 0, y: 0 }));
  for (let iteration = 0; iteration < iterations; iteration += 1) {
    for (const slot of displacement) { slot.x = 0; slot.y = 0; }

    for (let a = 0; a < positions.length; a += 1) {
      for (let b = a + 1; b < positions.length; b += 1) {
        const dx = positions[a].x - positions[b].x;
        const dy = positions[a].y - positions[b].y;
        const distance = Math.max(Math.sqrt(dx * dx + dy * dy), 1);
        const force = (k * k) / (distance * distance);
        const fx = (dx / distance) * force;
        const fy = (dy / distance) * force;
        displacement[a].x += fx;
        displacement[a].y += fy;
        displacement[b].x -= fx;
        displacement[b].y -= fy;
      }
    }

    for (const [a, b] of edges) {
      const dx = positions[a].x - positions[b].x;
      const dy = positions[a].y - positions[b].y;
      const distance = Math.max(Math.sqrt(dx * dx + dy * dy), 1);
      const force = ((distance * distance) / k) * 0.016;
      const fx = (dx / distance) * force;
      const fy = (dy / distance) * force;
      displacement[a].x -= fx;
      displacement[a].y -= fy;
      displacement[b].x += fx;
      displacement[b].y += fy;
    }

    const temperature = 26 * (1 - iteration / iterations) + 1;
    for (let index = 0; index < positions.length; index += 1) {
      displacement[index].x += (cx - positions[index].x) * 0.004;
      displacement[index].y += (cy - positions[index].y) * 0.004;
      if (index === rootIndex) continue;
      const magnitude = Math.max(Math.sqrt(displacement[index].x ** 2 + displacement[index].y ** 2), 1);
      const step = Math.min(magnitude, temperature);
      positions[index].x += (displacement[index].x / magnitude) * step;
      positions[index].y += (displacement[index].y / magnitude) * step;
      positions[index].x = Math.max(60, Math.min(w - 60, positions[index].x));
      positions[index].y = Math.max(36, Math.min(h - 36, positions[index].y));
    }
  }

  const xs = positions.map((point) => point.x);
  const ys = positions.map((point) => point.y);
  const minX = Math.min(...xs);
  const maxX = Math.max(...xs);
  const minY = Math.min(...ys);
  const maxY = Math.max(...ys);
  const scale = Math.min(
    (w - 140) / Math.max(maxX - minX, 1),
    (h - 100) / Math.max(maxY - minY, 1),
    2.4,
  );
  positions.forEach((point) => {
    point.x = Math.max(60, Math.min(w - 60, cx + (point.x - cx) * scale));
    point.y = Math.max(36, Math.min(h - 36, cy + (point.y - cy) * scale));
  });

  nodes.forEach((node, index) => points.set(node.id, positions[index]));
  return { points, w, h, iterations };
}

export default function GraphView() {
  const [rootId, setRootId] = useState('');
  const [hops, setHops] = useState(2);
  const [graph, setGraph] = useState<GraphData | null>(null);
  const [meta, setMeta] = useState<{ nodes: number; edges: number; query_ms: number } | null>(null);
  const [selected, setSelected] = useState<GraphNode | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const querySequence = useRef(0);

  async function query() {
    const root = rootId.trim();
    if (!root) { setError('请输入根节点：资产编号、设备 UUID 或 IP。'); return; }
    const sequence = ++querySequence.current;
    setLoading(true);
    setError('');
    setSelected(null);
    try {
      const data = await api.graphQuery({ root_id: root, hops, include_graph: true }) as {
        graph?: GraphData;
        nodes?: number;
        edges?: number;
        query_ms?: number;
      };
      if (sequence !== querySequence.current) return;
      setGraph(data.graph ?? { nodes: [], edges: [] });
      setMeta({ nodes: data.nodes ?? 0, edges: data.edges ?? 0, query_ms: data.query_ms ?? 0 });
    } catch {
      if (sequence === querySequence.current) setError('关系查询失败，请核对根节点编号、层数或服务连接。');
    } finally {
      if (sequence === querySequence.current) setLoading(false);
    }
  }

  // 布局计算移出 render：先渲染 loading，再把计算让到一个宏任务里执行，
  // 避免大子图在 render 阶段同步阻塞导致页面假死。
  const [layout, setLayout] = useState<ForceResult>(() => ({ points: new Map(), w: LAYOUT_W, h: LAYOUT_H, iterations: 0 }));
  const [laying, setLaying] = useState(false);

  useEffect(() => {
    if (!graph || graph.nodes.length === 0) {
      setLayout({ points: new Map(), w: LAYOUT_W, h: LAYOUT_H, iterations: 0 });
      setLaying(false);
      return;
    }
    setLaying(true);
    const handle = window.setTimeout(() => {
      setLayout(forceLayout(graph, rootId));
      setLaying(false);
    }, 0);
    return () => window.clearTimeout(handle);
  }, [graph, rootId]);

  const labelCounts = useMemo(() => {
    const counts = new Map<string, number>();
    for (const node of graph?.nodes ?? []) counts.set(node.label, (counts.get(node.label) ?? 0) + 1);
    return Array.from(counts.entries()).sort((a, b) => b[1] - a[1]);
  }, [graph]);

  return (
    <>
      <PageHeading
        title="关联图谱"
        description="以资产、设备 UUID 或 IP 为根，查看设备、空间、接入端口与组织归属关系。"
      />

      <Panel title="查询条件" subtitle="按 1–5 跳展开邻接子图">
        <div className="toolbar">
          <Input
            aria-label="根节点"
            placeholder="资产编号、设备 UUID 或 IP"
            value={rootId}
            onChange={(event) => setRootId(event.target.value)}
            onPressEnter={() => void query()}
            style={{ width: 320 }}
            allowClear
          />
          <span className="field-label">关联层数</span>
          <Select
            aria-label="关联层数"
            value={hops}
            onChange={setHops}
            style={{ width: 90 }}
            options={[1, 2, 3, 4, 5].map((value) => ({ value, label: `${value} 跳` }))}
          />
          <Button type="primary" loading={loading} onClick={() => void query()}>查询关系</Button>
          {meta && (
            <span className="query-meta">
              {formatNumber(meta.nodes)} 节点 · {formatNumber(meta.edges)} 关系 · {meta.query_ms}ms
            </span>
          )}
        </div>
      </Panel>

      {error && <div className="panel-gap"><InlineNote tone="danger">{error}</InlineNote></div>}

      {!graph && !loading && (
        <Panel>
          <EmptyState
            title="尚未查询关联关系"
            description="输入资产台账中的设备编号、资产编号或 IP，查询设备、空间、端口与归属关系。"
          />
        </Panel>
      )}

      {graph && graph.nodes.length === 0 && (
        <Panel>
          <EmptyState title="没有查到关联实体" description="请核对根节点编号或 IP；新入图资产可能需要等待 CDC 同步。" />
        </Panel>
      )}

      {graph && graph.nodes.length > 0 && (
        <div className="graph-layout">
          <Panel
            title="实体关系图"
            subtitle={`${formatNumber(graph.nodes.length)} 个实体 · ${formatNumber(graph.edges.length)} 条关系${laying ? ' · 正在计算布局' : layout.iterations < 180 ? ` · 大子图已降至 ${layout.iterations} 轮迭代` : ''}`}
            extra={
              <div className="graph-legend">
                {labelCounts.map(([label, count]) => (
                  <span key={label}>
                    <i style={{ background: LABEL_COLORS[label] ?? '#94a3b8' }} />
                    {LABEL_NAMES[label] ?? label} {count}
                  </span>
                ))}
              </div>
            }
            bodyClassName="is-flush"
          >
            {laying ? (
              <div className="panel-pad"><Skeleton active paragraph={{ rows: 6 }} /></div>
            ) : (
            <div className="graph-canvas">
              <svg width="100%" viewBox={`0 0 ${layout.w} ${layout.h}`} role="group" aria-label="实体关系图">
                {graph.edges.map((edge) => {
                  const source = layout.points.get(edge.source);
                  const target = layout.points.get(edge.target);
                  if (!source || !target) return null;
                  return (
                    <line
                      key={edge.id}
                      x1={source.x}
                      y1={source.y}
                      x2={target.x}
                      y2={target.y}
                      stroke="#cbd5e1"
                      strokeWidth={1}
                    />
                  );
                })}
                {graph.nodes.map((node) => {
                  const point = layout.points.get(node.id);
                  if (!point) return null;
                  const name = String(node.props?.name ?? node.id);
                  const label = name.length > 22 ? `${name.slice(0, 22)}…` : name;
                  const active = selected?.id === node.id;
                  const isRoot = node.id === rootId.trim();
                  return (
                    <g
                      key={node.id}
                      tabIndex={0}
                      role="button"
                      aria-label={`${LABEL_NAMES[node.label] ?? node.label} ${name}`}
                      onClick={() => setSelected(node)}
                      onKeyDown={(event) => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); setSelected(node); } }}
                      className="graph-node"
                    >
                      <title>{`${LABEL_NAMES[node.label] ?? node.label}：${name}`}</title>
                      <circle
                        cx={point.x}
                        cy={point.y}
                        r={isRoot ? 10 : active ? 8 : 6}
                        fill={LABEL_COLORS[node.label] ?? '#94a3b8'}
                        stroke={isRoot || active ? '#0f172a' : '#fff'}
                        strokeWidth={isRoot ? 2.5 : active ? 2 : 1.5}
                      />
                      <text x={point.x} y={point.y + 21} textAnchor="middle" className={isRoot ? 'graph-label is-root' : 'graph-label'}>
                        {label}
                      </text>
                      {(isRoot || active) && (
                        <text x={point.x} y={point.y - 16} textAnchor="middle" className="graph-type">
                          {isRoot ? '根节点' : LABEL_NAMES[node.label] ?? node.label}
                        </text>
                      )}
                    </g>
                  );
                })}
              </svg>
            </div>
            )}
          </Panel>

          <Panel title="实体详情" bodyClassName="is-scroll">
            {selected ? (
              <>
                <div className="drawer-title-row">
                  <div>
                    <h3>{String(selected.props?.name ?? selected.id)}</h3>
                    <p><MonoId>{selected.id}</MonoId></p>
                  </div>
                  <StatusLabel tone="neutral">{LABEL_NAMES[selected.label] ?? selected.label}</StatusLabel>
                </div>
                <div className="detail-grid is-single">
                  {Object.entries(selected.props ?? {}).map(([key, value]) => (
                    <div className="detail-item" key={key}>
                      <div className="detail-label">{key}</div>
                      <div className="detail-value">{typeof value === 'string' ? value : JSON.stringify(value)}</div>
                    </div>
                  ))}
                </div>
                {!Object.keys(selected.props ?? {}).length && <p className="inline-empty">该实体没有附加属性。</p>}
                <div className="section-title">关联关系</div>
                {(() => {
                  const relations = (graph?.edges ?? []).filter((edge) => edge.source === selected.id || edge.target === selected.id);
                  if (!relations.length) return <p className="inline-empty">该实体没有已加载的邻接关系。</p>;
                  return (
                    <ul className="relation-list">
                      {relations.map((edge) => {
                        const otherId = edge.source === selected.id ? edge.target : edge.source;
                        const other = graph?.nodes.find((node) => node.id === otherId);
                        return (
                          <li key={edge.id}>
                            <button type="button" onClick={() => other && setSelected(other)}>
                              <span className="relation-type">{edge.type}</span>
                              <span className="relation-name">{String(other?.props?.name ?? otherId)}</span>
                              <span className="relation-confidence">{Math.round(edge.confidence * 100)}%</span>
                            </button>
                          </li>
                        );
                      })}
                    </ul>
                  );
                })()}
              </>
            ) : (
              <EmptyState title="选择图中的实体" description="点击图中的节点查看属性与关系。" />
            )}
          </Panel>
        </div>
      )}

      {graph && graph.nodes.length > 0 && (
        <InlineNote tone="info">
          关系图按节点标签着色，节点名称直接标注。关系边携带 valid_from / valid_to 与置信度，详情可在实体属性中查看。
        </InlineNote>
      )}
    </>
  );
}
