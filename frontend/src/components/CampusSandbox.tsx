import { lazy, Suspense, useEffect, useMemo, useRef, useState, type PointerEvent as ReactPointerEvent } from 'react';
import { Button, Segmented, Skeleton } from 'antd';
import { Link } from 'react-router-dom';
import { EmptyState, Icon, Panel } from './Workspace';
import { ledgerKindLabel } from '../lib/labels';
import { formatNumber, formatTime } from '../lib/format';
import type { ApprovalRecord, AssetNode, CampusPayload } from '../types';

const CampusScene3D = lazy(() => import('./CampusScene3D'));

type ViewMode = 'iso' | 'top';
type Point = { x: number; y: number };

export type CampusCoverage = {
  total: number;
  registered: number;
  shadow: number;
  identified: number;
  needsReview: number;
};

export type Building = {
  name: string;
  zone: string;
  color: string;
  total: number;
  shadow: number;
  needsReview: number;
  identified: number;
  approvals: number;
  critical: number;
  kinds: Array<{ label: string; count: number }>;
  shadowAssets: AssetNode[];
  x: number;
  y: number;
  w: number;
  d: number;
  h: number;
};

type BuildingSeed = Omit<Building, 'color' | 'x' | 'y' | 'w' | 'd' | 'h'>;

type ProjectedBuilding = Building & {
  base: Point[];
  top: Point[];
  center: Point;
  baseCenter: Point;
};

const ZONE_COLORS = ['#3b82f6', '#8b5cf6', '#06b6d4', '#10b981', '#f59e0b', '#f43f5e', '#94a3b8'];
const KNOWN_ZONES: Record<string, string> = {
  教学区: '#3b82f6',
  办公区: '#8b5cf6',
  实验区: '#06b6d4',
  宿舍区: '#10b981',
  后勤区: '#f59e0b',
  安防区: '#f43f5e',
  数据中心: '#94a3b8',
  生活区: '#14b8a6',
  公共区: '#a78bfa',
};

const PLAN_W = 1000;
const PLAN_H = 680;

function zoneColor(zone: string): string {
  if (KNOWN_ZONES[zone]) return KNOWN_ZONES[zone];
  let hash = 0;
  for (const char of zone) hash = (hash * 31 + char.charCodeAt(0)) >>> 0;
  return ZONE_COLORS[hash % ZONE_COLORS.length];
}

function rotatePlan(x: number, y: number, degrees: number): Point {
  const radians = (degrees * Math.PI) / 180;
  const dx = x - PLAN_W / 2;
  const dy = y - PLAN_H / 2;
  return {
    x: PLAN_W / 2 + dx * Math.cos(radians) - dy * Math.sin(radians),
    y: PLAN_H / 2 + dx * Math.sin(radians) + dy * Math.cos(radians),
  };
}

function projectPlan(x: number, y: number, z: number, mode: ViewMode, rotation: number): Point {
  const rotated = rotatePlan(x, y, rotation);
  if (mode === 'top') {
    return {
      x: 500 + (rotated.x - 500) * 0.82,
      y: 300 + (rotated.y - PLAN_H / 2) * 0.82 - z * 0.22,
    };
  }
  return {
    x: 500 + (rotated.x - rotated.y) * 0.476,
    y: 20 + (rotated.x + rotated.y) * 0.275 - z,
  };
}

function pointsOf(points: Point[]): string {
  return points.map((point) => `${point.x.toFixed(1)},${point.y.toFixed(1)}`).join(' ');
}

function clamp(value: number, min: number, max: number): number {
  return Math.min(max, Math.max(min, value));
}

function layoutBuildings(seeds: BuildingSeed[]): Building[] {
  const entries = seeds.slice(0, 12);
  const max = Math.max(...entries.map((seed) => seed.total), 1);
  const columns = entries.length > 9 ? 4 : entries.length > 4 ? 3 : Math.max(2, entries.length);
  return entries.map((seed, index) => {
    const ratio = seed.total / max;
    const column = index % columns;
    const row = Math.floor(index / columns);
    return {
      ...seed,
      color: zoneColor(seed.zone),
      x: 160 + column * (720 / Math.max(columns - 1, 1)) + ((index * 17) % 30) - 15,
      y: 180 + row * 210 + ((index * 11) % 24) - 12,
      w: 82 + ratio * 48,
      d: 54 + ratio * 30,
      h: 34 + ratio * 82,
    };
  });
}

function buildBuildings(assets: AssetNode[] | undefined, approvalIds: Set<string>): Building[] {
  if (!assets?.length) return [];
  const grouped = new Map<string, AssetNode[]>();
  for (const asset of assets) {
    const building = asset.props?.building?.trim();
    if (!building) continue;
    const list = grouped.get(building) ?? [];
    list.push(asset);
    grouped.set(building, list);
  }
  const seeds = Array.from(grouped.entries())
    .sort((a, b) => b[1].length - a[1].length)
    .map(([name, list]): BuildingSeed => {
      const zones = new Map<string, number>();
      const kinds = new Map<string, number>();
      let shadow = 0;
      let needsReview = 0;
      let identified = 0;
      let approvals = 0;
      let critical = 0;
      const shadowAssets: AssetNode[] = [];
      for (const asset of list) {
        if (asset.props.zone) zones.set(asset.props.zone, (zones.get(asset.props.zone) ?? 0) + 1);
        const kind = asset.props.type ?? asset.props.asset_type;
        if (kind) kinds.set(kind, (kinds.get(kind) ?? 0) + 1);
        if (asset.props.asset_type) identified += 1;
        if (asset.props.status === 'shadow' || asset.props.status === 'candidate') {
          shadow += 1;
          shadowAssets.push(asset);
        }
        if (asset.props.needs_human_review) needsReview += 1;
        if (approvalIds.has(asset.node_id)) approvals += 1;
        if ((asset.props.criticality ?? 0) >= 4) critical += 1;
      }
      return {
        name,
        zone: Array.from(zones.entries()).sort((a, b) => b[1] - a[1])[0]?.[0] ?? '未分区',
        total: list.length,
        shadow,
        needsReview,
        identified,
        approvals,
        critical,
        kinds: Array.from(kinds.entries())
          .sort((a, b) => b[1] - a[1])
          .slice(0, 3)
          .map(([kind, count]) => ({ label: ledgerKindLabel(kind), count })),
        shadowAssets: shadowAssets.sort((a, b) => String(a.props.name ?? a.node_id).localeCompare(String(b.props.name ?? b.node_id), 'zh-CN')),
      };
    });
  return layoutBuildings(seeds);
}

function buildBuildingsFromCampus(campus?: CampusPayload): Building[] {
  if (!campus?.buildings?.length) return [];
  const seeds = campus.buildings.map((building): BuildingSeed => ({
    name: building.name,
    zone: building.zone || '未分区',
    total: building.total,
    shadow: building.shadow,
    needsReview: building.needs_review,
    identified: building.identified,
    approvals: 0,
    critical: building.critical,
    kinds: building.kinds.map((kind) => ({ label: ledgerKindLabel(kind.kind), count: kind.count })),
    shadowAssets: [],
  }));
  return layoutBuildings(seeds);
}

function MapMarker({ x, y, count, tone, side }: {
  x: number;
  y: number;
  count: number;
  tone: 'approval' | 'review';
  side: 'left' | 'right';
}) {
  const offset = side === 'right' ? 34 : -34;
  const lineStart = side === 'right' ? -26 : 26;
  return (
    <g className={`campus-marker is-${tone}`} transform={`translate(${x + offset} ${y - 22})`}>
      <line x1={lineStart} y1={18} x2={0} y2={7} />
      <circle r={10} />
      <text x={0} y={3.5} textAnchor="middle">{count > 99 ? '99+' : count}</text>
      <title>{tone === 'approval' ? `待审批处置 ${count} 项` : `影子资产或待复核 ${count} 项`}</title>
    </g>
  );
}

export default function CampusSandbox({ assets, campus, coverage, loading, error, fetchedAt, partial, className, approvalRequests }: {
  assets?: AssetNode[];
  campus?: CampusPayload;
  coverage?: CampusCoverage;
  loading: boolean;
  error: boolean;
  fetchedAt?: number;
  partial?: boolean;
  className?: string;
  approvalRequests?: ApprovalRecord[];
}) {
  const approvalSignature = useMemo(
    () => (approvalRequests ?? []).flatMap((request) => request.asset_ids ?? []).slice().sort().join('|'),
    [approvalRequests],
  );
  const approvalIds = useMemo(
    () => new Set(approvalSignature ? approvalSignature.split('|') : []),
    [approvalSignature],
  );
  const hasAssetDetails = Boolean(assets?.length);
  const knownAssetIds = useMemo(() => new Set((assets ?? []).map((asset) => asset.node_id)), [assets]);
  const unlocatedApprovals = (approvalRequests ?? []).filter((request) =>
    (request.asset_ids ?? []).every((id) => !knownAssetIds.has(id))).length;
  const unlocatedAssets = useMemo(() => {
    if (hasAssetDetails) return (assets ?? []).filter((asset) => !asset.props?.building).length;
    if (!campus) return 0;
    return Math.max(0, campus.total - campus.buildings.reduce((sum, building) => sum + building.total, 0));
  }, [assets, campus, hasAssetDetails]);
  const assetBuildings = useMemo(
    () => hasAssetDetails ? buildBuildings(assets, approvalIds) : [],
    [assets, approvalIds, hasAssetDetails],
  );
  const campusBuildings = useMemo(
    () => hasAssetDetails ? [] : buildBuildingsFromCampus(campus),
    [campus, hasAssetDetails],
  );
  const buildings = hasAssetDetails ? assetBuildings : campusBuildings;
  const totalBuildings = useMemo(() => {
    if (hasAssetDetails) {
      const names = new Set<string>();
      for (const asset of assets ?? []) if (asset.props?.building) names.add(asset.props.building);
      return names.size;
    }
    return campus?.building_count ?? 0;
  }, [assets, campus, hasAssetDetails]);
  const hiddenBuildings = Math.max(0, totalBuildings - buildings.length);

  const [selectedName, setSelectedName] = useState<string>();
  const [view, setView] = useState<'3d' | '2d'>('3d');
  const [webglFailed, setWebglFailed] = useState(false);
  const [mode, setMode] = useState<ViewMode>('iso');
  const [rotation, setRotation] = useState(0);
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const [dragging, setDragging] = useState(false);
  const mapRef = useRef<HTMLDivElement>(null);
  const dragRef = useRef<{ x: number; y: number; panX: number; panY: number; moved: boolean } | null>(null);
  const suppressClick = useRef(false);

  useEffect(() => {
    if (view !== '2d') return;
    const element = mapRef.current;
    if (!element) return;
    const onWheel = (event: WheelEvent) => {
      event.preventDefault();
      setZoom((value) => clamp(value * (event.deltaY > 0 ? 0.9 : 1.1), 0.6, 2.4));
    };
    element.addEventListener('wheel', onWheel, { passive: false });
    return () => element.removeEventListener('wheel', onWheel);
  }, [view]);

  const projected = useMemo(() => {
    const project = (x: number, y: number, z: number) => projectPlan(x, y, z, mode, rotation);
    const items: ProjectedBuilding[] = buildings.map((building) => {
      const halfW = building.w / 2;
      const halfD = building.d / 2;
      const corners: Array<[number, number]> = [
        [building.x - halfW, building.y - halfD],
        [building.x + halfW, building.y - halfD],
        [building.x + halfW, building.y + halfD],
        [building.x - halfW, building.y + halfD],
      ];
      return {
        ...building,
        base: corners.map(([x, y]) => project(x, y, 0)),
        top: corners.map(([x, y]) => project(x, y, building.h)),
        center: project(building.x, building.y, building.h),
        baseCenter: project(building.x, building.y, 0),
      };
    }).sort((a, b) => a.baseCenter.y - b.baseCenter.y);

    const plates = buildings.map((building) => {
      const padX = 16;
      const padY = 12;
      const corners: Array<[number, number]> = [
        [building.x - building.w / 2 - padX, building.y - building.d / 2 - padY],
        [building.x + building.w / 2 + padX, building.y - building.d / 2 - padY],
        [building.x + building.w / 2 + padX, building.y + building.d / 2 + padY],
        [building.x - building.w / 2 - padX, building.y + building.d / 2 + padY],
      ];
      return {
        name: building.name,
        color: building.color,
        points: corners.map(([x, y]) => project(x, y, 0)),
      };
    });

    const ground = [[0, 0], [PLAN_W, 0], [PLAN_W, PLAN_H], [0, PLAN_H]]
      .map(([x, y]) => project(x, y, 0));
    const grid: Array<{ key: string; points: Point[] }> = [];
    for (let x = 100; x < PLAN_W; x += 100) {
      grid.push({ key: `x-${x}`, points: [project(x, 0, 0), project(x, PLAN_H, 0)] });
    }
    for (let y = 80; y < PLAN_H; y += 80) {
      grid.push({ key: `y-${y}`, points: [project(0, y, 0), project(PLAN_W, y, 0)] });
    }

    const boundsPoints = [
      ...ground,
      ...plates.flatMap((plate) => plate.points),
      ...items.flatMap((item) => [...item.base, ...item.top, item.center]),
    ];
    const minX = Math.min(...boundsPoints.map((point) => point.x)) - 70;
    const maxX = Math.max(...boundsPoints.map((point) => point.x)) + 70;
    const minY = Math.min(...boundsPoints.map((point) => point.y)) - 60;
    const maxY = Math.max(...boundsPoints.map((point) => point.y)) + 60;
    return {
      items,
      plates,
      ground,
      grid,
      viewBox: `${minX} ${minY} ${Math.max(maxX - minX, 400)} ${Math.max(maxY - minY, 300)}`,
      center: { x: (minX + maxX) / 2, y: (minY + maxY) / 2 },
    };
  }, [buildings, mode, rotation]);

  const zones = useMemo(() => {
    const entries = new Map<string, { color: string; count: number }>();
    for (const building of buildings) {
      const entry = entries.get(building.zone) ?? { color: building.color, count: 0 };
      entry.count += building.total;
      entries.set(building.zone, entry);
    }
    return Array.from(entries.entries()).sort((a, b) => b[1].count - a[1].count);
  }, [buildings]);

  const selected = buildings.find((building) => building.name === selectedName);

  const total = coverage?.total ?? 0;
  const managed = coverage?.registered ?? 0;
  const shadow = coverage?.shadow ?? 0;
  const managedPct = total ? (managed / total) * 100 : 0;
  const shadowPct = total ? (shadow / total) * 100 : 0;

  function resetView() {
    setMode('iso');
    setRotation(0);
    setZoom(1);
    setPan({ x: 0, y: 0 });
  }

  function selectBuilding(name: string) {
    if (suppressClick.current) { suppressClick.current = false; return; }
    setSelectedName((current) => current === name ? undefined : name);
  }

  function onPointerDown(event: ReactPointerEvent<HTMLDivElement>) {
    if (event.button !== 0) return;
    dragRef.current = { x: event.clientX, y: event.clientY, panX: pan.x, panY: pan.y, moved: false };
    suppressClick.current = false;
    setDragging(true);
    event.currentTarget.setPointerCapture(event.pointerId);
  }

  function onPointerMove(event: ReactPointerEvent<HTMLDivElement>) {
    const drag = dragRef.current;
    if (!drag) return;
    const dx = event.clientX - drag.x;
    const dy = event.clientY - drag.y;
    if (Math.abs(dx) + Math.abs(dy) > 4) drag.moved = true;
    setPan({ x: drag.panX + dx, y: drag.panY + dy });
  }

  function endDrag(event: ReactPointerEvent<HTMLDivElement>) {
    const drag = dragRef.current;
    if (!drag) return;
    if (drag.moved) suppressClick.current = true;
    dragRef.current = null;
    setDragging(false);
    try { event.currentTarget.releasePointerCapture(event.pointerId); } catch { /* ignore */ }
  }

  const transform = `translate(${projected.center.x + pan.x} ${projected.center.y + pan.y}) scale(${zoom}) translate(${-projected.center.x} ${-projected.center.y})`;

  const subtitle = `${view === '3d' ? '三维' : '平面'} · ${hasAssetDetails ? '资产明细' : '聚合视图'} · ${formatNumber(buildings.length)} 栋楼${hiddenBuildings ? ` · 另有 ${hiddenBuildings} 栋未显示` : ''} · 快照 ${fetchedAt ? formatTime(fetchedAt) : '—'}${partial ? ' · 部分资产' : ''}`;

  const controls = buildings.length ? (
    <div className="campus-controls">
      <Segmented
        size="small"
        value={view}
        onChange={(value) => setView(value as '3d' | '2d')}
        options={[{ label: '三维', value: '3d' }, { label: '平面', value: '2d' }]}
      />
      {view === '2d' && (
        <>
          <Button size="small" type="text" aria-label="缩小" icon={<Icon name="minus" size={15} />}
            onClick={() => setZoom((value) => clamp(value * 0.9, 0.6, 2.4))} />
          <Button size="small" type="text" aria-label="放大" icon={<Icon name="plus" size={15} />}
            onClick={() => setZoom((value) => clamp(value * 1.1, 0.6, 2.4))} />
          <Button size="small" onClick={() => setRotation((value) => (value + 30) % 360)}>旋转</Button>
          <Button size="small" onClick={() => setMode((value) => value === 'iso' ? 'top' : 'iso')}>{mode === 'iso' ? '俯视' : '斜视'}</Button>
          <Button size="small" icon={<Icon name="target" size={14} />} onClick={resetView}>复位</Button>
        </>
      )}
    </div>
  ) : undefined;

  return (
    <Panel className={className} title="校园资产沙盘" subtitle={subtitle} extra={controls} bodyClassName="is-flush">
      {coverage && total > 0 && (
        <div className="campus-coverage">
          <div className="campus-coverage-bar" aria-hidden="true">
            <span className="is-managed" style={{ width: `${managedPct}%` }} />
            <span className="is-shadow" style={{ width: `${shadowPct}%` }} />
          </div>
          <div className="campus-coverage-legend">
            {hasAssetDetails ? (
              <>
                <Link to="/assets?status=registered" title="按状态筛选在管资产"><i className="is-managed" />在管 {formatNumber(managed)}</Link>
                <Link to="/assets?status=shadow" title="按状态筛选影子资产"><i className="is-shadow" />影子 {formatNumber(shadow)}</Link>
                <Link to="/assets" title="查看全部资产">已知 {formatNumber(total)}</Link>
                <span title="已完成资产类别识别的资产数">已识别 {formatNumber(coverage.identified)}</span>
                <Link to="/assets?review=1" title="查看待人工确认的识别结果">待复核 {formatNumber(coverage.needsReview)}</Link>
              </>
            ) : (
              <>
                <span><i className="is-managed" />在管 {formatNumber(managed)}</span>
                <span><i className="is-shadow" />影子 {formatNumber(shadow)}</span>
                <span>已知 {formatNumber(total)}</span>
                <span title="已完成资产类别识别的资产数">已识别 {formatNumber(coverage.identified)}</span>
                <span title="资产明细需资产读取权限">待复核 {formatNumber(coverage.needsReview)}</span>
              </>
            )}
          </div>
        </div>
      )}

      {loading && !assets ? (
        <div className="panel-pad"><Skeleton active paragraph={{ rows: 7 }} /></div>
      ) : error ? (
        <EmptyState title="资产沙盘不可用" description="资产接口暂不可用或当前账号没有资产读取权限。" />
      ) : !buildings.length ? (
        <EmptyState title="暂无楼宇位置数据" description="资产补齐楼宇归属后会出现在沙盘中。" />
      ) : (
        <>
          {view === '3d' ? (
            <Suspense fallback={<div className="campus-3d-loading">正在加载三维视图…</div>}>
              <CampusScene3D
                buildings={buildings}
                selectedName={selectedName}
                onSelect={setSelectedName}
                onUnavailable={() => { setWebglFailed(true); setView('2d'); }}
              />
            </Suspense>
          ) : (
            <>
              {webglFailed && <div className="campus-webgl-note">当前环境未启用 WebGL，已切换为平面沙盘。</div>}
              <div
                className={dragging ? 'campus-map is-dragging' : 'campus-map'}
                ref={mapRef}
            onPointerDown={onPointerDown}
            onPointerMove={onPointerMove}
            onPointerUp={endDrag}
            onPointerCancel={endDrag}
            role="group"
            aria-label="校园资产沙盘，可拖动平移、滚轮缩放；也可使用下方区域清单"
          >
            <svg viewBox={projected.viewBox} preserveAspectRatio="xMidYMid meet" aria-hidden="true">
              <g transform={transform}>
                <polygon className="campus-ground" points={pointsOf(projected.ground)} />
                {projected.grid.map((line) => (
                  <polyline key={line.key} className="campus-grid" points={pointsOf(line.points)} />
                ))}
                {projected.plates.map((plate) => (
                  <polygon
                    key={plate.name}
                    className={plate.name === selectedName ? 'campus-zone is-selected' : 'campus-zone'}
                    points={pointsOf(plate.points)}
                    style={{ fill: plate.color, stroke: plate.color }}
                  />
                ))}
                {projected.items.map((building) => {
                  const isSelected = building.name === selectedName;
                  return (
                    <g
                      key={building.name}
                      className={`campus-building${isSelected ? ' is-selected' : ''}`}
                      onClick={() => selectBuilding(building.name)}
                    >
                      <title>{`${building.name} · ${building.zone} · ${building.total} 台资产`}</title>
                      {building.base.map((basePoint, index) => {
                        const next = (index + 1) % 4;
                        const points = pointsOf([basePoint, building.base[next], building.top[next], building.top[index]]);
                        const sideClass = index === 0 ? 'is-north' : index === 1 ? 'is-east' : index === 2 ? 'is-south' : 'is-west';
                        return <polygon key={index} className={`campus-side ${sideClass}`} points={points} />;
                      })}
                      <polygon className="campus-top" points={pointsOf(building.top)} />
                    </g>
                  );
                })}
                {projected.items.map((building) => {
                  const reviewCount = building.shadow + building.needsReview;
                  const hasApprovals = building.approvals > 0;
                  return (
                    <g key={`label-${building.name}`} className="campus-labels" aria-hidden="true">
                      <text x={building.center.x} y={building.center.y - 9} textAnchor="middle" className={building.name === selectedName ? 'campus-label is-selected' : 'campus-label'}>
                        {building.name.length > 9 ? `${building.name.slice(0, 9)}…` : building.name}
                      </text>
                      <text x={building.center.x} y={building.center.y + 6} textAnchor="middle" className="campus-count">
                        {building.total} 台
                      </text>
                      {hasApprovals && (
                        <MapMarker x={building.center.x} y={building.center.y} count={building.approvals} tone="approval" side="right" />
                      )}
                      {reviewCount > 0 && (
                        <MapMarker
                          x={building.center.x}
                          y={building.center.y}
                          count={reviewCount}
                          tone="review"
                          side={hasApprovals ? 'left' : 'right'}
                        />
                      )}
                    </g>
                  );
                })}
              </g>
            </svg>
            <div className="campus-compass" aria-hidden="true">
              <span className="needle" style={{ transform: `rotate(${rotation}deg)` }}>↑</span>
              <small>北</small>
            </div>
            <div className="campus-scale" aria-hidden="true">拖动平移 · 滚轮缩放</div>
              </div>
            </>
          )}

          <div className="campus-legend">
            {zones.map(([zone, entry]) => (
              <span key={zone}><i style={{ background: entry.color }} />{zone} {formatNumber(entry.count)}</span>
            ))}
          </div>

          <div className="campus-regions" aria-label="区域清单">
            {buildings.map((building) => (
              <button
                key={building.name}
                type="button"
                className={building.name === selectedName ? 'is-selected' : undefined}
                aria-label={`${building.name}，${building.total} 台资产，待审批 ${building.approvals}，影子 ${building.shadow}，待复核 ${building.needsReview}`}
                title={`待审批 ${building.approvals} · 影子 ${building.shadow} · 待复核 ${building.needsReview}`}
                onClick={() => setSelectedName(building.name === selectedName ? undefined : building.name)}
              >
                <i className="campus-region-dot" style={{ background: building.color }} />
                <span>{building.name}</span>
                <span className="campus-region-count">{formatNumber(building.total)}</span>
                {(building.approvals + building.shadow + building.needsReview) > 0 && (
                  <span
                    className={building.approvals ? 'campus-region-alert is-approval' : 'campus-region-alert'}
                    title={`待审批 ${building.approvals} · 影子 ${building.shadow} · 待复核 ${building.needsReview}`}
                  >
                    {building.approvals + building.shadow + building.needsReview}
                  </span>
                )}
              </button>
            ))}
            {hiddenBuildings > 0 && (
              hasAssetDetails
                ? <Link className="campus-region-more" to="/assets">另有 {hiddenBuildings} 栋</Link>
                : <span className="campus-region-more">另有 {hiddenBuildings} 栋未显示</span>
            )}
          </div>

          {selected ? (
            <div className="campus-selection">
              <div className="campus-selection-head">
                <div>
                  <strong>{selected.name}</strong>
                  <span>
                    {selected.zone} · {formatNumber(selected.total)} 台资产 · 影子 {formatNumber(selected.shadow)} · 待复核 {formatNumber(selected.needsReview)}
                    {selected.approvals > 0 ? ` · 待审批 ${formatNumber(selected.approvals)}` : ''}
                  </span>
                </div>
                <Button type="link" size="small" onClick={() => setSelectedName(undefined)}>取消选择</Button>
              </div>
              <div className="campus-selection-kinds">
                {selected.kinds.map((kind) => <span key={kind.label}>{kind.label} {kind.count}</span>)}
                <span>关键资产 {selected.critical}</span>
              </div>
              {hasAssetDetails ? (
                selected.shadowAssets.length ? (
                  <ul className="campus-asset-list">
                    {selected.shadowAssets.slice(0, 4).map((asset) => (
                      <li key={asset.node_id}>
                        <Link to={`/assets/${encodeURIComponent(asset.node_id)}`}>{asset.props.name || asset.node_id}</Link>
                        <span>{asset.props.last_seen_src_ip || '—'}</span>
                      </li>
                    ))}
                  </ul>
                ) : <p className="campus-selection-empty">该区域暂未发现影子资产。</p>
              ) : (
                <p className="campus-selection-empty">聚合视图不展示资产明细；资产名称与证据需资产读取权限。</p>
              )}
              {hasAssetDetails && (
                <Link className="campus-selection-link" to={`/assets?q=${encodeURIComponent(selected.name)}`}>查看该区域资产 →</Link>
              )}
            </div>
          ) : (
            <p className="campus-hint">
              {hasAssetDetails
                ? '点击楼宇或下方区域清单查看资产；红色标记为待审批处置，琥珀色为影子资产待核实。'
                : '点击楼宇或下方区域清单查看区域聚合；资产明细需资产读取权限。红色标记为待审批处置，琥珀色为影子资产待核实。'}
              上报超时与未接入需要采集器心跳数据，接口未提供时不在图上推算。
            </p>
          )}

          {unlocatedAssets > 0 && (
            <div className="campus-unlocated">
              <span>未定位到楼宇的资产 {formatNumber(unlocatedAssets)} 台</span>
              {hasAssetDetails && <Link to="/assets">前往资产测绘 →</Link>}
            </div>
          )}
          {unlocatedApprovals > 0 && (
            <div className="campus-unlocated">
              <span>
                {hasAssetDetails ? '未定位到楼宇的审批请求' : '审批请求需资产明细定位'} {unlocatedApprovals} 条
              </span>
              <Link to="/approvals">前往处置审批 →</Link>
            </div>
          )}
        </>
      )}
    </Panel>
  );
}
