import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react';
import { Alert, App as AntdApp, Button, Drawer, Form, Input, InputNumber, Select, Skeleton, Space, Table, Typography } from 'antd';
import { useNavigate, useParams, useSearchParams } from 'react-router-dom';
import { api, newIdempotencyKey } from '../api/client';
import {
  EmptyState, Icon, InlineNote, MonoId, PageHeading, Panel, StatusLabel, type Tone,
} from '../components/Workspace';
import { assetKindLabel, assetKinds, assetStatusLabel, criticalityLabel, ledgerKindLabel } from '../lib/labels';
import { formatDateTime, formatPercent, shortId } from '../lib/format';
import type { AssetNode, Confirmation } from '../types';

type Ip = { ip: string; valid_from: string; valid_to: string | null; confidence: number };
type Decision = {
  id: string;
  observed_at: string;
  input_evidence_ids: string[];
  human_confirmation?: Confirmation;
  human_review_head?: Confirmation;
  confirmation_history?: Confirmation[];
  result: { asset_type: string | null; confidence: number; layer: string; needs_human_review: boolean };
  model: unknown;
  observation: unknown;
};
type DrawerMode = 'create' | 'observe' | 'confirm' | 'correct' | 'revoke';

type GraphNode = { id: string; label: string; props?: Record<string, unknown> };
type GraphEdge = { id: string; source: string; target: string; type: string; confidence: number; props?: Record<string, unknown> };
type Relation = { key: string; type: string; label: string; value: string; confidence?: number; meta?: string; mono?: boolean };

function parseRelations(data: unknown, rootId: string): Relation[] {
  const graph = (data as { graph?: { nodes?: GraphNode[]; edges?: GraphEdge[] } }).graph;
  if (!graph?.nodes?.length || !graph.edges?.length) return [];
  const nodes = new Map(graph.nodes.map((node) => [node.id, node]));
  const seen = new Set<string>();
  const relations: Relation[] = [];
  for (const edge of graph.edges) {
    if (edge.source !== rootId && edge.target !== rootId) continue;
    const otherId = edge.source === rootId ? edge.target : edge.source;
    const node = nodes.get(otherId);
    if (!node) continue;
    const key = `${edge.type}:${otherId}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const props = node.props ?? {};
    let label = edge.type;
    let value = String(props.name ?? props.port ?? props.ip ?? otherId);
    let mono = false;
    let meta: string | undefined;
    if (edge.type === 'OWNED_BY') {
      label = '归属组织';
      value = String(props.name ?? otherId);
    } else if (edge.type === 'LOCATED_AT') {
      label = '位置空间';
      value = [props.building, props.floor, props.room].filter(Boolean).join(' · ') || String(props.name ?? otherId);
    } else if (edge.type === 'CONNECTS_VIA') {
      label = '接入端口';
      value = String(props.port ?? props.name ?? otherId);
      mono = true;
    } else if (edge.type === 'ASSIGNED_IP') {
      label = 'IP 地址';
      value = String(props.ip ?? otherId);
      mono = true;
      if (edge.props?.assigned_at) meta = `绑定于 ${formatDateTime(String(edge.props.assigned_at))}`;
    } else if (node.label === 'Organization') {
      label = '归属组织';
    } else if (node.label === 'Space') {
      label = '位置空间';
    } else if (node.label === 'SwitchPort') {
      label = '接入端口';
      mono = true;
    } else if (node.label === 'IPAddress') {
      label = 'IP 地址';
      mono = true;
    }
    relations.push({ key, type: edge.type, label, value, confidence: edge.confidence, meta, mono });
  }
  const order: Record<string, number> = { OWNED_BY: 0, LOCATED_AT: 1, CONNECTS_VIA: 2, ASSIGNED_IP: 3 };
  return relations.sort((a, b) => (order[a.type] ?? 9) - (order[b.type] ?? 9));
}

function statusTone(status?: string): Tone {
  if (status === 'shadow' || status === 'candidate') return 'warning';
  if (status === 'registered' || status === 'managed') return 'success';
  return 'neutral';
}

function confirmationState(asset: AssetNode): [Tone, string] {
  if (asset.props.human_confirmation) return ['success', '已人工确认'];
  if (asset.props.needs_human_review === true) return ['warning', '待人工确认'];
  if (asset.props.needs_human_review === false) return ['info', '无需确认'];
  return ['neutral', '尚未识别'];
}

export default function AssetView({ canEvidence, canGraph }: { canEvidence: boolean; canGraph: boolean }) {
  const { message } = AntdApp.useApp();
  const navigate = useNavigate();
  const { deviceUuid } = useParams();
  const [searchParams, setSearchParams] = useSearchParams();

  // 筛选与分页以 URL 为唯一真相源：刷新、分享链接、从总览深链进入都能保持一致。
  const queryParam = searchParams.get('q') ?? '';
  const statusParam = searchParams.get('status') ?? '';
  const kindParam = searchParams.get('kind') ?? '';
  const reviewParam = searchParams.get('review') ?? '';
  const rawPage = Number(searchParams.get('page') ?? '1');
  const rawSize = Number(searchParams.get('size') ?? '20');

  const page = Number.isFinite(rawPage) && rawPage > 0 ? Math.floor(rawPage) : 1;
  const pageSize = [20, 50, 100].includes(rawSize) ? rawSize : 20;
  const query = queryParam;
  const kind = kindParam || undefined;
  const status = statusParam || undefined;
  const review = reviewParam === '1' ? true : reviewParam === '0' ? false : undefined;

  const applyFilters = useCallback((
    patch: Record<string, string | number | undefined>,
    options?: { replace?: boolean },
  ) => {
    setSearchParams((previous) => {
      const next = new URLSearchParams(previous);
      for (const [key, value] of Object.entries(patch)) {
        if (value === undefined || value === '') next.delete(key);
        else next.set(key, String(value));
      }
      return next;
    }, options);
  }, [setSearchParams]);

  const [assets, setAssets] = useState<AssetNode[]>([]);
  const [count, setCount] = useState(0);
  const [searchInput, setSearchInput] = useState(queryParam);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [detail, setDetail] = useState<{ asset: AssetNode; ip_history: Ip[] }>();
  const [history, setHistory] = useState<Decision[]>([]);
  const [historyCount, setHistoryCount] = useState(0);
  const [historyPage, setHistoryPage] = useState(1);
  const [relations, setRelations] = useState<Relation[]>();
  const [relationsError, setRelationsError] = useState(false);
  const [drawer, setDrawer] = useState<DrawerMode | null>(null);
  const [form] = Form.useForm();
  const key = useRef('');
  const loadSequence = useRef(0);
  const expectedReview = useRef('');
  const confirmationDecision = useRef('');
  const [revision, setRevision] = useState(0);

  // 搜索框保留本地输入态（逐字可编辑），URL 变化时再回填。
  useEffect(() => { setSearchInput(queryParam); }, [queryParam]);

  const load = useCallback(async () => {
    const sequence = ++loadSequence.current;
    setLoading(true);
    setError('');
    try {
      const data = await api.assets({
        limit: pageSize,
        offset: (page - 1) * pageSize,
        q: query || undefined,
        asset_type: kind,
        needs_review: review,
        status,
      }) as { assets: AssetNode[]; count: number };
      if (sequence === loadSequence.current) {
        setAssets(data.assets ?? []);
        setCount(data.count ?? 0);
      }
    } catch {
      if (sequence === loadSequence.current) setError('资产读取失败，请检查连接或账号权限。');
    } finally {
      if (sequence === loadSequence.current) setLoading(false);
    }
  }, [page, pageSize, query, kind, review, status]);

  useEffect(() => {
    if (!deviceUuid) void load();
    return () => { loadSequence.current++; };
  }, [deviceUuid, load]);

  useEffect(() => { setHistoryPage(1); }, [deviceUuid]);

  useEffect(() => {
    if (!deviceUuid) return;
    let active = true;
    setLoading(true);
    setError('');
    setDetail(undefined);
    Promise.all([api.asset(deviceUuid), api.identificationHistory(deviceUuid, (historyPage - 1) * 20)])
      .then(([assetData, decisions]) => {
        if (!active) return;
        setDetail(assetData as { asset: AssetNode; ip_history: Ip[] });
        setHistory(decisions.decisions ?? []);
        setHistoryCount(decisions.count ?? 0);
      })
      .catch(() => { if (active) setError('资产不存在、无访问权限或服务暂时不可用。'); })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [deviceUuid, historyPage, revision]);

  useEffect(() => {
    if (!deviceUuid || !canGraph) {
      setRelations(undefined);
      setRelationsError(false);
      return;
    }
    let active = true;
    setRelations(undefined);
    setRelationsError(false);
    api.graphQuery({ root_id: deviceUuid, hops: 1, include_graph: true })
      .then((data) => { if (active) setRelations(parseRelations(data, deviceUuid)); })
      .catch(() => { if (active) setRelationsError(true); });
    return () => { active = false; };
  }, [deviceUuid, canGraph, revision]);

  const asset = detail?.asset;

  function open(mode: DrawerMode) {
    form.resetFields();
    key.current = '';
    confirmationDecision.current = detail?.asset.props.identification_id ?? '';
    expectedReview.current = (detail?.asset.props.human_review_head ?? detail?.asset.props.human_confirmation)?.id ?? '';
    setError('');
    if (mode === 'confirm' || mode === 'correct') {
      form.setFieldsValue({ asset_type: detail?.asset.props.confirmed_asset_type ?? detail?.asset.props.asset_type });
    }
    setDrawer(mode);
  }

  async function submit(values: Record<string, unknown>) {
    if (drawer === 'create') {
      const identityKeys = ['mac', 'account_8021x', 'switch_port_fingerprint', 'tls_client_cert'];
      if (!identityKeys.some((key) => String(values[key] ?? '').trim())) {
        setError('至少提供一项稳定身份键：MAC、802.1X 账号、接入端口指纹或 TLS 证书指纹。');
        return;
      }
    }
    setBusy(true);
    setError('');
    try {
      if (drawer === 'create') {
        const body = Object.fromEntries(Object.entries(values).filter(([, value]) => value !== '' && value != null));
        if (typeof body.evidence_ids === 'string') body.evidence_ids = body.evidence_ids.split(/\r?\n/).map((value) => value.trim()).filter(Boolean);
        const response = await api.createAsset(body);
        setDrawer(null);
        navigate(`/assets/${encodeURIComponent(response.device_uuid)}`);
      } else if ((drawer === 'confirm' || drawer === 'correct' || drawer === 'revoke') && deviceUuid) {
        key.current ||= newIdempotencyKey();
        const body = {
          asset_type: drawer === 'revoke' ? null : values.asset_type,
          reason: values.reason,
          evidence_ids: String(values.evidence).split(/\r?\n/).map((value) => value.trim()).filter(Boolean),
        };
        if (drawer === 'confirm') await api.confirmIdentification(deviceUuid, confirmationDecision.current, body, key.current);
        else await api.reviseConfirmation(deviceUuid, confirmationDecision.current, { ...body, operation: drawer, expected_review_id: expectedReview.current }, key.current);
        setDrawer(null);
        setRevision((value) => value + 1);
      } else if (deviceUuid) {
        const observation = JSON.parse(String(values.observation));
        key.current ||= newIdempotencyKey();
        const evidence_ids = String(values.evidence).split(/\r?\n/).map((value) => value.trim()).filter(Boolean);
        await api.submitJob({ kind: 'asset.identify', payload: { device_uuid: deviceUuid, observation, evidence_ids } }, key.current);
        setDrawer(null);
        navigate('/tasks');
      }
    } catch {
      setError(drawer === 'confirm' || drawer === 'correct' || drawer === 'revoke'
        ? '操作未完成：请核对依据与权限。若已有新识别或确认记录，请关闭窗口并刷新详情。'
        : drawer === 'create'
          ? '纳管失败：请核对身份键、IP、类别与权限。'
          : '提交失败：请核对观测 JSON、来源编号和权限。');
    } finally {
      setBusy(false);
    }
  }

  async function exportCsv() {
    setExporting(true);
    try {
      await api.exportIdentificationsCsv();
      message.success('已导出人工确认与更正记录。');
    } catch {
      message.error('导出失败，请检查账号权限或服务连接。');
    } finally {
      setExporting(false);
    }
  }

  const evidenceLinks = (ids: string[]) => (
    <Space size={4} wrap>
      {ids.map((id) => id.startsWith('model:')
        ? <MonoId key={id} title="识别模型版本标识，不是证据记录">模型 {id.slice(6)}</MonoId>
        : canEvidence
          ? <Button key={id} type="link" size="small" onClick={() => navigate(`/evidence?${new URLSearchParams({ id })}`)}><MonoId>{id}</MonoId></Button>
          : <MonoId key={id}>{id}</MonoId>)}
    </Space>
  );

  const activeFilters = Boolean(query || kind || status || review != null);
  const [confirmTone, confirmLabel] = asset ? confirmationState(asset) : ['neutral' as Tone, '—'];

  return (
    <>
      <PageHeading
        title={deviceUuid ? asset?.props.name ?? '资产详情' : '资产测绘'}
        description={deviceUuid
          ? <MonoId>{deviceUuid}</MonoId>
          : '以设备 UUID 锚定全校资产；按名称、IP、类别与状态核对位置、类别与识别依据。'}
        action={deviceUuid ? (
          <div className="page-heading-actions">
            <Button onClick={() => navigate('/assets')}>返回列表</Button>
            <Button icon={<Icon name="refresh" size={15} />} disabled={busy || loading} onClick={() => setRevision((value) => value + 1)}>刷新</Button>
            <Button type="primary" disabled={!asset} onClick={() => open('observe')}>提交识别观测</Button>
          </div>
        ) : (
          <div className="page-heading-actions">
            <Button icon={<Icon name="refresh" size={15} />} onClick={() => void load()}>刷新</Button>
            <Button type="primary" onClick={() => open('create')}>纳管资产</Button>
          </div>
        )}
      />

      {error && <Alert className="workspace-alert" type="error" showIcon message={error} />}

      {!deviceUuid && (
        <Panel
          title="资产台账"
          subtitle={`共 ${count.toLocaleString('zh-CN')} 台${activeFilters ? ' · 当前筛选结果' : ''}`}
          bodyClassName="is-flush"
        >
          <div className="table-toolbar">
            <div className="toolbar is-inline">
              <Input.Search
                aria-label="搜索资产"
                placeholder="名称、设备编号或 IP"
                allowClear
                value={searchInput}
                onChange={(event) => {
                  setSearchInput(event.target.value);
                  if (!event.target.value) applyFilters({ q: undefined, page: undefined });
                }}
                onSearch={(value) => applyFilters({ q: value, page: undefined })}
                style={{ width: 260 }}
              />
              <Select
                aria-label="状态筛选"
                placeholder="全部状态"
                allowClear
                style={{ width: 140 }}
                value={status}
                onChange={(value) => applyFilters({ status: value, page: undefined })}
                options={[{ value: 'registered', label: '在管资产' }, { value: 'shadow', label: '影子资产' }]}
              />
              <Select
                aria-label="类别筛选"
                placeholder="全部类别"
                allowClear
                style={{ width: 170 }}
                value={kind}
                onChange={(value) => applyFilters({ kind: value, page: undefined })}
                options={Object.entries(assetKinds).map(([value, label]) => ({ value, label }))}
              />
              <Select
                aria-label="确认状态筛选"
                placeholder="全部确认状态"
                allowClear
                style={{ width: 160 }}
                value={review === true ? 'yes' : review === false ? 'no' : undefined}
                onChange={(value) => applyFilters({
                  review: value == null ? undefined : value === 'yes' ? '1' : '0',
                  page: undefined,
                })}
                options={[{ value: 'yes', label: '待人工确认' }, { value: 'no', label: '无需人工确认' }]}
              />
              {activeFilters && (
                <Button type="link" size="small" onClick={() => {
                  setSearchInput('');
                  applyFilters({ q: undefined, kind: undefined, status: undefined, review: undefined, page: undefined });
                }}>
                  重置筛选
                </Button>
              )}
            </div>
            <span className="cell-secondary">点击行首箭头展开完整记录</span>
          </div>
          <Table<AssetNode>
            rowKey="node_id"
            loading={loading}
            dataSource={assets}
            scroll={{ x: 1120 }}
            pagination={{
              current: page,
              pageSize,
              total: count,
              onChange: (nextPage, nextSize) => {
                applyFilters(nextSize !== pageSize
                  ? { size: nextSize, page: undefined }
                  : { page: nextPage });
              },
              showSizeChanger: true,
              pageSizeOptions: [20, 50, 100],
              showTotal: (total) => `共 ${total.toLocaleString('zh-CN')} 台`,
            }}
            expandable={{
              expandedRowRender: (row) => (
                <AssetRecord
                  asset={row}
                  evidence={evidenceLinks}
                  onOpen={() => navigate(`/assets/${encodeURIComponent(row.node_id)}`)}
                />
              ),
            }}
            locale={{
              emptyText: (
                <EmptyState
                  title="没有符合条件的资产"
                  description="可通过纳管或采集接入资产；影子资产会以「影子」状态显示。"
                />
              ),
            }}
            columns={[
              {
                title: '资产',
                width: 200,
                fixed: 'left',
                render: (_, row) => (
                  <div className="cell-stack">
                    <Button type="link" onClick={() => navigate(`/assets/${encodeURIComponent(row.node_id)}`)}>
                      {row.props.name || row.node_id}
                    </Button>
                    <span className="cell-secondary">{shortId(row.node_id, 10, 6)}</span>
                  </div>
                ),
              },
              {
                title: '状态',
                width: 80,
                render: (_, row) => <StatusLabel tone={statusTone(row.props.status)}>{assetStatusLabel(row.props.status)}</StatusLabel>,
              },
              {
                title: '位置',
                width: 150,
                render: (_, row) => (
                  <div className="cell-stack">
                    <span title={[row.props.building, row.props.floor, row.props.room].filter(Boolean).join(' · ') || '—'}>
                      {[row.props.building, row.props.floor, row.props.room].filter(Boolean).join(' · ') || '—'}
                    </span>
                    <span className="cell-secondary" title={[row.props.zone, row.props.vlan != null ? `VLAN ${row.props.vlan}` : ''].filter(Boolean).join(' · ') || '—'}>
                      {[row.props.zone, row.props.vlan != null ? `VLAN ${row.props.vlan}` : ''].filter(Boolean).join(' · ') || '—'}
                    </span>
                  </div>
                ),
              },
              { title: '登记类别', width: 130, render: (_, row) => ledgerKindLabel(row.props.type) },
              {
                title: '识别类别',
                width: 130,
                render: (_, row) => row.props.asset_type
                  ? assetKindLabel(row.props.asset_type)
                  : <span className="cell-secondary">未识别</span>,
              },
              {
                title: '识别置信度',
                width: 92,
                render: (_, row) => row.props.identification_confidence == null
                  ? <span className="cell-secondary">暂无结果</span>
                  : formatPercent(row.props.identification_confidence),
              },
              { title: '最近 IP', width: 120, render: (_, row) => <MonoId>{row.props.last_seen_src_ip || '—'}</MonoId> },
              {
                title: '关键度',
                width: 70,
                render: (_, row) => (
                  <StatusLabel tone={(row.props.criticality ?? 0) >= 4 ? 'danger' : 'neutral'}>
                    {criticalityLabel(row.props.criticality)}
                  </StatusLabel>
                ),
              },
              {
                title: '确认状态',
                width: 100,
                render: (_, row) => {
                  const [tone, label] = confirmationState(row);
                  return <StatusLabel tone={tone}>{label}</StatusLabel>;
                },
              },
            ]}
          />
        </Panel>
      )}

      {deviceUuid && loading && !asset && <div className="panel-pad"><Skeleton active paragraph={{ rows: 8 }} /></div>}

      {deviceUuid && asset && (
        <>
          <div className="status-strip">
            <StatusLabel tone={statusTone(asset.props.status)}>{assetStatusLabel(asset.props.status)}</StatusLabel>
            <span className="strip-sep" aria-hidden="true" />
            <StatusLabel tone={confirmTone}>{confirmLabel}</StatusLabel>
            <span className="strip-sep" aria-hidden="true" />
            <span>关键度<strong>{criticalityLabel(asset.props.criticality)}</strong></span>
            <span>识别<strong>{asset.props.asset_type ? assetKindLabel(asset.props.asset_type) : '未识别'}</strong></span>
            <span>入图<strong>{formatDateTime(asset.valid_from)}</strong></span>
            <div className="strip-right">来源 {asset.source || '—'}</div>
          </div>
          {(asset.props.status === 'shadow' || asset.props.status === 'candidate') && (
            <div className="panel-gap">
              <InlineNote tone="warning">该资产未在台账登记，请核对归属组织、接入端口和纳管来源。</InlineNote>
            </div>
          )}

          <Panel
            title="资产属性"
            subtitle={`来源 ${asset.source || '—'} · 入图 ${formatDateTime(asset.valid_from)}`}
          >
            <div className="detail-grid">
              <Detail label="状态" value={<StatusLabel tone={statusTone(asset.props.status)}>{assetStatusLabel(asset.props.status)}</StatusLabel>} />
              <Detail label="关键度" value={<StatusLabel tone={(asset.props.criticality ?? 0) >= 4 ? 'danger' : 'neutral'}>{criticalityLabel(asset.props.criticality)}</StatusLabel>} />
              <Detail label="位置" value={[asset.props.building, asset.props.floor, asset.props.room].filter(Boolean).join(' · ') || '—'} />
              <Detail label="分区 / VLAN" value={[asset.props.zone, asset.props.vlan != null ? `VLAN ${asset.props.vlan}` : ''].filter(Boolean).join(' · ') || '—'} />
              <Detail label="接入端口" value={asset.props.switch_port || '—'} mono />
              <Detail label="最近 IP" value={asset.props.last_seen_src_ip || '—'} mono />
              <Detail label="登记类别" value={ledgerKindLabel(asset.props.type)} />
              <Detail label="来源" value={asset.source || '—'} />
              <Detail label="入图时间" value={formatDateTime(asset.valid_from)} />
              <Detail label="设备 UUID" value={<Typography.Text copyable={{ text: asset.node_id }} className="mono-id">{asset.node_id}</Typography.Text>} />
            </div>
          </Panel>

          {canGraph && (
            <Panel title="归属与关联" subtitle="来自知识图谱的一跳关系；低置信度关系建议人工核对">
              {relationsError ? (
                <InlineNote tone="warning">关联关系暂不可用，请稍后刷新或检查图谱服务。</InlineNote>
              ) : relations === undefined ? (
                <Skeleton active paragraph={{ rows: 2 }} />
              ) : relations.length ? (
                <div className="detail-grid">
                  {relations.map((relation) => (
                    <Detail
                      key={relation.key}
                      label={relation.label}
                      mono={relation.mono}
                      value={(
                        <>
                          {relation.value}
                          {relation.confidence != null && <span className="cell-secondary"> · {formatPercent(relation.confidence)}</span>}
                          {relation.meta && <span className="cell-secondary"> · {relation.meta}</span>}
                        </>
                      )}
                    />
                  ))}
                </div>
              ) : (
                <p className="inline-empty">未发现已入图的关联实体。</p>
              )}
            </Panel>
          )}

          <Panel
            title="识别与人工确认"
            subtitle="识别结果、置信度与人工复核记录"
            extra={<StatusLabel tone={confirmTone}>{confirmLabel}</StatusLabel>}
          >
            <div className="detail-grid">
              <Detail label="识别类别" value={asset.props.asset_type ? assetKindLabel(asset.props.asset_type) : '未识别'} />
              <Detail label="识别置信度" value={asset.props.identification_confidence == null ? '暂无结果' : formatPercent(asset.props.identification_confidence)} />
              <Detail label="识别层级" value={asset.props.identification_layer || '—'} mono />
              <Detail label="人工确认类别" value={asset.props.confirmed_asset_type ? assetKindLabel(asset.props.confirmed_asset_type) : '未确认'} />
              <Detail label="确认人" value={asset.props.human_confirmation?.actor || '—'} />
              <Detail label="确认时间" value={asset.props.human_confirmation ? formatDateTime(asset.props.human_confirmation.confirmed_at) : '—'} />
            </div>
            <div className="detail-section">
              <div className="detail-label">纳管证据</div>
              <div className="detail-value">{asset.evidence_ids?.length ? evidenceLinks(asset.evidence_ids) : '未关联'}</div>
            </div>
            <div className="detail-section">
              <div className="detail-label">识别证据</div>
              <div className="detail-value">{asset.props.identification_evidence?.length ? evidenceLinks(asset.props.identification_evidence) : '未关联'}</div>
            </div>
            {asset.props.human_confirmation && (
              <>
                <div className="detail-section">
                  <div className="detail-label">人工确认依据</div>
                  <div className="detail-value">{asset.props.human_confirmation.reason || '—'}</div>
                </div>
                <div className="detail-section">
                  <div className="detail-label">确认证据</div>
                  <div className="detail-value">{asset.props.human_confirmation.evidence_ids?.length ? evidenceLinks(asset.props.human_confirmation.evidence_ids) : '未关联'}</div>
                </div>
              </>
            )}
            <div className="drawer-actions">
              {asset.props.human_confirmation ? (
                <>
                  <Button onClick={() => open('correct')}>更正确认</Button>
                  <Button danger onClick={() => open('revoke')}>撤销确认</Button>
                </>
              ) : asset.props.human_review_head?.operation === 'revoke' ? (
                <Button onClick={() => open('correct')}>重新确认</Button>
              ) : (
                <Button type="primary" disabled={!asset.props.identification_id || busy} onClick={() => open('confirm')}>
                  确认当前识别
                </Button>
              )}
            </div>
            {!asset.props.identification_id && (
              <div className="panel-gap">
                <InlineNote tone="info">该资产尚无识别结果。可通过采集器提交观测，识别结果会在这里显示。</InlineNote>
              </div>
            )}
          </Panel>

          <Panel title="IP 历史" subtitle="按生效时间记录 IP 绑定" bodyClassName="is-flush">
            <Table<Ip>
              size="small"
              rowKey={(row) => `${row.ip}-${row.valid_from}`}
              dataSource={detail?.ip_history ?? []}
              pagination={false}
              scroll={{ x: 560 }}
              locale={{ emptyText: <EmptyState title="暂无 IP 绑定记录" description="通过纳管或 DHCP / NDP 采集后会形成时序 IP 边。" /> }}
              columns={[
                { title: 'IP', render: (_, row) => <MonoId>{row.ip}</MonoId> },
                { title: '生效时间', render: (_, row) => formatDateTime(row.valid_from) },
                { title: '失效时间', render: (_, row) => row.valid_to ? formatDateTime(row.valid_to) : '当前有效' },
                { title: '置信度', render: (_, row) => formatPercent(row.confidence) },
              ]}
            />
          </Panel>

          <Panel
            title="识别历史与证据"
            subtitle={`共 ${historyCount.toLocaleString('zh-CN')} 条识别记录`}
            extra={<Button size="small" loading={exporting} onClick={() => void exportCsv()}>导出人工确认与更正记录（CSV）</Button>}
            bodyClassName="is-flush"
          >
            <Table<Decision>
              rowKey="id"
              dataSource={history}
              scroll={{ x: 820 }}
              pagination={{ current: historyPage, pageSize: 20, total: historyCount, onChange: setHistoryPage, showSizeChanger: false }}
              locale={{ emptyText: <EmptyState title="暂无识别记录" description="提交实际采集观测后，会在这里保留识别结果与证据引用。" /> }}
              expandable={{
                expandedRowRender: (row) => (
                  <div className="audit-expand">
                    <div className="section-title">人工操作历史</div>
                    <Table<Confirmation>
                      size="small"
                      rowKey="id"
                      pagination={false}
                      dataSource={row.confirmation_history ?? (row.human_confirmation ? [row.human_confirmation] : [])}
                      locale={{ emptyText: '没有人工确认记录' }}
                      columns={[
                        { title: '时间', render: (_, item) => formatDateTime(item.confirmed_at) },
                        { title: '操作', render: (_, item) => item.operation === 'revoke' ? '撤销' : item.operation === 'correct' ? '更正 / 重新确认' : '首次确认' },
                        { title: '类别', render: (_, item) => item.asset_type ? assetKindLabel(item.asset_type) : '已撤销' },
                        { title: '操作者', dataIndex: 'actor' },
                        { title: '依据', dataIndex: 'reason' },
                        { title: '证据编号', render: (_, item) => evidenceLinks(item.evidence_ids) },
                      ]}
                    />
                    <div className="section-title">原始记录</div>
                    <pre className="code-block">{JSON.stringify({ source_records: row.input_evidence_ids, model: row.model, observation: row.observation }, null, 2)}</pre>
                  </div>
                ),
              }}
              columns={[
                { title: '时间', width: 164, render: (_, row) => formatDateTime(row.observed_at) },
                { title: '识别类别', render: (_, row) => assetKindLabel(row.result.asset_type) },
                { title: '置信度', width: 96, render: (_, row) => formatPercent(row.result.confidence) },
                { title: '层级', width: 130, render: (_, row) => <MonoId>{row.result.layer}</MonoId> },
                { title: '来源记录', render: (_, row) => evidenceLinks(row.input_evidence_ids) },
                {
                  title: '人工结论',
                  render: (_, row) => row.human_confirmation
                    ? assetKindLabel(row.human_confirmation.asset_type)
                    : row.human_review_head?.operation === 'revoke' ? '已撤销' : '未确认',
                },
              ]}
            />
          </Panel>
        </>
      )}

      <Drawer
        title={drawer === 'revoke' ? '撤销人工确认' : drawer === 'correct' ? '更正 / 重新确认' : drawer === 'confirm' ? '确认识别结果' : drawer === 'create' ? '纳管资产' : '提交实际观测'}
        open={drawer !== null}
        onClose={() => { if (!busy) setDrawer(null); }}
        width="min(640px, 100vw)"
      >
        {error && <Alert className="workspace-alert" type="error" showIcon message={error} />}
        <Form form={form} layout="vertical" onFinish={submit} onValuesChange={() => { key.current = ''; }}>
          {drawer === 'create' ? (
            <>
              <InlineNote tone="info">至少提供一项稳定身份键。仅填写 IP 不能完成实体锚定。</InlineNote>
              <div className="panel-gap" />
              <Form.Item name="name" label="资产名称"><Input maxLength={256} /></Form.Item>
              <Form.Item name="mac" label="MAC 地址"><Input /></Form.Item>
              <Form.Item name="account_8021x" label="802.1X 账号"><Input /></Form.Item>
              <Form.Item name="switch_port_fingerprint" label="接入交换机端口指纹"><Input /></Form.Item>
              <Form.Item name="tls_client_cert" label="TLS 客户端证书指纹"><Input /></Form.Item>
              <Form.Item name="ip" label="当前 IP"><Input /></Form.Item>
              <Form.Item name="asset_type" label="登记类别"><Select allowClear options={Object.entries(assetKinds).map(([value, label]) => ({ value, label }))} /></Form.Item>
              <Form.Item name="evidence_ids" label="纳管来源记录编号（每行一条）"><Input.TextArea rows={3} /></Form.Item>
              <Form.Item name="criticality" label="关键度（1–5）"><InputNumber min={1} max={5} /></Form.Item>
            </>
          ) : drawer === 'confirm' || drawer === 'correct' || drawer === 'revoke' ? (
            <>
              <InlineNote tone={drawer === 'revoke' ? 'warning' : 'info'}>
                {drawer === 'revoke'
                  ? '撤销后该资产回到待人工确认状态。原确认及本次操作都会保留。'
                  : '请填写真实核验依据。本次操作追加保存，已有记录完整保留；后续新识别需重新确认。'}
              </InlineNote>
              <div className="panel-gap" />
              {drawer !== 'revoke' && (
                <Form.Item name="asset_type" label="人工确认类别" rules={[{ required: true }]}>
                  <Select options={Object.entries(assetKinds).map(([value, label]) => ({ value, label }))} />
                </Form.Item>
              )}
              <Form.Item name="reason" label="核验依据" rules={[{ required: true, whitespace: true }]}>
                <Input.TextArea rows={4} maxLength={4000} showCount />
              </Form.Item>
              <Form.Item name="evidence" label="核验证据编号（每行一条）" rules={[{ required: true, whitespace: true }]}>
                <Input.TextArea rows={3} />
              </Form.Item>
            </>
          ) : (
            <>
              <InlineNote tone="info">从采集器粘贴该设备的观测 JSON，并填写对应的来源记录编号。</InlineNote>
              <div className="panel-gap" />
              <Form.Item
                name="observation"
                label="观测 JSON"
                rules={[
                  { required: true },
                  {
                    validator: (_, value: string) => {
                      try {
                        const parsed = JSON.parse(value);
                        if (!parsed || Array.isArray(parsed) || typeof parsed !== 'object') throw new Error('object required');
                        return Promise.resolve();
                      } catch {
                        return Promise.reject(new Error('观测内容必须是合法的 JSON 对象'));
                      }
                    },
                  },
                ]}
              >
                <Input.TextArea rows={12} />
              </Form.Item>
              <Form.Item name="evidence" label="来源记录编号（每行一条）" rules={[{ required: true, whitespace: true }]}><Input.TextArea rows={3} /></Form.Item>
            </>
          )}
          <Button type="primary" danger={drawer === 'revoke'} htmlType="submit" loading={busy}>
            {drawer === 'revoke' ? '保存撤销记录' : drawer === 'correct' ? '保存更正记录' : drawer === 'confirm' ? '保存人工结论' : drawer === 'create' ? '确认纳管' : '提交后台识别'}
          </Button>
        </Form>
      </Drawer>
    </>
  );
}

function AssetRecord({ asset, evidence, onOpen }: {
  asset: AssetNode;
  evidence: (ids: string[]) => ReactNode;
  onOpen: () => void;
}) {
  const [confirmTone, confirmLabel] = confirmationState(asset);
  const shadow = asset.props.status === 'shadow' || asset.props.status === 'candidate';
  return (
    <div className="asset-record">
      {shadow && (
        <div className="panel-gap">
          <InlineNote tone="warning">
            该资产未在台账登记。请核对归属组织、接入端口和纳管来源后再决定是否纳管。
          </InlineNote>
        </div>
      )}
      <div className="detail-grid">
        <Detail label="状态" value={<StatusLabel tone={statusTone(asset.props.status)}>{assetStatusLabel(asset.props.status)}</StatusLabel>} />
        <Detail label="确认状态" value={<StatusLabel tone={confirmTone}>{confirmLabel}</StatusLabel>} />
        <Detail label="登记类别" value={ledgerKindLabel(asset.props.type)} />
        <Detail label="识别类别" value={asset.props.asset_type ? assetKindLabel(asset.props.asset_type) : '未识别'} />
        <Detail label="识别置信度" value={asset.props.identification_confidence == null ? '暂无结果' : formatPercent(asset.props.identification_confidence)} />
        <Detail label="识别层级" value={asset.props.identification_layer || '—'} mono />
        <Detail label="关键度" value={criticalityLabel(asset.props.criticality)} />
        <Detail label="位置" value={[asset.props.building, asset.props.floor, asset.props.room].filter(Boolean).join(' · ') || '—'} />
        <Detail label="分区 / VLAN" value={[asset.props.zone, asset.props.vlan != null ? `VLAN ${asset.props.vlan}` : ''].filter(Boolean).join(' · ') || '—'} />
        <Detail label="接入端口" value={asset.props.switch_port || '—'} mono />
        <Detail label="最近 IP" value={asset.props.last_seen_src_ip || '—'} mono />
        <Detail label="来源" value={asset.source || '—'} />
        <Detail label="入图时间" value={formatDateTime(asset.valid_from)} />
        <Detail label="设备 UUID" value={<MonoId>{asset.node_id}</MonoId>} />
      </div>
      <div className="detail-section">
        <div className="detail-label">纳管证据</div>
        <div className="detail-value">{asset.evidence_ids?.length ? evidence(asset.evidence_ids) : '未关联'}</div>
      </div>
      <div className="detail-section">
        <div className="detail-label">识别证据</div>
        <div className="detail-value">{asset.props.identification_evidence?.length ? evidence(asset.props.identification_evidence) : '未关联'}</div>
      </div>
      <div className="asset-record-foot">
        <span>展开记录只读取资产台账字段；完整识别历史与人工确认请在档案页查看。</span>
        <Button type="link" size="small" onClick={onOpen}>查看完整档案 →</Button>
      </div>
    </div>
  );
}

function Detail({ label, value, mono }: { label: string; value: ReactNode; mono?: boolean }) {
  return (
    <div className="detail-item">
      <div className="detail-label">{label}</div>
      <div className={mono ? 'detail-value is-mono' : 'detail-value'}>{value}</div>
    </div>
  );
}
