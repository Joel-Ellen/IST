import { useCallback, useEffect, useMemo, useState } from 'react';
import { Button, Drawer, Input, Skeleton, Table, Tabs } from 'antd';
import { Link } from 'react-router-dom';
import { api } from '../api/client';
import {
  EmptyState, Icon, InlineNote, MonoId, PageHeading, Panel, StatTile, StatusLabel, type Tone,
} from '../components/Workspace';
import { severityLabel, tacticPhaseLabel } from '../lib/labels';
import { formatDateTime, formatNumber, relativeTime } from '../lib/format';

type Domain = 'risk' | 'alerts' | 'incidents';

type RecordRow = {
  id: string;
  title: string;
  severity?: string;
  source?: string;
  status?: string;
  explanation?: string;
  evidence?: string[];
  phases?: string[];
  assets?: string[];
  qualifiesAsApt?: boolean;
  occurredAt?: string;
};

type Item = {
  node_id?: string;
  title?: string;
  props?: Record<string, unknown>;
  alert_id?: string;
  chain_id?: string;
  severity?: string;
  device_uuid?: string;
  domains?: string[];
  domain?: string;
  layer?: string;
  alert_ids?: string[];
  evidence_ids?: string[];
  tactic_phases?: string[];
  deviation_explain?: string;
  qualifies_as_apt?: boolean;
  created_at?: string;
  // 图谱 Vulnerability 节点核心字段（graph/schema.py）
  cve?: string;
  cnnvd?: string;
  cvss4?: number;
  epss?: number;
  kev_bool?: boolean;
  poc_public?: boolean;
};

const NO_ROWS: RecordRow[] = [];

const TAB_CONFIG: Array<{ key: Domain; label: string; empty: string }> = [
  { key: 'risk', label: '漏洞风险', empty: '暂无已登记的漏洞记录' },
  { key: 'alerts', label: '检测告警', empty: '暂无检测告警' },
  { key: 'incidents', label: '关联事件', empty: '暂无关联事件或攻击链' },
];

function severityTone(severity?: string): Tone {
  if (severity === 'critical' || severity === 'high') return 'danger';
  if (severity === 'medium') return 'warning';
  if (severity === 'low') return 'info';
  return 'neutral';
}

// 后端三个接口的截断行为并不一致，这里把「本次拿到的行」与「后端报告的总数」分开返回，
// 避免把截断后的条数当成总量展示。
//   /alerts     服务端 limit 默认 100（stats.alerts_total 才是总量）
//   /risks      无截断，count 即总量
//   /incidents  无截断，chains 即全量
type LoadResult = { rows: RecordRow[]; total: number };

async function loadRiskRows(): Promise<LoadResult> {
  const data = await api.risks() as { risks: Item[]; count?: number };
  const rows = (data.risks ?? []).map((item) => {
    // 图谱 Vulnerability 节点的核心字段是 cve / cnnvd / cvss4 / epss / kev_bool / poc_public，
    // 没有 title / name / severity；此处按真实字段取值，缺失时明确回落而不是猜测。
    const props: Record<string, unknown> = { ...(item.props ?? {}), ...item };
    const identifier = props.title ?? props.name ?? props.cve ?? props.cnnvd ?? item.node_id;
    return {
      id: item.node_id ?? '',
      title: identifier == null ? '未命名风险' : String(identifier),
      severity: typeof props.severity === 'string' ? props.severity : undefined,
      explanation: typeof props.description === 'string' ? props.description : undefined,
      source: [props.cve, props.cnnvd]
        .filter((value): value is string => typeof value === 'string' && value !== '')
        .join(' · ') || undefined,
      occurredAt: typeof item.created_at === 'string' ? item.created_at : undefined,
      evidence: item.evidence_ids,
    };
  });
  return { rows, total: data.count ?? rows.length };
}

async function loadAlertRows(): Promise<LoadResult> {
  const data = await api.alerts() as { alerts: Item[]; stats?: { alerts_total?: number } };
  const rows = (data.alerts ?? []).map((item) => ({
    id: item.alert_id ?? '',
    title: item.title ?? item.alert_id ?? '未命名告警',
    severity: item.severity,
    source: [item.domain, item.layer].filter(Boolean).join(' · '),
    explanation: item.deviation_explain,
    assets: item.device_uuid ? [item.device_uuid] : [],
    evidence: item.evidence_ids,
    phases: item.tactic_phases,
    occurredAt: item.created_at,
  }));
  return { rows, total: data.stats?.alerts_total ?? rows.length };
}

async function loadIncidentRows(): Promise<LoadResult> {
  const data = await api.incidents() as { chains: Item[]; count?: number };
  const rows = (data.chains ?? []).map((item) => ({
    id: item.chain_id ?? '',
    title: item.qualifies_as_apt ? '满足 APT 判定条件的关联链' : '关联事件链',
    source: item.domains?.join(' · '),
    status: item.alert_ids?.length ? `关联 ${item.alert_ids.length} 条告警` : undefined,
    phases: item.tactic_phases,
    evidence: item.evidence_ids,
    qualifiesAsApt: item.qualifies_as_apt,
    occurredAt: item.created_at,
  }));
  return { rows, total: rows.length };
}

export default function RiskView({ can }: { can: (key: string) => boolean }) {
  const canRisk = can('risk');
  const canAlerts = can('alerts');
  const canIncidents = can('incidents');
  const canEvidence = can('evidence');
  const available = TAB_CONFIG.filter((tab) =>
    (tab.key === 'risk' && canRisk) || (tab.key === 'alerts' && canAlerts) || (tab.key === 'incidents' && canIncidents));
  const [tab, setTab] = useState<Domain>(available[0]?.key ?? 'risk');
  const [rows, setRows] = useState<Partial<Record<Domain, RecordRow[]>>>({});
  const [totals, setTotals] = useState<Partial<Record<Domain, number>>>({});
  const [errors, setErrors] = useState<Domain[]>([]);
  const [loading, setLoading] = useState(true);
  const [query, setQuery] = useState('');
  const [detail, setDetail] = useState<RecordRow | null>(null);
  const [revision, setRevision] = useState(0);

  const load = useCallback(async () => {
    const requests: Array<[Domain, Promise<LoadResult>]> = [];
    if (canRisk) requests.push(['risk', loadRiskRows()]);
    if (canAlerts) requests.push(['alerts', loadAlertRows()]);
    if (canIncidents) requests.push(['incidents', loadIncidentRows()]);
    setLoading(true);
    const results = await Promise.allSettled(requests.map(([, request]) => request));
    const next: Partial<Record<Domain, RecordRow[]>> = {};
    const nextTotals: Partial<Record<Domain, number>> = {};
    const failed: Domain[] = [];
    results.forEach((result, index) => {
      const domain = requests[index][0];
      if (result.status === 'fulfilled') {
        next[domain] = result.value.rows;
        nextTotals[domain] = result.value.total;
      } else failed.push(domain);
    });
    setRows((previous) => ({ ...previous, ...next }));
    setTotals((previous) => ({ ...previous, ...nextTotals }));
    setErrors(failed);
    setLoading(false);
  }, [canRisk, canAlerts, canIncidents]);

  useEffect(() => {
    void load();
    const timer = window.setInterval(() => { if (!document.hidden) void load(); }, 30_000);
    return () => window.clearInterval(timer);
  }, [load, revision]);

  // 用模块级常量兜底：`?? []` 每次渲染都产生新数组，会让下面的 useMemo 每轮都失效。
  const current = rows[tab] ?? NO_ROWS;
  const visible = useMemo(() => {
    const search = query.trim().toLowerCase();
    if (!search) return current;
    return current.filter((row) => [row.title, row.id, row.source, severityLabel(row.severity)].some((value) => value?.toLowerCase().includes(search)));
  }, [current, query]);

  const counts = {
    risk: totals.risk,
    alerts: totals.alerts,
    incidents: totals.incidents,
  };
  // 服务端对 /alerts 有默认 limit，拿到的行可能少于总量；此时必须明确标注窗口，
  // 否则「检测告警 100」会被读成「一共只有 100 条」。
  const loadedCount = (domain: Domain) => rows[domain]?.length ?? 0;
  const totalCount = (domain: Domain) => totals[domain] ?? loadedCount(domain);
  const windowed = (domain: Domain) => totalCount(domain) > loadedCount(domain);
  const windowNote = (domain: Domain) =>
    windowed(domain) ? `本页仅加载最近 ${formatNumber(loadedCount(domain))} 条（累计 ${formatNumber(totalCount(domain))}）` : '';
  const severe = [...(rows.risk ?? []), ...(rows.alerts ?? [])].filter((row) => ['critical', 'high'].includes(row.severity ?? '')).length;
  const aptCount = (rows.incidents ?? []).filter((row) => row.qualifiesAsApt).length;
  const activeTab = TAB_CONFIG.find((item) => item.key === tab);

  if (!available.length) {
    return <InlineNote tone="warning">当前角色没有漏洞、告警或关联事件的查看权限。</InlineNote>;
  }

  return (
    <>
      <PageHeading
        title="安全事件"
        description={canRisk && canAlerts && canIncidents
          ? '汇总漏洞风险、检测告警与跨域关联事件；每 30 秒刷新一次。'
          : canIncidents && !canRisk && !canAlerts
            ? '核对跨域关联事件与攻击链；每 30 秒刷新一次。'
            : '核对当前角色可见的风险与检测记录；每 30 秒刷新一次。'}
        action={<Button icon={<Icon name="refresh" size={15} />} loading={loading} onClick={() => setRevision((value) => value + 1)}>刷新</Button>}
      />

      <div className="stat-grid">
        {canRisk && <StatTile label="漏洞风险" value={counts.risk == null ? '—' : formatNumber(counts.risk)} sub="已登记的漏洞与配置风险" />}
        {canAlerts && (
          <StatTile
            label="检测告警"
            value={counts.alerts == null ? '—' : formatNumber(counts.alerts)}
            sub={windowed('alerts') ? `累计告警总量 · 列表仅加载最近 ${formatNumber(loadedCount('alerts'))} 条` : '三级检测产生的告警'}
            tone={counts.alerts ? 'warning' : 'neutral'}
          />
        )}
        {canIncidents && <StatTile label="关联事件" value={counts.incidents == null ? '—' : formatNumber(counts.incidents)} sub="跨域关联与攻击链" tone={counts.incidents ? 'danger' : 'neutral'} />}
        {canIncidents && <StatTile label="APT 判定" value={formatNumber(aptCount)} sub="满足多阶段攻击链条件" tone={aptCount ? 'danger' : 'neutral'} />}
        {(canRisk || canAlerts) && (
          <StatTile label="严重 / 高危" value={formatNumber(severe)} sub="当前加载窗口内需优先研判的记录" tone={severe ? 'danger' : 'neutral'} />
        )}
      </div>

      {errors.length > 0 && (
        <InlineNote tone="warning">
          部分记录暂不可用：{errors.map((domain) => TAB_CONFIG.find((item) => item.key === domain)?.label ?? domain).join('、')}。已显示最近一次成功获取的数据。
        </InlineNote>
      )}

      {windowed(tab) && (
        <div className="panel-gap">
          <InlineNote tone="info">
            {windowNote(tab)}。接口未提供分页，列表与「严重 / 高危」计数均基于当前加载窗口。
          </InlineNote>
        </div>
      )}

      <Panel
        title="研判记录"
        subtitle={current.length
          ? `${formatNumber(current.length)} 条${windowed(tab) ? ` / 累计 ${formatNumber(totalCount(tab))}` : ''} · 当前角色可见范围`
          : activeTab?.empty}
        extra={
          <div className="toolbar is-inline">
            <Input.Search
              aria-label="搜索研判记录"
              placeholder="名称、编号或级别"
              allowClear
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              style={{ width: 240 }}
            />
          </div>
        }
        bodyClassName="is-flush"
      >
        {available.length > 1 && (
          <div className="risk-toolbar">
            <Tabs
              activeKey={tab}
              onChange={(value) => { setTab(value as Domain); setQuery(''); setDetail(null); }}
              items={available.map((item) => ({
                key: item.key,
                label: `${item.label}${counts[item.key] != null ? ` ${counts[item.key]}` : ''}`,
              }))}
            />
          </div>
        )}
        {loading && !current.length ? (
          <div className="panel-pad"><Skeleton active paragraph={{ rows: 5 }} /></div>
        ) : (
          <Table<RecordRow>
            rowKey="id"
            loading={loading}
            dataSource={visible}
            scroll={{ x: 940 }}
            pagination={{ pageSize: 20, hideOnSinglePage: true }}
            onRow={(row) => ({ onClick: () => setDetail(row), className: 'clickable-row' })}
            locale={{
              emptyText: (
                <EmptyState
                  title={query ? '没有匹配的记录' : activeTab?.empty ?? '暂无记录'}
                  description={query ? '调整搜索条件后重试。' : '新的风险、告警与关联结果会出现在这里。'}
                />
              ),
            }}
            columns={[
              {
                title: '记录',
                render: (_, row) => (
                  <div className="cell-stack">
                    <span className="cell-primary">{row.title}</span>
                    <span className="cell-secondary">{row.id}</span>
                  </div>
                ),
              },
              {
                title: '发生时间',
                width: 168,
                defaultSortOrder: 'descend',
                sorter: (a, b) => (Date.parse(a.occurredAt ?? '') || 0) - (Date.parse(b.occurredAt ?? '') || 0),
                render: (_, row) => row.occurredAt ? (
                  <div className="cell-stack">
                    <span>{formatDateTime(row.occurredAt)}</span>
                    <span className="cell-secondary">{relativeTime(row.occurredAt)}</span>
                  </div>
                ) : <span className="cell-secondary">—</span>,
              },
              {
                title: '级别',
                width: 90,
                render: (_, row) => row.severity ? <StatusLabel tone={severityTone(row.severity)}>{severityLabel(row.severity)}</StatusLabel> : <span className="cell-secondary">—</span>,
              },
              ...(tab === 'incidents'
                ? [{ title: '关联情况', render: (_: unknown, row: RecordRow) => row.status ?? '—' }]
                : [{ title: '来源', render: (_: unknown, row: RecordRow) => row.source ?? '—' }]),
              {
                title: '战术阶段',
                render: (_, row) => row.phases?.length
                  ? row.phases.slice(0, 3).map((phase) => <span key={phase} className="phase-inline">{tacticPhaseLabel(phase)}</span>)
                  : <span className="cell-secondary">—</span>,
              },
              {
                title: '',
                width: 64,
                render: (_, row) => <Button type="link" size="small" onClick={(event) => { event.stopPropagation(); setDetail(row); }}>详情</Button>,
              },
            ]}
          />
        )}
      </Panel>

      <Drawer title="研判详情" open={!!detail} onClose={() => setDetail(null)} width="min(640px, 100vw)">
        {detail && (
          <>
            <div className="drawer-title-row">
              <div>
                <h3>{detail.title}</h3>
                <p><MonoId>{detail.id}</MonoId></p>
              </div>
              {detail.severity && <StatusLabel tone={severityTone(detail.severity)}>{severityLabel(detail.severity)}</StatusLabel>}
            </div>
            <div className="detail-grid">
              <Detail label="发生时间" value={detail.occurredAt ? `${formatDateTime(detail.occurredAt)}（${relativeTime(detail.occurredAt)}）` : '—'} />
              <Detail label="来源" value={detail.source || '—'} />
              <Detail label="状态" value={detail.status || '—'} />
              <Detail label="关联资产" value={detail.assets?.join('、') || '—'} mono={!!detail.assets?.length} />
              <Detail label="APT 判定" value={detail.qualifiesAsApt ? '满足判定条件' : '未满足'} />
            </div>
            {detail.explanation && (
              <>
                <div className="section-title">说明</div>
                <p className="body-text">{detail.explanation}</p>
              </>
            )}
            {!!detail.phases?.length && (
              <>
                <div className="section-title">已关联战术阶段</div>
                <ul className="phase-list">
                  {detail.phases.map((phase) => <li key={phase}>{tacticPhaseLabel(phase)}</li>)}
                </ul>
              </>
            )}
            <div className="section-title">证据编号</div>
            {detail.evidence?.length ? (
              <ul className="plain-list">
                {detail.evidence.map((id) => (
                  <li key={id}>{canEvidence ? <Link to={`/evidence?id=${encodeURIComponent(id)}`}><MonoId>{id}</MonoId></Link> : <MonoId>{id}</MonoId>}</li>
                ))}
              </ul>
            ) : <p className="inline-empty">未关联证据编号。</p>}
          </>
        )}
      </Drawer>
    </>
  );
}

function Detail({ label, value, mono }: { label: string; value: string; mono?: boolean }) {
  return (
    <div className="detail-item">
      <div className="detail-label">{label}</div>
      <div className={mono ? 'detail-value is-mono' : 'detail-value'}>{value}</div>
    </div>
  );
}
