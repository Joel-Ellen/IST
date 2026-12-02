import { useCallback, useEffect, useMemo, useState } from 'react';
import { App as AntdApp, Button, Input, Select, Skeleton, Table } from 'antd';
import { api, subscribeAuditStream } from '../api/client';
import {
  EmptyState, Icon, InlineNote, MonoId, PageHeading, Panel, StatTile, StatusLabel, type Tone,
} from '../components/Workspace';
import { auditCategoryLabel, severityLabel } from '../lib/labels';
import { formatDateTime, formatNumber, formatTime, maskHash } from '../lib/format';
import type { AuditRecord } from '../types';

type Stats = {
  backend: string;
  records: number;
  by_category?: Record<string, number>;
  merkle_root?: string;
  head_hash?: string;
};
type Verify = { consistent: boolean; records?: number; tampered?: unknown[] };
type LiveRecord = AuditRecord & { receivedAt: number };

// /audit 接口没有分页，一次只取固定窗口；UI 必须把这个窗口和累计总量分开说清楚。
const AUDIT_WINDOW = 1000;

function severityTone(severity?: string): Tone {
  if (severity === 'critical' || severity === 'error') return 'danger';
  if (severity === 'warning') return 'warning';
  return 'neutral';
}

export default function AuditView() {
  const { message } = AntdApp.useApp();
  const [records, setRecords] = useState<AuditRecord[]>();
  const [stats, setStats] = useState<Stats>();
  const [verify, setVerify] = useState<Verify>();
  const [verifyAt, setVerifyAt] = useState<Date>();
  const [live, setLive] = useState<LiveRecord[]>([]);
  const [streamState, setStreamState] = useState<'connecting' | 'live' | 'reconnecting'>('connecting');
  const [loading, setLoading] = useState(true);
  const [verifying, setVerifying] = useState(false);
  const [error, setError] = useState('');
  const [category, setCategory] = useState('security');
  const [query, setQuery] = useState('');

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const data = await api.audit(AUDIT_WINDOW) as { stats: Stats; records: AuditRecord[] };
      setStats(data.stats);
      setRecords(data.records ?? []);
      setError('');
    } catch {
      setError('审计记录读取失败，请检查服务连接或账号权限。');
    } finally {
      setLoading(false);
    }
  }, []);

  const verifyChain = useCallback(async () => {
    setVerifying(true);
    try {
      const result = await api.auditVerify() as Verify;
      setVerify(result);
      setVerifyAt(new Date());
      message.success(result.consistent ? '审计链一致' : `检测到 ${result.tampered?.length ?? 0} 条异常记录`);
    } catch {
      message.error('完整性校验失败，请检查服务连接。');
    } finally {
      setVerifying(false);
    }
  }, [message]);

  useEffect(() => {
    void load();
    void verifyChain();
    const off = subscribeAuditStream((event) => {
      const record = event as AuditRecord;
      if (!record?.record_id) return;
      setLive((previous) => {
        if (previous.some((item) => item.record_id === record.record_id)) return previous;
        return [{ ...record, receivedAt: Date.now() }, ...previous].slice(0, 20);
      });
    }, setStreamState);
    return off;
  }, [load, verifyChain]);

  const categories = useMemo(() => {
    const entries = Object.entries(stats?.by_category ?? {});
    return entries.sort((a, b) => b[1] - a[1]);
  }, [stats]);

  const matchesCategory = useCallback((record: AuditRecord): boolean => {
    if (category === 'security') return record.category !== 'api_access';
    if (category !== 'all') return record.category === category;
    return true;
  }, [category]);

  const visible = useMemo(() => {
    const search = query.trim().toLowerCase();
    return (records ?? []).filter((record) => {
      if (!matchesCategory(record)) return false;
      if (!search) return true;
      return [record.actor, record.action, record.record_id, record.category]
        .filter(Boolean)
        .some((value) => String(value).toLowerCase().includes(search));
    });
    // matchesCategory 的依赖里已含 category（见其 useCallback），这里显式引用以免漏更新。
  }, [records, matchesCategory, query]);

  const liveVisible = live.filter(matchesCategory).slice(0, 10);
  const securityCount = categories
    .filter(([key]) => key !== 'api_access')
    .reduce((total, [, count]) => total + count, 0);
  // 计数来自 stats.by_category（累计全量），而表格只有 AUDIT_WINDOW 条窗口；
  // 两者的差别直接写进标签，避免把「全部类别 50000」读成「表里有 50000 行」。
  const windowSize = records?.length ?? 0;
  const total = stats?.records ?? windowSize;
  const categoryOptions = [
    { value: 'security', label: `安全事件（不含 API 访问）累计 ${formatNumber(securityCount)}` },
    { value: 'all', label: `全部类别 窗口 ${formatNumber(windowSize)} / 累计 ${formatNumber(total)}` },
    ...categories.map(([key, count]) => ({ value: key, label: `${auditCategoryLabel(key)} ${count}` })),
  ];

  return (
    <>
      <PageHeading
        title="审计追踪"
        description="追溯操作主体、动作与对象，并校验审计链完整性；记录不可覆盖。"
        action={
          <div className="page-heading-actions">
            <Button icon={<Icon name="refresh" size={15} />} loading={loading} onClick={() => void load()}>刷新</Button>
            <Button type="primary" icon={<Icon name="check" size={15} />} loading={verifying} onClick={() => void verifyChain()}>完整性校验</Button>
          </div>
        }
      />

      <div className="stat-grid">
        <StatTile label="审计记录" value={stats ? formatNumber(stats.records) : '—'} sub={stats ? `后端 ${stats.backend}` : '正在读取审计链'} />
        <StatTile
          label="链完整性"
          value={verify ? (verify.consistent ? '一致' : '异常') : verifying ? '校验中' : '待校验'}
          sub={verify
            ? `校验记录 ${formatNumber(verify.records ?? stats?.records)} 条${verifyAt ? ` · 校验于 ${formatTime(verifyAt)}` : ''}`
            : '点击「完整性校验」检查'}
          tone={verify ? (verify.consistent ? 'success' : 'danger') : 'neutral'}
        />
        <StatTile label="类别" value={stats ? formatNumber(categories.length) : '—'} sub="API 访问 / 模型调用 / PII 查询等" />
        <StatTile label="Merkle 根" value={stats?.merkle_root ? maskHash(stats.merkle_root) : '—'} sub="用于跨系统对账与防篡改锚定" />
      </div>

      {error && <InlineNote tone="danger">{error}</InlineNote>}
      {verify && !verify.consistent && (
        <div className="panel-gap">
          <InlineNote tone="danger">审计链校验发现 {verify.tampered?.length ?? 0} 条异常记录，请立即核查。</InlineNote>
        </div>
      )}

      <Panel
        title="审计记录"
        subtitle={records ? `最近 ${formatNumber(records.length)} 条窗口 · 当前筛选 ${formatNumber(visible.length)} 条 · 累计 ${formatNumber(stats?.records)} 条` : '正在读取审计链'}
        extra={
          <div className="toolbar is-inline">
            <Select
              aria-label="审计类别"
              value={category}
              onChange={setCategory}
              style={{ width: 220 }}
              options={categoryOptions}
            />
            <Input.Search
              aria-label="搜索审计记录"
              allowClear
              placeholder="主体、动作或记录编号"
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              style={{ width: 240 }}
            />
          </div>
        }
        bodyClassName="is-flush"
      >
        {loading && !records ? (
          <div className="panel-pad"><Skeleton active paragraph={{ rows: 6 }} /></div>
        ) : (
          <Table<AuditRecord>
            rowKey="record_id"
            loading={loading}
            dataSource={visible}
            scroll={{ x: 860 }}
            pagination={{ pageSize: 20, hideOnSinglePage: true }}
            locale={{
              emptyText: (
                <EmptyState
                  title={records?.length ? '当前筛选下没有记录' : '暂无审计记录'}
                  description={records?.length
                    ? '默认视图隐藏控制台自身的 API 访问记录；切换到「全部类别」可查看完整审计流。'
                    : '登录、查询、审批与处置动作会写入审计链。'}
                />
              ),
            }}
            expandable={{
              expandedRowRender: (record) => (
                <div className="audit-expand">
                  <div className="detail-grid">
                    <div className="detail-item">
                      <div className="detail-label">参数</div>
                      <pre className="code-block">{JSON.stringify(record.params_masked ?? {}, null, 2)}</pre>
                    </div>
                    <div className="detail-item">
                      <div className="detail-label">哈希链</div>
                      <div className="hash-block">
                        <div><span>前序</span><MonoId>{record.prev_hash || '—'}</MonoId></div>
                        <div><span>记录</span><MonoId>{record.record_hash || '—'}</MonoId></div>
                        {record.immudb_index != null && <div><span>序号</span><MonoId>{String(record.immudb_index)}</MonoId></div>}
                        {record.tamper_detected && <div><span>校验</span><StatusLabel tone="danger">检测到篡改</StatusLabel></div>}
                      </div>
                    </div>
                  </div>
                </div>
              ),
            }}
            columns={[
              { title: '时间', width: 164, render: (_, record) => formatDateTime(record.ts) },
              { title: '类别', width: 116, render: (_, record) => <StatusLabel>{auditCategoryLabel(record.category)}</StatusLabel> },
              { title: '主体', width: 140, render: (_, record) => record.actor },
              { title: '动作', render: (_, record) => <span className="cell-primary">{record.action}</span> },
              {
                title: '级别',
                width: 92,
                render: (_, record) => <StatusLabel tone={severityTone(record.severity)}>{record.severity ? severityLabel(record.severity) : '信息'}</StatusLabel>,
              },
              { title: '记录', width: 150, render: (_, record) => <MonoId>{record.record_id}</MonoId> },
            ]}
          />
        )}
      </Panel>

      <Panel
        title="实时审计流"
        subtitle="来自 /audit/stream 的最新事件"
        extra={
          <StatusLabel tone={streamState === 'live' ? 'success' : streamState === 'reconnecting' ? 'warning' : 'neutral'}>
            {streamState === 'live' ? '已连接' : streamState === 'reconnecting' ? '重连中' : '连接中'}
          </StatusLabel>
        }
      >
        {liveVisible.length ? (
          <ul className="live-list">
            {liveVisible.map((record) => (
              <li key={record.record_id}>
                <span className="live-time" title="接收时间">{formatDateTime(record.receivedAt)}</span>
                <StatusLabel tone={severityTone(record.severity)}>{auditCategoryLabel(record.category)}</StatusLabel>
                <span className="live-actor">{record.actor}</span>
                <span className="live-action">{record.action}</span>
              </li>
            ))}
          </ul>
        ) : live.length ? (
          <p className="inline-empty">
            已连接到审计流，但当前筛选下没有新事件（收到 {live.length} 条 API 访问事件）。
            <Button type="link" size="small" onClick={() => setCategory('all')}>查看全部类别</Button>
          </p>
        ) : (
          <p className="inline-empty">等待新的审计事件。当前页面保持连接，收到记录后会显示在这里。</p>
        )}
      </Panel>
    </>
  );
}
