import { useCallback, useEffect, useMemo, useState } from 'react';
import { App as AntdApp, Button, Drawer, Segmented, Skeleton, Table } from 'antd';
import { api } from '../api/client';
import {
  EmptyState, Icon, InlineNote, MonoId, PageHeading, Panel, StatTile, StatusLabel, type Tone,
} from '../components/Workspace';
import { approvalModeLabels, playbookLabel, roleLabel } from '../lib/labels';
import { formatDateTime, formatNumber, formatPercent, relativeTime, shortId } from '../lib/format';
import type { ApprovalRecord } from '../types';

type User = { username: string; role: string; csrf: string };
type Payload = { stats: { pending: number; requests: number; guardrail_enabled: boolean }; approvals: ApprovalRecord[] };

function levelTone(level: string): Tone {
  if (level === 'L3') return 'danger';
  if (level === 'L2') return 'warning';
  if (level === 'L1') return 'info';
  return 'neutral';
}

function isPending(row: ApprovalRecord): boolean {
  const decision = row.decision;
  if (!decision) return true;
  return !decision.approved && !decision.auto && decision.mode !== 'denied';
}

function approvalStatus(row: ApprovalRecord): [Tone, string] {
  const decision = row.decision;
  if (!decision) return ['neutral', '待批'];
  if (decision.approved) return ['success', '已放行'];
  if (decision.mode === 'denied') return ['danger', '已驳回'];
  if (decision.mode === 'auto') return ['info', '自动执行'];
  if (decision.mode === 'duty_confirm_timeout') return ['warning', '超时自动执行'];
  if (decision.mode === 'duty_confirm') return ['warning', '待值班确认'];
  if (decision.mode === 'dual_human_sign') {
    return ['warning', `待双人签核 ${decision.human_signatures?.length ?? 0}/2`];
  }
  return ['warning', approvalModeLabels[decision.mode] ?? decision.mode];
}

export default function ApprovalView({ user }: { user: User }) {
  const { message, modal } = AntdApp.useApp();
  const [data, setData] = useState<Payload>();
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [selected, setSelected] = useState<ApprovalRecord>();
  const [busy, setBusy] = useState(false);
  const [view, setView] = useState<'pending' | 'all'>('pending');

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const payload = await api.approvals(false) as Payload;
      setData(payload);
      setError('');
      setSelected((current) => current ? payload.approvals.find((row) => row.request_id === current.request_id) : current);
    } catch {
      setError('审批队列读取失败，请检查服务连接或账号权限。');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
    const timer = window.setInterval(() => { if (!document.hidden) void load(); }, 5_000);
    return () => window.clearInterval(timer);
  }, [load]);

  const stats = useMemo(() => {
    const rows = data?.approvals ?? [];
    return {
      pending: data?.stats.pending ?? rows.filter(isPending).length,
      requests: data?.stats.requests ?? rows.length,
      l3: rows.filter((row) => row.level === 'L3' && isPending(row)).length,
      l2: rows.filter((row) => row.level === 'L2' && isPending(row)).length,
    };
  }, [data]);

  async function sendDecision(row: ApprovalRecord, approve: boolean) {
    if (!isPending(row)) return;
    setBusy(true);
    try {
      const body = { signer: user.username, approve };
      if (row.decision?.mode === 'duty_confirm') await api.approvalConfirm(row.request_id, body);
      else await api.approvalSign(row.request_id, body);
      message.success(approve ? '已放行' : '已驳回');
      await load();
    } catch (cause: unknown) {
      const detail = (cause as { response?: { data?: { error?: { message?: string } } } })?.response?.data?.error?.message;
      message.error(detail || '操作未完成，请检查权限与请求状态。');
    } finally {
      setBusy(false);
    }
  }

  function requestDecision(row: ApprovalRecord, approve: boolean) {
    if (!approve) {
      modal.confirm({
        title: '确认驳回该处置请求？',
        content: `请求 ${row.request_id} 将被驳回，驳回后不可撤销。`,
        okText: '驳回',
        cancelText: '返回',
        okButtonProps: { danger: true },
        onOk: () => sendDecision(row, false),
      });
      return;
    }
    if (row.level === 'L3') {
      modal.confirm({
        title: '确认签核该 L3 重大处置？',
        content: 'L3 需要两名不同人员签核。请确认已核对影响面与回滚方案；签核后满 2 人即放行。',
        okText: '签核',
        cancelText: '返回',
        onOk: () => sendDecision(row, true),
      });
      return;
    }
    void sendDecision(row, true);
  }

  const alreadySigned = selected ? selected.decision?.human_signatures?.includes(user.username) : false;
  const visibleRows = (data?.approvals ?? []).filter((row) => view === 'all' || isPending(row));

  return (
    <>
      <PageHeading
        title="处置审批"
        description="L2 值班确认与 L3 双人签核；签核前请核对受影响资产、影响面与回滚方案。"
        action={<Button icon={<Icon name="refresh" size={15} />} loading={loading} onClick={() => void load()}>刷新</Button>}
      />

      <div className="stat-grid">
        <StatTile label="待审批" value={data ? formatNumber(stats.pending) : '—'} sub="等待人工签核的处置请求" tone={stats.pending ? 'warning' : 'success'} />
        <StatTile label="L3 重大处置" value={data ? formatNumber(stats.l3) : '—'} sub="需要两名不同人员签核" tone={stats.l3 ? 'danger' : 'neutral'} />
        <StatTile label="L2 值班确认" value={data ? formatNumber(stats.l2) : '—'} sub="教学核心资产需值班确认" tone={stats.l2 ? 'warning' : 'neutral'} />
        <StatTile label="累计请求" value={data ? formatNumber(stats.requests) : '—'} sub="跨重启持久化保存" />
      </div>

      <InlineNote tone={data?.stats.guardrail_enabled ? 'info' : 'warning'}>
        签核身份取自当前登录会话：{user.username}（{roleLabel(user.role)}）。
        {data?.stats.guardrail_enabled ? ' 护栏已开启：核心教务 / 科研资产仅阻断攻击源会话。' : ' 护栏未开启，请确认处置影响面。'}
        L3 需要两名不同人员分别签核。
      </InlineNote>

      {error && <div className="panel-gap"><InlineNote tone="danger">{error}</InlineNote></div>}

      <Panel
        title="审批队列"
        subtitle={data
          ? view === 'pending'
            ? `待批 ${formatNumber(stats.pending)} 条 · 每 5 秒刷新`
            : `共 ${formatNumber(data.approvals.length)} 条 · 待批 ${formatNumber(stats.pending)} 条`
          : '正在读取审批队列'}
        extra={
          <Segmented
            size="small"
            value={view}
            onChange={(value) => setView(value as typeof view)}
            options={[{ label: '待批', value: 'pending' }, { label: '全部', value: 'all' }]}
          />
        }
        bodyClassName="is-flush"
      >
        {loading && !data ? (
          <div className="panel-pad"><Skeleton active paragraph={{ rows: 6 }} /></div>
        ) : (
          <Table<ApprovalRecord>
            rowKey="request_id"
            loading={loading}
            dataSource={visibleRows}
            scroll={{ x: 940 }}
            pagination={{ pageSize: 20, hideOnSinglePage: true }}
            onRow={(row) => ({ onClick: () => setSelected(row), className: 'clickable-row' })}
            locale={{
              emptyText: (
                <EmptyState
                  title={view === 'pending' ? '当前没有待审批的处置请求' : '当前没有处置审批记录'}
                  description={view === 'pending'
                    ? '新的 L2 值班确认或 L3 双人签核请求会出现在这里。'
                    : '高风险处置请求会按级别进入这里；L2 值班确认与 L3 双人签核均可追溯。'}
                />
              ),
            }}
            columns={[
              {
                title: '请求',
                render: (_, row) => (
                  <div className="cell-stack">
                    <span className="cell-primary">{shortId(row.request_id, 10, 6)}</span>
                    <span className="cell-secondary">{row.requested_by}</span>
                  </div>
                ),
              },
              { title: '级别', width: 76, render: (_, row) => <StatusLabel tone={levelTone(row.level)}>{row.level}</StatusLabel> },
              {
                title: '剧本',
                render: (_, row) => (
                  <div className="cell-stack">
                    <span className="cell-primary">{playbookLabel(row.playbook)}</span>
                    <span className="cell-secondary">{row.playbook}</span>
                  </div>
                ),
              },
              {
                title: '受影响资产',
                render: (_, row) => (
                  <div className="cell-stack">
                    {row.asset_ids?.length ? row.asset_ids.map((id) => <span key={id} className="mono-id">{id}</span>) : <span className="cell-secondary">—</span>}
                  </div>
                ),
              },
              { title: '置信度', width: 90, render: (_, row) => formatPercent(row.confidence) },
              { title: '申请时间', width: 164, render: (_, row) => formatDateTime(row.created_at) },
              {
                title: '状态',
                render: (_, row) => {
                  const [tone, label] = approvalStatus(row);
                  return <StatusLabel tone={tone}>{label}</StatusLabel>;
                },
              },
              {
                title: '',
                width: 72,
                render: (_, row) => <Button type="link" size="small" onClick={(event) => { event.stopPropagation(); setSelected(row); }}>详情</Button>,
              },
            ]}
          />
        )}
      </Panel>

      <Drawer title="审批详情" open={!!selected} onClose={() => setSelected(undefined)} width="min(760px, 100vw)">
        {selected && (
          <>
            <div className="drawer-title-row">
              <div>
                <h3>{playbookLabel(selected.playbook)}</h3>
                <p><MonoId>{selected.request_id}</MonoId></p>
              </div>
              <div className="cell-actions">
                <StatusLabel tone={levelTone(selected.level)}>{selected.level}</StatusLabel>
                <StatusLabel tone={approvalStatus(selected)[0]}>{approvalStatus(selected)[1]}</StatusLabel>
              </div>
            </div>

            <div className="detail-grid">
              <Detail label="申请方" value={selected.requested_by || '—'} />
              <Detail label="申请时间" value={formatDateTime(selected.created_at)} />
              <Detail label="资产关键度" value={`${selected.asset_criticality} / 5`} />
              <Detail label="置信度" value={formatPercent(selected.confidence)} />
              <Detail label="Tscore" value={selected.tscore == null ? '—' : String(selected.tscore)} />
              <Detail label="关联事件" value={selected.incident_id || '—'} mono />
              <Detail label="护栏" value={selected.guardrail_applied || (data?.stats.guardrail_enabled ? '已启用（仅阻断攻击源会话）' : '未启用')} />
              <Detail label="已等待" value={relativeTime(selected.created_at)} />
            </div>

            <div className="section-title">请求原因</div>
            <p className="body-text">{selected.reason || '未填写原因。'}</p>

            <div className="section-title">受影响资产</div>
            {selected.asset_ids?.length
              ? <ul className="plain-list">{selected.asset_ids.map((id) => <li key={id}><MonoId>{id}</MonoId></li>)}</ul>
              : <p className="inline-empty">未列出受影响资产。</p>}

            <div className="section-title">影响面</div>
            {selected.impact && Object.keys(selected.impact).length
              ? <pre className="code-block">{JSON.stringify(selected.impact, null, 2)}</pre>
              : <InlineNote tone="warning">该请求未提供影响面明细，签核前请人工核对资产与业务影响。</InlineNote>}

            <div className="section-title">回滚方案</div>
            {selected.rollback_plan
              ? <p className="body-text">{selected.rollback_plan}</p>
              : <InlineNote tone="warning">该请求未提供回滚方案。</InlineNote>}

            <div className="section-title">签核记录</div>
            <div className="detail-grid">
              <Detail label="处置模式" value={approvalModeLabels[selected.decision?.mode] ?? selected.decision?.mode ?? '—'} />
              <Detail label="机器签名" value={selected.decision?.machine_signatures?.join('、') || '—'} />
              <Detail label="人工签名" value={selected.decision?.human_signatures?.join('、') || '—'} />
              <Detail label="结论时间" value={selected.decision?.decided_at ? formatDateTime(selected.decision.decided_at) : '—'} />
            </div>
            {selected.decision?.reason && <p className="body-text muted-text">{selected.decision.reason}</p>}

            {isPending(selected) && (
              <div className="drawer-actions">
                {alreadySigned ? (
                  <InlineNote tone="info">当前账号已签核，等待其他授权人员完成签核。</InlineNote>
                ) : (
                  <>
                    <Button type="primary" loading={busy} onClick={() => requestDecision(selected, true)}>
                      {selected.decision?.mode === 'duty_confirm'
                        ? '确认放行'
                        : `签核（${selected.decision?.human_signatures?.length ?? 0}/2）`}
                    </Button>
                    <Button danger loading={busy} onClick={() => requestDecision(selected, false)}>驳回</Button>
                  </>
                )}
              </div>
            )}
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
