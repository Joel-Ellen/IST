import { useEffect, useMemo, useRef, useState } from 'react';
import { Button, Drawer, Skeleton, Switch, Table } from 'antd';
import { Link } from 'react-router-dom';
import { api } from '../api/client';
import CampusSandbox from '../components/CampusSandbox';
import {
  BarList, EmptyState, Icon, InlineNote, PageHeading, Panel, StatTile, StatusLabel, type Tone,
} from '../components/Workspace';
import { summarizeAssets, type DistributionRow } from '../lib/assetSummary';
import {
  agentSlaText, graphLabel, playbookLabel, roleLabel, taskStateLabel, taskTypeLabel,
} from '../lib/labels';
import {
  formatDateTime, formatDuration, formatNumber, formatPercent, formatTime, relativeTime, shortId,
} from '../lib/format';
import type {
  AdapterInfo, AgentRoleInfo, ApprovalRecord, AssetNode, CampusPayload, DashboardSnapshot, HealthPayload,
  JobRecord, TaskRunResultWithTime,
} from '../types';

type ApprovalsPayload = {
  stats: { pending: number; requests: number; guardrail_enabled: boolean };
  approvals: ApprovalRecord[];
};
type IncidentsPayload = { count: number; chains: Array<{ qualifies_as_apt?: boolean }> };
type AlertsPayload = { count: number; stats: { alerts_total: number; review_used_today: number; review_budget: number } };
type JobsPayload = { count: number; jobs: JobRecord[] };
type TasksPayload = { count: number; tasks: TaskRunResultWithTime[] };
type AuditVerify = { consistent: boolean; records?: number; tampered?: unknown[] };
type AssetSnapshot = { items: AssetNode[]; total: number; fetchedAt: number; partial: boolean };

const ACTIVE_STATES = new Set(['pending', 'scheduled', 'running', 'waiting_critic']);

function runTone(run?: TaskRunResultWithTime): [Tone, string] {
  if (!run) return ['neutral', '无执行记录'];
  if (run.needs_human || run.state === 'waiting_human') return ['warning', '待复核'];
  if (run.state === 'failed' || run.state === 'timeout' || run.state === 'degraded') return ['danger', taskStateLabel(run.state)];
  if (ACTIVE_STATES.has(run.state)) return ['info', taskStateLabel(run.state)];
  if (run.state === 'succeeded') return ['success', '已完成'];
  return ['neutral', taskStateLabel(run.state)];
}

async function fetchAllAssets(): Promise<AssetSnapshot> {
  const limit = 1000;
  const max = 20_000;
  const first = await api.assets({ limit, offset: 0 }) as { count: number; assets: AssetNode[] };
  const total = Number(first.count ?? first.assets?.length ?? 0);
  let items = first.assets ?? [];
  for (let offset = limit; offset < Math.min(total, max); offset += limit) {
    const page = await api.assets({ limit, offset }) as { assets?: AssetNode[] };
    const next = page.assets ?? [];
    if (!next.length) break;
    items = items.concat(next);
  }
  return { items, total, fetchedAt: Date.now(), partial: total > max };
}

type TodoItem = { key: string; tone: Tone; title: string; desc?: string; meta?: string; to: string; cta: string };

export default function DashboardView({ can, health, healthFailed }: {
  can: (key: string) => boolean;
  health: HealthPayload | null;
  healthFailed: boolean;
}) {
  const canAssets = can('assets');
  const canApprovals = can('approvals');
  const canAgentTasks = can('agent_tasks');
  const canAudit = can('audit');
  const canIncidents = can('incidents');
  const canAlerts = can('alerts');
  const canJobs = can('tasks');

  const [autoRefresh, setAutoRefresh] = useState(true);
  const [revision, setRevision] = useState(0);
  const [refreshing, setRefreshing] = useState(false);
  const manualRefresh = useRef(false);

  const [snapshot, setSnapshot] = useState<DashboardSnapshot>();
  const [agents, setAgents] = useState<AgentRoleInfo[]>();
  const [adapters, setAdapters] = useState<AdapterInfo[]>();
  const [runs, setRuns] = useState<TaskRunResultWithTime[]>();
  // /tasks 的 count 是进程内总量，tasks 数组只含最近 50 条。
  const [runsTotal, setRunsTotal] = useState<number>();
  const [approvals, setApprovals] = useState<ApprovalsPayload>();
  const [incidents, setIncidents] = useState<IncidentsPayload>();
  const [alerts, setAlerts] = useState<AlertsPayload>();
  const [jobs, setJobs] = useState<JobsPayload>();
  const [auditVerify, setAuditVerify] = useState<AuditVerify>();
  const [auditCheckedAt, setAuditCheckedAt] = useState<Date>();
  const [assets, setAssets] = useState<AssetSnapshot>();
  const [assetError, setAssetError] = useState(false);
  const [campus, setCampus] = useState<CampusPayload>();
  const [campusError, setCampusError] = useState(false);
  const [degraded, setDegraded] = useState<string[]>([]);
  const [updatedAt, setUpdatedAt] = useState<Date>();
  // 与 updatedAt 分开：失败时只推进「最近尝试」，避免用新时间戳暗示数据是新的。
  const [attemptedAt, setAttemptedAt] = useState<Date>();
  const [sourcesOpen, setSourcesOpen] = useState(false);

  useEffect(() => {
    let active = true;
    Promise.allSettled([api.agents(), api.adapters()]).then(([agentResult, adapterResult]) => {
      if (!active) return;
      if (agentResult.status === 'fulfilled') setAgents((agentResult.value as { roles: AgentRoleInfo[] }).roles);
      if (adapterResult.status === 'fulfilled') setAdapters((adapterResult.value as { adapters: AdapterInfo[] }).adapters);
    });
    return () => { active = false; };
  }, []);

  useEffect(() => {
    let active = true;
    let inFlight = false;
    const manual = manualRefresh.current;
    if (manual) setRefreshing(true);
    async function load() {
      if (inFlight) return;
      inFlight = true;
      const failed: string[] = [];
      const [snapshotResult, runsResult, approvalsResult, incidentsResult, alertsResult, jobsResult] =
        await Promise.allSettled([
          api.dashboard(),
          canAgentTasks ? api.tasks() : Promise.resolve(null),
          canApprovals ? api.approvals(true) : Promise.resolve(null),
          canIncidents ? api.incidents() : Promise.resolve(null),
          canAlerts ? api.alerts() : Promise.resolve(null),
          canJobs ? api.jobs(50, 0) : Promise.resolve(null),
        ]);
      if (!active) return;

      if (snapshotResult.status === 'fulfilled') setSnapshot(snapshotResult.value as DashboardSnapshot);
      else failed.push('运行快照');

      if (canAgentTasks) {
        if (runsResult.status === 'fulfilled' && runsResult.value) {
          const payload = runsResult.value as TasksPayload;
          setRuns(payload.tasks ?? []);
          setRunsTotal(payload.count ?? payload.tasks?.length ?? 0);
        } else if (runsResult.status === 'rejected') failed.push('智能体任务');
      }
      if (canApprovals) {
        if (approvalsResult.status === 'fulfilled' && approvalsResult.value) setApprovals(approvalsResult.value as ApprovalsPayload);
        else if (approvalsResult.status === 'rejected') failed.push('处置审批');
      }
      if (canIncidents) {
        if (incidentsResult.status === 'fulfilled' && incidentsResult.value) setIncidents(incidentsResult.value as IncidentsPayload);
        else if (incidentsResult.status === 'rejected') failed.push('关联事件');
      }
      if (canAlerts) {
        if (alertsResult.status === 'fulfilled' && alertsResult.value) setAlerts(alertsResult.value as AlertsPayload);
        else if (alertsResult.status === 'rejected') failed.push('检测告警');
      }
      if (canJobs) {
        if (jobsResult.status === 'fulfilled' && jobsResult.value) setJobs(jobsResult.value as JobsPayload);
        else if (jobsResult.status === 'rejected') failed.push('后台作业');
      }

      setDegraded(failed);
      setAttemptedAt(new Date());
      if (!failed.length) setUpdatedAt(new Date());
      inFlight = false;
      if (manualRefresh.current) { manualRefresh.current = false; setRefreshing(false); }
    }
    void load();
    const timer = window.setInterval(() => {
      if (!document.hidden && autoRefresh) void load();
    }, 15_000);
    return () => { active = false; window.clearInterval(timer); };
  }, [revision, autoRefresh, canAgentTasks, canApprovals, canIncidents, canAlerts, canJobs]);

  useEffect(() => {
    if (!canAudit) return;
    let active = true;
    api.auditVerify().then((data) => {
      if (active) { setAuditVerify(data as AuditVerify); setAuditCheckedAt(new Date()); }
    }).catch(() => { if (active) setAuditVerify(undefined); });
    return () => { active = false; };
  }, [canAudit, revision]);

  useEffect(() => {
    if (!canAssets) return;
    let active = true;
    let inFlight = false;
    async function load() {
      if (inFlight) return;
      inFlight = true;
      try {
        const data = await fetchAllAssets();
        if (active) { setAssets(data); setAssetError(false); }
      } catch {
        if (active) setAssetError(true);
      } finally {
        inFlight = false;
      }
    }
    void load();
    const timer = window.setInterval(() => {
      if (!document.hidden && autoRefresh) void load();
    }, 60_000);
    return () => { active = false; window.clearInterval(timer); };
  }, [canAssets, autoRefresh, revision]);

  useEffect(() => {
    if (canAssets) return;
    let active = true;
    let inFlight = false;
    async function load() {
      if (inFlight) return;
      inFlight = true;
      try {
        const data = await api.campus() as CampusPayload;
        if (active) { setCampus(data); setCampusError(false); }
      } catch {
        if (active) setCampusError(true);
      } finally {
        inFlight = false;
      }
    }
    void load();
    const timer = window.setInterval(() => {
      if (!document.hidden && autoRefresh) void load();
    }, 60_000);
    return () => { active = false; window.clearInterval(timer); };
  }, [canAssets, autoRefresh, revision]);

  const summary = useMemo(() => assets ? summarizeAssets(assets.items) : undefined, [assets]);
  const coverage = summary
    ? {
      total: summary.total,
      registered: summary.registered,
      shadow: summary.shadow,
      identified: summary.identified,
      needsReview: summary.needsReview,
    }
    : campus
      ? {
        total: campus.total,
        registered: campus.registered,
        shadow: campus.shadow,
        identified: campus.identified,
        needsReview: campus.needs_review,
      }
      : undefined;
  const graph = snapshot?.graph;
  const healthy = health?.status === 'ok' && !healthFailed;

  const sortedRuns = useMemo(
    () => [...(runs ?? [])].sort((a, b) => Date.parse(b.started_at) - Date.parse(a.started_at)),
    [runs],
  );
  const latestByRole = useMemo(() => {
    const map = new Map<string, TaskRunResultWithTime>();
    for (const run of sortedRuns) {
      const role = run.agent_role;
      if (role && !map.has(role)) map.set(role, run);
    }
    return map;
  }, [sortedRuns]);

  const processRuns = sortedRuns.length;
  const runningRuns = sortedRuns.filter((run) => ACTIVE_STATES.has(run.state)).length;
  const waitingRuns = sortedRuns.filter((run) => run.needs_human || run.state === 'waiting_human').length;
  const failedRuns = sortedRuns.filter((run) => ['failed', 'timeout', 'degraded'].includes(run.state)).length;

  const failedJobs = (jobs?.jobs ?? []).filter((job) => job.state === 'failed');
  const pendingApprovals = approvals?.approvals ?? [];
  const pendingCount = approvals?.stats.pending ?? pendingApprovals.length;
  const reviewRuns = sortedRuns.filter((run) => run.needs_human || run.state === 'waiting_human');
  const todoTotal = pendingCount + reviewRuns.length + failedJobs.length + (summary?.shadow ?? 0) + (summary?.needsReview ?? 0);

  const hiddenApprovals = Math.max(0, pendingApprovals.length - 3);
  const todo: TodoItem[] = [];
  if (canApprovals) {
    for (const item of pendingApprovals.slice(0, 3)) {
      todo.push({
        key: item.request_id,
        tone: item.level === 'L3' ? 'danger' : 'warning',
        title: `${item.level} · ${playbookLabel(item.playbook)}`,
        desc: item.reason || '处置请求等待人工签核',
        meta: relativeTime(item.created_at),
        to: '/approvals',
        cta: '审批',
      });
    }
  }
  if (canAgentTasks && reviewRuns.length) {
    const first = reviewRuns[0];
    todo.push({
      key: 'agent-review',
      tone: 'warning',
      title: `智能体任务待复核 ${reviewRuns.length} 条`,
      desc: `${taskTypeLabel(first.type)} · ${roleLabel(first.agent_role)}`,
      meta: relativeTime(first.started_at),
      to: '/tasks',
      cta: '复核',
    });
  }
  if (canJobs && failedJobs.length) {
    const first = failedJobs[0];
    todo.push({
      key: 'failed-jobs',
      tone: 'danger',
      title: `后台作业失败 ${failedJobs.length} 条`,
      desc: first.error || '请在任务与作业中查看失败原因',
      meta: relativeTime((first.updated_at ?? first.created_at) * 1000),
      to: '/tasks',
      cta: '查看',
    });
  }
  if (canAssets && summary?.shadow) {
    todo.push({
      key: 'shadow-assets',
      tone: 'warning',
      title: `影子资产 ${summary.shadow} 台待核实`,
      desc: '来自台账差分与扫描差分',
      meta: '资产测绘',
      to: '/assets?status=shadow',
      cta: '核实',
    });
  }
  if (canAssets && summary?.needsReview) {
    todo.push({
      key: 'review-assets',
      tone: 'warning',
      title: `识别结果待确认 ${summary.needsReview} 台`,
      desc: '置信度不足或关键资产需人工复核',
      meta: '资产测绘',
      to: '/assets?review=1',
      cta: '复核',
    });
  }

  const graphRows: DistributionRow[] = graph
    ? Object.entries(graph.by_label ?? {})
      .map(([key, value]) => ({ key, label: graphLabel(key), value }))
      .sort((a, b) => b.value - a.value)
    : [];

  const assetCount = summary?.total ?? graph?.by_label?.Asset;
  const shadowShare = summary && summary.total ? summary.shadow / summary.total : null;

  const secondTile = (() => {
    if (canAssets) {
      return {
        label: '影子资产',
        value: summary ? formatNumber(summary.shadow) : '—',
        sub: summary ? `占监测资产 ${formatPercent(shadowShare)} · 台账与扫描差分` : '正在读取资产快照',
        tone: (summary?.shadow ? 'warning' : 'neutral') as Tone,
        to: '/assets?status=shadow',
      };
    }
    if (canAlerts) {
      return {
        label: '检测告警',
        value: alerts ? formatNumber(alerts.stats.alerts_total) : '—',
        sub: alerts ? `今日复核 ${alerts.stats.review_used_today} / ${alerts.stats.review_budget}` : '正在读取检测结果',
        tone: (alerts?.stats.alerts_total ? 'danger' : 'neutral') as Tone,
        to: '/risks',
      };
    }
    if (canIncidents) {
      const apt = incidents?.chains.filter((chain) => chain.qualifies_as_apt).length ?? 0;
      return {
        label: '关联事件',
        value: incidents ? formatNumber(incidents.count) : '—',
        sub: incidents ? `满足 APT 判定 ${apt} 条` : '正在读取关联结果',
        tone: (incidents?.count ? 'danger' : 'neutral') as Tone,
        to: '/risks',
      };
    }
    return {
      label: '图谱关系',
      value: graph ? formatNumber(graph.edges) : '—',
      sub: graph ? `实体 ${formatNumber(graph.nodes)} 个` : '正在读取图谱快照',
      tone: 'neutral' as Tone,
      to: undefined,
    };
  })();

  const fourthTile = (() => {
    if (canAgentTasks) {
      return {
        label: '智能体任务',
        value: runs ? formatNumber(runsTotal ?? processRuns) : '—',
        sub: runs
          ? `运行中 ${runningRuns} · 待复核 ${waitingRuns} · 失败 ${failedRuns}（基于最近 ${formatNumber(processRuns)} 条）`
          : '正在读取运行记录',
        tone: (failedRuns ? 'danger' : waitingRuns ? 'warning' : 'neutral') as Tone,
        to: '/tasks',
      };
    }
    if (canAudit) {
      return {
        label: '审计记录',
        value: snapshot?.audit ? formatNumber(snapshot.audit.records) : '—',
        sub: auditVerify ? (auditVerify.consistent ? '审计链一致' : '审计链存在异常') : '审计链待校验',
        tone: (auditVerify && !auditVerify.consistent ? 'danger' : 'neutral') as Tone,
        to: '/audit',
      };
    }
    if (canJobs) {
      const activeJobs = (jobs?.jobs ?? []).filter((job) => job.state === 'queued' || job.state === 'running').length;
      return {
        label: '后台作业',
        value: jobs ? formatNumber(activeJobs) : '—',
        sub: jobs ? `累计 ${formatNumber(jobs.count)} 条 · 失败 ${failedJobs.length}` : '正在读取作业队列',
        tone: (failedJobs.length ? 'danger' : activeJobs ? 'info' : 'neutral') as Tone,
        to: '/tasks',
      };
    }
    return {
      label: '值守角色',
      value: agents ? formatNumber(agents.length) : formatNumber(snapshot?.agents?.count),
      sub: `数据源 ${formatNumber(adapters?.length ?? snapshot?.adapters?.count)} 类 · 任务明细需权限`,
      tone: 'neutral' as Tone,
      to: undefined,
    };
  })();

  const runStatusFor = (role: string): [Tone, string] => {
    if (!canAgentTasks) return ['neutral', '明细受限'];
    const last = latestByRole.get(role);
    if (!last) return ['neutral', '无执行记录'];
    return runTone(last);
  };

  return (
    <>
      <PageHeading
        title="监测总览"
        description="智能体持续巡检全校资产，自动发现风险并按授权级别推送处置；人工只在审批与复核环节介入。"
        action={
          <div className="page-heading-actions">
            <span className="switch-label">自动刷新</span>
            <Switch size="small" aria-label="自动刷新" checked={autoRefresh} onChange={setAutoRefresh} />
            <Button icon={<Icon name="refresh" size={15} />} loading={refreshing}
              onClick={() => { manualRefresh.current = true; setRevision((value) => value + 1); }}>
              刷新
            </Button>
          </div>
        }
      />

      <div className="status-strip">
        <StatusLabel tone={healthy ? 'success' : healthFailed ? 'danger' : 'warning'}>
          {healthy ? '平台运行正常' : healthFailed ? '平台服务异常' : '平台状态检查中'}
        </StatusLabel>
        <span className="strip-sep" aria-hidden="true" />
        <span>智能体<strong>{formatNumber(agents?.length ?? snapshot?.agents?.count)}</strong> 个角色</span>
        <span>数据源<strong>{formatNumber(adapters?.length ?? snapshot?.adapters?.count)}</strong> 类</span>
        {canAgentTasks && <span>本进程任务<strong>{runs ? formatNumber(runsTotal ?? processRuns) : '—'}</strong> 条{processRuns < (runsTotal ?? 0) ? `（窗口 ${formatNumber(processRuns)}）` : ''}</span>}
        <span>图谱<strong>{formatNumber(graph?.nodes)}</strong> 节点</span>
        <span>
          {degraded.length ? '最近成功刷新' : '最近刷新'}
          <strong>{updatedAt ? formatTime(updatedAt) : '—'}</strong>
          {degraded.length > 0 && attemptedAt ? `（最近尝试 ${formatTime(attemptedAt)}）` : ''}
        </span>
        <div className="strip-right">
          <span>{autoRefresh ? '每 15 秒自动刷新' : '已暂停自动刷新'}</span>
        </div>
      </div>

      {degraded.length > 0 && (
        <InlineNote tone="warning">
          部分数据暂不可用：{degraded.join('、')}。已显示最近一次成功获取的数据。
          <Button type="link" size="small" onClick={() => { manualRefresh.current = true; setRevision((value) => value + 1); }}>
            重试
          </Button>
        </InlineNote>
      )}

      <div className="stat-grid">
        <StatTile
          label="监测资产"
          value={assetCount != null ? formatNumber(assetCount) : '—'}
          sub={canAssets && summary
            ? `楼宇 ${summary.buildingCount} · 分区 ${summary.zoneCount} · 空间 ${formatNumber(graph?.by_label?.Space)}`
            : `空间 ${formatNumber(graph?.by_label?.Space)} · 端口 ${formatNumber(graph?.by_label?.SwitchPort)} · 组织 ${formatNumber(graph?.by_label?.Organization)}`}
          to={canAssets ? '/assets' : undefined}
        />
        <StatTile label={secondTile.label} value={secondTile.value} sub={secondTile.sub} tone={secondTile.tone} to={secondTile.to} />
        <StatTile
          label="待处理事项"
          value={todoTotal ? formatNumber(todoTotal) : '0'}
          sub={todoTotal
            ? [pendingCount ? `待审批 ${pendingCount}` : '', reviewRuns.length ? `待复核任务 ${reviewRuns.length}` : '', failedJobs.length ? `失败作业 ${failedJobs.length}` : '', summary?.shadow ? `影子资产 ${summary.shadow}` : '', summary?.needsReview ? `待复核资产 ${summary.needsReview}` : ''].filter(Boolean).join(' · ')
            : '当前没有需要人工处理的事项'}
          tone={todoTotal ? (pendingCount || failedJobs.length ? 'danger' : 'warning') : 'success'}
          to={canApprovals ? '/approvals' : canAssets ? '/assets' : undefined}
        />
        <StatTile label={fourthTile.label} value={fourthTile.value} sub={fourthTile.sub} tone={fourthTile.tone} to={fourthTile.to} />
      </div>

      <div className="dash-grid">
        {!canAssets && campusError ? (
          <Panel
            className="span-8"
            title="监测范围"
            subtitle={graph ? `图谱实体 ${formatNumber(graph.nodes)} 个 · 关系 ${formatNumber(graph.edges)} 条` : '正在读取监测范围'}
          >
            {graph ? (
              <BarList rows={graphRows} total={graph.nodes} unit="个" empty="暂无图谱实体" />
            ) : <Skeleton active paragraph={{ rows: 6 }} />}
          </Panel>
        ) : (
          <CampusSandbox
            className="span-8"
            assets={canAssets ? assets?.items : undefined}
            campus={canAssets ? undefined : campus}
            coverage={coverage}
            loading={canAssets ? (!assets && !assetError) : (!campus && !campusError)}
            error={canAssets ? assetError : campusError}
            fetchedAt={assets?.fetchedAt ?? (campus ? Date.parse(campus.generated_at) : undefined)}
            partial={assets?.partial}
            approvalRequests={approvals?.approvals}
          />
        )}

        <Panel
          className="span-4"
          title="待处理"
          subtitle={todoTotal ? `${formatNumber(todoTotal)} 项需要人工关注` : '当前没有待处理事项'}
          extra={<Link to={canApprovals ? '/approvals' : canAssets ? '/assets' : '/dashboard'}>查看</Link>}
        >
          {todo.length ? (
            <>
              <ul className="todo-list">
                {todo.map((item) => (
                  <li key={item.key}>
                    <StatusLabel tone={item.tone} />
                    <div className="todo-main">
                      <strong>{item.title}</strong>
                      {item.desc && <p>{item.desc}</p>}
                    </div>
                    <div className="todo-meta">
                      <span>{item.meta}</span>
                      <Link className="todo-link" to={item.to}>{item.cta}</Link>
                    </div>
                  </li>
                ))}
              </ul>
              {hiddenApprovals > 0 && <p className="todo-more">另有 {formatNumber(hiddenApprovals)} 条审批未在此列出。</p>}
            </>
          ) : (
            <EmptyState title="当前没有待处理事项" description={`最近检查 ${attemptedAt ?? updatedAt ? formatTime(attemptedAt ?? updatedAt) : '—'}。审批、影子资产与失败作业会在这里出现。`} />
          )}
        </Panel>
      </div>

      <div className="dash-grid">
        <Panel
          className="span-8"
          title="智能体值守"
          subtitle={`${agents?.length ?? snapshot?.agents?.count ?? '—'} 个角色 · ${canAgentTasks ? '按任务契约与 SLA 执行' : '执行状态需任务权限，当前展示职责与 SLA'}`}
          extra={canAgentTasks ? <Link to="/tasks">运行记录</Link> : undefined}
          bodyClassName="is-flush"
        >
          {agents ? (
            <ul className="roster">
              {agents.map((agent) => {
                const [tone, label] = runStatusFor(agent.role);
                const last = latestByRole.get(agent.role);
                return (
                  <li key={agent.role}>
                    <div className="roster-role">
                      <strong>{roleLabel(agent.role)}</strong>
                      <small>{agent.alias}</small>
                    </div>
                    <div className="roster-duty" title={agent.responsibilities.join('；')}>
                      {agent.responsibilities[0] ?? '—'}
                    </div>
                    <div className="roster-sla" title={agentSlaText(agent.sla)}>{agentSlaText(agent.sla)}</div>
                    <div className="roster-last">
                      <StatusLabel tone={tone}>{label}</StatusLabel>
                      <small>{canAgentTasks
                        ? last ? `${relativeTime(last.started_at)} · ${taskTypeLabel(last.type)}` : '本进程暂无任务'
                        : '需任务权限'}</small>
                    </div>
                  </li>
                );
              })}
            </ul>
          ) : <div className="roster-loading"><Skeleton active paragraph={{ rows: 4 }} /></div>}
        </Panel>

        <Panel
          className="span-4"
          title="平台状态"
          subtitle="核心服务与注册表"
          extra={<Button type="link" size="small" onClick={() => setSourcesOpen(true)}>数据源清单</Button>}
        >
          <ul className="service-list">
            <li><span>核心服务</span><StatusLabel tone={healthy ? 'success' : 'danger'}>{healthy ? '正常' : '异常'}</StatusLabel></li>
            <li><span>图数据库</span><StatusLabel tone={graph ? 'success' : 'warning'}>{graph ? `${formatNumber(graph.nodes)} 节点` : '不可用'}</StatusLabel></li>
            <li><span>事件总线</span><StatusLabel tone={health?.bus ? 'success' : 'warning'}>{health?.bus ? '已连接' : '未知'}</StatusLabel></li>
            <li><span>智能体角色</span><StatusLabel tone="neutral">{formatNumber(agents?.length ?? snapshot?.agents?.count)} 个</StatusLabel></li>
            <li><span>服务版本</span><StatusLabel tone="neutral">{health ? `v${health.version}` : '—'}</StatusLabel></li>
            {canAudit && (
              <li><span>审计链</span><StatusLabel tone={auditVerify ? (auditVerify.consistent ? 'success' : 'danger') : 'neutral'}>
                {auditVerify ? (auditVerify.consistent ? `一致 · ${auditCheckedAt ? formatTime(auditCheckedAt) : ''}` : '异常') : '待校验'}
              </StatusLabel></li>
            )}
          </ul>
          {canAudit && snapshot?.audit && (
            <div className="service-note">
              <InlineNote tone={auditVerify && !auditVerify.consistent ? 'danger' : 'neutral'}>
                累计 {formatNumber(snapshot.audit.records)} 条审计记录
                {snapshot.audit.merkle_root ? ` · Merkle ${shortId(snapshot.audit.merkle_root, 10, 4)}` : ''}
              </InlineNote>
            </div>
          )}
          <div className="source-preview">
            <div className="source-preview-head">
              <span>数据接入</span>
              <span>{formatNumber(adapters?.length ?? snapshot?.adapters?.count)} 类</span>
            </div>
            <ul className="source-preview-list">
              {(adapters ?? []).map((adapter) => (
                <li key={adapter.source_index} title={`${adapter.title} · ${adapter.protocols.join(' / ')}`}>
                  <span className="source-index">{String(adapter.source_index).padStart(2, '0')}</span>
                  <span className="source-name">{adapter.title}</span>
                </li>
              ))}
            </ul>
            <Button type="link" size="small" onClick={() => setSourcesOpen(true)}>查看完整清单</Button>
          </div>
        </Panel>
      </div>

      {sortedRuns.length > 0 && (
        <div className="dash-grid">
          <Panel
            className="span-12"
            title="最近智能体运行"
            subtitle={`最近 ${Math.min(sortedRuns.length, 5)} 条 · 窗口内 ${formatNumber(sortedRuns.length)} 条${runsTotal != null ? ` · 进程内共 ${formatNumber(runsTotal)} 条` : ''}`}
            extra={<Link to="/tasks">查看全部</Link>}
            bodyClassName="is-flush"
          >
            <Table<TaskRunResultWithTime>
              rowKey="task_id"
              size="middle"
              pagination={false}
              dataSource={sortedRuns.slice(0, 5)}
              scroll={{ x: 760 }}
              columns={[
                {
                  title: '任务',
                  render: (_, run) => (
                    <div className="cell-stack">
                      <span className="cell-primary">{taskTypeLabel(run.type)}</span>
                      <span className="cell-secondary">{shortId(run.task_id, 10, 6)}</span>
                    </div>
                  ),
                },
                { title: '执行角色', render: (_, run) => roleLabel(run.agent_role) },
                {
                  title: '状态',
                  render: (_, run) => {
                    const [tone, label] = runTone(run);
                    return <StatusLabel tone={tone}>{label}</StatusLabel>;
                  },
                },
                { title: '开始时间', render: (_, run) => formatDateTime(run.started_at) },
                { title: '耗时', render: (_, run) => formatDuration(run.duration_ms) },
                { title: '步骤', render: (_, run) => run.steps.length },
                { title: '复核', render: (_, run) => run.critic ? (run.critic.agree ? '一致' : '有分歧') : '—' },
              ]}
            />
          </Panel>
        </div>
      )}

      <Drawer title="数据接入" open={sourcesOpen} onClose={() => setSourcesOpen(false)} width="min(760px, 100vw)">
        <InlineNote tone="info">
          下列为平台已注册的数据源类别。具体连接状态以部署配置与采集器探活为准。
        </InlineNote>
        <Table<AdapterInfo>
          rowKey="source_index"
          size="small"
          pagination={false}
          dataSource={adapters ?? []}
          scroll={{ x: 680 }}
          columns={[
            { title: '序号', dataIndex: 'source_index', width: 56 },
            {
              title: '数据源',
              render: (_, adapter) => (
                <div className="cell-stack">
                  <span className="cell-primary">{adapter.title}</span>
                  <span className="cell-secondary">{adapter.name}</span>
                </div>
              ),
            },
            { title: '协议', render: (_, adapter) => adapter.protocols.join(' · ') },
            { title: '监控用途', dataIndex: 'purpose' },
          ]}
        />
      </Drawer>
    </>
  );
}
