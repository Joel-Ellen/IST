import { useCallback, useEffect, useMemo, useState } from 'react';
import { Alert, App as AntdApp, Button, Drawer, Segmented, Skeleton, Table, Tabs } from 'antd';
import { Link } from 'react-router-dom';
import { api } from '../api/client';
import {
  EmptyState, Icon, InlineNote, MonoId, PageHeading, Panel, StatTile, StatusLabel, type Tone,
} from '../components/Workspace';
import {
  escalationLabel, jobStateLabels, roleLabel, taskStateLabel, taskTypeLabel,
} from '../lib/labels';
import { epochSeconds, formatDateTime, formatDuration, formatNumber, relativeTime, shortId } from '../lib/format';
import type { JobRecord, TaskRunResultWithTime } from '../types';

const ACTIVE_STATES = new Set(['pending', 'scheduled', 'running', 'waiting_critic']);

function stateTone(state: string, needsHuman?: boolean): Tone {
  if (needsHuman || state === 'waiting_human') return 'warning';
  if (state === 'succeeded' || state === 'success') return 'success';
  if (state === 'failed' || state === 'timeout' || state === 'degraded' || state === 'error') return 'danger';
  if (ACTIVE_STATES.has(state)) return 'info';
  return 'neutral';
}

function jobTone(state: string): Tone {
  if (state === 'failed') return 'danger';
  if (state === 'succeeded') return 'success';
  if (state === 'running') return 'info';
  if (state === 'queued') return 'warning';
  return 'neutral';
}

export default function TaskView({ canAgentTasks, canJobs, canAssets }: { canAgentTasks: boolean; canJobs: boolean; canAssets: boolean }) {
  const tabs = [
    ...(canAgentTasks ? [{ key: 'agents', label: '智能体任务' }] : []),
    ...(canJobs ? [{ key: 'jobs', label: '后台作业' }] : []),
  ];
  const [tab, setTab] = useState(tabs[0]?.key ?? '');
  const [revision, setRevision] = useState(0);

  if (!tabs.length) {
    return <Alert type="warning" showIcon message="当前角色无权查看任务与作业" description="如需访问，请联系平台管理员分配权限。" />;
  }

  return (
    <>
      <PageHeading
        title="任务与作业"
        description={canAgentTasks && canJobs
          ? '查看智能体任务运行轨迹、critic 复核结论与后台作业状态。'
          : canAgentTasks ? '查看智能体任务运行轨迹与 critic 复核结论。' : '查看后台作业队列、重试与失败原因。'}
        action={<Button icon={<Icon name="refresh" size={15} />} onClick={() => setRevision((value) => value + 1)}>刷新</Button>}
      />
      {tabs.length > 1 && <Tabs activeKey={tab} onChange={setTab} items={tabs} />}
      {tab === 'agents' && canAgentTasks
        ? <AgentRuns revision={revision} canAssets={canAssets} />
        : canJobs ? <Jobs revision={revision} canAssets={canAssets} /> : null}
    </>
  );
}

function AgentRuns({ revision, canAssets }: { revision: number; canAssets: boolean }) {
  const [runs, setRuns] = useState<TaskRunResultWithTime[]>();
  // 后端 /tasks 的 count 是进程内总量，tasks 数组只给最近 50 条；两者必须分开记，
  // 否则「本进程运行」会把截断后的条数当成总量。
  const [runsTotal, setRunsTotal] = useState<number>();
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [filter, setFilter] = useState<'all' | 'review' | 'failed'>('all');
  const [selected, setSelected] = useState<TaskRunResultWithTime>();
  const [detailLoading, setDetailLoading] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const data = await api.tasks() as { tasks: TaskRunResultWithTime[]; count?: number };
      const list = [...(data.tasks ?? [])].sort((a, b) => Date.parse(b.started_at) - Date.parse(a.started_at));
      setRuns(list);
      setRunsTotal(data.count ?? list.length);
      setError('');
    } catch {
      setError('智能体任务读取失败，请检查服务连接或账号权限。');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
    const timer = window.setInterval(() => { if (!document.hidden) void load(); }, 10_000);
    return () => window.clearInterval(timer);
  }, [load, revision]);

  const stats = useMemo(() => {
    const list = runs ?? [];
    return {
      running: list.filter((run) => ACTIVE_STATES.has(run.state)).length,
      waiting: list.filter((run) => run.needs_human || run.state === 'waiting_human').length,
      failed: list.filter((run) => ['failed', 'timeout', 'degraded'].includes(run.state)).length,
    };
  }, [runs]);

  const visible = (runs ?? []).filter((run) => {
    if (filter === 'review') return run.needs_human || run.state === 'waiting_human';
    if (filter === 'failed') return ['failed', 'timeout', 'degraded'].includes(run.state);
    return true;
  });

  async function open(run: TaskRunResultWithTime) {
    setSelected(run);
    setDetailLoading(true);
    try {
      const detail = await api.task(run.task_id) as TaskRunResultWithTime;
      setSelected({ ...run, ...detail });
    } catch {
      // 列表数据仍可查看；详情接口失败时不阻断抽屉。
    } finally {
      setDetailLoading(false);
    }
  }

  return (
    <>
      <div className="stat-grid">
        <StatTile
          label="本进程运行"
          value={runsTotal == null ? '—' : formatNumber(runsTotal)}
          sub={runsTotal != null && runs && runsTotal > runs.length
            ? `编排器进程内总量 · 列表仅加载最近 ${formatNumber(runs.length)} 条`
            : '编排器进程内的任务记录'}
        />
        <StatTile label="执行中" value={runs ? formatNumber(stats.running) : '—'} sub="含已调度与等待复核" tone={stats.running ? 'info' : 'neutral'} />
        <StatTile label="待人工复核" value={runs ? formatNumber(stats.waiting) : '—'} sub="critic 分歧或需人工确认" tone={stats.waiting ? 'warning' : 'neutral'} />
        <StatTile label="失败 / 降级" value={runs ? formatNumber(stats.failed) : '—'} sub="需查看步骤与错误原因" tone={stats.failed ? 'danger' : 'neutral'} />
      </div>

      {error && <Alert className="workspace-alert" type="error" showIcon message={error} />}

      <Panel
        title="智能体任务"
        subtitle={runs
          ? `共 ${formatNumber(runsTotal ?? runs.length)} 条${runsTotal != null && runsTotal > runs.length ? ` · 列表为最近 ${formatNumber(runs.length)} 条` : ''} · 按开始时间倒序`
          : '正在读取运行记录'}
        extra={
          <Segmented
            size="small"
            value={filter}
            onChange={(value) => setFilter(value as typeof filter)}
            options={[{ label: '全部', value: 'all' }, { label: '待复核', value: 'review' }, { label: '失败', value: 'failed' }]}
          />
        }
        bodyClassName="is-flush"
      >
        {loading && !runs ? (
          <div className="panel-pad"><Skeleton active paragraph={{ rows: 6 }} /></div>
        ) : (
          <Table<TaskRunResultWithTime>
            rowKey="task_id"
            loading={loading}
            dataSource={visible}
            scroll={{ x: 860 }}
            pagination={{ pageSize: 20, hideOnSinglePage: true }}
            onRow={(run) => ({ onClick: () => void open(run), className: 'clickable-row' })}
            locale={{
              emptyText: (
                <EmptyState
                  title={filter === 'all' ? '尚无智能体任务' : '当前筛选下没有记录'}
                  description={filter === 'all'
                    ? '编排服务收到任务后，会在这里显示执行角色、步骤与复核结论。'
                    : '切换筛选条件查看其他运行记录。'}
                  action={filter === 'all' && canAssets ? <Link to="/assets">从资产测绘提交识别观测</Link> : undefined}
                />
              ),
            }}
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
                render: (_, run) => (
                  <StatusLabel tone={stateTone(run.state, run.needs_human)}>
                    {run.needs_human ? '待人工复核' : taskStateLabel(run.state)}
                  </StatusLabel>
                ),
              },
              { title: '开始时间', render: (_, run) => formatDateTime(run.started_at) },
              { title: '耗时', render: (_, run) => formatDuration(run.duration_ms) },
              { title: '步骤', render: (_, run) => run.steps.length },
              {
                title: '复核',
                render: (_, run) => run.critic
                  ? <StatusLabel tone={run.critic.agree ? 'success' : 'warning'}>{run.critic.agree ? '一致' : '有分歧'}</StatusLabel>
                  : <span className="cell-secondary">—</span>,
              },
              { title: '', width: 64, render: (_, run) => <Button type="link" size="small" onClick={(event) => { event.stopPropagation(); void open(run); }}>详情</Button> },
            ]}
          />
        )}
      </Panel>

      <Drawer
        title="任务详情"
        open={!!selected}
        onClose={() => setSelected(undefined)}
        width="min(720px, 100vw)"
      >
        {selected && (
          <>
            <div className="drawer-title-row">
              <div>
                <h3>{taskTypeLabel(selected.type)}</h3>
                <p><MonoId>{selected.task_id}</MonoId></p>
              </div>
              <StatusLabel tone={stateTone(selected.state, selected.needs_human)}>
                {selected.needs_human ? '待人工复核' : taskStateLabel(selected.state)}
              </StatusLabel>
            </div>

            {detailLoading && <Skeleton active paragraph={{ rows: 2 }} />}

            <div className="detail-grid">
              <Detail label="执行角色" value={roleLabel(selected.agent_role)} />
              <Detail label="优先级" value={selected.priority ?? '—'} />
              <Detail label="开始时间" value={formatDateTime(selected.started_at)} />
              <Detail label="结束时间" value={formatDateTime(selected.finished_at)} />
              <Detail label="耗时" value={formatDuration(selected.duration_ms)} />
              <Detail label="执行模式" value={selected.dry_run ? '模拟执行' : '实际执行'} />
              <Detail label="Trace" value={selected.trace_id ?? '—'} mono />
              <Detail label="检查点" value={selected.checkpoints?.length ? `${selected.checkpoints.length} 个` : selected.checkpoint_ids?.length ? `${selected.checkpoint_ids.length} 个` : '—'} />
            </div>

            {selected.critic && (
              <>
                <div className="section-title">复核结论</div>
                <InlineNote tone={selected.critic.agree ? 'success' : 'warning'}>
                  {selected.critic.agree ? '复核意见与执行结论一致。' : '复核意见与执行结论存在分歧。'}
                  {selected.critic.reasons?.length ? ` ${selected.critic.reasons.join('；')}` : ''}
                  {selected.critic.escalation ? ` 升级策略：${escalationLabel(selected.critic.escalation)}。` : ''}
                </InlineNote>
              </>
            )}

            <div className="section-title">执行步骤</div>
            {selected.steps?.length ? (
              <ol className="step-list">
                {selected.steps.map((step) => (
                  <li key={step.index}>
                    <span className="step-index">{String(step.index + 1).padStart(2, '0')}</span>
                    <div>
                      <div className="step-tool">{step.tool}</div>
                      {step.error && <p className="step-error">{step.error}</p>}
                    </div>
                    <div className="step-meta">
                      {step.simulated ? '模拟执行' : taskStateLabel(step.status)}<br />{formatDuration(step.duration_ms)}
                    </div>
                  </li>
                ))}
              </ol>
            ) : <p className="inline-empty">本次执行没有记录步骤。</p>}

            {!!selected.messages?.length && (
              <>
                <div className="section-title">执行说明</div>
                <ul className="message-list">
                  {selected.messages.map((message, index) => <li key={index}>{message}</li>)}
                </ul>
              </>
            )}
          </>
        )}
      </Drawer>
    </>
  );
}

function Jobs({ revision, canAssets }: { revision: number; canAssets: boolean }) {
  const { message, modal } = AntdApp.useApp();
  const [jobs, setJobs] = useState<JobRecord[]>();
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [selected, setSelected] = useState<JobRecord>();

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const data = await api.jobs(100, 0) as { jobs: JobRecord[] };
      setJobs(data.jobs ?? []);
      setError('');
    } catch {
      setError('后台作业读取失败，请检查服务连接或账号权限。');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
    const timer = window.setInterval(() => { if (!document.hidden) void load(); }, 5_000);
    return () => window.clearInterval(timer);
  }, [load, revision]);

  const stats = useMemo(() => {
    const list = jobs ?? [];
    return {
      queued: list.filter((job) => job.state === 'queued').length,
      running: list.filter((job) => job.state === 'running').length,
      succeeded: list.filter((job) => job.state === 'succeeded').length,
      failed: list.filter((job) => job.state === 'failed').length,
    };
  }, [jobs]);

  async function cancel(job: JobRecord) {
    try {
      await api.cancelJob(job.id);
      message.success('作业已取消。');
      await load();
    } catch {
      setError('取消失败：作业可能已开始执行。');
    }
  }

  function requestCancel(job: JobRecord) {
    modal.confirm({
      title: '取消后台作业？',
      content: `作业 ${shortId(job.id, 10, 6)} 将被取消；已开始执行的作业可能无法取消。`,
      okText: '取消作业',
      cancelText: '返回',
      okButtonProps: { danger: true },
      onOk: () => cancel(job),
    });
  }

  return (
    <>
      <div className="stat-grid">
        <StatTile label="排队中" value={jobs ? formatNumber(stats.queued) : '—'} sub="等待执行的工作项" tone={stats.queued ? 'warning' : 'neutral'} />
        <StatTile label="执行中" value={jobs ? formatNumber(stats.running) : '—'} sub="当前占用执行器" tone={stats.running ? 'info' : 'neutral'} />
        <StatTile label="已完成" value={jobs ? formatNumber(stats.succeeded) : '—'} sub="作业队列中的已完成数" tone={stats.succeeded ? 'success' : 'neutral'} />
        <StatTile label="失败" value={jobs ? formatNumber(stats.failed) : '—'} sub="需查看错误与重试记录" tone={stats.failed ? 'danger' : 'neutral'} />
      </div>

      {error && <Alert className="workspace-alert" type="error" showIcon message={error} />}

      <Panel
        title="后台作业"
        subtitle={jobs ? `最近 ${formatNumber(jobs.length)} 条 · 每 5 秒刷新` : '正在读取作业队列'}
        bodyClassName="is-flush"
      >
        {loading && !jobs ? (
          <div className="panel-pad"><Skeleton active paragraph={{ rows: 6 }} /></div>
        ) : (
          <Table<JobRecord>
            rowKey="id"
            loading={loading}
            dataSource={jobs ?? []}
            scroll={{ x: 820 }}
            pagination={{ pageSize: 20, hideOnSinglePage: true }}
            onRow={(job) => ({ onClick: () => setSelected(job), className: 'clickable-row' })}
            locale={{
              emptyText: (
                <EmptyState
                  title="暂无后台作业"
                  description="资产识别等异步任务提交后会进入作业队列。"
                  action={canAssets ? <Link to="/assets">前往资产测绘</Link> : undefined}
                />
              ),
            }}
            columns={[
              {
                title: '作业',
                render: (_, job) => (
                  <div className="cell-stack">
                    <span className="cell-primary">{taskTypeLabel(job.kind)}</span>
                    <span className="cell-secondary">{shortId(job.id, 10, 6)}</span>
                  </div>
                ),
              },
              { title: '类型', render: (_, job) => <MonoId>{job.kind}</MonoId> },
              {
                title: '状态',
                render: (_, job) => <StatusLabel tone={jobTone(job.state)}>{jobStateLabels[job.state] ?? job.state}</StatusLabel>,
              },
              { title: '尝试', render: (_, job) => `${job.attempts} / ${job.max_attempts}` },
              { title: '提交人', render: (_, job) => job.actor || '—' },
              { title: '提交时间', render: (_, job) => epochSeconds(job.created_at) },
              {
                title: '',
                width: 72,
                render: (_, job) => job.state === 'queued'
                  ? <Button danger size="small" onClick={(event) => { event.stopPropagation(); requestCancel(job); }}>取消</Button>
                  : <Button type="link" size="small" onClick={(event) => { event.stopPropagation(); setSelected(job); }}>详情</Button>,
              },
            ]}
          />
        )}
      </Panel>

      <Drawer title="作业详情" open={!!selected} onClose={() => setSelected(undefined)} width="min(680px, 100vw)">
        {selected && (
          <>
            <div className="drawer-title-row">
              <div>
                <h3>{taskTypeLabel(selected.kind)}</h3>
                <p><MonoId>{selected.id}</MonoId></p>
              </div>
              <StatusLabel tone={jobTone(selected.state)}>{jobStateLabels[selected.state] ?? selected.state}</StatusLabel>
            </div>
            <div className="detail-grid">
              <Detail label="状态" value={jobStateLabels[selected.state] ?? selected.state} />
              <Detail label="尝试次数" value={`${selected.attempts} / ${selected.max_attempts}`} />
              <Detail label="提交人" value={selected.actor || '—'} />
              <Detail label="提交时间" value={formatDateTime(selected.created_at * 1000)} />
              <Detail label="更新时间" value={selected.updated_at ? formatDateTime(selected.updated_at * 1000) : '—'} />
              <Detail label="最近状态" value={relativeTime((selected.updated_at ?? selected.created_at) * 1000)} />
            </div>
            {selected.error && (
              <>
                <div className="section-title">错误</div>
                <InlineNote tone="danger">{selected.error}</InlineNote>
              </>
            )}
            <div className="section-title">载荷</div>
            <pre className="code-block">{JSON.stringify(selected.payload ?? {}, null, 2)}</pre>
            <div className="section-title">结果</div>
            <pre className="code-block">{JSON.stringify(selected.result ?? null, null, 2)}</pre>
            {selected.state === 'queued' && (
              <Button danger onClick={() => requestCancel(selected)}>取消作业</Button>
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
