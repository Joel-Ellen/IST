import { useEffect, useMemo, useRef, useState } from 'react';
import { Button, Segmented, Select, Skeleton, Table } from 'antd';
import { api, newIdempotencyKey } from '../api/client';
import {
  EmptyState, Icon, InlineNote, PageHeading, Panel, StatTile, StatusLabel,
} from '../components/Workspace';
import { formatNumber } from '../lib/format';
import type { MetricItem } from '../types';

export default function ReportView({ canGenerate }: { canGenerate: boolean }) {
  const [metrics, setMetrics] = useState<MetricItem[]>([]);
  const [filter, setFilter] = useState<'all' | 'measured' | 'pending'>('all');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [submission, setSubmission] = useState<{ jobId?: string; error?: boolean }>();
  const requestKey = useRef('');
  // 验收月报需要能追溯历史周期，不能再固定取当前月。
  // 用「最近 24 个月」下拉而不是 DatePicker：只需 YYYY-MM，引 rc-picker 会多背约 100 KB。
  const [period, setPeriod] = useState(() =>
    new Intl.DateTimeFormat('sv-SE', { year: 'numeric', month: '2-digit' }).format(new Date()));
  const periodOptions = useMemo(() => {
    const now = new Date();
    return Array.from({ length: 24 }, (_, index) => {
      const month = new Date(now.getFullYear(), now.getMonth() - index, 1);
      const value = new Intl.DateTimeFormat('sv-SE', { year: 'numeric', month: '2-digit' }).format(month);
      return { value, label: value };
    });
  }, []);

  async function load() {
    setLoading(true);
    setError(false);
    try {
      const data = await api.metrics() as { metrics?: MetricItem[] };
      setMetrics(data.metrics ?? []);
    } catch {
      setError(true);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => { void load(); }, []);

  async function generate() {
    setSubmitting(true);
    setSubmission(undefined);
    try {
      requestKey.current ||= newIdempotencyKey();
      const result = await api.generateReport({
        report_type: 'metric_acceptance',
        async_mode: true,
        renderer: 'markdown',
        scope: { period },
        context: { period, metrics },
      }, requestKey.current) as { job_id?: string };
      requestKey.current = '';
      setSubmission({ jobId: result.job_id });
    } catch {
      setSubmission({ error: true });
    } finally {
      setSubmitting(false);
    }
  }

  const summary = useMemo(() => {
    const measured = metrics.filter((row) => row.actual != null);
    const passed = measured.filter((row) => row.passed === true);
    const failed = measured.filter((row) => row.passed === false);
    return { measured: measured.length, passed: passed.length, failed: failed.length, pending: metrics.length - measured.length };
  }, [metrics]);

  const rows = metrics.filter((row) => {
    if (filter === 'measured') return row.actual != null;
    if (filter === 'pending') return row.actual == null;
    return true;
  });

  return (
    <>
      <PageHeading
        title="验收指标"
        description="核对 19 项验收指标的测量值、阈值判定与验证方式；未打点项明确标注为待测量。"
        action={
          <div className="page-heading-actions">
            <Button icon={<Icon name="refresh" size={15} />} loading={loading} onClick={() => void load()}>刷新</Button>
            {canGenerate && (
              <Select
                aria-label="报告周期"
                value={period}
                options={periodOptions}
                onChange={setPeriod}
                disabled={submitting}
                style={{ width: 116 }}
              />
            )}
            {canGenerate && (
              <Button type="primary" loading={submitting} disabled={loading || error || !metrics.length} onClick={() => void generate()}>
                生成 {period} 验收月报
              </Button>
            )}
          </div>
        }
      />

      <div className="stat-grid">
        <StatTile label="指标总数" value={metrics.length ? formatNumber(metrics.length) : '—'} sub="验收台账中的全部指标" />
        <StatTile label="已测量" value={metrics.length ? formatNumber(summary.measured) : '—'} sub="已有实测值或测量记录" />
        <StatTile label="达到阈值" value={metrics.length ? formatNumber(summary.passed) : '—'} sub="按验收阈值判定通过" tone={summary.passed ? 'success' : 'neutral'} />
        <StatTile label="未达阈值" value={metrics.length ? formatNumber(summary.failed) : '—'} sub="需要补充验证或整改" tone={summary.failed ? 'danger' : 'neutral'} />
      </div>

      {error && <InlineNote tone="danger">无法更新验收指标，请检查服务连接或账号权限后重试。</InlineNote>}
      {submission && (
        <div className="panel-gap">
          <InlineNote tone={submission.error ? 'danger' : 'success'}>
            {submission.error
              ? '报告作业提交失败，请检查连接和权限。'
              : `报告作业已排队${submission.jobId ? `，作业编号 ${submission.jobId}` : ''}。可在任务与作业中查看进度。`}
          </InlineNote>
        </div>
      )}

      <Panel
        title="指标台账"
        subtitle={metrics.length ? `已测量 ${summary.measured} / ${metrics.length} 项 · 待测量 ${summary.pending} 项` : '正在读取指标台账'}
        extra={
          <Segmented
            size="small"
            value={filter}
            onChange={(value) => setFilter(value as typeof filter)}
            options={[{ label: '全部', value: 'all' }, { label: '已测量', value: 'measured' }, { label: '待测量', value: 'pending' }]}
          />
        }
        bodyClassName="is-flush"
      >
        {loading && !metrics.length ? (
          <div className="panel-pad"><Skeleton active paragraph={{ rows: 6 }} /></div>
        ) : (
          <Table<MetricItem>
            rowKey="id"
            loading={loading}
            dataSource={rows}
            scroll={{ x: 880 }}
            pagination={false}
            locale={{
              emptyText: (
                <EmptyState
                  title={filter === 'all' ? '暂无验收指标' : '当前筛选下没有指标'}
                  description={filter === 'all' ? '指标台账由平台观测模块维护。' : '切换到其他筛选条件查看。'}
                />
              ),
            }}
            expandable={{
              expandedRowRender: (row) => (
                <div className="acceptance-detail">
                  <div className="detail-grid">
                    <div className="detail-item">
                      <div className="detail-label">验证方式</div>
                      <div className="detail-value">{row.verification || '—'}</div>
                    </div>
                    <div className="detail-item">
                      <div className="detail-label">责任子系统</div>
                      <div className="detail-value">{row.subsystems?.join('、') || '—'}</div>
                    </div>
                    <div className="detail-item">
                      <div className="detail-label">里程碑</div>
                      <div className="detail-value">{row.milestone || '—'}</div>
                    </div>
                    <div className="detail-item">
                      <div className="detail-label">打点项</div>
                      <div className="detail-value">{row.instrumentation || '—'}</div>
                    </div>
                  </div>
                </div>
              ),
            }}
            columns={[
              { title: '编号', dataIndex: 'id', width: 72 },
              { title: '指标', dataIndex: 'name' },
              { title: '验收阈值', dataIndex: 'threshold', width: 150 },
              { title: '设计目标', dataIndex: 'design_target', width: 140 },
              {
                title: '实测值',
                dataIndex: 'actual',
                width: 110,
                render: (value: number | null) => value == null
                  ? <span className="cell-secondary">—</span>
                  : <span className="mono-inline">{formatNumber(value)}</span>,
              },
              {
                title: '阈值判定',
                width: 108,
                render: (_, row) => {
                  if (row.actual == null) return <StatusLabel tone="neutral">待测量</StatusLabel>;
                  if (row.passed == null) return <StatusLabel tone="neutral">待判定</StatusLabel>;
                  return <StatusLabel tone={row.passed ? 'success' : 'danger'}>{row.passed ? '达到阈值' : '未达阈值'}</StatusLabel>;
                },
              },
            ]}
          />
        )}
      </Panel>
    </>
  );
}
