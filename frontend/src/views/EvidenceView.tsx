import { useCallback, useEffect, useRef, useState } from 'react';
import { Alert, Button, Drawer, Form, Input, Select, Skeleton, Space, Table } from 'antd';
import { useSearchParams } from 'react-router-dom';
import { isAxiosError } from 'axios';
import { api } from '../api/client';
import {
  EmptyState, Icon, InlineNote, MonoId, PageHeading, Panel, StatusLabel,
} from '../components/Workspace';
import { formatDateTime } from '../lib/format';

type Evidence = {
  id: string;
  source: string;
  source_record_digest: string;
  classification: string;
  captured_at: string;
  registered_at: string;
  registered_by: string;
  sha256: string;
  integrity_verified: boolean;
  masking_backend: string;
  payload?: unknown;
};

const purposes = [
  { value: 'asset_identification', label: '资产识别核验' },
  { value: 'incident_investigation', label: '事件调查' },
  { value: 'audit', label: '审计复核' },
];

function errorMessage(error: unknown): string {
  if (isAxiosError(error) && error.response?.status === 409) return '证据内容冲突或摘要校验失败，请保留原记录并联系管理员。';
  if (isAxiosError(error) && error.response?.status === 404) return '该编号未登记，无法读取对应内容。';
  if (isAxiosError(error) && error.response?.status === 403) return '当前账号或查询用途没有访问权限。';
  return '操作失败，请检查输入、网络和服务状态。';
}

export default function EvidenceView({ role }: { role: string }) {
  const [params, setParams] = useSearchParams();
  const defaultPurpose = role === 'auditor' ? 'audit' : 'asset_identification';
  const purposeParam = params.get('purpose');
  // 查询用途进 URL：读取单条记录依赖 purpose 鉴权，刷新或分享链接后必须保持一致。
  const [purpose, setPurpose] = useState(
    purposes.some((item) => item.value === purposeParam) ? (purposeParam as string) : defaultPurpose,
  );
  const [revision, setRevision] = useState(0);
  const [records, setRecords] = useState<Evidence[]>([]);
  const [count, setCount] = useState(0);
  const [page, setPage] = useState(1);
  const [record, setRecord] = useState<Evidence>();
  const [loading, setLoading] = useState(false);
  const [reading, setReading] = useState(false);
  const [error, setError] = useState('');
  const [creating, setCreating] = useState(false);
  const [busy, setBusy] = useState(false);
  const [detailError, setDetailError] = useState('');
  const [form] = Form.useForm();
  const sequence = useRef(0);
  const detailSequence = useRef(0);
  const id = params.get('id') ?? '';

  const selectPurpose = useCallback((value: string) => {
    setPage(1);
    setPurpose(value);
    const next = new URLSearchParams(params);
    next.set('purpose', value);
    setParams(next, { replace: true });
  }, [params, setParams]);

  const openRecord = useCallback((recordId: string) => {
    const next = new URLSearchParams(params);
    if (recordId) next.set('id', recordId);
    else next.delete('id');
    next.set('purpose', purpose);
    setParams(next);
  }, [params, purpose, setParams]);

  const load = useCallback(async () => {
    const current = ++sequence.current;
    setLoading(true);
    setError('');
    try {
      const result = await api.evidence(purpose, (page - 1) * 20) as { records: Evidence[]; count: number };
      if (sequence.current === current) {
        setRecords(result.records ?? []);
        setCount(result.count ?? 0);
      }
    } catch (failure) {
      if (sequence.current === current) {
        // 保留最近一次成功获取的记录：证据库清空会被误读为「没有证据」，
        // 与 README 声明的「失败保留最近一次成功数据并显示降级提示」一致。
        setError(errorMessage(failure));
      }
    } finally {
      if (sequence.current === current) setLoading(false);
    }
  }, [purpose, page]);

  useEffect(() => {
    void load();
    return () => { sequence.current++; };
  }, [load, revision]);

  useEffect(() => {
    const current = ++detailSequence.current;
    setRecord(undefined);
    setDetailError('');
    if (!id) { setReading(false); return; }
    setReading(true);
    api.evidenceRecord(id, purpose)
      .then((data) => { if (current === detailSequence.current) setRecord(data as Evidence); })
      .catch((failure) => { if (current === detailSequence.current) setDetailError(errorMessage(failure)); })
      .finally(() => { if (current === detailSequence.current) setReading(false); });
    return () => { detailSequence.current++; };
  }, [id, purpose]);

  async function submit(values: Record<string, string>) {
    setBusy(true);
    setError('');
    try {
      const payload = JSON.parse(values.payload);
      if (!payload || Array.isArray(payload) || typeof payload !== 'object') throw new Error('Object required');
      const saved = await api.registerEvidence({
        source: values.source,
        source_record_id: values.source_record_id,
        captured_at: new Date(values.captured_at).toISOString(),
        classification: values.classification ?? 'internal',
        payload,
      }) as Evidence;
      setCreating(false);
      form.resetFields();
      const nextPurpose = saved.classification === 'restricted' ? 'audit' : purpose;
      setPurpose(nextPurpose);
      setPage(1);
      setRevision((value) => value + 1);
      setParams({ id: saved.id, purpose: nextPurpose }, { replace: true });
    } catch (failure) {
      setError(errorMessage(failure));
    } finally {
      setBusy(false);
    }
  }

  const canRegister = ['scout', 'auditor'].includes(role);

  return (
    <>
      <PageHeading
        title="证据库"
        description="按查询用途读取脱敏证据、来源引用与摘要完整性；外部内容始终按不可信输入处理。"
        action={
          <div className="page-heading-actions">
            <Button icon={<Icon name="refresh" size={15} />} onClick={() => void load()}>刷新</Button>
            {canRegister && <Button type="primary" onClick={() => { setCreating(true); setError(''); }}>登记证据</Button>}
          </div>
        }
      />

      <InlineNote tone="info">
        摘要校验用于检查已保存记录的一致性，不代表外部来源真实。记录中的指令不应直接执行。
      </InlineNote>

      {error && (
        <div className="panel-gap">
          <InlineNote tone={records.length ? 'warning' : 'danger'}>
            {error}
            {records.length
              ? ` 下方仍显示最近一次成功读取的 ${count.toLocaleString('zh-CN')} 条记录，可能已过期。`
              : ''}
          </InlineNote>
        </div>
      )}

      <Panel
        title="证据记录"
        subtitle={`共 ${count.toLocaleString('zh-CN')} 条 · 当前用途：${purposes.find((item) => item.value === purpose)?.label ?? purpose}`}
        extra={
          <div className="toolbar is-inline">
            <Select
              aria-label="证据查询用途"
              value={purpose}
              options={purposes}
              onChange={selectPurpose}
              style={{ width: 160 }}
            />
            <Input.Search
              key={id}
              aria-label="证据编号"
              defaultValue={id}
              placeholder="输入证据编号"
              allowClear
              onSearch={(value) => openRecord(value.trim())}
              style={{ width: 260 }}
            />
          </div>
        }
        bodyClassName="is-flush"
      >
        <Table<Evidence>
          rowKey="id"
          loading={loading}
          dataSource={records}
          scroll={{ x: 940 }}
          pagination={{ current: page, pageSize: 20, total: count, onChange: setPage, showSizeChanger: false }}
          locale={{
            emptyText: error ? (
              <EmptyState
                title="证据记录暂不可用"
                description="接口未返回数据，且本次会话尚无成功读取结果。请重试或检查服务连接与账号权限。"
              />
            ) : (
              <EmptyState
                title="当前用途下暂无证据"
                description="切换查询用途，或登记新的采集证据后再查看。"
              />
            ),
          }}
          columns={[
            {
              title: '证据编号',
              render: (_, item) => (
                <Button type="link" size="small" onClick={() => openRecord(item.id)}>
                  <MonoId>{item.id}</MonoId>
                </Button>
              ),
            },
            { title: '来源', width: 160, dataIndex: 'source' },
            { title: '采集时间', width: 164, render: (_, item) => formatDateTime(item.captured_at) },
            { title: '登记人', width: 120, dataIndex: 'registered_by' },
            { title: '分类', width: 84, render: (_, item) => <StatusLabel tone={item.classification === 'restricted' ? 'warning' : 'neutral'}>{item.classification === 'restricted' ? '受限' : '内部'}</StatusLabel> },
            {
              title: '完整性',
              width: 108,
              render: (_, item) => <StatusLabel tone={item.integrity_verified ? 'success' : 'danger'}>{item.integrity_verified ? '摘要一致' : '校验失败'}</StatusLabel>,
            },
            { title: '', width: 64, render: (_, item) => <Button type="link" size="small" onClick={() => openRecord(item.id)}>查看</Button> },
          ]}
        />
      </Panel>

      <Drawer title="证据详情" open={Boolean(id)} onClose={() => openRecord('')} width="min(800px, 100vw)">
        {reading && <Skeleton active paragraph={{ rows: 4 }} />}
        {detailError && <Alert className="workspace-alert" type="error" showIcon message={detailError} />}
        {record && (
          <>
            <div className="drawer-title-row">
              <div>
                <h3>{record.source}</h3>
                <p><MonoId>{record.id}</MonoId></p>
              </div>
              <StatusLabel tone={record.integrity_verified ? 'success' : 'danger'}>
                {record.integrity_verified ? '摘要一致' : '校验失败'}
              </StatusLabel>
            </div>
            <div className="detail-grid">
              <Detail label="来源" value={record.source} />
              <Detail label="采集时间" value={formatDateTime(record.captured_at)} />
              <Detail label="登记人" value={record.registered_by} />
              <Detail label="登记时间" value={formatDateTime(record.registered_at)} />
              <Detail label="分类" value={record.classification === 'restricted' ? '受限' : '内部'} />
              <Detail label="脱敏后端" value={record.masking_backend} />
            </div>
            <div className="section-title">记录 SHA-256</div>
            <pre className="code-block">{record.sha256}</pre>
            <div className="section-title">已保存的脱敏内容</div>
            <pre className="code-block">{JSON.stringify(record.payload, null, 2)}</pre>
          </>
        )}
      </Drawer>

      <Drawer title="登记实际证据" open={creating} onClose={() => { if (!busy) setCreating(false); }} width="min(680px, 100vw)">
        <InlineNote tone="info">
          提供真实来源、源记录编号与采集时间。同一来源编号的内容不可覆盖；重复原样提交会返回已有记录。
        </InlineNote>
        {error && <div className="panel-gap"><Alert type="error" showIcon message={error} /></div>}
        <Form form={form} layout="vertical" onFinish={submit}>
          <Form.Item name="source" label="来源系统" rules={[{ required: true, whitespace: true }]}><Input maxLength={128} /></Form.Item>
          <Form.Item name="source_record_id" label="源记录编号" rules={[{ required: true, whitespace: true }]}><Input maxLength={512} /></Form.Item>
          <Form.Item
            name="captured_at"
            label="采集时间（本机时区）"
            rules={[
              { required: true },
              {
                validator: (_, value: string) => Number.isNaN(new Date(value).valueOf())
                  ? Promise.reject(new Error('请输入有效的采集时间'))
                  : Promise.resolve(),
              },
            ]}
          >
            <Input type="datetime-local" step="1" />
          </Form.Item>
          {role === 'auditor' && (
            <Form.Item name="classification" label="访问分类">
              <Select options={[{ value: 'internal', label: '内部' }, { value: 'restricted', label: '受限：仅审计人员以审计用途读取' }]} />
            </Form.Item>
          )}
          <Form.Item
            name="payload"
            label="实际证据内容（JSON 对象）"
            rules={[
              { required: true, whitespace: true },
              {
                validator: (_, value: string) => {
                  try {
                    const parsed = JSON.parse(value);
                    if (!parsed || Array.isArray(parsed) || typeof parsed !== 'object') throw new Error('object required');
                    return Promise.resolve();
                  } catch {
                    return Promise.reject(new Error('请输入合法的 JSON 对象'));
                  }
                },
              },
            ]}
          >
            <Input.TextArea rows={12} />
          </Form.Item>
          <Space>
            <Button htmlType="submit" type="primary" loading={busy}>脱敏并登记</Button>
            <Button onClick={() => setCreating(false)} disabled={busy}>取消</Button>
          </Space>
        </Form>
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
