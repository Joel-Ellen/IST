import axios, { AxiosInstance } from 'axios';

// 后端前缀：config/settings.yaml → api.prefix（附录 D 北向开放接口清单）
const PREFIX = import.meta.env.VITE_API_PREFIX ?? '/api/v1';

export const http: AxiosInstance = axios.create({ baseURL: PREFIX, timeout: 15000, withCredentials: true });

let csrfToken = "";
export function setCsrfToken(value: string) { csrfToken = value; }

// 幂等键：优先 randomUUID；局域网 HTTP 等非安全上下文回退到 getRandomValues。
export function newIdempotencyKey(): string {
  const source = typeof crypto !== 'undefined' ? crypto as Crypto & { randomUUID?: () => string } : undefined;
  if (source && typeof source.randomUUID === 'function') return source.randomUUID();
  const bytes = new Uint8Array(16);
  if (source && typeof source.getRandomValues === 'function') source.getRandomValues(bytes);
  else for (let index = 0; index < bytes.length; index += 1) bytes[index] = Math.floor(Math.random() * 256);
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}
http.interceptors.response.use((response) => response, (error) => {
  if (error.response?.status === 401) window.dispatchEvent(new Event("aegis:unauthenticated"));
  return Promise.reject(error);
});

// 全链路 trace_id 贯穿（§7.3）
http.interceptors.request.use((config) => {
  if (csrfToken) config.headers['x-csrf-token'] = csrfToken;
  config.headers['x-trace-id'] = `web-${Date.now().toString(36)}`;
  return config;
});

export const api = {
  oidcStatus: () => http.get<{ enabled: boolean }>('/auth/oidc/status').then(r => r.data),
  oidcStartUrl: PREFIX.replace(/\/$/, '') + '/auth/oidc/start',
  session: () => http.get('/auth/session').then(r => r.data),
  permissions: () => http.get('/auth/permissions').then(r => r.data),
  login: (username: string, password: string) => http.post('/auth/login', { username, password }).then(r => r.data),
  logout: () => http.post('/auth/logout').then(r => r.data),
  jobs: (limit: number, offset: number) => http.get('/jobs', { params: { limit, offset } }).then(r => r.data),
  submitJob: (body: unknown, key: string) => http.post('/jobs', body, { headers: { 'Idempotency-Key': key } }).then(r => r.data),
  cancelJob: (id: string) => http.post(`/jobs/${encodeURIComponent(id)}/cancel`).then(r => r.data),
  health: () => axios.get('/health').then((r) => r.data),
  dashboard: () => http.get('/meta/dashboard').then((r) => r.data),
  metrics: () => http.get('/meta/metrics').then((r) => r.data),
  agents: () => http.get('/meta/agents').then((r) => r.data),
  adapters: () => http.get('/meta/adapters').then((r) => r.data),
  campus: () => http.get('/meta/campus').then((r) => r.data),

  assets: (params?: Record<string, unknown>) => http.get('/assets', { params }).then((r) => r.data),
  asset: (id: string) => http.get(`/assets/${encodeURIComponent(id)}`).then(r => r.data),
  createAsset: (body: unknown) => http.post('/assets', body).then(r => r.data),
  identificationHistory: (id: string, offset = 0) => http.get(`/assets/${encodeURIComponent(id)}/identifications`, { params: { limit: 20, offset } }).then(r => r.data),
  confirmIdentification: (id: string, decision: string, body: unknown, key: string) => http.post(`/assets/${encodeURIComponent(id)}/identifications/${encodeURIComponent(decision)}/confirmation`, body, { headers: { 'Idempotency-Key': key } }).then(r => r.data),
  reviseConfirmation: (id: string, decision: string, body: unknown, key: string) => http.post(`/assets/${encodeURIComponent(id)}/identifications/${encodeURIComponent(decision)}/confirmation/revisions`, body, { headers: { 'Idempotency-Key': key } }).then(r => r.data),
  evidence: (purpose: string, offset = 0) => http.get('/evidence', { params: { purpose, limit: 20, offset } }).then(r => r.data),
  evidenceRecord: (id: string, purpose: string) => http.get(`/evidence/${encodeURIComponent(id)}`, { params: { purpose }, timeout: 30_000 }).then(r => r.data),
  registerEvidence: (body: unknown) => http.post('/evidence', body).then(r => r.data),

  graphQuery: (body: { root_id?: string; hops?: number; cypher?: string; include_graph?: boolean }) =>
    http.post('/graph/query', body, { timeout: 30_000 }).then((r) => r.data),

  // 后端 /alerts 默认 limit=100（返回最近 N 条，总量见 stats.alerts_total）；
  // 显式传参，避免窗口随后端默认值变动而悄悄改变。
  alerts: (limit = 100) => http.get('/alerts', { params: { limit } }).then((r) => r.data),
  incidents: () => http.get('/incidents').then((r) => r.data),
  risks: () => http.get('/risks').then((r) => r.data),

  // 后端 /tasks 返回全量 count，但 tasks 数组只含最近 50 条。
  tasks: () => http.get('/tasks').then((r) => r.data),
  task: (id: string) => http.get(`/tasks/${id}`).then((r) => r.data),

  generateReport: (body: Record<string, unknown>, key?: string) =>
    http.post('/reports/generate', body, {
      headers: key ? { 'Idempotency-Key': key } : {},
      timeout: 60_000,
    }).then((r) => r.data),
  audit: (limit = 1000) => http.get('/audit', { params: { limit } }).then((r) => r.data),
  auditVerify: () => http.get('/audit/verify').then((r) => r.data),

  exportIdentificationsCsv: () =>
    http.get('/assets/identifications/export', { params: { format: 'csv' }, responseType: 'blob', timeout: 60_000 }).then((r) => {
      // 浏览器端直接下载（标注审核导出）
      const url = URL.createObjectURL(new Blob([r.data], { type: 'text/csv' }));
      const a = document.createElement('a');
      a.href = url;
      a.download = 'identifications-export.csv';
      a.click();
      URL.revokeObjectURL(url);
    }),

  approvals: (pending = false) => http.get('/approvals', { params: { pending, limit: 200 } }).then((r) => r.data),
  approvalSign: (id: string, body: { signer: string; approve: boolean; comment?: string }) =>
    http.post(`/approvals/${encodeURIComponent(id)}/sign`, body).then((r) => r.data),
  approvalConfirm: (id: string, body: { signer: string; approve: boolean; comment?: string }) =>
    http.post(`/approvals/${encodeURIComponent(id)}/confirm`, body).then((r) => r.data),
};

// 审计流订阅（SSE，附录 D /audit/stream）
export function subscribeAuditStream(
  onEvent: (data: unknown) => void,
  onState?: (state: 'live' | 'reconnecting') => void,
): () => void {
  const source = new EventSource(`${PREFIX}/audit/stream`);
  source.onopen = () => onState?.('live');
  source.onerror = () => onState?.('reconnecting');
  source.onmessage = (event) => {
    try {
      onEvent(JSON.parse(event.data));
    } catch {
      // 忽略无法解析的事件，保持流连接。
    }
  };
  return () => source.close();
}
