import { useEffect, useState } from 'react';
import { Alert, Button, Form, Input } from 'antd';
import { api } from '../api/client';
import { Icon, StatusLabel } from '../components/Workspace';
import { deploymentModeLabel } from '../lib/labels';
import type { HealthPayload } from '../types';

export default function LoginView({ onLogin }: { onLogin: (user: { username: string; role: string; csrf: string }) => void }) {
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [ssoEnabled, setSsoEnabled] = useState(false);
  const [health, setHealth] = useState<HealthPayload | null>(null);
  const [healthFailed, setHealthFailed] = useState(false);

  useEffect(() => {
    let active = true;
    api.oidcStatus().then(({ enabled }) => { if (active) setSsoEnabled(enabled); }).catch(() => {});
    api.health()
      .then((data) => { if (active) setHealth(data as HealthPayload); })
      .catch(() => { if (active) setHealthFailed(true); });
    return () => { active = false; };
  }, []);

  async function submit(values: { username: string; password: string }) {
    setLoading(true);
    setError('');
    try {
      onLogin(await api.login(values.username, values.password));
    } catch {
      setError('登录失败，请检查凭据；连续失败的账号可能被暂时锁定。');
    } finally {
      setLoading(false);
    }
  }

  const healthy = health?.status === 'ok' && !healthFailed;

  return (
    <main className="login-page">
      <section className="login-intro">
        <div className="login-brand">
          <span className="brand-mark"><Icon name="shield" size={18} /></span>
          <span>校园智盾<small>CampusAegis</small></span>
        </div>
        <h1>校园资产识别与安全防护平台</h1>
        <p>以设备 UUID 为锚点持续测绘全校资产，智能体按授权级别完成发现、研判与处置，关键动作留痕可审计。</p>
        <ul className="login-facts">
          <li><strong>{health?.counts?.agents ?? '—'}</strong>个智能体角色</li>
          <li><strong>{health?.counts?.adapters ?? '—'}</strong>类数据源</li>
          <li>审计链留痕</li>
        </ul>
        <div className="login-status">
          <StatusLabel tone={healthy ? 'success' : healthFailed ? 'danger' : 'warning'}>
            {healthy ? '核心服务正常' : healthFailed ? '核心服务不可用' : '正在检查服务状态'}
          </StatusLabel>
          {health && <span>{deploymentModeLabel(health.deployment_mode)} · v{health.version}</span>}
        </div>
      </section>

      <section className="login-panel" aria-labelledby="login-title">
        <div className="login-card">
          <h2 id="login-title">登录控制台</h2>
          <p>使用管理员开通的工作账号登录。</p>
          {error && <div className="login-error"><Alert type="error" role="alert" showIcon message={error} /></div>}
          <Form layout="vertical" onFinish={submit} requiredMark={false}>
            <Form.Item label="账号" name="username" rules={[{ required: true, message: '请输入账号' }]}>
              <Input autoComplete="username" autoFocus size="large" />
            </Form.Item>
            <Form.Item label="密码" name="password" rules={[{ required: true, message: '请输入密码' }]}>
              <Input.Password autoComplete="current-password" size="large" />
            </Form.Item>
            <Button type="primary" htmlType="submit" loading={loading} block size="large">登录</Button>
          </Form>
          {ssoEnabled && (
            <Button href={api.oidcStartUrl} block size="large" style={{ marginTop: 10 }}>
              使用单点登录
            </Button>
          )}
          <p className="login-help">
            账号由平台管理员开通。连续登录失败会触发临时锁定；如需重置凭据，请联系管理员。
          </p>
        </div>
      </section>
    </main>
  );
}
