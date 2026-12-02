import { lazy, Suspense, useEffect, useRef, useState } from 'react';
import { Alert, Button, Dropdown, Skeleton, Spin, type MenuProps } from 'antd';
import dayjs from 'dayjs';
import { Link, Navigate, Route, Routes, useLocation } from 'react-router-dom';
import { api, setCsrfToken } from './api/client';
import LoginView from './views/LoginView';
import { ErrorBoundary } from './components/ErrorBoundary';
import { Icon, StatusLabel } from './components/Workspace';
import { deploymentModeLabel, roleLabel } from './lib/labels';
import type { HealthPayload } from './types';

const AssetView = lazy(() => import('./views/AssetView'));
const DashboardView = lazy(() => import('./views/DashboardView'));
const TaskView = lazy(() => import('./views/TaskView'));
const EvidenceView = lazy(() => import('./views/EvidenceView'));
const ApprovalView = lazy(() => import('./views/ApprovalView'));
const AuditView = lazy(() => import('./views/AuditView'));
const GraphView = lazy(() => import('./views/GraphView'));
const RiskView = lazy(() => import('./views/RiskView'));
const ReportView = lazy(() => import('./views/ReportView'));

const NAV = [
  { key: '/dashboard', perm: 'dashboard', label: '监测总览', group: '监测', icon: 'dashboard' },
  { key: '/assets', perm: 'assets', label: '资产测绘', group: '资产', icon: 'assets' },
  { key: '/graph', perm: 'graph', label: '关联图谱', group: '资产', icon: 'graph' },
  { key: '/risks', perm: 'risk', label: '安全事件', group: '安全运营', icon: 'risk' },
  { key: '/approvals', perm: 'approvals', label: '处置审批', group: '安全运营', icon: 'approvals' },
  { key: '/tasks', perm: 'tasks', label: '任务与作业', group: '运行审计', icon: 'tasks' },
  { key: '/evidence', perm: 'evidence', label: '证据库', group: '运行审计', icon: 'evidence' },
  { key: '/audit', perm: 'audit', label: '审计追踪', group: '运行审计', icon: 'audit' },
  { key: '/reports', perm: 'reports', label: '验收指标', group: '治理', icon: 'reports' },
];

type User = { username: string; role: string; csrf: string };

function HeaderClock() {
  const [now, setNow] = useState(() => new Date());
  useEffect(() => {
    const timer = window.setInterval(() => setNow(new Date()), 1000);
    return () => window.clearInterval(timer);
  }, []);
  return (
    <span className="header-clock" title={dayjs(now).format('YYYY-MM-DD HH:mm:ss')}>
      <Icon name="clock" size={14} />
      {dayjs(now).format('HH:mm:ss')}
    </span>
  );
}

function NoAccess() {
  return <Alert type="warning" showIcon message="当前角色无权访问该页面" description="如需访问，请联系平台管理员分配权限。" />;
}

export default function App() {
  const location = useLocation();
  const [navOpen, setNavOpen] = useState(false);
  const navToggleRef = useRef<HTMLButtonElement | HTMLAnchorElement>(null);
  const [user, setUser] = useState<User | null>(null);
  const [perms, setPerms] = useState<Record<string, boolean> | null>(null);
  const [permsState, setPermsState] = useState<'loading' | 'ready' | 'error'>('loading');
  const [ready, setReady] = useState(false);
  const [logoutError, setLogoutError] = useState(false);
  const [health, setHealth] = useState<HealthPayload | null>(null);
  const [healthFailed, setHealthFailed] = useState(false);

  function loadPermissions() {
    setPermsState('loading');
    api.permissions()
      .then((p) => { setPerms(p.menus ?? {}); setPermsState('ready'); })
      .catch(() => { setPerms(null); setPermsState('error'); });
  }

  function accept(next: User) {
    setCsrfToken(next.csrf);
    setUser(next);
    loadPermissions();
  }

  useEffect(() => {
    const expired = () => { setCsrfToken(''); setUser(null); setPerms(null); setPermsState('loading'); };
    window.addEventListener('aegis:unauthenticated', expired);
    api.session().then(accept).catch(expired).finally(() => setReady(true));
    return () => window.removeEventListener('aegis:unauthenticated', expired);
  }, []);

  useEffect(() => {
    let active = true;
    const load = () => api.health()
      .then((data) => { if (active) { setHealth(data as HealthPayload); setHealthFailed(false); } })
      .catch(() => { if (active) setHealthFailed(true); });
    void load();
    const timer = window.setInterval(() => { if (!document.hidden) void load(); }, 30_000);
    return () => { active = false; window.clearInterval(timer); };
  }, []);

  useEffect(() => { window.scrollTo({ top: 0, behavior: 'auto' }); }, [location.pathname]);

  useEffect(() => {
    if (!navOpen) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key !== 'Escape') return;
      setNavOpen(false);
      navToggleRef.current?.focus();
    };
    document.addEventListener('keydown', onKeyDown);
    return () => document.removeEventListener('keydown', onKeyDown);
  }, [navOpen]);

  const allowed = (perm: string) => {
    if (!perms) return false;
    if (perm === 'risk') return ['risk', 'alerts', 'incidents'].some((key) => perms[key] === true);
    return perms[perm] === true;
  };
  const can = (key: string) => key === 'agent_tasks' ? perms?.agent_tasks === true : allowed(key);
  const items = NAV.filter((item) => allowed(item.perm));
  const guard = (perm: string, node: React.ReactNode) => allowed(perm) ? node : <NoAccess />;

  if (!ready) {
    return (
      <main className="session-loading">
        <div className="session-card">
          <span className="brand-mark"><Icon name="shield" size={18} /></span>
          <Spin size="default" />
          <span>正在验证会话</span>
        </div>
      </main>
    );
  }
  if (!user) return <LoginView onLogin={accept} />;
  if (permsState === 'loading') {
    return (
      <main className="session-loading">
        <div className="session-card">
          <span className="brand-mark"><Icon name="shield" size={18} /></span>
          <Spin size="default" />
          <span>正在读取角色权限</span>
        </div>
      </main>
    );
  }
  if (permsState === 'error') {
    return (
      <main className="session-loading">
        <div className="session-card">
          <span className="brand-mark"><Icon name="shield" size={18} /></span>
          <strong>无法读取角色权限</strong>
          <p>请检查服务连接或联系平台管理员。未确认权限前不会加载任何业务页面。</p>
          <Button onClick={loadPermissions}>重试</Button>
        </div>
      </main>
    );
  }
  if (!items.length) {
    return (
      <main className="session-loading">
        <div className="session-card">
          <span className="brand-mark"><Icon name="shield" size={18} /></span>
          <strong>当前账号没有可访问的功能</strong>
          <p>请联系平台管理员分配角色与菜单权限。</p>
        </div>
      </main>
    );
  }

  const active = NAV.find(({ key }) => location.pathname === key || location.pathname.startsWith(key + '/'));
  const home = items[0]?.key ?? '/dashboard';
  const groups = Array.from(new Set(items.map((item) => item.group)));
  const canTasksPage = allowed('tasks') || perms?.agent_tasks === true;

  const accountMenu: MenuProps = {
    items: [{ key: 'logout', label: '退出登录', danger: true }],
    onClick: ({ key }) => {
      if (key !== 'logout') return;
      api.logout()
        .then(() => { setUser(null); setPerms(null); setCsrfToken(''); })
        .catch(() => setLogoutError(true));
    },
  };

  const healthy = health?.status === 'ok' && !healthFailed;

  return (
    <div className="workspace">
      <a href="#workspace-content" className="skip-link">跳到主内容</a>
      {navOpen && (
        <button type="button" className="sidebar-backdrop" aria-label="关闭导航"
          onClick={() => { setNavOpen(false); navToggleRef.current?.focus(); }} />
      )}
      <aside id="workspace-nav" className={navOpen ? 'work-sidebar is-open' : 'work-sidebar'}>
        <Link to={home} onClick={() => setNavOpen(false)} className="work-brand">
          <span className="brand-mark"><Icon name="shield" size={18} /></span>
          <span>校园智盾<small>CampusAegis</small></span>
        </Link>
        <nav className="work-nav" aria-label="主导航">
          {groups.map((group) => (
            <section className="nav-group" key={group}>
              <div className="nav-group-label">{group}</div>
              {items.filter((item) => item.group === group).map((item) => (
                <Link key={item.key} to={item.key} onClick={() => setNavOpen(false)}
                  aria-current={active?.key === item.key ? 'page' : undefined}>
                  <Icon name={item.icon} size={17} />
                  {item.label}
                </Link>
              ))}
            </section>
          ))}
        </nav>
        <div className="sidebar-footer">
          <div className="sidebar-status">
            <StatusLabel tone={healthy ? 'success' : healthFailed ? 'danger' : 'warning'}>
              {healthy ? '核心服务正常' : healthFailed ? '核心服务异常' : '服务状态检查中'}
            </StatusLabel>
          </div>
          <div className="sidebar-version">
            {health ? `${deploymentModeLabel(health.deployment_mode)} · v${health.version}` : 'CampusAegis'}
          </div>
        </div>
      </aside>

      <div className="work-body">
        <header className="work-header">
          <Button className="nav-toggle" type="text" ref={navToggleRef} icon={<Icon name="menu" size={18} />}
            aria-label="切换导航" aria-controls="workspace-nav" aria-expanded={navOpen}
            onClick={() => setNavOpen((open) => !open)} />
          <div className="breadcrumb">
            <span>安全工作台</span>
            <span className="crumb-sep" aria-hidden="true">/</span>
            <strong>{active?.label ?? '监测总览'}</strong>
          </div>
          <div className="header-right">
            {health && <span className="header-env">{deploymentModeLabel(health.deployment_mode)}</span>}
            <HeaderClock />
            <div className="account">
              <Dropdown menu={accountMenu} trigger={['click']} placement="bottomRight">
                <button type="button" className="account-trigger" aria-label="账号菜单">
                  <span className="account-avatar" aria-hidden="true">{Array.from(user.username)[0]?.toUpperCase()}</span>
                  <span className="account-name" title={`${user.username} · ${user.role}`}>
                    {user.username}<small>{roleLabel(user.role)}</small>
                  </span>
                </button>
              </Dropdown>
            </div>
          </div>
        </header>

        <main id="workspace-content" tabIndex={-1} className="work-content">
          {logoutError && <Alert className="workspace-alert" type="error" showIcon message="退出失败，请检查连接后重试。" closable onClose={() => setLogoutError(false)} />}
          {/* key 随路由变化：某个页面渲染失败后切到其他菜单应能自动恢复，而不是整站锁死 */}
          <ErrorBoundary key={location.pathname}>
            <Suspense fallback={<Skeleton active paragraph={{ rows: 8 }} />}>
              <Routes>
                <Route path="/" element={<Navigate to={home} replace />} />
                <Route path="/dashboard" element={guard('dashboard', <DashboardView can={can} health={health} healthFailed={healthFailed} />)} />
                <Route path="/assets" element={guard('assets', <AssetView canEvidence={can('evidence')} canGraph={can('graph')} />)} />
                <Route path="/assets/:deviceUuid" element={guard('assets', <AssetView canEvidence={can('evidence')} canGraph={can('graph')} />)} />
                <Route path="/tasks" element={canTasksPage ? <TaskView canAgentTasks={perms?.agent_tasks === true} canJobs={allowed('tasks')} canAssets={allowed('assets')} /> : <NoAccess />} />
                <Route path="/evidence" element={guard('evidence', <EvidenceView role={user.role} />)} />
                <Route path="/approvals" element={guard('approvals', <ApprovalView user={user} />)} />
                <Route path="/audit" element={guard('audit', <AuditView />)} />
                <Route path="/graph" element={guard('graph', <GraphView />)} />
                <Route path="/risks" element={guard('risk', <RiskView can={(key) => perms?.[key] === true} />)} />
                <Route path="/reports" element={guard('reports', <ReportView canGenerate={perms?.report_generate === true} />)} />
                <Route path="*" element={<Navigate to={home} replace />} />
              </Routes>
            </Suspense>
          </ErrorBoundary>
        </main>
      </div>
    </div>
  );
}
