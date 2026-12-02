import type { ReactNode } from 'react';
import { Link } from 'react-router-dom';
import type { DistributionRow } from '../lib/assetSummary';

const marks: Record<string, string> = {
  shield: 'M12 22s7-4 7-11V5l-7-3-7 3v6c0 7 7 11 7 11ZM9 12l2 2 4-4',
  dashboard: 'M3 3h7v7H3zM14 3h7v4h-7zM14 11h7v10h-7zM3 14h7v7H3z',
  assets: 'M3 4h18v6H3zM3 14h18v6H3zM7 7h.01M7 17h.01',
  graph: 'M7 7l10 5M7 17l10-5M3 7a2 2 0 1 0 4 0 2 2 0 1 0-4 0M3 17a2 2 0 1 0 4 0 2 2 0 1 0-4 0M17 12a2 2 0 1 0 4 0 2 2 0 1 0-4 0',
  risk: 'M2 12h5l3-8 4 16 3-8h5',
  tasks: 'M5 5h14v16H5zM9 3h6v4H9zM8 12h8m-8 4h5',
  evidence: 'M10 3H5v18h14V8l-5-5h-4Zm4 0v5h5M8 12h8m-8 4h8',
  approvals: 'M4 4h16v16H4zM8 12l3 3 5-6',
  audit: 'M3 12a9 9 0 1 0 3-7M3 3v6h6m3-2v5l4 2',
  reports: 'M4 4h16v16H4zM8 16v-3m4 3V8m4 8v-5',
  arrow: 'M4 12h15m-6-6 6 6-6 6',
  menu: 'M4 6h16M4 12h16M4 18h16',
  refresh: 'M20 12a8 8 0 1 1-2.3-5.7M20 4v5h-5',
  inbox: 'M3 5h18v14H3zM3 13h5l2 3h4l2-3h5',
  alert: 'M12 3 2 21h20L12 3ZM12 10v5m0 3h.01',
  check: 'M5 12l4 4L19 6',
  'check-circle': 'M21 12a9 9 0 1 1-4-7.5M8 12l3 3 6-7',
  'chevron-right': 'M9 6l6 6-6 6',
  'chevron-down': 'M6 9l6 6 6-6',
  clock: 'M12 7v5l3 2M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0Z',
  server: 'M4 4h16v6H4zM4 14h16v6H4zM8 7h.01M8 17h.01',
  database: 'M12 3c4.4 0 8 1.3 8 3s-3.6 3-8 3-8-1.3-8-3 3.6-3 8-3ZM4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3',
  external: 'M14 4h6v6M20 4l-9 9M20 14v6H4V4h6',
  search: 'M11 19a8 8 0 1 0 0-16 8 8 0 0 0 0 16ZM21 21l-4.3-4.3',
  close: 'M6 6l12 12M18 6 6 18',
  building: 'M4 21V5l8-2v18M12 21h8V9h-8M7 8h2M7 12h2M7 16h2M15 13h2M15 17h2',
  layers: 'M12 3 3 8l9 5 9-5-9-5ZM3 12l9 5 9-5M3 16l9 5 9-5',
  key: 'M15 7a4 4 0 1 1-3.5 6L4 21H2v-3l7.5-7.5A4 4 0 0 1 15 7Z',
  filter: 'M3 5h18l-7 8v6l-4 2v-8L3 5Z',
  plus: 'M12 5v14M5 12h14',
  minus: 'M5 12h14',
  target: 'M12 3v3M12 18v3M3 12h3M18 12h3M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8',
};

export type Tone = 'neutral' | 'info' | 'success' | 'warning' | 'danger';

export function Icon({ name, size = 18 }: { name: string; size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6"
      strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d={marks[name] ?? marks.dashboard} />
    </svg>
  );
}

export function PageHeading({ title, description, action }: { title: string; description?: ReactNode; action?: ReactNode }) {
  return (
    <header className="page-heading">
      <div className="page-heading-copy">
        <h1>{title}</h1>
        {description && <p>{description}</p>}
      </div>
      {action && <div className="page-heading-actions">{action}</div>}
    </header>
  );
}

export function Panel({ title, subtitle, extra, children, className, bodyClassName }: {
  title?: ReactNode;
  subtitle?: ReactNode;
  extra?: ReactNode;
  children: ReactNode;
  className?: string;
  bodyClassName?: string;
}) {
  return (
    <section className={`panel${className ? ' ' + className : ''}`}>
      {(title || extra) && (
        <header className="panel-head">
          <div className="panel-head-copy">
            {title && <h2>{title}</h2>}
            {subtitle && <p>{subtitle}</p>}
          </div>
          {extra && <div className="panel-extra">{extra}</div>}
        </header>
      )}
      <div className={`panel-body${bodyClassName ? ' ' + bodyClassName : ''}`}>{children}</div>
    </section>
  );
}

export function StatTile({ label, value, sub, to, tone = 'neutral', emphasis }: {
  label: string;
  value: ReactNode;
  sub?: ReactNode;
  to?: string;
  tone?: Tone;
  emphasis?: boolean;
}) {
  const content = (
    <>
      <span className="stat-label">{label}</span>
      <strong className={`stat-value tone-${tone}${emphasis ? ' is-emphasis' : ''}`}>{value}</strong>
      {sub && <span className="stat-sub">{sub}</span>}
    </>
  );
  return to
    ? <Link className="stat-tile is-link" to={to}>{content}<Icon name="chevron-right" size={15} /></Link>
    : <div className="stat-tile">{content}</div>;
}

export function StatusLabel({ tone = 'neutral', children, dot = true }: { tone?: Tone; children?: ReactNode; dot?: boolean }) {
  return (
    <span className={`status-label tone-${tone}`} aria-hidden={children == null ? true : undefined}>
      {dot && <i aria-hidden="true" />}
      {children}
    </span>
  );
}

export function EmptyState({ title, description, action }: { title: string; description?: ReactNode; action?: ReactNode }) {
  return (
    <div className="empty-state">
      <span className="empty-icon"><Icon name="inbox" size={20} /></span>
      <strong>{title}</strong>
      {description && <p>{description}</p>}
      {action && <div className="empty-action">{action}</div>}
    </div>
  );
}

export function BarList({ rows, total, unit = '台', empty = '暂无数据' }: {
  rows: DistributionRow[];
  total?: number;
  unit?: string;
  empty?: string;
}) {
  if (!rows.length) return <p className="inline-empty">{empty}</p>;
  const max = Math.max(...rows.map(row => row.value), 1);
  return (
    <ul className="bar-list" aria-label="分布">
      {rows.map(row => {
        const share = total ? `（${Math.round((row.value / total) * 100)}%）` : '';
        return (
          <li key={row.key} title={`${row.label}：${row.value}${unit}${share}`}>
            <span className="bar-label" title={row.label}>{row.label}</span>
            <span className="bar-track" aria-hidden="true">
              <span className="bar-fill" style={{ width: `${Math.max(2, (row.value / max) * 100)}%` }} />
            </span>
            <span className="bar-value">{row.value}<small>{unit}</small></span>
          </li>
        );
      })}
    </ul>
  );
}

export function MonoId({ children, title }: { children: ReactNode; title?: string }) {
  return <span className="mono-id" title={title}>{children}</span>;
}

export function InlineNote({ tone = 'neutral', children }: { tone?: Tone; children: ReactNode }) {
  return <div className={`inline-note tone-${tone}`}>{children}</div>;
}
