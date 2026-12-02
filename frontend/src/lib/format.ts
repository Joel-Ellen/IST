import dayjs from 'dayjs';

const numberFormat = new Intl.NumberFormat('zh-CN');

export function formatNumber(value: number | null | undefined): string {
  if (value == null || Number.isNaN(value)) return '—';
  return numberFormat.format(value);
}

export function formatPercent(value: number | null | undefined, digits = 1): string {
  if (value == null || Number.isNaN(value)) return '—';
  return `${(value * 100).toFixed(digits)}%`;
}

export function formatDateTime(value?: string | number | Date | null): string {
  if (value == null || value === '') return '—';
  const date = dayjs(value);
  return date.isValid() ? date.format('YYYY-MM-DD HH:mm:ss') : '—';
}

export function formatTime(value?: string | number | Date | null): string {
  if (value == null || value === '') return '—';
  const date = dayjs(value);
  return date.isValid() ? date.format('HH:mm:ss') : '—';
}

export function formatShortDateTime(value?: string | number | Date | null): string {
  if (value == null || value === '') return '—';
  const date = dayjs(value);
  return date.isValid() ? date.format('MM-DD HH:mm') : '—';
}

export function formatDuration(ms?: number | null): string {
  if (ms == null || Number.isNaN(ms)) return '—';
  if (ms < 1000) return `${Math.round(ms)} ms`;
  if (ms < 60_000) return `${(ms / 1000).toFixed(ms < 10_000 ? 1 : 0)} s`;
  const minutes = Math.floor(ms / 60_000);
  const seconds = Math.round((ms % 60_000) / 1000);
  if (minutes < 60) return seconds ? `${minutes} 分 ${seconds} 秒` : `${minutes} 分`;
  const hours = Math.floor(minutes / 60);
  const rest = minutes % 60;
  return rest ? `${hours} 小时 ${rest} 分` : `${hours} 小时`;
}

export function relativeTime(value?: string | number | Date | null): string {
  if (value == null) return '—';
  const date = dayjs(value);
  if (!date.isValid()) return '—';
  const seconds = Math.round((Date.now() - date.valueOf()) / 1000);
  if (seconds < 0) return '刚刚';
  if (seconds < 60) return `${seconds} 秒前`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)} 分钟前`;
  if (seconds < 86_400) return `${Math.floor(seconds / 3600)} 小时前`;
  return `${Math.floor(seconds / 86_400)} 天前`;
}

export function shortId(value?: string | null, head = 8, tail = 4): string {
  if (!value) return '—';
  if (value.length <= head + tail + 1) return value;
  return `${value.slice(0, head)}…${value.slice(-tail)}`;
}

export function maskHash(value?: string | null, head = 10): string {
  if (!value) return '—';
  return value.length <= head ? value : `${value.slice(0, head)}…`;
}

export function epochSeconds(value?: number | null): string {
  if (value == null) return '—';
  return formatDateTime(value * 1000);
}
