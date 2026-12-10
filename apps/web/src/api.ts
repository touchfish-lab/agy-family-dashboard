export function getDemoFlag(): boolean {
  return new URLSearchParams(window.location.search).get('demo') === '1';
}

export function getStoredAdminKey(): string {
  return localStorage.getItem('agyfd_admin_key') ?? '';
}

export function setStoredAdminKey(key: string): void {
  if (key) localStorage.setItem('agyfd_admin_key', key);
  else localStorage.removeItem('agyfd_admin_key');
}

export async function apiFetch<T = unknown>(
  path: string,
  options: RequestInit = {},
  demo = false,
): Promise<T> {
  const sep = path.includes('?') ? '&' : '?';
  const url = demo ? `${path}${sep}demo=1` : path;
  const headers = new Headers(options.headers ?? {});
  if (!headers.has('Content-Type') && options.body) {
    headers.set('Content-Type', 'application/json');
  }
  const adminKey = getStoredAdminKey();
  if (adminKey && !demo) {
    headers.set('X-Admin-Key', adminKey);
  }
  const resp = await fetch(url, { ...options, headers, credentials: 'include' });
  if (!resp.ok) {
    const txt = await resp.text();
    throw new Error(`${resp.status}: ${txt}`);
  }
  return resp.json() as Promise<T>;
}

export function formatTokens(n: number): string {
  if (n >= 1_000_000_000) return `${(n / 1_000_000_000).toFixed(2)}B`;
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(2)}M`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}K`;
  return String(n);
}

export function formatCountdown(targetUnix: number | null): string {
  if (!targetUnix) return '--';
  const diff = Math.max(0, targetUnix - Math.floor(Date.now() / 1000));
  const d = Math.floor(diff / 86400);
  const h = Math.floor((diff % 86400) / 3600);
  const m = Math.floor((diff % 3600) / 60);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m`;
}

export function formatAgo(unix: number | null): string {
  if (!unix) return '--';
  const diff = Math.max(0, Math.floor(Date.now() / 1000) - unix);
  if (diff < 60) return `${diff}s ago`;
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
  return `${Math.floor(diff / 86400)}d ago`;
}
