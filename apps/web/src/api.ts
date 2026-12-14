/** HTTP error carrying the status so callers can react to expired/revoked sessions. */
export class ApiError extends Error {
  readonly status: number;
  readonly body: string;

  constructor(status: number, message: string, body = '') {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.body = body;
  }
}

const MAX_ERROR_BODY = 300;

function isJsonResponse(resp: Response): boolean {
  const type = resp.headers.get('Content-Type')?.split(';', 1)[0].trim().toLowerCase() ?? '';
  return type === 'application/json' || type.endsWith('+json');
}

function truncated(text: string): string {
  const flat = text.replace(/\s+/g, ' ').trim();
  return flat.length > MAX_ERROR_BODY ? `${flat.slice(0, MAX_ERROR_BODY)}…` : flat;
}

/** Read a JSON API response, or fail with a typed error describing what actually came back. */
async function parseResponse<T>(resp: Response, path: string): Promise<T> {
  if (!isJsonResponse(resp)) {
    // The Node self-host serves index.html for unmatched routes; never feed HTML to resp.json().
    const text = await resp.text().catch(() => '');
    const kind = isHtml(text) ? 'HTML' : 'non-JSON';
    throw new ApiError(
      resp.status,
      `${resp.status}: ${kind} response for ${path}${text ? ` (${truncated(text)})` : ''}`,
      truncated(text),
    );
  }
  try {
    return (await resp.json()) as T;
  } catch {
    throw new ApiError(resp.status, `${resp.status}: invalid JSON response for ${path}`);
  }
}

function isHtml(text: string): boolean {
  return /^\s*<(?:!doctype\s+html|html|head|body)\b/i.test(text);
}

export async function apiFetch<T = unknown>(
  path: string,
  options: RequestInit = {},
): Promise<T> {
  const headers = new Headers(options.headers ?? {});
  if (!headers.has('Content-Type') && options.body) {
    headers.set('Content-Type', 'application/json');
  }
  const resp = await fetch(path, { ...options, headers, credentials: 'include' });
  if (!resp.ok) {
    if (isJsonResponse(resp)) {
      const body = await resp.json().catch(() => null);
      const detail = body && typeof body === 'object' && 'error' in body
        ? String((body as { error: unknown }).error)
        : body == null ? '' : JSON.stringify(body);
      throw new ApiError(resp.status, `${resp.status}: ${truncated(detail) || resp.statusText}`, truncated(detail));
    }
    const raw = await resp.text().catch(() => '');
    const kind = isHtml(raw) ? 'HTML' : 'non-JSON';
    throw new ApiError(
      resp.status,
      `${resp.status}: ${kind} response for ${path}${raw ? ` (${truncated(raw)})` : ''}`,
      truncated(raw),
    );
  }
  // Some routes (DELETE, test notifications) may legitimately return an empty body.
  if (resp.status === 204 || resp.headers.get('Content-Length') === '0') {
    return undefined as T;
  }
  return parseResponse<T>(resp, path);
}

/** Coerce possibly-null/string/NaN/Infinity server numbers to a finite JS number. */
export function num(v: unknown, fallback = 0): number {
  const n = typeof v === 'number' ? v : Number(v);
  return Number.isFinite(n) ? n : fallback;
}

export function formatTokens(n: number): string {
  const v = num(n);
  if (v >= 1_000_000_000) return `${(v / 1_000_000_000).toFixed(2)}B`;
  if (v >= 1_000_000) return `${(v / 1_000_000).toFixed(2)}M`;
  if (v >= 1_000) return `${(v / 1_000).toFixed(1)}K`;
  return String(v);
}

export function formatCountdown(targetUnix: number | null): string {
  const target = num(targetUnix, 0);
  if (!target) return '--';
  const diff = Math.max(0, target - Math.floor(Date.now() / 1000));
  const d = Math.floor(diff / 86400);
  const h = Math.floor((diff % 86400) / 3600);
  const m = Math.floor((diff % 3600) / 60);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m`;
}

export function formatAgo(unix: number | null): string {
  const ts = num(unix, 0);
  if (!ts) return '--';
  const diff = Math.max(0, Math.floor(Date.now() / 1000) - ts);
  if (diff < 60) return `${diff}s ago`;
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
  return `${Math.floor(diff / 86400)}d ago`;
}
