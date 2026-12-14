import { Hono } from 'hono';
import { cors } from 'hono/cors';
import { bodyLimit } from 'hono/body-limit';
import { deleteCookie, getCookie, setCookie } from 'hono/cookie';
import { HTTPException } from 'hono/http-exception';
import { secureHeaders } from 'hono/secure-headers';
import type { Context } from 'hono';
import type { ContentfulStatusCode } from 'hono/utils/http-status';

import type { SqlDriver, SqlStatement } from './db.js';
import { emailHmacHex, randomTokenHex, sha256Hex, timingSafeEqualStr, verifyCfAccessJwt } from './crypto.js';
import { initializeSchema } from './schema.js';
import {
  computeCostMicroUsd,
  deriveGt200kRates,
  LATEST_PRICING_JOIN_SQL,
  MAX_COST_MICRO_USD,
  OFFICIAL_QUOTA_POOLS,
  usdPerMillionToMicro,
  WEIGHTED_USAGE_AGGREGATE_SQL,
  recomputeModelBuckets,
  type PricingRule,
} from './pricing.js';
import {
  computeGhostIntersection,
  evaluateMemberGuardrail,
  runCalibrationAndAudit,
} from './calibration.js';
import {
  checkAndSendDailyReport,
  dispatchAlert,
  dispatchLowQuotaAlertsBatched,
  validateWebhookUrl,
  type AlertConfigRow,
} from './alerts.js';

export interface ServerAppOptions {
  db: SqlDriver;
  adminKey: string;
  publicBaseUrl?: string;
  /**
   * Must ONLY be set true when deployed behind Cloudflare Access (which strips client-supplied
   * Cf-Access-* headers and injects verified ones). Disabled by default to prevent header spoofing.
   */
  trustCfAccessHeader?: boolean;
  /** Cloudflare Access team domain (`<team>.cloudflareaccess.com`) — required when trusting headers. */
  cfAccessTeamDomain?: string;
  /** Cloudflare Access Application Audience (AUD) tag — required when trusting headers. */
  cfAccessAud?: string;
  /** Schedules background work after the response (ctx.waitUntil on Workers, setImmediate on Node). */
  defer?: (task: () => Promise<void>) => void;
  /** Trusted client IP supplied by the runtime (getConnInfo on @hono/node-server). */
  clientIp?: (c: Context) => string;
}

interface DeviceAuth {
  device_id: string;
  member_id: string;
  role: string;
  device_name: string;
}

interface WebAuth {
  role: 'admin' | 'member';
  member_id: string | null;
}

/** Bounded helpers for admin-supplied values (never written to REAL/INTEGER columns unchecked). */
export function clampPct(v: unknown, fallback: number): number {
  return typeof v === 'number' && Number.isFinite(v) ? Math.max(0, Math.min(100, v)) : fallback;
}

export function nonEmptyString(v: unknown, maxLen: number): string {
  return typeof v === 'string' ? v.trim().slice(0, maxLen) : '';
}

function placeholders(values: unknown[]): string {
  return values.map(() => '?').join(', ');
}

/** Runs a chunked IN (...) query so D1/SQLite bind-parameter limits are never exceeded. */
async function queryChunks<T>(
  db: SqlDriver,
  keys: unknown[][],
  chunkSize: number,
  buildSql: (chunk: unknown[][]) => string,
  buildParams: (chunk: unknown[][]) => unknown[] = (chunk) => chunk.flat() as unknown[],
): Promise<T[]> {
  const out: T[] = [];
  for (let i = 0; i < keys.length; i += chunkSize) {
    const chunk = keys.slice(i, i + chunkSize);
    out.push(...(await db.query<T>(buildSql(chunk), buildParams(chunk))));
  }
  return out;
}

/**
 * Runs a bounded conditional INSERT and verifies the row actually landed by its unique hash.
 * D1 does not reliably report `meta.changes` for `INSERT ... SELECT ... WHERE ...`, so the
 * `changes` value is only a fast-path hint; the follow-up existence SELECT is authoritative.
 */
async function insertIfBelowCap(
  db: SqlDriver,
  insert: { sql: string; params: unknown[] },
  exists: { sql: string; params: unknown[] },
): Promise<boolean> {
  const res = await db.execute(insert.sql, insert.params);
  if (res.changes === 1) return true;
  return Boolean(await db.queryOne(exists.sql, exists.params));
}

function compareSemver(a: string, b: string): number {  const pa = a.split('.').map((n) => parseInt(n, 10) || 0);
  const pb = b.split('.').map((n) => parseInt(n, 10) || 0);
  for (let i = 0; i < 3; i++) {
    const diff = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (diff !== 0) return diff;
  }
  return 0;
}

// Bounds every untrusted numeric token/count. Prevents Infinity/NaN costs, SQLite integer
// overflow and i64 decode failures on the client, while still allowing huge legitimate usage.
const MAX_TOKEN_COUNT = 1_000_000_000; // keeps SUM over retained buckets well inside i64
// A single /sync may reference at most this many distinct model/pool identifiers. Together with
// the 500-bucket batch cap this bounds per-device key cardinality in the append-mostly tables.
const MAX_SYNC_MODELS = 32;
const MAX_SYNC_POOLS = 8;
const OFFICIAL_POOL_IDS = new Set<string>(OFFICIAL_QUOTA_POOLS);
export function safeNonNegInt(v: unknown): number {
  if (typeof v !== 'number' || !Number.isFinite(v) || v < 0) return 0;
  return Math.min(MAX_TOKEN_COUNT, Math.floor(v));
}

// Sanitizes free-form identifiers that leave a device. Only [A-Za-z0-9._:-] is allowed, so
// decoded protobuf/JSON strings can never carry prompts, paths, emails or control characters.
export function safeIdentifier(v: unknown, maxLen: number): string {
  if (typeof v !== 'string') return '';
  return v.trim().replace(/[^A-Za-z0-9._:-]/g, '').slice(0, maxLen);
}

export function safeVersion(v: unknown): string {
  if (typeof v !== 'string') return '0.0.0';
  return /^\d{1,4}(\.\d{1,6}){0,3}[A-Za-z0-9.+-]*$/.test(v) ? v.slice(0, 64) : '0.0.0';
}

const MAX_REQUEST_BYTES = 1_000_000;
const RATE_WINDOW_SEC = 60;
const MAX_RATE_KEYS = 4096;
// Limits per route: unauthenticated credential routes are strict; authenticated sync/admin get
// a generous ceiling that still stops accidental or deliberate hot loops.
const RATE_LIMITS: Record<string, number> = {
  '/api/v1/join': 10,
  '/api/v1/auth/admin-login': 10,
  '/api/v1/auth/open-ticket': 10,
  '/api/v1/auth/redeem': 20,
  '/api/v1/sync': 120,
  '/api/v1/member/device-invite': 10,
  '/api/v1/member/burst-confirm': 20,
  '/api/v1/admin/invites': 20,
  '/api/v1/admin/calibrate': 10,
};

/** Fixed-size LRU token window, local to one app instance (no unbounded module-level Map). */
class RateLimiter {
  private readonly buckets = new Map<string, { count: number; resetAt: number }>();

  exceeded(key: string, limit: number, now: number): boolean {
    const entry = this.buckets.get(key);
    if (!entry || entry.resetAt <= now) {
      this.buckets.delete(key);
      this.buckets.set(key, { count: 1, resetAt: now + RATE_WINDOW_SEC });
    } else {
      entry.count++;
      // Refresh insertion order so the LRU evicts the least recently used key.
      this.buckets.delete(key);
      this.buckets.set(key, entry);
    }
    while (this.buckets.size > MAX_RATE_KEYS) {
      const oldest = this.buckets.keys().next().value;
      if (oldest === undefined) break;
      this.buckets.delete(oldest);
    }
    return (this.buckets.get(key)?.count ?? 1) > limit;
  }
}

/** Trust only a runtime-injected IP (getConnInfo on Node); never attacker-controlled headers. */
function requestIp(c: Context, opts: ServerAppOptions): string {
  if (opts.clientIp) {
    try {
      return opts.clientIp(c).slice(0, 128) || 'unknown';
    } catch {
      return 'unknown';
    }
  }
  // No trusted runtime injection: share one bucket instead of trusting CF-Connecting-IP or
  // X-Forwarded-For, both of which can be set by the client on a directly reachable origin.
  return 'unknown';
}

export function createApp(opts: ServerAppOptions): Hono {
  const app = new Hono();
  const { db, adminKey } = opts;
  const trustCfAccess = opts.trustCfAccessHeader === true;
  const publicOrigin = (() => {
    if (!opts.publicBaseUrl) return null;
    try {
      return new URL(opts.publicBaseUrl).origin;
    } catch {
      return null;
    }
  })();

  const rateLimiter = new RateLimiter();
  // Request ids are app-local (no module-level unbounded map) and never derived from headers.
  const requestIds = new WeakMap<Context, string>();
  const requestIdFor = (c: Context): string | null => requestIds.get(c) ?? null;
  const buildVersion = typeof process !== 'undefined' ? process.env?.AGYFD_BUILD_VERSION ?? '' : '';
  let schemaReady: Promise<void> | null = null;
  const ensureSchema = () => {
    if (!schemaReady) {
      schemaReady = initializeSchema(db).catch((err) => {
        schemaReady = null;
        throw err;
      });
    }
    return schemaReady;
  };

  // HTTP delivery hygiene. Must be registered BEFORE cors/routes so /api/* responses get
  // security headers, a request id and `Cache-Control: no-store` (credentialed JSON).
  app.use('*', secureHeaders());
  // Hono's requestId() reuses a client-supplied X-Request-Id when it matches /^\w|-=$/ .
  // That would let a caller forge the id used in structured error logs and error responses,
  // so generate a fresh id here instead (and overwrite the response header).
  app.use('*', async (c, next) => {
    const id = crypto.randomUUID();
    requestIds.set(c, id);
    c.header('X-Request-Id', id);
    try {
      await next();
    } finally {
      requestIds.delete(c);
    }
  });
  app.use('/api/*', async (c, next) => {
    c.header('Cache-Control', 'no-store');
    await next();
  });
  // Bounded request errors: bad JSON must be a JSON 400, not Hono's text 500.
  app.onError((err, c) => {
    const badJson =
      err instanceof SyntaxError ||
      (err instanceof HTTPException && err.status === 400) ||
      (err instanceof HTTPException && err.status === 413 && /body/i.test(err.message));
    const raw = err instanceof HTTPException ? err.status : ('status' in err && typeof err.status === 'number' ? err.status : 500);
    const status: ContentfulStatusCode = badJson
      ? 400
      : raw >= 400 && raw <= 599 ? (raw as ContentfulStatusCode) : 500;
    if (!badJson) {
      // Error messages/stacks can embed tokens or payload fragments: log the class name only.
      console.error(JSON.stringify({
        level: 'error',
        event: 'request_error',
        request_id: requestIdFor(c),
        method: c.req.method,
        path: c.req.path,
        status,
        error_kind: err instanceof Error ? err.name.slice(0, 64) : 'UnknownError',
      }));
    }
    return c.json(
      { error: badJson ? 'invalid JSON body' : 'internal server error', status, request_id: requestIdFor(c) },
      status,
    );
  });

  // Origins used by BOTH CORS and the CSRF check. `c.req.url` derives from the attacker-
  // controlled Host header, so it is deliberately never used as a trust anchor.
  const devOrigins = new Set(['http://localhost:5173', 'http://127.0.0.1:5173']);
  const allowedOrigins = new Set(publicOrigin ? [publicOrigin, ...devOrigins] : [...devOrigins]);
  const requireOrigin = (c: Context): string | null => {
    // Never derive an externally returned URL from the attacker-controlled Host header.
    if (publicOrigin) return publicOrigin.replace(/\/$/, '');
    try {
      const u = new URL(c.req.url);
      if (/^(localhost|127\.0\.0\.1|\[::1\])$/i.test(u.hostname)) return u.origin;
    } catch { /* ignore */ }
    return null;
  };
  const originAllowed = (origin: string) => allowedOrigins.has(origin);

  app.use(
    '/api/*',
    cors({
      origin: (origin) => (origin ? (originAllowed(origin) ? origin : '') : '*'),
      credentials: true,
      allowHeaders: ['Authorization', 'Content-Type', 'X-Admin-Key', 'X-Agyfd-Client-Version'],
    }),
  );
  app.use(
    '/api/*',
    bodyLimit({
      maxSize: MAX_REQUEST_BYTES,
      onError: (c) =>
        c.json({ error: 'request body too large', status: 413, request_id: requestIdFor(c) }, 413),
    }),
  );
  app.use('/api/*', async (c, next) => {
    const now = Math.floor(Date.now() / 1000);
    const limit = RATE_LIMITS[c.req.path];
    if (limit !== undefined && rateLimiter.exceeded(`${c.req.path}:${requestIp(c, opts)}`, limit, now)) {
      return c.json({ error: 'too many requests' }, 429);
    }
    // Cookie-authenticated state-changing requests must originate from our own origin (or be
    // non-browser clients without an Origin header).
    if (c.req.method !== 'GET' && c.req.method !== 'HEAD' && c.req.method !== 'OPTIONS') {
      const origin = c.req.header('Origin');
      if (origin && !originAllowed(origin)) return c.json({ error: 'cross-origin request rejected' }, 403);
    }
    await next();
  });
  app.use('/api/*', async (_c, next) => {
    await ensureSchema();
    await next();
  });

  const defer = (task: () => Promise<void>): void => {
    if (opts.defer) {
      opts.defer(task);
      return;
    }
    setImmediate(() => {
      void task().catch((err) => console.error('[agyfd] deferred task failed:', err));
    });
  };

  async function resolveDeviceAuth(c: Context): Promise<DeviceAuth | null> {
    const header = c.req.header('Authorization') ?? '';
    const token = header.startsWith('Bearer ') ? header.slice(7).trim() : '';
    if (!token) return null;
    const tokenHash = await sha256Hex(token);
    return db.queryOne<DeviceAuth>(
      `SELECT d.id AS device_id, d.member_id, m.role, d.device_name
       FROM devices d
       JOIN members m ON m.id = d.member_id
       WHERE d.token_sha256 = ? AND d.revoked_at IS NULL AND m.status != 'revoked'`,
      [tokenHash],
    );
  }

  async function resolveWebAuth(c: Context): Promise<WebAuth | null> {
    const reqAdminKey =
      c.req.header('X-Admin-Key') ??
      (c.req.header('Authorization')?.startsWith('Admin ')
        ? c.req.header('Authorization')!.slice(6).trim()
        : '');
    if (adminKey && reqAdminKey && timingSafeEqualStr(reqAdminKey, adminKey)) {
      return { role: 'admin', member_id: null };
    }

    // Optional Cloudflare Access support (STRICTLY opt-in). The JWT MUST be cryptographically
    // verified against the team's JWKS; the email header alone is never trusted, and the verified
    // JWT email is used instead of the spoofable header.
    const cfJwt = trustCfAccess ? c.req.header('Cf-Access-Jwt-Assertion') ?? '' : '';
    const cfEmail = trustCfAccess && opts.cfAccessTeamDomain && opts.cfAccessAud
      ? await verifyCfAccessJwt(cfJwt, opts.cfAccessTeamDomain, opts.cfAccessAud)
      : null;
    if (cfEmail) {
      const saltRow = await db.queryOne<{ value: string }>(
        `SELECT value FROM system_settings WHERE key = 'family_salt'`,
      );
      if (saltRow) {
        const h = await emailHmacHex(saltRow.value, cfEmail);
        const member = await db.queryOne<{ id: string; role: 'admin' | 'member'; status: string }>(
          `SELECT id, role, status FROM members WHERE email_hmac = ?`,
          [h],
        );
        if (member && member.status !== 'revoked') {
          return { role: member.role, member_id: member.id };
        }
      }
    }

    const sessionCookie = getCookie(c, 'agyfd_session');
    if (sessionCookie) {
      const now = Math.floor(Date.now() / 1000);
      const sessHash = await sha256Hex(sessionCookie);
      const sess = await db.queryOne<{
        member_id: string | null;
        role: 'admin' | 'member';
        status: string | null;
      }>(
        `SELECT s.member_id, s.role, m.status
         FROM auth_sessions s
         LEFT JOIN members m ON m.id = s.member_id
         WHERE s.session_sha256 = ? AND s.expires_at > ?`,
        [sessHash, now],
      );
      // A revoked member's already-issued 7-day cookie must stop working immediately.
      if (sess && (sess.member_id === null || sess.status === 'active' || sess.status === 'paused')) {
        return { role: sess.role, member_id: sess.member_id };
      }
    }

    return null;
  }

  // Hono's default 404 is plain text. Both the Node runtime (SPA catch-all) and the Worker
  // (ASSETS fallback) need unknown API paths to be distinguishable JSON 404s.
  app.notFound((c) => c.json({ error: 'not found' }, 404));

  app.get('/api/health', (c) => c.json({ ok: true, version: buildVersion || '0.1.0' }));

  // --- 1. One-time short-lived invite exchange (`agyfd join`) ---
  app.post('/api/v1/join', async (c) => {
    const body = await c.req.json<{
      invite_code?: string;
      device_name?: string;
      platform?: string;
      client_version?: string;
    }>();
    const deviceName = (body.device_name ?? '').trim().slice(0, 64);
    if (!body.invite_code || !deviceName) {
      return c.json({ error: 'invite_code and device_name are required' }, 400);
    }
    const now = Math.floor(Date.now() / 1000);
    const codeHash = await sha256Hex(body.invite_code.trim());

    // Atomically claim the one-time invite code BEFORE creating the device (eliminates TOCTOU race)
    const claim = await db.execute(
      `UPDATE invites SET used_at = ? WHERE code_sha256 = ? AND used_at IS NULL AND expires_at >= ?`,
      [now, codeHash, now],
    );
    if (claim.changes !== 1) {
      return c.json({ error: 'invalid, expired, or already used invite code' }, 401);
    }

    const invite = await db.queryOne<{ member_id: string }>(
      `SELECT member_id FROM invites WHERE code_sha256 = ?`,
      [codeHash],
    );
    if (!invite) {
      return c.json({ error: 'invalid invite' }, 401);
    }

    const member = await db.queryOne<{
      id: string;
      display_name: string;
      max_devices: number;
      status: string;
    }>(`SELECT id, display_name, max_devices, status FROM members WHERE id = ?`, [invite.member_id]);
    if (!member || member.status === 'revoked') {
      return c.json({ error: 'member is not active' }, 403);
    }

    const activeCount = await db.queryOne<{ cnt: number }>(
      `SELECT COUNT(*) AS cnt FROM devices WHERE member_id = ? AND revoked_at IS NULL`,
      [member.id],
    );
    if ((activeCount?.cnt ?? 0) >= member.max_devices) {
      // Release invite claim if rejected solely due to device cap
      await db.execute(`UPDATE invites SET used_at = NULL WHERE code_sha256 = ? AND used_at = ?`, [
        codeHash,
        now,
      ]);
      return c.json({ error: `max device limit (${member.max_devices}) reached for this member` }, 403);
    }

    const deviceId = `dev_${randomTokenHex(8)}`;
    const deviceToken = `agyfd_${randomTokenHex(24)}`;
    const tokenHash = await sha256Hex(deviceToken);
    const platform = ['macos', 'windows', 'linux'].includes(body.platform ?? '')
      ? body.platform!
      : 'linux';

    await db.execute(
      `INSERT INTO devices (
        id, member_id, device_name, platform, token_sha256,
        client_version, last_heartbeat_at, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        deviceId,
        member.id,
        deviceName,
        platform,
        tokenHash,
        body.client_version && typeof body.client_version === 'string'
          ? safeVersion(body.client_version)
          : '0.1.0',
        now,
        now,
      ],
    );

    const saltRow = await db.queryOne<{ value: string }>(
      `SELECT value FROM system_settings WHERE key = 'family_salt'`,
    );
    const policyRow = await db.queryOne<{ value: string }>(
      `SELECT value FROM system_settings WHERE key = 'unknown_account_policy'`,
    );
    const hmacRows = await db.query<{ email_hmac: string }>(
      `SELECT email_hmac FROM members WHERE status = 'active'`,
    );

    return c.json({
      device_id: deviceId,
      device_token: deviceToken,
      member_name: member.display_name,
      family_salt: saltRow?.value ?? '',
      family_email_hmacs: hmacRows.map((r) => r.email_hmac),
      quota_anchor_enabled: true,
      unknown_account_policy: policyRow?.value ?? 'family',
    });
  });

  // --- 2. Device Sync Endpoint (`POST /api/v1/sync`) ---
  app.post('/api/v1/sync', async (c) => {
    const auth = await resolveDeviceAuth(c);
    if (!auth) {
      return c.json({ error: 'unauthorized device token' }, 401);
    }

    const body = await c.req.json<{
      client_version?: string;
      platform?: string;
      account_mode?: string;
      account_confidence?: string;
      hooks_active?: boolean;
      buckets?: Array<{
        bucket_15m: number;
        model_id: string;
        context_tier?: string;
        turn_count: number;
        input_tokens: number;
        cache_write_tokens: number;
        cache_read_tokens: number;
        thinking_tokens: number;
        output_tokens: number;
      }>;
      session_odometers?: Array<{
        session_hmac: string;
        max_step_count: number;
        max_total_tokens: number;
        active_on_disk: boolean;
        last_seen_at: number;
      }>;
      quota_snapshots?: Array<{
        pool_id: string;
        remaining_fraction: number;
        reset_at: number | null;
        is_disabled?: boolean;
        captured_at: number;
        source?: string;
      }>;
      parser_health?: {
        scanned_dbs?: number;
        parse_error_count?: number;
        zero_token_turns?: number;
        unknown_models?: string[];
      };
    }>();

    // Enforce minimum client version gate (HTTP 426 Upgrade Required)
    const minVerRow = await db.queryOne<{ value: string }>(
      `SELECT value FROM system_settings WHERE key = 'min_client_version'`,
    );
    // Prefer the (typed) header but fall back to body.client_version: the Rust CLI sends the
    // version in the JSON body only, and gating it at 0.0.0 would spuriously return HTTP 426.
    const clientVer = safeVersion(
      c.req.header('X-Agyfd-Client-Version') ??
        (typeof body.client_version === 'string' ? body.client_version : '0.0.0'),
    );
    if (minVerRow && compareSemver(clientVer, minVerRow.value) < 0) {
      return c.json(
        {
          error: 'upgrade_required',
          min_client_version: minVerRow.value,
          message: `Client version ${clientVer} is older than required ${minVerRow.value}. Please upgrade agyfd.`,
        },
        426,
      );
    }

    const now = Math.floor(Date.now() / 1000);
    const statements: SqlStatement[] = [];
    const externalExempt = body.account_mode === 'external_exempt';
    const buckets = Array.isArray(body.buckets) && !externalExempt ? body.buckets.slice(0, 500) : [];
    const odometers = Array.isArray(body.session_odometers) ? body.session_odometers.slice(0, 500) : [];
    const quotaSnaps = Array.isArray(body.quota_snapshots) ? body.quota_snapshots.slice(0, 50) : [];
    // Keys the client is allowed to drop from its dirty queue. Only buckets that were actually
    // written (or confirmed identical to the stored high-water mark) are acknowledged, so the
    // 500-bucket batch cap and per-bucket validation can never silently lose usage.
    const acknowledged: Array<{ bucket_15m: number; model_id: string; context_tier: string }> = [];

    // Prefetch all pricing versions and existing high-water marks in bounded IN (...) chunks
    // instead of one awaited SELECT per bucket (previously ~1,000 sequential queries/sync).
    const preparedBuckets: Array<{
      deviceId: string;      bucket15m: number;
      modelId: string;
      tier: string;
      incoming: { turn_count: number; input_tokens: number; cache_write_tokens: number; cache_read_tokens: number; thinking_tokens: number; output_tokens: number; context_tier: string };
    }> = [];
    const modelIdSet = new Set<string>();
    for (const b of buckets) {
      if (
        !b ||
        typeof b.model_id !== 'string' ||
        !b.model_id.trim() ||
        typeof b.bucket_15m !== 'number' ||
        !Number.isFinite(b.bucket_15m) ||
        b.bucket_15m < now - 7 * 86_400 ||
        b.bucket_15m > now + 900
      ) continue;
      const modelId = safeIdentifier(b.model_id, 128);
      if (!modelId) continue;
      // Bound distinct model keys per sync: SQLite/D1 have no per-device cardinality cap and
      // 500 arbitrary model ids per sync would grow usage_buckets_15m/pricing_rules unbounded.
      if (!modelIdSet.has(modelId)) {
        if (modelIdSet.size >= MAX_SYNC_MODELS) continue;
        modelIdSet.add(modelId);
      }
      preparedBuckets.push({
        deviceId: auth.device_id,
        bucket15m: Math.floor(b.bucket_15m / 900) * 900,
        modelId,
        tier: b.context_tier === 'gt200k' ? 'gt200k' : 'standard',
        incoming: {
          turn_count: safeNonNegInt(b.turn_count),
          input_tokens: safeNonNegInt(b.input_tokens),
          cache_write_tokens: safeNonNegInt(b.cache_write_tokens),
          cache_read_tokens: safeNonNegInt(b.cache_read_tokens),
          thinking_tokens: safeNonNegInt(b.thinking_tokens),
          output_tokens: safeNonNegInt(b.output_tokens),
          context_tier: b.context_tier === 'gt200k' ? 'gt200k' : 'standard',
        },
      });
    }

    // Load every pricing version for the models in this sync with ONE bounded IN query, then
    // binary-search effective_from in JS (same rule selection as findPricingRule).
    const modelIds = [...new Set(preparedBuckets.map((b) => b.modelId))];
    const rulesByModel = new Map<string, PricingRule[]>();
    for (let i = 0; i < modelIds.length; i += 90) {
      const chunk = modelIds.slice(i, i + 90);
      const rows = await db.query<PricingRule>(
        `SELECT * FROM pricing_rules WHERE model_id IN (${placeholders(chunk)}) ORDER BY effective_from ASC`,
        chunk,
      );
      for (const rule of rows) {
        const list = rulesByModel.get(rule.model_id) ?? [];
        list.push(rule);
        rulesByModel.set(rule.model_id, list);
      }
    }
    const ruleAt = (modelId: string, at: number): PricingRule | null => {
      const rules = rulesByModel.get(modelId);
      if (!rules || rules.length === 0 || rules[0].effective_from > at) return null;
      let lo = 0;
      let hi = rules.length - 1;
      while (lo < hi) {
        const mid = (lo + hi + 1) >> 1;
        if (rules[mid].effective_from <= at) lo = mid;
        else hi = mid - 1;
      }
      return rules[lo];
    };

    // One bounded row-value IN query for all existing high-water marks (~100 binds/chunk).
    const prevRows = await queryChunks<{
      device_id: string; bucket_15m: number; model_id: string; context_tier: string;
      turn_count: number; input_tokens: number; cache_write_tokens: number;
      cache_read_tokens: number; thinking_tokens: number; output_tokens: number;
      computed_cost_micro_usd: number;
    }>(
      db,
      preparedBuckets.map((b) => [b.deviceId, b.bucket15m, b.modelId, b.tier]),
      24,
      (chunk) =>
        `SELECT device_id, bucket_15m, model_id, context_tier, turn_count, input_tokens,
                cache_write_tokens, cache_read_tokens, thinking_tokens, output_tokens,
                computed_cost_micro_usd
         FROM usage_buckets_15m
         WHERE (device_id, bucket_15m, model_id, context_tier) IN (${chunk.map(() => '(?, ?, ?, ?)').join(', ')})`,
    );
    const prevByKey = new Map(
      prevRows.map((r) => [`${r.device_id}|${r.bucket_15m}|${r.model_id}|${r.context_tier}`, r]),
    );

    // Upsert 15m buckets with monotonic token protection + server-side unified pricing
    for (const b of preparedBuckets) {
      const { deviceId, bucket15m, modelId, tier } = b;
      const ack = () => acknowledged.push({ bucket_15m: bucket15m, model_id: modelId, context_tier: tier });
      const rule = ruleAt(modelId, bucket15m);
      const prev = prevByKey.get(`${deviceId}|${bucket15m}|${modelId}|${tier}`);

      // Compute cost from merged max tokens so server cost ALWAYS reflects server pricing rules
      const merged = {
        turn_count: Math.max(prev?.turn_count ?? 0, b.incoming.turn_count),
        input_tokens: Math.max(prev?.input_tokens ?? 0, b.incoming.input_tokens),
        cache_write_tokens: Math.max(prev?.cache_write_tokens ?? 0, b.incoming.cache_write_tokens),
        cache_read_tokens: Math.max(prev?.cache_read_tokens ?? 0, b.incoming.cache_read_tokens),
        thinking_tokens: Math.max(prev?.thinking_tokens ?? 0, b.incoming.thinking_tokens),
        output_tokens: Math.max(prev?.output_tokens ?? 0, b.incoming.output_tokens),
        context_tier: tier,
      };

      // Skip no-op writes to conserve Cloudflare D1 row write quota
      const unchanged =
        prev &&
        prev.turn_count === merged.turn_count &&
        prev.input_tokens === merged.input_tokens &&
        prev.cache_write_tokens === merged.cache_write_tokens &&
        prev.cache_read_tokens === merged.cache_read_tokens &&
        prev.thinking_tokens === merged.thinking_tokens &&
        prev.output_tokens === merged.output_tokens;

      const computedCost = rule
        ? Math.min(MAX_COST_MICRO_USD, Math.max(
            Math.min(prev?.computed_cost_micro_usd ?? 0, MAX_COST_MICRO_USD),
            computeCostMicroUsd(merged, rule),
          ))
        : Math.min(prev?.computed_cost_micro_usd ?? 0, MAX_COST_MICRO_USD);
      const pricingStatus = rule ? 'priced' : (prev?.computed_cost_micro_usd ? 'priced' : 'unpriced');

      if (unchanged && computedCost === (prev?.computed_cost_micro_usd ?? 0)) {
        ack();
        continue;
      }

      statements.push({
        sql: `INSERT INTO usage_buckets_15m (
          device_id, bucket_15m, model_id, context_tier,
          turn_count, input_tokens, cache_write_tokens, cache_read_tokens,
          thinking_tokens, output_tokens, computed_cost_micro_usd, pricing_status, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(device_id, bucket_15m, model_id, context_tier) DO UPDATE SET
          turn_count = MAX(usage_buckets_15m.turn_count, excluded.turn_count),
          input_tokens = MAX(usage_buckets_15m.input_tokens, excluded.input_tokens),
          cache_write_tokens = MAX(usage_buckets_15m.cache_write_tokens, excluded.cache_write_tokens),
          cache_read_tokens = MAX(usage_buckets_15m.cache_read_tokens, excluded.cache_read_tokens),
          thinking_tokens = MAX(usage_buckets_15m.thinking_tokens, excluded.thinking_tokens),
          output_tokens = MAX(usage_buckets_15m.output_tokens, excluded.output_tokens),
          computed_cost_micro_usd = MAX(usage_buckets_15m.computed_cost_micro_usd, excluded.computed_cost_micro_usd),
          pricing_status = excluded.pricing_status,
          updated_at = excluded.updated_at`,
        params: [
          deviceId,
          bucket15m,
          modelId,
          tier,
          merged.turn_count,
          merged.input_tokens,
          merged.cache_write_tokens,
          merged.cache_read_tokens,
          merged.thinking_tokens,
          merged.output_tokens,
          computedCost,
          pricingStatus,
          now,
        ],
      });
      ack();
    }

    // Track session odometers & detect bulk session.wipe (one bounded prefetch instead of
    // a SELECT per odometer).
    const preparedOdometers = odometers
      .map((odo) => ({ odo, sessionHmac: safeIdentifier(odo?.session_hmac, 128) }))
      .filter((o) => o.sessionHmac);
    const odoPrevRows = await queryChunks<{ device_id: string; session_hmac: string; active_on_disk: number }>(
      db,
      preparedOdometers.map((o) => [auth.device_id, o.sessionHmac]),
      100,
      (chunk) =>
        `SELECT device_id, session_hmac, active_on_disk FROM session_odometers
         WHERE (device_id, session_hmac) IN (${chunk.map(() => '(?, ?)').join(', ')})`,
    );
    const odoPrev = new Map(odoPrevRows.map((r) => [`${r.device_id}|${r.session_hmac}`, r]));
    let newlyWiped = 0;
    for (const { odo, sessionHmac } of preparedOdometers) {
      const prev = odoPrev.get(`${auth.device_id}|${sessionHmac}`);
      if (prev && prev.active_on_disk === 1 && !odo.active_on_disk) {
        newlyWiped++;
      }
      statements.push({
        sql: `INSERT INTO session_odometers (
          device_id, session_hmac, max_step_count, max_total_tokens,
          active_on_disk, first_seen_at, last_seen_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(device_id, session_hmac) DO UPDATE SET
          max_step_count = MAX(session_odometers.max_step_count, excluded.max_step_count),
          max_total_tokens = MAX(session_odometers.max_total_tokens, excluded.max_total_tokens),
          active_on_disk = excluded.active_on_disk,
          last_seen_at = excluded.last_seen_at`,
        params: [
          auth.device_id,
          sessionHmac,
          safeNonNegInt(odo.max_step_count),
          safeNonNegInt(odo.max_total_tokens),
          odo.active_on_disk ? 1 : 0,
          now,
          safeNonNegInt(odo.last_seen_at) || now,
        ],
      });
    }

    if (newlyWiped >= 3) {
      statements.push({
        sql: `INSERT INTO audit_events (
          event_type, severity, member_id, device_id,
          summary, details_json, status, created_at
        ) SELECT 'session.wipe', 'info', ?, ?, ?, ?, 'open', ?
          WHERE NOT EXISTS (
            SELECT 1 FROM audit_events
            WHERE event_type = 'session.wipe' AND device_id = ? AND created_at >= ?
          )`,
        params: [
          auth.member_id,
          auth.device_id,
          `设备 ${auth.device_name} 检测到 ${newlyWiped} 个会话文件从磁盘删除（云端账本已保持高水位）`,
          JSON.stringify({ wiped_count: newlyWiped }),
          now,
          auth.device_id,
          now - 3600,
        ],
      });
    }

    // Parser schema drift warning
    const parseErrs = safeNonNegInt(body.parser_health?.parse_error_count);
    const zeroTurns = safeNonNegInt(body.parser_health?.zero_token_turns);
    if (parseErrs >= 5 || zeroTurns >= 5) {
      statements.push({
        sql: `INSERT INTO audit_events (
          event_type, severity, member_id, device_id,
          summary, details_json, status, created_at
        ) SELECT 'parser.drift', 'warning', ?, ?, ?, ?, 'open', ?
          WHERE NOT EXISTS (
            SELECT 1 FROM audit_events
            WHERE event_type = 'parser.drift' AND device_id = ? AND created_at >= ?
          )`,
        params: [
          auth.member_id,
          auth.device_id,
          `设备 ${auth.device_name} 出现解析异常 (errors=${parseErrs}, zero_turns=${zeroTurns})，可能因 Antigravity 格式更新`,
          JSON.stringify({
            parse_error_count: parseErrs,
            zero_token_turns: zeroTurns,
            scanned_dbs: safeNonNegInt(body.parser_health?.scanned_dbs),
            unknown_models: Array.isArray(body.parser_health?.unknown_models)
              ? body.parser_health!.unknown_models!
                  .filter((s): s is string => typeof s === 'string')
                  .map((s) => safeIdentifier(s, 128))
                  .filter(Boolean)
                  .slice(0, 50)
              : [],
          }),
          now,
          auth.device_id,
          now - 3600,
        ],
      });
    }

    // Fetch pending command & update device heartbeat + historical 15m heartbeat log
    const devRow = await db.queryOne<{ pending_command: string | null }>(
      `SELECT pending_command FROM devices WHERE id = ?`,
      [auth.device_id],
    );

    const nowBucket15m = Math.floor(now / 900) * 900;
    statements.push({
      sql: `INSERT OR IGNORE INTO device_heartbeats (device_id, bucket_15m, member_id) VALUES (?, ?, ?)`,
      params: [auth.device_id, nowBucket15m, auth.member_id],
    });

    statements.push({
      sql: `UPDATE devices
            SET client_version = ?, account_mode = ?, account_confidence = ?,
                hooks_active = ?, parse_error_count = ?, zero_token_turns = ?,
                last_heartbeat_at = ?, last_sync_at = ?, pending_command = NULL
            WHERE id = ?`,
      params: [
        clientVer,
        body.account_mode === 'external_exempt' ? 'external_exempt' : 'family',
        ['verified', 'inherited', 'unknown'].includes(body.account_confidence ?? '')
          ? body.account_confidence!
          : 'unknown',
        body.hooks_active ? 1 : 0,
        parseErrs,
        zeroTurns,
        now,
        now,
        auth.device_id,
      ],
    });

    if (statements.length > 0) {
      await db.batch(statements);
    }

    // Store official quota snapshots (deduplication, outlier filtering, batched alert dispatch)
    const alertCandidates: Array<{ pool_id: string; remaining_fraction: number; is_disabled: boolean }> = [];
    if (!externalExempt) {
      const preparedSnaps = quotaSnaps
        .filter(
          (q) =>
            q &&
            typeof q.pool_id === 'string' &&
            !!q.pool_id.trim() &&
            typeof q.remaining_fraction === 'number' &&
            Number.isFinite(q.remaining_fraction),
        )
        .map((q) => {
          const poolId = safeIdentifier(q.pool_id, 64);
          const frac = Math.max(0, Math.min(1, q.remaining_fraction));
          // Clamp client clock skew: a bogus future timestamp must never pin MAX(captured_at).
          // Keep the original [now-86400, now+300] window so legitimate clock-skewed device
          // snapshots are not silently re-dated into a fresh hour.
          const capturedAt = Math.min(now + 300, Math.max(now - 86_400, safeNonNegInt(q.captured_at) || now));
          return { q, poolId, frac, capturedAt, isDisabled: q.is_disabled ? 1 : 0,
                   source: safeIdentifier(q.source, 32) || 'unknown' };
        })
        // Only the four official pools are meaningful; also cap distinct pool keys per sync.
        .filter((q) => OFFICIAL_POOL_IDS.has(q.poolId));
      const poolIdSet = new Set<string>();
      const cappedSnaps = preparedSnaps.filter((q) => {
        if (!poolIdSet.has(q.poolId)) {
          if (poolIdSet.size >= MAX_SYNC_POOLS) return false;
          poolIdSet.add(q.poolId);
        }
        return true;
      });

      // Prefetch outlier windows, latest snapshots and audit cooldowns in bounded queries.
      const poolIds = [...poolIdSet];
      const recentByPool = new Map<string, number[]>();
      for (const poolId of poolIds) {
        const rows = await db.query<{ remaining_fraction: number }>(
          `SELECT remaining_fraction FROM quota_snapshots
           WHERE pool_id = ? AND source_device_id != ? AND captured_at >= ?
             AND captured_at <= ? AND is_outlier = 0 AND is_disabled = 0
           ORDER BY captured_at DESC LIMIT 7`,
          [poolId, auth.device_id, now - 4800, now + 300],
        );
        recentByPool.set(poolId, rows.map((r) => r.remaining_fraction));
      }
      const latestByPool = await queryChunks<{
        pool_id: string; remaining_fraction: number; is_disabled: number; captured_at: number;
      }>(
        db,
        poolIds.map((p) => [p]),
        90,
        (chunk) =>
          `SELECT s.pool_id, s.remaining_fraction, s.is_disabled, s.captured_at
           FROM quota_snapshots s
           INNER JOIN (
             SELECT pool_id, MAX(captured_at) AS max_ts FROM quota_snapshots
             WHERE is_outlier = 0 AND pool_id IN (${placeholders(chunk.flat())})
             GROUP BY pool_id
           ) latest ON latest.pool_id = s.pool_id AND latest.max_ts = s.captured_at
           WHERE s.is_outlier = 0
           ORDER BY s.id DESC`,
      );
      const latest = new Map<string, (typeof latestByPool)[number]>();
      for (const row of latestByPool) if (!latest.has(row.pool_id)) latest.set(row.pool_id, row);

      const cooldownRows = await db.query<{ event_type: string; device_id: string; created_at: number }>(
        `SELECT event_type, device_id, created_at FROM audit_events
         WHERE device_id = ? AND created_at >= ?
           AND event_type IN ('parser.drift','session.wipe','quota.outlier')`,
        [auth.device_id, now - 3600],
      );
      const recentEvent = (type: string) => cooldownRows.some((r) => r.event_type === type);

      const snapStatements: SqlStatement[] = [];
      for (const { q, poolId, frac, capturedAt, isDisabled, source } of cappedSnaps) {
        const recent = recentByPool.get(poolId) ?? [];
        let isOutlier = false;
        if (isDisabled === 0 && recent.length >= 2) {
          const sorted = [...recent].sort((a, b) => a - b);
          isOutlier = Math.abs(frac - sorted[Math.floor(sorted.length / 2)]) > 0.35;
        }

        const last = latest.get(poolId);
        const unchanged =
          last &&
          !isOutlier &&
          Math.abs(last.remaining_fraction - frac) < 0.0005 &&
          last.is_disabled === isDisabled &&
          now - last.captured_at < 600;
        if (!last || !unchanged) {
          latest.set(poolId, {
            pool_id: poolId, remaining_fraction: frac, is_disabled: isDisabled, captured_at: capturedAt,
          });
        }
        // Normalize ms-looking reset_at values and reject anything outside the current quota cycle.
        let rawReset = typeof q.reset_at === 'number' && Number.isFinite(q.reset_at) ? q.reset_at : null;
        if (rawReset !== null && rawReset > 1e11) rawReset /= 1000;
        const resetAt =
          rawReset !== null && rawReset >= now - 3600 && rawReset <= now + 30 * 86400
            ? Math.floor(rawReset)
            : null;

        if (!unchanged) {
          snapStatements.push({
            sql: `INSERT INTO quota_snapshots (
              captured_at, source_device_id, pool_id,
              remaining_fraction, reset_at, is_disabled, is_outlier, source
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
            params: [capturedAt, auth.device_id, poolId, frac, resetAt, isDisabled, isOutlier ? 1 : 0, source],
          });
        }
        if (isOutlier && !recentEvent('quota.outlier')) {
          snapStatements.push({
            sql: `INSERT INTO audit_events (
              event_type, severity, member_id, device_id, pool_id,
              summary, details_json, status, created_at
            ) VALUES ('quota.outlier', 'info', ?, ?, ?, ?, ?, 'resolved', ?)`,
            params: [
              auth.member_id,
              auth.device_id,
              poolId,
              `剔除离群配额快照 (${(frac * 100).toFixed(1)}%)`,
              JSON.stringify({ remaining_fraction: frac }),
              now,
            ],
          });
          cooldownRows.push({ event_type: 'quota.outlier', device_id: auth.device_id, created_at: now });
        }
        if (!isOutlier) {
          alertCandidates.push({ pool_id: poolId, remaining_fraction: frac, is_disabled: Boolean(isDisabled) });
        }
      }
      if (snapStatements.length > 0) await db.batch(snapStatements);
    }

    // Webhook fanout never blocks the device response: one batched config/dedup load and
    // Promise.allSettled dispatch scheduled via the runtime's defer hook (or setImmediate).
    if (alertCandidates.length > 0) {
      defer(() => dispatchLowQuotaAlertsBatched(db, alertCandidates));
    }

    const guardrail = await evaluateMemberGuardrail(db, auth.member_id);
    const saltRow = await db.queryOne<{ value: string }>(
      `SELECT value FROM system_settings WHERE key = 'family_salt'`,
    );
    const policyRow = await db.queryOne<{ value: string }>(
      `SELECT value FROM system_settings WHERE key = 'unknown_account_policy'`,
    );
    const hmacRows = await db.query<{ email_hmac: string }>(
      `SELECT email_hmac FROM members WHERE status = 'active'`,
    );

    return c.json({
      accepted_buckets: acknowledged.length,
      acknowledged_buckets: acknowledged,
      guardrail,
      family_salt: saltRow?.value ?? '',
      family_email_hmacs: hmacRows.map((r) => r.email_hmac),
      unknown_account_policy: policyRow?.value ?? 'family',
      pending_command: devRow?.pending_command ?? null,
    });
  });

  // --- 3. One-time `/afd open` signed login ticket -> HttpOnly Cookie redirect ---
  app.post('/api/v1/auth/open-ticket', async (c) => {
    const auth = await resolveDeviceAuth(c);
    if (!auth) return c.json({ error: 'unauthorized' }, 401);

    const now = Math.floor(Date.now() / 1000);
    const ticket = randomTokenHex(24);
    const hash = await sha256Hex(ticket);

    const ticketInserted = await insertIfBelowCap(
      db,
      {
        sql: `INSERT INTO auth_tickets (ticket_sha256, member_id, role, expires_at, created_at)
              SELECT ?, ?, ?, ?, ?
              WHERE (SELECT COUNT(*) FROM auth_tickets WHERE used_at IS NULL AND expires_at >= ?) < 20`,
        params: [hash, auth.member_id, auth.role, now + 300, now, now],
      },
      { sql: `SELECT 1 AS ok FROM auth_tickets WHERE ticket_sha256 = ?`, params: [hash] },
    );
    if (!ticketInserted) return c.json({ error: 'too many active login tickets' }, 429);

    const origin = requireOrigin(c);
    if (!origin) return c.json({ error: 'PUBLIC_BASE_URL must be configured for login tickets' }, 503);
    return c.json({
      url: `${origin}/api/v1/auth/redeem?ticket=${ticket}`,
      expires_in: 300,
    });
  });

  app.get('/api/v1/auth/redeem', async (c) => {
    const ticket = c.req.query('ticket') ?? '';
    if (!ticket) return c.text('Missing ticket', 400);

    const now = Math.floor(Date.now() / 1000);
    const hash = await sha256Hex(ticket);

    // Atomically mark ticket used BEFORE issuing session cookie (prevents concurrent replay)
    const claim = await db.execute(
      `UPDATE auth_tickets SET used_at = ? WHERE ticket_sha256 = ? AND used_at IS NULL AND expires_at >= ?`,
      [now, hash, now],
    );
    if (claim.changes !== 1) {
      return c.text('Invalid, expired, or already used login ticket', 401);
    }

    const row = await db.queryOne<{ member_id: string; role: string }>(
      `SELECT member_id, role FROM auth_tickets WHERE ticket_sha256 = ?`,
      [hash],
    );
    if (!row) {
      return c.text('Invalid login ticket', 401);
    }

    const sessionToken = randomTokenHex(32);
    const sessHash = await sha256Hex(sessionToken);

    const sessionInserted = await insertIfBelowCap(
      db,
      {
        sql: `INSERT INTO auth_sessions (session_sha256, member_id, role, expires_at, created_at)
              SELECT ?, ?, ?, ?, ?
              WHERE (SELECT COUNT(*) FROM auth_sessions WHERE expires_at > ?) < 20`,
        params: [sessHash, row.member_id, row.role, now + 7 * 86400, now, now],
      },
      { sql: `SELECT 1 AS ok FROM auth_sessions WHERE session_sha256 = ?`, params: [sessHash] },
    );
    if (!sessionInserted) return c.json({ error: 'too many active sessions' }, 429);

    setCookie(c, 'agyfd_session', sessionToken, {
      httpOnly: true,
      sameSite: 'Lax',
      secure: publicOrigin !== null
        ? publicOrigin.startsWith('https:')
        : Boolean(opts.clientIp && c.req.header('X-Forwarded-Proto') === 'https'),
      maxAge: 7 * 86400,
      path: '/',
    });

    return c.redirect('/', 302);
  });

  // Admin key login for web UI: exchanges AGYFD_ADMIN_KEY for an HttpOnly session cookie
  app.post('/api/v1/auth/admin-login', async (c) => {
    const body = await c.req.json<{ admin_key?: string }>();
    if (!adminKey || !body.admin_key || !timingSafeEqualStr(body.admin_key, adminKey)) {
      return c.json({ error: 'invalid admin key' }, 401);
    }
    const now = Math.floor(Date.now() / 1000);
    const sessionToken = randomTokenHex(32);
    const sessHash = await sha256Hex(sessionToken);
    const sessionInserted = await insertIfBelowCap(
      db,
      {
        sql: `INSERT INTO auth_sessions (session_sha256, member_id, role, expires_at, created_at)
              SELECT ?, NULL, 'admin', ?, ?
              WHERE (SELECT COUNT(*) FROM auth_sessions WHERE expires_at > ?) < 20`,
        params: [sessHash, now + 7 * 86400, now, now],
      },
      { sql: `SELECT 1 AS ok FROM auth_sessions WHERE session_sha256 = ?`, params: [sessHash] },
    );
    if (!sessionInserted) return c.json({ error: 'too many active sessions' }, 429);
    setCookie(c, 'agyfd_session', sessionToken, {
      httpOnly: true,
      sameSite: 'Lax',
      secure: publicOrigin !== null
        ? publicOrigin.startsWith('https:')
        : Boolean(opts.clientIp && c.req.header('X-Forwarded-Proto') === 'https'),
      maxAge: 7 * 86400,
      path: '/',
    });
    return c.json({ ok: true, role: 'admin' });
  });

  app.post('/api/v1/auth/logout', async (c) => {
    const sessionCookie = getCookie(c, 'agyfd_session');
    if (sessionCookie) {
      const sessHash = await sha256Hex(sessionCookie);
      await db.execute(`DELETE FROM auth_sessions WHERE session_sha256 = ?`, [sessHash]);
    }
    deleteCookie(c, 'agyfd_session', { path: '/' });
    return c.json({ ok: true });
  });

  // Device endpoint to record Tier 2 `/afd confirm-burst` override on server
  app.post('/api/v1/member/burst-confirm', async (c) => {
    const auth = await resolveDeviceAuth(c);
    if (!auth) return c.json({ error: 'unauthorized' }, 401);
    const now = Math.floor(Date.now() / 1000);
    await db.execute(
      `INSERT INTO guardrail_overrides (member_id, override_type, expires_at, created_by, created_at)
       VALUES (?, 'burst_confirm', ?, ?, ?)`,
      [auth.member_id, now + 3600, auth.device_id, now],
    );
    return c.json({ ok: true, expires_at: now + 3600 });
  });

  app.get('/api/v1/auth/me', async (c) => {
    const auth = await resolveWebAuth(c);
    if (!auth) return c.json({ authenticated: false, role: null }, 200);
    return c.json({ authenticated: true, role: auth.role, member_id: auth.member_id });
  });

  // --- 4. Dashboard APIs ---
  app.get('/api/v1/dashboard/overview', async (c) => {
    const auth = await resolveWebAuth(c);
    if (!auth) return c.json({ error: 'unauthorized' }, 401);

    const windowParam = c.req.query('window') ?? '7d';
    const now = Math.floor(Date.now() / 1000);
    const windowSec = windowParam === '5h' ? 5 * 3600 : windowParam === '30d' ? 30 * 86400 : 7 * 86400;
    const since = now - windowSec;

    const latestPoolsRaw = await db.query<{
      id: number;
      pool_id: string;
      remaining_fraction: number;
      reset_at: number | null;
      is_disabled: number;
      captured_at: number;
    }>(
      `SELECT q.id, q.pool_id, q.remaining_fraction, q.reset_at, q.is_disabled, q.captured_at
       FROM quota_snapshots q
       INNER JOIN (
         SELECT pool_id, MAX(captured_at) AS max_ts
         FROM quota_snapshots
         WHERE is_outlier = 0
         GROUP BY pool_id
       ) latest ON latest.pool_id = q.pool_id AND latest.max_ts = q.captured_at
       WHERE q.is_outlier = 0
       ORDER BY q.pool_id ASC, q.id DESC`,
    );
    const latestPools: typeof latestPoolsRaw = [];
    const seenPools = new Set<string>();
    for (const p of latestPoolsRaw) {
      if (!seenPools.has(p.pool_id)) {
        seenPools.add(p.pool_id);
        latestPools.push(p);
      }
    }

    const pools = [];
    for (const p of latestPools) {
      // Estimate burn rate from oldest non-reset sample in last 6h
      const prev = await db.queryOne<{ remaining_fraction: number; captured_at: number }>(
        `SELECT remaining_fraction, captured_at
         FROM quota_snapshots
         WHERE pool_id = ? AND is_outlier = 0 AND is_disabled = 0
           AND captured_at >= ? AND captured_at < ?
         ORDER BY captured_at ASC LIMIT 1`,
        [p.pool_id, now - 6 * 3600, p.captured_at],
      );
      let burnRatePerHour = 0;
      let etaEmptySeconds: number | null = null;
      if (prev && prev.remaining_fraction > p.remaining_fraction && p.captured_at > prev.captured_at) {
        burnRatePerHour =
          ((prev.remaining_fraction - p.remaining_fraction) / (p.captured_at - prev.captured_at)) * 3600;
        if (burnRatePerHour > 0.0001) {
          etaEmptySeconds = Math.round((p.remaining_fraction / burnRatePerHour) * 3600);
        }
      }
      pools.push({
        pool_id: p.pool_id,
        remaining_fraction: p.remaining_fraction,
        reset_at: p.reset_at,
        is_disabled: p.is_disabled === 1,
        captured_at: p.captured_at,
        burn_rate_per_hour: Number(burnRatePerHour.toFixed(4)),
        eta_empty_seconds: etaEmptySeconds,
      });
    }

    const memberRows = await db.query<{
      id: string;
      display_name: string;
      role: string;
      fair_share_pct: number;
      hard_cap_pct: number;
      status: string;
    }>(`SELECT id, display_name, role, fair_share_pct, hard_cap_pct, status FROM members ORDER BY created_at ASC`);

    const usageRows = await db.query<{
      member_id: string;
      raw_cost: number;
      weighted_cost: number;
      total_tokens: number;
      turn_count: number;
      cache_read_tokens: number;
      input_tokens: number;
    }>(
      `SELECT d.member_id,
              COALESCE(TOTAL(u.computed_cost_micro_usd), 0) AS raw_cost,
              COALESCE(${WEIGHTED_USAGE_AGGREGATE_SQL}, 0) AS weighted_cost,
              COALESCE(SUM(CAST(u.input_tokens + u.cache_write_tokens + u.cache_read_tokens + u.thinking_tokens + u.output_tokens AS REAL)), 0) AS total_tokens,
              COALESCE(SUM(CAST(u.turn_count AS REAL)), 0) AS turn_count,
              COALESCE(SUM(CAST(u.cache_read_tokens AS REAL)), 0) AS cache_read_tokens,
              COALESCE(SUM(CAST(u.input_tokens AS REAL)), 0) AS input_tokens
       FROM usage_buckets_15m u
       JOIN devices d ON d.id = u.device_id
       ${LATEST_PRICING_JOIN_SQL}
       WHERE u.bucket_15m >= ?
       GROUP BY d.member_id`,
      [since],
    );

    const usageMap = new Map(usageRows.map((u) => [u.member_id, u]));
    const totalWeighted = usageRows.reduce((s, r) => s + r.weighted_cost, 0);
    const totalRawUsd = usageRows.reduce((s, r) => s + r.raw_cost, 0) / 1_000_000;
    const totalCacheRead = usageRows.reduce((s, r) => s + r.cache_read_tokens, 0);
    const totalInputAll = usageRows.reduce((s, r) => s + r.input_tokens + r.cache_read_tokens, 0);
    const cacheSavingsPct = totalInputAll > 0 ? (totalCacheRead / totalInputAll) * 90 : 0;

    const openGhosts = await db.query<{ details_json: string }>(
      `SELECT details_json FROM audit_events WHERE event_type = 'ghost_drop' AND status = 'open' AND created_at >= ?`,
      [since],
    );
    let ghostGapFrac = 0;
    for (const ev of openGhosts) {
      try {
        const parsed = JSON.parse(ev.details_json) as { delta_q?: number };
        if (typeof parsed.delta_q === 'number' && Number.isFinite(parsed.delta_q)) {
          ghostGapFrac += Math.max(0, parsed.delta_q);
        }
      } catch {
        // ignore malformed JSON
      }
    }
    const ghostGapPct = Math.min(100, Number((ghostGapFrac * 100).toFixed(1)));

    const members = memberRows.map((m) => {
      const u = usageMap.get(m.id);
      const weighted = u?.weighted_cost ?? 0;
      return {
        ...m,
        calibrated_share_pct: totalWeighted > 0 ? Number(((weighted / totalWeighted) * 100).toFixed(2)) : 0,
        raw_cost_usd: Number(((u?.raw_cost ?? 0) / 1_000_000).toFixed(2)),
        weighted_cost_usd: Number((weighted / 1_000_000).toFixed(2)),
        total_tokens: u?.total_tokens ?? 0,
        turn_count: u?.turn_count ?? 0,
      };
    });

    return c.json({
      pools,
      members,
      ghost_gap_pct: ghostGapPct,
      total_cost_usd: Number(totalRawUsd.toFixed(2)),
      cache_savings_pct: Number(cacheSavingsPct.toFixed(1)),
    });
  });

  app.get('/api/v1/dashboard/members', async (c) => {
    const auth = await resolveWebAuth(c);
    if (!auth) return c.json({ error: 'unauthorized' }, 401);

    const members = await db.query<{
      id: string;
      display_name: string;
      role: string;
      fair_share_pct: number;
      hard_cap_pct: number;
      max_devices: number;
      status: string;
    }>(`SELECT id, display_name, role, fair_share_pct, hard_cap_pct, max_devices, status FROM members ORDER BY created_at ASC`);

    const devices = await db.query<{
      id: string;
      member_id: string;
      device_name: string;
      platform: string;
      client_version: string;
      account_mode: string;
      account_confidence: string;
      hooks_active: number;
      parse_error_count: number;
      last_heartbeat_at: number | null;
      last_sync_at: number | null;
    }>(
      `SELECT id, member_id, device_name, platform, client_version, account_mode, account_confidence,
              hooks_active, parse_error_count, last_heartbeat_at, last_sync_at
       FROM devices WHERE revoked_at IS NULL ORDER BY created_at ASC`,
    );

    const grouped = members.map((m) => ({
      ...m,
      devices: devices
        .filter((d) => d.member_id === m.id)
        .map((d) => ({ ...d, hooks_active: d.hooks_active === 1 })),
    }));
    return c.json({ members: grouped, viewer_role: auth.role, viewer_member_id: auth.member_id });
  });

  app.get('/api/v1/dashboard/analytics', async (c) => {
    const auth = await resolveWebAuth(c);
    if (!auth) return c.json({ error: 'unauthorized' }, 401);

    const days = Math.min(90, Math.max(1, parseInt(c.req.query('days') ?? '7', 10) || 7));
    const since = Math.floor(Date.now() / 1000) - days * 86400;

    const sinceDay = Math.floor(since / 86400);
    const totalTokExpr =
      'u.input_tokens + u.cache_write_tokens + u.cache_read_tokens + u.thinking_tokens + u.output_tokens';
    // SQL GROUP BY instead of loading the entire 90-day window into JS. UTC date/hour
    // binning matches the previous `new Date(bucket_15m*1000).toISOString()` behavior
    // (86400 and 3600 divide exactly into 900-second buckets).
    const dailyRows = await db.query<{
      day: number;
      input_tokens: number;
      cache_write_tokens: number;
      cache_read_tokens: number;
      thinking_output_tokens: number;
      cost_micro_usd: number;
    }>(
      `SELECT u.bucket_15m / 86400 AS day,
              COALESCE(SUM(CAST(u.input_tokens AS REAL)), 0) AS input_tokens,
              COALESCE(SUM(CAST(u.cache_write_tokens AS REAL)), 0) AS cache_write_tokens,
              COALESCE(SUM(CAST(u.cache_read_tokens AS REAL)), 0) AS cache_read_tokens,
              COALESCE(SUM(CAST(u.thinking_tokens + u.output_tokens AS REAL)), 0) AS thinking_output_tokens,
              COALESCE(TOTAL(u.computed_cost_micro_usd), 0) AS cost_micro_usd
       FROM usage_buckets_15m u
       WHERE u.bucket_15m >= ?
       GROUP BY day ORDER BY day ASC`,
      [since],
    );
    const modelRows = await db.query<{
      model_id: string;
      pool_id: string | null;
      turns: number;
      total_tokens: number;
      cost_micro_usd: number;
      weighted_cost_micro_usd: number;
      has_unpriced: number;
    }>(
      `SELECT u.model_id,
              MAX(p.pool_id) AS pool_id,
              COALESCE(SUM(CAST(u.turn_count AS REAL)), 0) AS turns,
              COALESCE(SUM(CAST(${totalTokExpr} AS REAL)), 0) AS total_tokens,
              COALESCE(TOTAL(u.computed_cost_micro_usd), 0) AS cost_micro_usd,
              COALESCE(${WEIGHTED_USAGE_AGGREGATE_SQL}, 0) AS weighted_cost_micro_usd,
              MAX(CASE WHEN u.pricing_status = 'unpriced' THEN 1 ELSE 0 END) AS has_unpriced
       FROM usage_buckets_15m u
       ${LATEST_PRICING_JOIN_SQL}
       WHERE u.bucket_15m >= ? AND p.pool_id IS NOT NULL
       GROUP BY u.model_id`,
      [since],
    );
    const hourRows = await db.query<{ hour: number; tokens: number }>(
      `SELECT (u.bucket_15m % 86400) / 3600 AS hour,
              COALESCE(SUM(CAST(${totalTokExpr} AS REAL)), 0) AS tokens
       FROM usage_buckets_15m u
       WHERE u.bucket_15m >= ?
       GROUP BY hour`,
      [since],
    );

    const daily = dailyRows
      .filter((r) => r.day >= sinceDay)
      .map((r) => {
        const isoDate = new Date(r.day * 86400 * 1000).toISOString().slice(0, 10);
        return {
          label: isoDate.slice(5),
          input_tokens: r.input_tokens,
          cache_write_tokens: r.cache_write_tokens,
          cache_read_tokens: r.cache_read_tokens,
          thinking_output_tokens: r.thinking_output_tokens,
          cost_usd: Number((r.cost_micro_usd / 1_000_000).toFixed(2)),
        };
      });
    const model_rank = modelRows
      .map((r) => ({
        model_id: r.model_id,
        pool_id: r.pool_id ?? 'gemini',
        turns: r.turns,
        total_tokens: r.total_tokens,
        cost_usd: Number((r.cost_micro_usd / 1_000_000).toFixed(2)),
        weighted_cost_usd: Number((r.weighted_cost_micro_usd / 1_000_000).toFixed(2)),
        pricing_status: r.has_unpriced === 1 ? 'unpriced' : 'priced',
      }))
      .sort((a, b) => b.weighted_cost_usd - a.weighted_cost_usd);
    const hourBins = new Array<number>(24).fill(0);
    for (const r of hourRows) {
      if (r.hour >= 0 && r.hour < 24) hourBins[r.hour] = r.tokens;
    }

    return c.json({
      daily,
      model_rank,
      heatmap: hourBins.map((tokens, hour) => ({ hour, tokens })),
    });
  });

  app.get('/api/v1/dashboard/audit', async (c) => {
    const auth = await resolveWebAuth(c);
    if (!auth) return c.json({ error: 'unauthorized' }, 401);

    const events = await db.query(
      `SELECT id, event_type, severity, member_id, device_id, pool_id,
              window_start, window_end, summary, details_json, status, created_at
       FROM audit_events ORDER BY created_at DESC LIMIT 100`,
    );
    const ghost_hints = await computeGhostIntersection(db);
    const recommendations = await db.query(
      `SELECT model_id, pool_id, current_multiplier, suggested_multiplier, sample_count, estimated_pool_usd, updated_at
       FROM calibration_recommendations ORDER BY sample_count DESC, model_id ASC`,
    );
    return c.json({ audit_events: events, ghost_hints, recommendations });
  });

  app.get('/api/v1/dashboard/pricing', async (c) => {
    const auth = await resolveWebAuth(c);
    if (!auth) return c.json({ error: 'unauthorized' }, 401);

    const rules = await db.query(`SELECT * FROM pricing_rules ORDER BY model_id ASC, effective_from DESC`);
    const unpriced = await db.query(
      `SELECT model_id, COALESCE(SUM(CAST(turn_count AS REAL)), 0) AS turns,
              COALESCE(SUM(CAST(input_tokens + cache_write_tokens + cache_read_tokens + thinking_tokens + output_tokens AS REAL)), 0) AS total_tokens
       FROM usage_buckets_15m
       WHERE pricing_status = 'unpriced'
       GROUP BY model_id`,
    );
    return c.json({ rules, unpriced_models: unpriced });
  });

  app.get('/api/v1/dashboard/settings', async (c) => {
    const auth = await resolveWebAuth(c);
    if (!auth) return c.json({ error: 'unauthorized' }, 401);

    const rows = await db.query<{ key: string; value: string }>(
      `SELECT key, value FROM system_settings WHERE key != 'family_salt'`,
    );
    const settings: Record<string, string> = {};
    for (const r of rows) settings[r.key] = r.value;

    const alerts =
      auth.role === 'admin'
        ? await db.query(
            `SELECT id, provider, name, enabled, notify_low_quota, notify_ghost_drop, notify_daily_report, low_quota_threshold_pct
             FROM alert_configs ORDER BY created_at DESC`,
          )
        : [];
    return c.json({ settings, alerts, viewer_role: auth.role });
  });

  // Member self-service: generate a 15-min one-time device/SSH-Host join command for themselves
  app.post('/api/v1/member/device-invite', async (c) => {
    const auth = await resolveWebAuth(c);
    if (!auth || !auth.member_id) return c.json({ error: 'member session required' }, 401);

    const now = Math.floor(Date.now() / 1000);
    const code = randomTokenHex(12);
    const hash = await sha256Hex(code);
    const inviteInserted = await insertIfBelowCap(
      db,
      {
        sql: `INSERT INTO invites (code_sha256, member_id, created_by, expires_at, created_at)
              SELECT ?, ?, ?, ?, ?
              WHERE (SELECT COUNT(*) FROM invites WHERE used_at IS NULL AND expires_at >= ?) < 20`,
        params: [hash, auth.member_id, auth.member_id, now + 900, now, now],
      },
      { sql: `SELECT 1 AS ok FROM invites WHERE code_sha256 = ?`, params: [hash] },
    );
    if (!inviteInserted) return c.json({ error: 'too many active invites' }, 429);
    const origin = requireOrigin(c);
    if (!origin) return c.json({ error: 'PUBLIC_BASE_URL must be configured for invites' }, 503);
    return c.json({
      invite_code: code,
      join_uri: `agyfd://join?server=${encodeURIComponent(origin)}&code=${code}`,
      expires_in: 900,
    });
  });

  // --- 5. Admin APIs ---
  app.use('/api/v1/admin/*', async (c, next) => {
    const auth = await resolveWebAuth(c);
    if (!auth || auth.role !== 'admin') {
      return c.json({ error: 'admin authentication required' }, 403);
    }
    await next();
  });

  // Admin escape hatch: revoke every web session (including admin sessions) at once.
  app.post('/api/v1/admin/sessions/revoke-all', async (c) => {
    await db.execute(`DELETE FROM auth_sessions`);
    return c.json({ ok: true });
  });

  app.post('/api/v1/admin/invites', async (c) => {
    const body = await c.req.json<{
      member_id?: string;
      display_name?: string;
      email?: string;
      fair_share_pct?: number;
      hard_cap_pct?: number;
      role?: 'admin' | 'member';
    }>();
    const now = Math.floor(Date.now() / 1000);

    let memberId = nonEmptyString(body.member_id, 64) || undefined;
    if (!memberId) {
      const displayName = nonEmptyString(body.display_name, 64);
      const email = nonEmptyString(body.email, 256);
      if (!displayName || !email) {
        return c.json({ error: 'display_name and email are required when creating a new member' }, 400);
      }
      const saltRow = await db.queryOne<{ value: string }>(
        `SELECT value FROM system_settings WHERE key = 'family_salt'`,
      );
      const emailHmac = await emailHmacHex(saltRow?.value ?? '', email);
      const existing = await db.queryOne<{ id: string; status: string }>(
        `SELECT id, status FROM members WHERE email_hmac = ?`,
        [emailHmac],
      );
      if (existing) {
        if (existing.status === 'revoked') {
          return c.json({ error: 'member is revoked; reactivate before issuing invites' }, 400);
        }
        memberId = existing.id;
      } else {
        const fairShare = clampPct(body.fair_share_pct, 16.67);
        const hardCap = Math.max(fairShare, clampPct(body.hard_cap_pct, 30.0));
        memberId = `mem_${randomTokenHex(6)}`;
        await db.execute(
          `INSERT INTO members (id, display_name, email_hmac, role, fair_share_pct, hard_cap_pct, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)`,
          [
            memberId,
            displayName,
            emailHmac,
            body.role === 'admin' ? 'admin' : 'member',
            fairShare,
            hardCap,
            now,
          ],
        );
      }
    }

    if (memberId) {
      const memberExists = await db.queryOne<{ id: string }>(
        `SELECT id FROM members WHERE id = ? AND status != 'revoked'`,
        [memberId],
      );
      if (!memberExists) return c.json({ error: 'member not found or revoked' }, 400);
    }
    const code = randomTokenHex(12);
    const codeHash = await sha256Hex(code);
    const inviteInserted = await insertIfBelowCap(
      db,
      {
        sql: `INSERT INTO invites (code_sha256, member_id, created_by, expires_at, created_at)
              SELECT ?, ?, 'admin', ?, ?
              WHERE (SELECT COUNT(*) FROM invites WHERE used_at IS NULL AND expires_at >= ?) < 20`,
        params: [codeHash, memberId, now + 900, now, now],
      },
      { sql: `SELECT 1 AS ok FROM invites WHERE code_sha256 = ?`, params: [codeHash] },
    );
    if (!inviteInserted) return c.json({ error: 'too many active invites' }, 429);

    const origin = requireOrigin(c);
    if (!origin) return c.json({ error: 'PUBLIC_BASE_URL must be configured for invites' }, 503);
    const joinUri = `agyfd://join?server=${encodeURIComponent(origin)}&code=${code}`;
    return c.json({
      member_id: memberId,
      invite_code: code,
      join_uri: joinUri,
      expires_in: 900,
      unix_install_cmd: `curl -fsSL https://raw.githubusercontent.com/touchfish-lab/agy-family-dashboard/main/scripts/install.sh | sh -s -- --join "${joinUri}"`,
      windows_install_cmd: `irm https://raw.githubusercontent.com/touchfish-lab/agy-family-dashboard/main/scripts/install.ps1 | iex; agyfd join "${joinUri}"`,
    });
  });

  app.patch('/api/v1/admin/members/:id', async (c) => {
    const id = c.req.param('id');
    const body = await c.req.json<{
      fair_share_pct?: number;
      hard_cap_pct?: number;
      status?: 'active' | 'paused' | 'revoked';
      max_devices?: number;
    }>();
    const sets: string[] = [];
    const params: unknown[] = [];
    if (typeof body.fair_share_pct === 'number' && Number.isFinite(body.fair_share_pct)) {
      sets.push('fair_share_pct = ?');
      params.push(clampPct(body.fair_share_pct, 16.67));
    }
    if (typeof body.hard_cap_pct === 'number' && Number.isFinite(body.hard_cap_pct)) {
      sets.push('hard_cap_pct = ?');
      params.push(clampPct(body.hard_cap_pct, 30.0));
    }
    if (body.status && ['active', 'paused', 'revoked'].includes(body.status)) {
      sets.push('status = ?');
      params.push(body.status);
    }
    if (typeof body.max_devices === 'number' && Number.isFinite(body.max_devices)) {
      sets.push('max_devices = ?');
      params.push(Math.round(Math.max(1, Math.min(20, body.max_devices))));
    }
    if (sets.length === 0) return c.json({ error: 'no valid fields to update' }, 400);
    params.push(id);
    await db.execute(`UPDATE members SET ${sets.join(', ')} WHERE id = ?`, params);
    // Revoking a member must immediately invalidate their already-issued web sessions too.
    if (body.status === 'revoked') {
      await db.execute(`DELETE FROM auth_sessions WHERE member_id = ?`, [id]);
    }
    return c.json({ ok: true });
  });

  app.delete('/api/v1/admin/devices/:id', async (c) => {
    const id = c.req.param('id');
    const now = Math.floor(Date.now() / 1000);
    await db.execute(`UPDATE devices SET revoked_at = ? WHERE id = ?`, [now, id]);
    return c.json({ ok: true });
  });

  app.post('/api/v1/admin/devices/:id/command', async (c) => {
    const id = c.req.param('id');
    const body = await c.req.json<{ command: string }>();
    const command = nonEmptyString(body.command, 64);
    if (!['force_rescan', ''].includes(command)) {
      return c.json({ error: 'unsupported pending command' }, 400);
    }
    await db.execute(`UPDATE devices SET pending_command = ? WHERE id = ?`, [
      command || 'force_rescan',
      id,
    ]);
    return c.json({ ok: true, note: 'command queued for next device sync/heartbeat' });
  });

  app.post('/api/v1/admin/pricing', async (c) => {
    const body = await c.req.json<{
      model_id: string;
      effective_from?: number;
      pool_id: 'gemini' | 'claude';
      input_per_m_usd: number;
      cache_write_per_m_usd: number;
      cache_read_per_m_usd: number;
      output_per_m_usd: number;
      input_gt200k_per_m_usd?: number;
      cache_write_gt200k_per_m_usd?: number;
      cache_read_gt200k_per_m_usd?: number;
      output_gt200k_per_m_usd?: number;
      pool_weight_multiplier?: number;
      source_note?: string;
    }>();
    const modelId = safeIdentifier(body.model_id, 128);
    if (!modelId) return c.json({ error: 'model_id is required' }, 400);
    const nums = [
      body.input_per_m_usd,
      body.cache_write_per_m_usd,
      body.cache_read_per_m_usd,
      body.output_per_m_usd,
    ];
    if (nums.some((n) => typeof n !== 'number' || !Number.isFinite(n) || n < 0)) {
      return c.json({ error: 'pricing rates must be non-negative finite numbers' }, 400);
    }
    const optionalRates = [
      body.input_gt200k_per_m_usd,
      body.cache_write_gt200k_per_m_usd,
      body.cache_read_gt200k_per_m_usd,
      body.output_gt200k_per_m_usd,
    ];
    if (optionalRates.some((n) => n !== undefined && (typeof n !== 'number' || !Number.isFinite(n) || n < 0 || n > 1_000_000))) {
      return c.json({ error: 'gt200k pricing rates must be non-negative finite numbers' }, 400);
    }
    if (nums.some((n) => n > 1_000_000)) {
      return c.json({ error: 'pricing rates are unrealistically large' }, 400);
    }
    const mult = body.pool_weight_multiplier ?? 1.0;
    if (typeof mult !== 'number' || !Number.isFinite(mult) || mult < 0.01 || mult > 100) {
      return c.json({ error: 'pool_weight_multiplier must be between 0.01 and 100' }, 400);
    }
    const nowSec = Math.floor(Date.now() / 1000);
    if (body.effective_from !== undefined) {
      if (
        typeof body.effective_from !== 'number' || !Number.isFinite(body.effective_from) ||
        body.effective_from < 0 || body.effective_from > nowSec + 86400
      ) {
        return c.json({ error: 'effective_from must be a past or near-future unix timestamp' }, 400);
      }
    }
    // The web pricing form echoes the edited rule's effective_from; never silently write the
    // (model_id, 0) baseline version when editing a versioned rule.
    const effectiveFrom =
      typeof body.effective_from === 'number' && Number.isFinite(body.effective_from)
        ? Math.floor(body.effective_from)
        : 0;

    const derived = deriveGt200kRates(
      body.input_per_m_usd, body.cache_write_per_m_usd,
      body.cache_read_per_m_usd, body.output_per_m_usd,
    );
    const toMicro = usdPerMillionToMicro;
    await db.execute(
      `INSERT INTO pricing_rules (
        model_id, effective_from, pool_id,
        input_per_m_micro_usd, cache_write_per_m_micro_usd,
        cache_read_per_m_micro_usd, output_per_m_micro_usd,
        input_gt200k_per_m_micro_usd, cache_write_gt200k_per_m_micro_usd,
        cache_read_gt200k_per_m_micro_usd, output_gt200k_per_m_micro_usd,
        pool_weight_multiplier, source_note
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(model_id, effective_from) DO UPDATE SET
        pool_id = excluded.pool_id,
        input_per_m_micro_usd = excluded.input_per_m_micro_usd,
        cache_write_per_m_micro_usd = excluded.cache_write_per_m_micro_usd,
        cache_read_per_m_micro_usd = excluded.cache_read_per_m_micro_usd,
        output_per_m_micro_usd = excluded.output_per_m_micro_usd,
        input_gt200k_per_m_micro_usd = excluded.input_gt200k_per_m_micro_usd,
        cache_write_gt200k_per_m_micro_usd = excluded.cache_write_gt200k_per_m_micro_usd,
        cache_read_gt200k_per_m_micro_usd = excluded.cache_read_gt200k_per_m_micro_usd,
        output_gt200k_per_m_micro_usd = excluded.output_gt200k_per_m_micro_usd,
        pool_weight_multiplier = excluded.pool_weight_multiplier,
        source_note = excluded.source_note`,
      [
        modelId,
        effectiveFrom,
        body.pool_id === 'claude' ? 'claude' : 'gemini',
        toMicro(body.input_per_m_usd),
        toMicro(body.cache_write_per_m_usd),
        toMicro(body.cache_read_per_m_usd),
        toMicro(body.output_per_m_usd),
        toMicro(body.input_gt200k_per_m_usd ?? derived.input_gt200k),
        toMicro(body.cache_write_gt200k_per_m_usd ?? derived.cache_write_gt200k),
        toMicro(body.cache_read_gt200k_per_m_usd ?? derived.cache_read_gt200k),
        toMicro(body.output_gt200k_per_m_usd ?? derived.output_gt200k),
        mult,
        nonEmptyString(body.source_note, 256) || 'Updated by admin',
      ],
    );

    const recomputed = await recomputeModelBuckets(db, modelId);
    return c.json({ ok: true, recomputed_buckets: recomputed });
  });

  app.put('/api/v1/admin/settings', async (c) => {
    const body = await c.req.json<Record<string, string>>();
    const now = Math.floor(Date.now() / 1000);
    const allowed: Record<string, string> = {
      min_client_version: '',
      guardrail_mode: '',
      unknown_account_policy: '',
      poll_interval_minutes: '',
      quota_retention_days: '',
    };
    const validators: Record<string, (s: string) => boolean> = {
      min_client_version: (s) => /^\d{1,4}(\.\d{1,6}){0,3}$/.test(s),
      guardrail_mode: (s) => s === 'enforce' || s === 'observe_only',
      unknown_account_policy: (s) => s === 'family' || s === 'exempt',
      poll_interval_minutes: (s) => /^\d+$/.test(s) && Number(s) >= 1 && Number(s) <= 1440,
      quota_retention_days: (s) => /^\d+$/.test(s) && Number(s) >= 7 && Number(s) <= 365,
    };
    const rejected: string[] = [];
    for (const [k, v] of Object.entries(body)) {
      // The schema-version marker is read-only metadata introduced by the migration runner.
      if (!(k in allowed) || typeof v !== 'string') continue;
      if (!validators[k](v)) {
        rejected.push(k);
        continue;
      }
      allowed[k] = v;
    }
    if (rejected.length > 0) {
      return c.json({ error: `invalid setting values: ${rejected.join(', ')}` }, 400);
    }
    for (const [k, v] of Object.entries(allowed)) {
      if (!v) continue;
      await db.execute(
        `INSERT INTO system_settings (key, value, updated_at) VALUES (?, ?, ?)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
        [k, v, now],
      );
    }
    return c.json({ ok: true });
  });

  app.post('/api/v1/admin/guardrail/waive', async (c) => {
    const body = await c.req.json<{ member_id: string; hours?: number }>();
    const memberId = nonEmptyString(body.member_id, 64);
    if (!memberId) return c.json({ error: 'member_id is required' }, 400);
    if (body.hours !== undefined && (typeof body.hours !== 'number' || !Number.isFinite(body.hours))) {
      return c.json({ error: 'hours must be a finite number' }, 400);
    }
    const memberExists = await db.queryOne<{ id: string }>(`SELECT id FROM members WHERE id = ?`, [memberId]);
    if (!memberExists) return c.json({ error: 'member not found' }, 400);
    const now = Math.floor(Date.now() / 1000);
    const hours = Math.round(Math.min(72, Math.max(1, body.hours ?? 6)));
    await db.execute(
      `INSERT INTO guardrail_overrides (member_id, override_type, expires_at, created_by, created_at)
       VALUES (?, 'admin_waiver', ?, 'admin', ?)`,
      [memberId, now + hours * 3600, now],
    );
    return c.json({ ok: true, expires_at: now + hours * 3600 });
  });

  app.post('/api/v1/admin/alerts', async (c) => {
    const body = await c.req.json<{
      provider: AlertConfigRow['provider'];
      name: string;
      webhook_url: string;
      secret?: string;
      low_quota_threshold_pct?: number;
    }>();
    const validProviders = new Set(['feishu', 'wecom', 'dingtalk', 'telegram', 'discord']);
    if (!validProviders.has(body.provider)) {
      return c.json({ error: 'unsupported alert provider' }, 400);
    }
    const name = nonEmptyString(body.name, 64);
    if (!name) {
      return c.json({ error: 'alert name is required' }, 400);
    }
    const checked = validateWebhookUrl(body.webhook_url ?? '', body.provider);
    if (!checked.ok) {
      return c.json({ error: checked.error }, 400);
    }
    if (body.low_quota_threshold_pct !== undefined &&
        (typeof body.low_quota_threshold_pct !== 'number' || !Number.isFinite(body.low_quota_threshold_pct))) {
      return c.json({ error: 'low_quota_threshold_pct must be a finite number' }, 400);
    }
    const id = `alrt_${randomTokenHex(6)}`;
    const now = Math.floor(Date.now() / 1000);
    const cfgCount = await db.queryOne<{ cnt: number }>(`SELECT COUNT(*) AS cnt FROM alert_configs`);
    if ((cfgCount?.cnt ?? 0) >= 20) return c.json({ error: 'too many alert configs (max 20)' }, 400);
    await db.execute(
      `INSERT INTO alert_configs (id, provider, name, webhook_url, secret, low_quota_threshold_pct, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      [
        id,
        body.provider,
        name,
        checked.url,
        nonEmptyString(body.secret, 256) || null,
        Math.max(1, Math.min(99, Math.round(body.low_quota_threshold_pct ?? 20))),
        now,
      ],
    );
    return c.json({ ok: true, id });
  });

  /**
   * Admin reconfiguration of an existing alert channel. Strictly allowlisted fields only:
   * `provider`/`id`/`created_at` are immutable and can never be injected through the body.
   * A changed (or even unchanged) webhook URL is always revalidated against the *stored*
   * provider so a legacy/SSRF-looking URL cannot be persisted by editing another field.
   */
  app.patch('/api/v1/admin/alerts/:id', async (c) => {
    const id = c.req.param('id');
    const cfg = await db.queryOne<AlertConfigRow>(`SELECT * FROM alert_configs WHERE id = ?`, [id]);
    if (!cfg) return c.json({ error: 'alert config not found' }, 404);

    const body = await c.req.json<Record<string, unknown>>();
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      return c.json({ error: 'invalid JSON body' }, 400);
    }
    const raw = body as {
      name?: unknown;
      webhook_url?: unknown;
      secret?: unknown;
      enabled?: unknown;
      notify_low_quota?: unknown;
      notify_ghost_drop?: unknown;
      notify_daily_report?: unknown;
      low_quota_threshold_pct?: unknown;
    };
    const sets: string[] = [];
    const params: unknown[] = [];
    const bad = (error: string) => c.json({ error }, 400);

    if (raw.name !== undefined) {
      const name = nonEmptyString(raw.name, 64);
      if (!name) return bad('alert name must be a non-empty string');
      sets.push('name = ?');
      params.push(name);
    }
    let checkedUrl: string | null = null;
    if (raw.webhook_url !== undefined) {
      if (typeof raw.webhook_url !== 'string') return bad('webhook_url must be a string');
      const checked = validateWebhookUrl(raw.webhook_url, cfg.provider);
      if (!checked.ok) return bad(checked.error);
      checkedUrl = checked.url;
      sets.push('webhook_url = ?');
      params.push(checkedUrl);
    } else {
      // Guard against a stored URL that predates the hostname allowlist (or was inserted
      // directly into the DB): never let any PATCH "bless" an invalid outbound target.
      const checked = validateWebhookUrl(cfg.webhook_url, cfg.provider);
      if (!checked.ok) return bad(checked.error);
      checkedUrl = checked.url;
    }
    if (raw.secret !== undefined) {
      if (raw.secret !== null && typeof raw.secret !== 'string') return bad('secret must be a string or null');
      sets.push('secret = ?');
      params.push(nonEmptyString(raw.secret, 256) || null);
    }
    for (const [key, field] of [
      ['enabled', 'enabled'],
      ['notify_low_quota', 'notify_low_quota'],
      ['notify_ghost_drop', 'notify_ghost_drop'],
      ['notify_daily_report', 'notify_daily_report'],
    ] as const) {
      const value = raw[key];
      if (value === undefined) continue;
      if (typeof value !== 'boolean' && value !== 0 && value !== 1) {
        return bad(`${field} must be a boolean`);
      }
      sets.push(`${field} = ?`);
      params.push(value ? 1 : 0);
    }
    if (raw.low_quota_threshold_pct !== undefined) {
      const value = raw.low_quota_threshold_pct;
      if (typeof value !== 'number' || !Number.isFinite(value)) {
        return bad('low_quota_threshold_pct must be a finite number');
      }
      sets.push('low_quota_threshold_pct = ?');
      params.push(Math.max(1, Math.min(99, Math.round(value))));
    }
    if (sets.length === 0) return c.json({ error: 'no valid fields to update' }, 400);
    // If no explicit URL was supplied, normalize the stored one to its canonical form.
    if (raw.webhook_url === undefined && checkedUrl !== null && checkedUrl !== cfg.webhook_url) {
      sets.push('webhook_url = ?');
      params.push(checkedUrl);
    }
    params.push(id);
    await db.execute(`UPDATE alert_configs SET ${sets.join(', ')} WHERE id = ?`, params);
    return c.json({ ok: true });
  });

  app.delete('/api/v1/admin/alerts/:id', async (c) => {
    const id = c.req.param('id');
    await db.execute(`DELETE FROM alert_configs WHERE id = ?`, [id]);
    return c.json({ ok: true });
  });

  app.post('/api/v1/admin/alerts/:id/test', async (c) => {
    const id = c.req.param('id');
    const cfg = await db.queryOne<AlertConfigRow>(`SELECT * FROM alert_configs WHERE id = ?`, [id]);
    if (!cfg) return c.json({ error: 'alert config not found' }, 404);
    const res = await dispatchAlert(
      db,
      cfg,
      'agy-family-dashboard 测试通知',
      'Webhook 通道测试成功，后续将在共享池低余量、幽灵掉额或每日战报时自动推送。',
    );
    return c.json(res);
  });

  app.post('/api/v1/admin/calibrate', async (c) => {
    const result = await runCalibrationAndAudit(db);
    return c.json(result);
  });

  // Honest diagnostic snapshot: a PARTIAL, non-restorable export (4 of 16 tables, family_salt
  // excluded). Kept under the legacy /backup path for UI compatibility.
  app.get('/api/v1/admin/backup', async (c) => {
    const members = await db.query(`SELECT * FROM members`);
    const pricing = await db.query(`SELECT * FROM pricing_rules`);
    const buckets = await db.query(`SELECT * FROM usage_buckets_15m ORDER BY bucket_15m DESC LIMIT 5000`);
    const settings = await db.query(`SELECT key, value FROM system_settings WHERE key != 'family_salt'`);
    const totalRow = await db.queryOne<{ cnt: number }>(
      `SELECT COUNT(*) AS cnt FROM usage_buckets_15m`,
    );
    const versionRow = await db.queryOne<{ value: string }>(
      `SELECT value FROM system_settings WHERE key = 'schema_version'`,
    );
    const totalBuckets = totalRow?.cnt ?? 0;
    return c.json({
      kind: 'diagnostic_snapshot',
      restorable: false,
      note: 'Partial diagnostic export only; not a backup and not importable.',
      exported_at: Math.floor(Date.now() / 1000),
      exported_tables: ['members', 'pricing_rules', 'usage_buckets_15m', 'system_settings'],
      truncated: totalBuckets > buckets.length,
      total_buckets: totalBuckets,
      schema_version: versionRow?.value ?? '0',
      members,
      pricing,
      buckets,
      settings,
    });
  });

  return app;
}

/**
 * Periodic maintenance job (Cloudflare Cron Trigger or Node.js setInterval):
 * - Runs calibration & anti-tamper audit
 * - Prunes old quota_snapshots beyond retention window & expired invites/tickets
 */
export async function runScheduledMaintenance(db: SqlDriver): Promise<void> {
  // Schema initialization is versioned and runs behind the /api/* ensureSchema middleware;
  // never replay migrations on the 15-minute cron.
  await runCalibrationAndAudit(db);
  await checkAndSendDailyReport(db);

  const now = Math.floor(Date.now() / 1000);
  const retRow = await db.queryOne<{ value: string }>(
    `SELECT value FROM system_settings WHERE key = 'quota_retention_days'`,
  );
  const retDays = Math.max(7, parseInt(retRow?.value ?? '90', 10) || 90);

  await db.batch([
    { sql: `DELETE FROM quota_snapshots WHERE captured_at < ?`, params: [now - retDays * 86400] },
    { sql: `DELETE FROM device_heartbeats WHERE bucket_15m < ?`, params: [now - 30 * 86400] },
    { sql: `DELETE FROM invites WHERE expires_at < ?`, params: [now - 86400] },
    { sql: `DELETE FROM auth_tickets WHERE expires_at < ?`, params: [now - 3600] },
    { sql: `DELETE FROM auth_sessions WHERE expires_at < ?`, params: [now] },
    { sql: `DELETE FROM guardrail_overrides WHERE expires_at < ?`, params: [now - 86400] },
    { sql: `DELETE FROM alert_deliveries WHERE sent_at < ?`, params: [now - 30 * 86400] },
    { sql: `DELETE FROM audit_events WHERE created_at < ?`, params: [now - 90 * 86400] },
    { sql: `DELETE FROM session_odometers WHERE last_seen_at < ?`, params: [now - 90 * 86400] },
    {
      sql: `DELETE FROM usage_buckets_15m WHERE bucket_15m < ?`,
      params: [now - Math.max(90, retDays) * 86400],
    },
  ]);
}
