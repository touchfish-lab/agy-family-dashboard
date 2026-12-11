import { Hono } from 'hono';
import { cors } from 'hono/cors';
import { deleteCookie, getCookie, setCookie } from 'hono/cookie';
import type { Context } from 'hono';

import type { SqlDriver } from './db.js';
import { emailHmacHex, randomTokenHex, sha256Hex, timingSafeEqualStr, verifyCfAccessJwt } from './crypto.js';
import { DEFAULT_PRICING_SEEDS, initializeSchema } from './schema.js';
import {
  computeCostMicroUsd,
  findPricingRule,
  LATEST_PRICING_JOIN_SQL,
  recomputeModelBuckets,
} from './pricing.js';
import {
  computeGhostIntersection,
  detectQuotaOutlier,
  evaluateMemberGuardrail,
  runCalibrationAndAudit,
} from './calibration.js';
import {
  checkAndSendDailyReport,
  checkAndSendLowQuotaAlerts,
  dispatchAlert,
  validateWebhookUrl,
  type AlertConfigRow,
} from './alerts.js';
import { buildDemoPayload } from './demo.js';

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

function compareSemver(a: string, b: string): number {
  const pa = a.split('.').map((n) => parseInt(n, 10) || 0);
  const pb = b.split('.').map((n) => parseInt(n, 10) || 0);
  for (let i = 0; i < 3; i++) {
    const diff = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (diff !== 0) return diff;
  }
  return 0;
}

// Bounds every untrusted numeric token/count. Prevents Infinity/NaN costs, SQLite integer
// overflow and i64 decode failures on the client, while still allowing huge legitimate usage.
const MAX_TOKEN_COUNT = 9_000_000_000_000_000; // < Number.MAX_SAFE_INTEGER / 1000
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
const rateBuckets = new Map<string, { count: number; resetAt: number }>();

/** Best-effort per-isolate limiter for unauthenticated / credential-bearing endpoints. */
function rateLimited(key: string, limit: number): boolean {
  const now = Math.floor(Date.now() / 1000);
  if (rateBuckets.size > 4096) {
    for (const [k, v] of rateBuckets) if (v.resetAt <= now) rateBuckets.delete(k);
  }
  const entry = rateBuckets.get(key);
  if (!entry || entry.resetAt <= now) {
    rateBuckets.set(key, { count: 1, resetAt: now + RATE_WINDOW_SEC });
    return false;
  }
  entry.count++;
  return entry.count > limit;
}

function clientIp(c: Context): string {
  return c.req.header('CF-Connecting-IP') ?? c.req.header('X-Forwarded-For') ?? 'unknown';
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

  app.use(
    '/api/*',
    cors({
      origin: (origin) => {
        if (!origin) return '*';
        if (publicOrigin && origin === publicOrigin) return origin;
        if (/^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i.test(origin)) return origin;
        return '';
      },
      credentials: true,
      allowHeaders: ['Authorization', 'Content-Type', 'X-Admin-Key', 'X-Agyfd-Client-Version'],
    }),
  );
  app.use('/api/*', async (c, next) => {
    // Bound request bodies before c.req.json() buffers them (container has a 384MB cap).
    if (c.req.method === 'POST' || c.req.method === 'PUT' || c.req.method === 'PATCH') {
      const len = Number(c.req.header('Content-Length') ?? 0);
      if (len > MAX_REQUEST_BYTES) return c.json({ error: 'request body too large' }, 413);
      // Unauthenticated credential endpoints get a strict per-IP limit against brute force.
      if (c.req.path === '/api/v1/join' || c.req.path === '/api/v1/auth/admin-login') {
        if (rateLimited(`${c.req.path}:${clientIp(c)}`, 10)) {
          return c.json({ error: 'too many requests' }, 429);
        }
      }
    }
    // Cookie-authenticated state-changing requests must originate from our own origin (or be
    // non-browser clients without an Origin header). Reflecting arbitrary localhost origins
    // with credentials:true otherwise enables CSRF from any page on a local port.
    if (c.req.method !== 'GET' && c.req.method !== 'HEAD' && c.req.method !== 'OPTIONS') {
      const origin = c.req.header('Origin');
      if (origin) {
        const requestOrigin = new URL(c.req.url).origin;
        const allowed = origin === requestOrigin || (publicOrigin !== null && origin === publicOrigin);
        if (!allowed) return c.json({ error: 'cross-origin request rejected' }, 403);
      }
    }
    await next();
  });
  app.use('/api/*', async (_c, next) => {
    await ensureSchema();
    await next();
  });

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
    const cfJwt = trustCfAccess ? c.req.header('Cf-Access-Jwt-Assertion') : undefined;
    const cfEmail = trustCfAccess && opts.cfAccessTeamDomain && opts.cfAccessAud
      ? await verifyCfAccessJwt(cfJwt ?? '', opts.cfAccessTeamDomain, opts.cfAccessAud)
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

  function isDemoRequest(c: Context): boolean {
    return c.req.query('demo') === '1';
  }

  app.get('/api/health', (c) => c.json({ ok: true, version: '0.1.0' }));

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
        body.client_version ?? '0.1.0',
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
    const clientVer = safeVersion(body.client_version ?? c.req.header('X-Agyfd-Client-Version'));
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
    const statements = [];
    const externalExempt = body.account_mode === 'external_exempt';
    const buckets = Array.isArray(body.buckets) && !externalExempt ? body.buckets.slice(0, 500) : [];
    const odometers = Array.isArray(body.session_odometers) ? body.session_odometers.slice(0, 500) : [];
    const quotaSnaps = Array.isArray(body.quota_snapshots) ? body.quota_snapshots.slice(0, 50) : [];
    // Keys the client is allowed to drop from its dirty queue. Only buckets that were actually
    // written (or confirmed identical to the stored high-water mark) are acknowledged, so the
    // 500-bucket batch cap and per-bucket validation can never silently lose usage.
    const acknowledged: Array<{ bucket_15m: number; model_id: string; context_tier: string }> = [];

    // Upsert 15m buckets with monotonic token protection + server-side unified pricing
    for (const b of buckets) {
      if (
        !b ||
        typeof b.model_id !== 'string' ||
        !b.model_id.trim() ||
        typeof b.bucket_15m !== 'number' ||
        !Number.isFinite(b.bucket_15m) ||
        b.bucket_15m < 1_577_836_800 ||
        b.bucket_15m > now + 86_400
      ) {
        continue;
      }
      const bucket15m = Math.floor(b.bucket_15m / 900) * 900;
      const modelId = safeIdentifier(b.model_id, 128);
      if (!modelId) continue;
      const tier = b.context_tier === 'gt200k' ? 'gt200k' : 'standard';
      const ack = () => acknowledged.push({ bucket_15m: bucket15m, model_id: modelId, context_tier: tier });
      const rule = await findPricingRule(db, modelId, bucket15m);

      // Compute cost from merged max tokens so server cost ALWAYS reflects server pricing rules
      const prev = await db.queryOne<{
        turn_count: number;
        input_tokens: number;
        cache_write_tokens: number;
        cache_read_tokens: number;
        thinking_tokens: number;
        output_tokens: number;
      }>(
        `SELECT turn_count, input_tokens, cache_write_tokens, cache_read_tokens, thinking_tokens, output_tokens
         FROM usage_buckets_15m
         WHERE device_id = ? AND bucket_15m = ? AND model_id = ? AND context_tier = ?`,
        [auth.device_id, bucket15m, modelId, tier],
      );

      const merged = {
        turn_count: Math.max(prev?.turn_count ?? 0, safeNonNegInt(b.turn_count)),
        input_tokens: Math.max(prev?.input_tokens ?? 0, safeNonNegInt(b.input_tokens)),
        cache_write_tokens: Math.max(prev?.cache_write_tokens ?? 0, safeNonNegInt(b.cache_write_tokens)),
        cache_read_tokens: Math.max(prev?.cache_read_tokens ?? 0, safeNonNegInt(b.cache_read_tokens)),
        thinking_tokens: Math.max(prev?.thinking_tokens ?? 0, safeNonNegInt(b.thinking_tokens)),
        output_tokens: Math.max(prev?.output_tokens ?? 0, safeNonNegInt(b.output_tokens)),
        context_tier: tier,
      };

      // Skip no-op writes to conserve Cloudflare D1 row write quota
      if (
        prev &&
        prev.turn_count === merged.turn_count &&
        prev.input_tokens === merged.input_tokens &&
        prev.cache_write_tokens === merged.cache_write_tokens &&
        prev.cache_read_tokens === merged.cache_read_tokens &&
        prev.thinking_tokens === merged.thinking_tokens &&
        prev.output_tokens === merged.output_tokens
      ) {
        ack();
        continue;
      }

      const computedCost = rule ? computeCostMicroUsd(merged, rule) : 0;
      const pricingStatus = rule ? 'priced' : 'unpriced';

      statements.push({
        sql: `INSERT INTO usage_buckets_15m (
          device_id, bucket_15m, model_id, context_tier,
          turn_count, input_tokens, cache_write_tokens, cache_read_tokens,
          thinking_tokens, output_tokens, computed_cost_micro_usd, pricing_status, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(device_id, bucket_15m, model_id, context_tier) DO UPDATE SET
          turn_count = excluded.turn_count,
          input_tokens = excluded.input_tokens,
          cache_write_tokens = excluded.cache_write_tokens,
          cache_read_tokens = excluded.cache_read_tokens,
          thinking_tokens = excluded.thinking_tokens,
          output_tokens = excluded.output_tokens,
          computed_cost_micro_usd = excluded.computed_cost_micro_usd,
          pricing_status = excluded.pricing_status,
          updated_at = excluded.updated_at`,
        params: [
          auth.device_id,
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

    // Track session odometers & detect bulk session.wipe
    let newlyWiped = 0;
    for (const odo of odometers) {
      const sessionHmac = safeIdentifier(odo?.session_hmac, 128);
      if (!sessionHmac) continue;
      const prev = await db.queryOne<{ active_on_disk: number }>(
        `SELECT active_on_disk FROM session_odometers WHERE device_id = ? AND session_hmac = ?`,
        [auth.device_id, sessionHmac],
      );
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
        ) VALUES ('session.wipe', 'info', ?, ?, ?, ?, 'open', ?)`,
        params: [
          auth.member_id,
          auth.device_id,
          `设备 ${auth.device_name} 检测到 ${newlyWiped} 个会话文件从磁盘删除（云端账本已保持高水位）`,
          JSON.stringify({ wiped_count: newlyWiped }),
          now,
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
        ) VALUES ('parser.drift', 'warning', ?, ?, ?, ?, 'open', ?)`,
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

    // Store official quota snapshots (with deduplication & outlier filtering)
    if (!externalExempt) {
      for (const q of quotaSnaps) {
        if (
          !q ||
          typeof q.pool_id !== 'string' ||
          !q.pool_id.trim() ||
          typeof q.remaining_fraction !== 'number' ||
          !Number.isFinite(q.remaining_fraction)
        ) {
          continue;
        }
        const poolId = safeIdentifier(q.pool_id, 64);
        if (!poolId) continue;
        const frac = Math.max(0, Math.min(1, q.remaining_fraction));
        // Clamp client clock skew: a bogus future timestamp must never pin MAX(captured_at)
        // (and therefore the whole pool/guardrail view) indefinitely.
        const capturedAt = Math.min(now + 300, Math.max(now - 86400, safeNonNegInt(q.captured_at) || now));
        const source = safeIdentifier(q.source, 32) || 'unknown';
        const isDisabled = q.is_disabled ? 1 : 0;
        const isOutlier =
          isDisabled === 0
            ? await detectQuotaOutlier(db, poolId, frac, auth.device_id, capturedAt)
            : false;

        // Deduplicate if latest snapshot for this pool in the last 10m has identical fraction & disabled state
        const latest = await db.queryOne<{
          remaining_fraction: number;
          is_disabled: number;
          captured_at: number;
        }>(
          `SELECT remaining_fraction, is_disabled, captured_at
           FROM quota_snapshots
           WHERE pool_id = ? AND is_outlier = 0
           ORDER BY captured_at DESC, id DESC LIMIT 1`,
          [poolId],
        );
        const unchanged =
          latest &&
          !isOutlier &&
          Math.abs(latest.remaining_fraction - frac) < 0.0005 &&
          latest.is_disabled === isDisabled &&
          now - latest.captured_at < 600;

        if (!unchanged) {
          await db.execute(
            `INSERT INTO quota_snapshots (
              captured_at, source_device_id, pool_id,
              remaining_fraction, reset_at, is_disabled, is_outlier, source
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
            [
              capturedAt,
              auth.device_id,
              poolId,
              frac,
              typeof q.reset_at === 'number' && Number.isFinite(q.reset_at)
                && q.reset_at >= now && q.reset_at <= now + 90 * 86400
                ? Math.floor(q.reset_at)
                : null,
              isDisabled,
              isOutlier ? 1 : 0,
              source,
            ],
          );
        }

        if (isOutlier) {
          await db.execute(
            `INSERT INTO audit_events (
              event_type, severity, member_id, device_id, pool_id,
              summary, details_json, status, created_at
            ) VALUES ('quota.outlier', 'info', ?, ?, ?, ?, ?, 'resolved', ?)`,
            [
              auth.member_id,
              auth.device_id,
              poolId,
              `剔除离群配额快照 (${(frac * 100).toFixed(1)}%)`,
              JSON.stringify({ remaining_fraction: frac }),
              now,
            ],
          );
        } else {
          await checkAndSendLowQuotaAlerts(db, poolId, frac, Boolean(q.is_disabled));
        }
      }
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

    await db.execute(
      `INSERT INTO auth_tickets (ticket_sha256, member_id, role, expires_at, created_at)
       VALUES (?, ?, ?, ?, ?)`,
      [hash, auth.member_id, auth.role, now + 300, now],
    );

    const origin = publicOrigin ?? new URL(c.req.url).origin;
    return c.json({
      url: `${origin.replace(/\/$/, '')}/api/v1/auth/redeem?ticket=${ticket}`,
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

    await db.execute(
      `INSERT INTO auth_sessions (session_sha256, member_id, role, expires_at, created_at)
       VALUES (?, ?, ?, ?, ?)`,
      [sessHash, row.member_id, row.role, now + 7 * 86400, now],
    );

    setCookie(c, 'agyfd_session', sessionToken, {
      httpOnly: true,
      sameSite: 'Lax',
      secure: publicOrigin !== null ? publicOrigin.startsWith('https:') : new URL(c.req.url).protocol === 'https:',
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
    await db.execute(
      `INSERT INTO auth_sessions (session_sha256, member_id, role, expires_at, created_at)
       VALUES (?, NULL, 'admin', ?, ?)`,
      [sessHash, now + 7 * 86400, now],
    );
    setCookie(c, 'agyfd_session', sessionToken, {
      httpOnly: true,
      sameSite: 'Lax',
      secure: publicOrigin !== null ? publicOrigin.startsWith('https:') : new URL(c.req.url).protocol === 'https:',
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
    if (isDemoRequest(c)) return c.json({ authenticated: true, role: 'admin', demo: true });
    const auth = await resolveWebAuth(c);
    if (!auth) return c.json({ authenticated: false, role: null }, 200);
    return c.json({ authenticated: true, role: auth.role, member_id: auth.member_id });
  });

  // --- 4. Dashboard APIs (6 Views) ---
  app.get('/api/v1/dashboard/overview', async (c) => {
    if (isDemoRequest(c)) {
      const d = buildDemoPayload();
      return c.json({
        demo: true,
        pools: d.pools,
        members: d.members,
        ghost_gap_pct: d.ghost_gap_pct,
        total_cost_usd: d.total_cost_usd,
        cache_savings_pct: d.cache_savings_pct,
      });
    }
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
              COALESCE(SUM(u.computed_cost_micro_usd), 0) AS raw_cost,
              COALESCE(SUM(u.computed_cost_micro_usd * COALESCE(p.pool_weight_multiplier, 1.0)), 0) AS weighted_cost,
              COALESCE(SUM(u.input_tokens + u.cache_write_tokens + u.cache_read_tokens + u.thinking_tokens + u.output_tokens), 0) AS total_tokens,
              COALESCE(SUM(u.turn_count), 0) AS turn_count,
              COALESCE(SUM(u.cache_read_tokens), 0) AS cache_read_tokens,
              COALESCE(SUM(u.input_tokens), 0) AS input_tokens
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
    if (isDemoRequest(c)) return c.json({ demo: true, members: buildDemoPayload().members });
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
    if (isDemoRequest(c)) {
      const d = buildDemoPayload();
      return c.json({ demo: true, daily: d.daily, model_rank: d.model_rank, heatmap: d.heatmap });
    }
    const auth = await resolveWebAuth(c);
    if (!auth) return c.json({ error: 'unauthorized' }, 401);

    const days = Math.min(90, Math.max(1, parseInt(c.req.query('days') ?? '7', 10) || 7));
    const since = Math.floor(Date.now() / 1000) - days * 86400;

    const rawBuckets = await db.query<{
      bucket_15m: number;
      model_id: string;
      turn_count: number;
      input_tokens: number;
      cache_write_tokens: number;
      cache_read_tokens: number;
      thinking_tokens: number;
      output_tokens: number;
      computed_cost_micro_usd: number;
      pricing_status: string;
      pool_id: string | null;
      weight: number | null;
    }>(
      `SELECT u.bucket_15m, u.model_id, u.turn_count,
              u.input_tokens, u.cache_write_tokens, u.cache_read_tokens,
              u.thinking_tokens, u.output_tokens, u.computed_cost_micro_usd,
              u.pricing_status, p.pool_id, p.pool_weight_multiplier AS weight
       FROM usage_buckets_15m u
       ${LATEST_PRICING_JOIN_SQL}
       WHERE u.bucket_15m >= ?`,
      [since],
    );

    const dailyMap = new Map<
      string,
      { isoDate: string; label: string; input_tokens: number; cache_write_tokens: number; cache_read_tokens: number; thinking_output_tokens: number; cost_usd: number }
    >();
    const modelMap = new Map<
      string,
      { model_id: string; pool_id: string; turns: number; total_tokens: number; cost_usd: number; weighted_cost_usd: number; pricing_status: string }
    >();
    const hourBins = new Array<number>(24).fill(0);

    for (const r of rawBuckets) {
      const dt = new Date(r.bucket_15m * 1000);
      const isoDate = dt.toISOString().slice(0, 10);
      const label = isoDate.slice(5);
      const d = dailyMap.get(isoDate) ?? {
        isoDate,
        label,
        input_tokens: 0,
        cache_write_tokens: 0,
        cache_read_tokens: 0,
        thinking_output_tokens: 0,
        cost_usd: 0,
      };
      d.input_tokens += r.input_tokens;
      d.cache_write_tokens += r.cache_write_tokens;
      d.cache_read_tokens += r.cache_read_tokens;
      d.thinking_output_tokens += r.thinking_tokens + r.output_tokens;
      d.cost_usd += r.computed_cost_micro_usd / 1_000_000;
      dailyMap.set(isoDate, d);

      const totalTok =
        r.input_tokens + r.cache_write_tokens + r.cache_read_tokens + r.thinking_tokens + r.output_tokens;
      hourBins[dt.getUTCHours()] += totalTok;

      const m = modelMap.get(r.model_id) ?? {
        model_id: r.model_id,
        pool_id: r.pool_id ?? 'gemini',
        turns: 0,
        total_tokens: 0,
        cost_usd: 0,
        weighted_cost_usd: 0,
        pricing_status: r.pricing_status,
      };
      m.turns += r.turn_count;
      m.total_tokens += totalTok;
      m.cost_usd += r.computed_cost_micro_usd / 1_000_000;
      m.weighted_cost_usd += (r.computed_cost_micro_usd / 1_000_000) * (r.weight ?? 1);
      if (r.pricing_status === 'unpriced') m.pricing_status = 'unpriced';
      modelMap.set(r.model_id, m);
    }

    return c.json({
      daily: [...dailyMap.values()]
        .sort((a, b) => a.isoDate.localeCompare(b.isoDate))
        .map(({ isoDate: _iso, ...d }) => ({ ...d, cost_usd: Number(d.cost_usd.toFixed(2)) })),
      model_rank: [...modelMap.values()]
        .sort((a, b) => b.weighted_cost_usd - a.weighted_cost_usd)
        .map((m) => ({
          ...m,
          cost_usd: Number(m.cost_usd.toFixed(2)),
          weighted_cost_usd: Number(m.weighted_cost_usd.toFixed(2)),
        })),
      heatmap: hourBins.map((tokens, hour) => ({ hour, tokens })),
    });
  });

  app.get('/api/v1/dashboard/audit', async (c) => {
    if (isDemoRequest(c)) {
      const d = buildDemoPayload();
      return c.json({
        demo: true,
        audit_events: d.audit_events,
        ghost_hints: d.ghost_hints,
        recommendations: d.recommendations,
      });
    }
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
    if (isDemoRequest(c)) {
      const d = buildDemoPayload();
      return c.json({
        demo: true,
        unpriced_models: d.model_rank.filter((m) => m.pricing_status === 'unpriced'),
        rules: DEFAULT_PRICING_SEEDS.map((s) => ({
          model_id: s.model_id,
          effective_from: 0,
          pool_id: s.pool_id,
          input_per_m_micro_usd: s.input,
          cache_write_per_m_micro_usd: s.cache_write,
          cache_read_per_m_micro_usd: s.cache_read,
          output_per_m_micro_usd: s.output,
          input_gt200k_per_m_micro_usd: s.input_gt200k,
          cache_write_gt200k_per_m_micro_usd: s.cache_write_gt200k,
          cache_read_gt200k_per_m_micro_usd: s.cache_read_gt200k,
          output_gt200k_per_m_micro_usd: s.output_gt200k,
          pool_weight_multiplier: s.pool_weight_multiplier,
          source_note: s.source_note,
        })),
      });
    }
    const auth = await resolveWebAuth(c);
    if (!auth) return c.json({ error: 'unauthorized' }, 401);

    const rules = await db.query(`SELECT * FROM pricing_rules ORDER BY model_id ASC, effective_from DESC`);
    const unpriced = await db.query(
      `SELECT model_id, SUM(turn_count) AS turns,
              SUM(input_tokens + cache_write_tokens + cache_read_tokens + thinking_tokens + output_tokens) AS total_tokens
       FROM usage_buckets_15m
       WHERE pricing_status = 'unpriced'
       GROUP BY model_id`,
    );
    return c.json({ rules, unpriced_models: unpriced });
  });

  app.get('/api/v1/dashboard/settings', async (c) => {
    if (isDemoRequest(c)) {
      return c.json({
        demo: true,
        settings: {
          min_client_version: '0.1.0',
          guardrail_mode: 'enforce',
          unknown_account_policy: 'family',
          poll_interval_minutes: '10',
        },
        alerts: [],
      });
    }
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
    await db.execute(
      `INSERT INTO invites (code_sha256, member_id, created_by, expires_at, created_at)
       VALUES (?, ?, ?, ?, ?)`,
      [hash, auth.member_id, auth.member_id, now + 900, now],
    );
    const origin = (publicOrigin ?? new URL(c.req.url).origin).replace(/\/$/, '');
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

    let memberId = body.member_id;
    if (!memberId) {
      if (!body.display_name || !body.email) {
        return c.json({ error: 'display_name and email are required when creating a new member' }, 400);
      }
      const saltRow = await db.queryOne<{ value: string }>(
        `SELECT value FROM system_settings WHERE key = 'family_salt'`,
      );
      const emailHmac = await emailHmacHex(saltRow?.value ?? '', body.email);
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
        memberId = `mem_${randomTokenHex(6)}`;
        await db.execute(
          `INSERT INTO members (id, display_name, email_hmac, role, fair_share_pct, hard_cap_pct, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)`,
          [
            memberId,
            body.display_name.trim(),
            emailHmac,
            body.role === 'admin' ? 'admin' : 'member',
            body.fair_share_pct ?? 16.67,
            body.hard_cap_pct ?? 30.0,
            now,
          ],
        );
      }
    }

    const code = randomTokenHex(12);
    const codeHash = await sha256Hex(code);
    await db.execute(
      `INSERT INTO invites (code_sha256, member_id, created_by, expires_at, created_at)
       VALUES (?, ?, 'admin', ?, ?)`,
      [codeHash, memberId, now + 900, now],
    );

    const origin = (publicOrigin ?? new URL(c.req.url).origin).replace(/\/$/, '');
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
      params.push(Math.max(0, Math.min(100, body.fair_share_pct)));
    }
    if (typeof body.hard_cap_pct === 'number' && Number.isFinite(body.hard_cap_pct)) {
      sets.push('hard_cap_pct = ?');
      params.push(Math.max(0, Math.min(100, body.hard_cap_pct)));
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
    await db.execute(`UPDATE devices SET pending_command = ? WHERE id = ?`, [
      body.command ?? 'force_rescan',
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
    if (!body.model_id || !body.model_id.trim()) return c.json({ error: 'model_id is required' }, 400);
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
    if (!Number.isFinite(mult) || mult <= 0 || mult > 100) {
      return c.json({ error: 'pool_weight_multiplier must be positive and <= 100' }, 400);
    }
    const effectiveFrom =
      typeof body.effective_from === 'number' && Number.isFinite(body.effective_from)
        && body.effective_from >= 0 && body.effective_from <= Math.floor(Date.now() / 1000)
        ? Math.floor(body.effective_from)
        : 0;

    const toMicro = (usd: number) => Math.round(usd * 1_000_000);
    const modelId = body.model_id.trim().slice(0, 128);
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
        toMicro(body.input_gt200k_per_m_usd ?? body.input_per_m_usd * 2),
        toMicro(body.cache_write_gt200k_per_m_usd ?? body.cache_write_per_m_usd * 2),
        toMicro(body.cache_read_gt200k_per_m_usd ?? body.cache_read_per_m_usd * 2),
        toMicro(body.output_gt200k_per_m_usd ?? body.output_per_m_usd * 1.5),
        mult,
        body.source_note ?? 'Updated by admin',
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
    const now = Math.floor(Date.now() / 1000);
    const hours = typeof body.hours === 'number' && Number.isFinite(body.hours)
      ? Math.min(72, Math.max(1, body.hours))
      : 6;
    await db.execute(
      `INSERT INTO guardrail_overrides (member_id, override_type, expires_at, created_by, created_at)
       VALUES (?, 'admin_waiver', ?, 'admin', ?)`,
      [body.member_id, now + hours * 3600, now],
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
    if (!body.name?.trim()) {
      return c.json({ error: 'alert name is required' }, 400);
    }
    const checked = validateWebhookUrl(body.webhook_url ?? '');
    if (!checked.ok) {
      return c.json({ error: checked.error }, 400);
    }
    const id = `alrt_${randomTokenHex(6)}`;
    const now = Math.floor(Date.now() / 1000);
    await db.execute(
      `INSERT INTO alert_configs (id, provider, name, webhook_url, secret, low_quota_threshold_pct, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      [
        id,
        body.provider,
        body.name.trim().slice(0, 64),
        checked.url,
        body.secret?.trim() || null,
        Math.max(1, Math.min(99, Number(body.low_quota_threshold_pct ?? 20) || 20)),
        now,
      ],
    );
    return c.json({ ok: true, id });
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

  app.get('/api/v1/admin/backup', async (c) => {
    const members = await db.query(`SELECT * FROM members`);
    const pricing = await db.query(`SELECT * FROM pricing_rules`);
    const buckets = await db.query(`SELECT * FROM usage_buckets_15m ORDER BY bucket_15m DESC LIMIT 5000`);
    const settings = await db.query(`SELECT key, value FROM system_settings WHERE key != 'family_salt'`);
    return c.json({
      exported_at: Math.floor(Date.now() / 1000),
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
  await initializeSchema(db);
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
  ]);
}
