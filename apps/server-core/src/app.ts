import { Hono } from 'hono';
import { cors } from 'hono/cors';
import { getCookie, setCookie } from 'hono/cookie';
import type { Context } from 'hono';

import type { SqlDriver } from './db.js';
import { emailHmacHex, randomTokenHex, sha256Hex, timingSafeEqualStr } from './crypto.js';
import { initializeSchema } from './schema.js';
import { computeCostMicroUsd, findPricingRule, recomputeModelBuckets } from './pricing.js';
import {
  computeGhostIntersection,
  detectQuotaOutlier,
  evaluateMemberGuardrail,
  runCalibrationAndAudit,
} from './calibration.js';
import { checkAndSendLowQuotaAlerts, dispatchAlert, type AlertConfigRow } from './alerts.js';
import { buildDemoPayload } from './demo.js';

export interface ServerAppOptions {
  db: SqlDriver;
  adminKey: string;
  publicBaseUrl?: string;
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

export function createApp(opts: ServerAppOptions): Hono {
  const app = new Hono();
  const { db, adminKey } = opts;

  let schemaReady: Promise<void> | null = null;
  const ensureSchema = () => {
    if (!schemaReady) {
      schemaReady = initializeSchema(db);
    }
    return schemaReady;
  };

  app.use('/api/*', cors({ origin: '*', allowHeaders: ['Authorization', 'Content-Type', 'X-Admin-Key', 'X-Agyfd-Client-Version'] }));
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

    // Optional Cloudflare Access email header support
    const cfEmail = c.req.header('Cf-Access-Authenticated-User-Email');
    if (cfEmail) {
      const saltRow = await db.queryOne<{ value: string }>(
        `SELECT value FROM system_settings WHERE key = 'family_salt'`,
      );
      if (saltRow) {
        const h = await emailHmacHex(saltRow.value, cfEmail);
        const member = await db.queryOne<{ id: string; role: 'admin' | 'member' }>(
          `SELECT id, role FROM members WHERE email_hmac = ? AND status != 'revoked'`,
          [h],
        );
        if (member) {
          return { role: member.role, member_id: member.id };
        }
      }
    }

    const sessionCookie = getCookie(c, 'agyfd_session');
    if (sessionCookie) {
      const now = Math.floor(Date.now() / 1000);
      const sessHash = await sha256Hex(sessionCookie);
      const sess = await db.queryOne<{ member_id: string; role: 'admin' | 'member' }>(
        `SELECT member_id, role FROM auth_sessions WHERE session_sha256 = ? AND expires_at > ?`,
        [sessHash, now],
      );
      if (sess) {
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
    if (!body.invite_code || !body.device_name) {
      return c.json({ error: 'invite_code and device_name are required' }, 400);
    }
    const now = Math.floor(Date.now() / 1000);
    const codeHash = await sha256Hex(body.invite_code.trim());
    const invite = await db.queryOne<{
      code_sha256: string;
      member_id: string;
      expires_at: number;
      used_at: number | null;
    }>(`SELECT * FROM invites WHERE code_sha256 = ?`, [codeHash]);

    if (!invite || invite.used_at !== null || invite.expires_at < now) {
      return c.json({ error: 'invalid, expired, or already used invite code' }, 401);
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
      return c.json({ error: `max device limit (${member.max_devices}) reached for this member` }, 403);
    }

    const deviceId = `dev_${randomTokenHex(8)}`;
    const deviceToken = `agyfd_${randomTokenHex(24)}`;
    const tokenHash = await sha256Hex(deviceToken);
    const platform = ['macos', 'windows', 'linux'].includes(body.platform ?? '')
      ? body.platform!
      : 'linux';

    await db.batch([
      {
        sql: `UPDATE invites SET used_at = ? WHERE code_sha256 = ? AND used_at IS NULL`,
        params: [now, codeHash],
      },
      {
        sql: `INSERT INTO devices (
          id, member_id, device_name, platform, token_sha256,
          client_version, last_heartbeat_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        params: [
          deviceId,
          member.id,
          body.device_name.slice(0, 64),
          platform,
          tokenHash,
          body.client_version ?? '0.1.0',
          now,
          now,
        ],
      },
    ]);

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
    const clientVer = body.client_version ?? c.req.header('X-Agyfd-Client-Version') ?? '0.0.0';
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
    const buckets = Array.isArray(body.buckets) ? body.buckets : [];

    // Upsert 15m buckets with monotonic token protection + server-side unified pricing
    for (const b of buckets) {
      if (!b.model_id || typeof b.bucket_15m !== 'number') continue;
      const tier = b.context_tier === 'gt200k' ? 'gt200k' : 'standard';
      const rule = await findPricingRule(db, b.model_id, b.bucket_15m);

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
        [auth.device_id, b.bucket_15m, b.model_id, tier],
      );

      const merged = {
        turn_count: Math.max(prev?.turn_count ?? 0, Math.max(0, Math.floor(b.turn_count))),
        input_tokens: Math.max(prev?.input_tokens ?? 0, Math.max(0, Math.floor(b.input_tokens))),
        cache_write_tokens: Math.max(
          prev?.cache_write_tokens ?? 0,
          Math.max(0, Math.floor(b.cache_write_tokens)),
        ),
        cache_read_tokens: Math.max(
          prev?.cache_read_tokens ?? 0,
          Math.max(0, Math.floor(b.cache_read_tokens)),
        ),
        thinking_tokens: Math.max(
          prev?.thinking_tokens ?? 0,
          Math.max(0, Math.floor(b.thinking_tokens)),
        ),
        output_tokens: Math.max(prev?.output_tokens ?? 0, Math.max(0, Math.floor(b.output_tokens))),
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
          b.bucket_15m,
          b.model_id,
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
    }

    // Track session odometers & detect bulk session.wipe
    let newlyWiped = 0;
    for (const odo of body.session_odometers ?? []) {
      const prev = await db.queryOne<{ active_on_disk: number }>(
        `SELECT active_on_disk FROM session_odometers WHERE device_id = ? AND session_hmac = ?`,
        [auth.device_id, odo.session_hmac],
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
          odo.session_hmac,
          Math.max(0, Math.floor(odo.max_step_count)),
          Math.max(0, Math.floor(odo.max_total_tokens)),
          odo.active_on_disk ? 1 : 0,
          now,
          odo.last_seen_at || now,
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
    const parseErrs = body.parser_health?.parse_error_count ?? 0;
    const zeroTurns = body.parser_health?.zero_token_turns ?? 0;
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
          JSON.stringify(body.parser_health ?? {}),
          now,
        ],
      });
    }

    // Fetch pending command & update device heartbeat
    const devRow = await db.queryOne<{ pending_command: string | null }>(
      `SELECT pending_command FROM devices WHERE id = ?`,
      [auth.device_id],
    );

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
    if (body.account_mode !== 'external_exempt') {
      for (const q of body.quota_snapshots ?? []) {
        const isDisabled = q.is_disabled ? 1 : 0;
        const isOutlier =
          isDisabled === 0
            ? await detectQuotaOutlier(db, q.pool_id, q.remaining_fraction, auth.device_id, q.captured_at || now)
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
           ORDER BY captured_at DESC LIMIT 1`,
          [q.pool_id],
        );
        const unchanged =
          latest &&
          !isOutlier &&
          Math.abs(latest.remaining_fraction - q.remaining_fraction) < 0.0005 &&
          latest.is_disabled === isDisabled &&
          now - latest.captured_at < 600;

        if (!unchanged) {
          await db.execute(
            `INSERT INTO quota_snapshots (
              captured_at, source_device_id, pool_id,
              remaining_fraction, reset_at, is_disabled, is_outlier, source
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
            [
              q.captured_at || now,
              auth.device_id,
              q.pool_id,
              Math.max(0, Math.min(1, q.remaining_fraction)),
              q.reset_at ?? null,
              isDisabled,
              isOutlier ? 1 : 0,
              q.source ?? 'unknown',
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
              q.pool_id,
              `剔除离群配额快照 (${(q.remaining_fraction * 100).toFixed(1)}%)`,
              JSON.stringify({ remaining_fraction: q.remaining_fraction }),
              now,
            ],
          );
        } else {
          await checkAndSendLowQuotaAlerts(db, q.pool_id, q.remaining_fraction, Boolean(q.is_disabled));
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
      accepted_buckets: buckets.length,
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

    const origin = opts.publicBaseUrl ?? new URL(c.req.url).origin;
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
    const row = await db.queryOne<{
      member_id: string;
      role: string;
      expires_at: number;
      used_at: number | null;
    }>(`SELECT * FROM auth_tickets WHERE ticket_sha256 = ?`, [hash]);

    if (!row || row.used_at !== null || row.expires_at < now) {
      return c.text('Invalid, expired, or already used login ticket', 401);
    }

    const sessionToken = randomTokenHex(32);
    const sessHash = await sha256Hex(sessionToken);

    await db.batch([
      {
        sql: `UPDATE auth_tickets SET used_at = ? WHERE ticket_sha256 = ?`,
        params: [now, hash],
      },
      {
        sql: `INSERT INTO auth_sessions (session_sha256, member_id, role, expires_at, created_at)
              VALUES (?, ?, ?, ?, ?)`,
        params: [sessHash, row.member_id, row.role, now + 7 * 86400, now],
      },
    ]);

    setCookie(c, 'agyfd_session', sessionToken, {
      httpOnly: true,
      sameSite: 'Lax',
      secure: new URL(c.req.url).protocol === 'https:',
      maxAge: 7 * 86400,
      path: '/',
    });

    return c.redirect('/', 302);
  });

  // Admin key login for web UI
  app.post('/api/v1/auth/admin-login', async (c) => {
    const body = await c.req.json<{ admin_key?: string }>();
    if (!adminKey || !body.admin_key || !timingSafeEqualStr(body.admin_key, adminKey)) {
      return c.json({ error: 'invalid admin key' }, 401);
    }
    return c.json({ ok: true, role: 'admin' });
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

    const latestPools = await db.query<{
      pool_id: string;
      remaining_fraction: number;
      reset_at: number | null;
      is_disabled: number;
      captured_at: number;
    }>(
      `SELECT q.pool_id, q.remaining_fraction, q.reset_at, q.is_disabled, q.captured_at
       FROM quota_snapshots q
       INNER JOIN (
         SELECT pool_id, MAX(captured_at) AS max_ts
         FROM quota_snapshots
         WHERE is_outlier = 0
         GROUP BY pool_id
       ) latest ON latest.pool_id = q.pool_id AND latest.max_ts = q.captured_at
       ORDER BY q.pool_id ASC`,
    );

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
       LEFT JOIN pricing_rules p ON p.model_id = u.model_id AND p.effective_from = 0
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

    const openGhosts = await db.queryOne<{ cnt: number }>(
      `SELECT COUNT(*) AS cnt FROM audit_events WHERE event_type = 'ghost_drop' AND status = 'open' AND created_at >= ?`,
      [since],
    );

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
      ghost_gap_pct: (openGhosts?.cnt ?? 0) * 3.0,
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
       LEFT JOIN pricing_rules p ON p.model_id = u.model_id AND p.effective_from = 0
       WHERE u.bucket_15m >= ?`,
      [since],
    );

    const dailyMap = new Map<
      string,
      { label: string; input_tokens: number; cache_write_tokens: number; cache_read_tokens: number; thinking_output_tokens: number; cost_usd: number }
    >();
    const modelMap = new Map<
      string,
      { model_id: string; pool_id: string; turns: number; total_tokens: number; cost_usd: number; weighted_cost_usd: number; pricing_status: string }
    >();
    const hourBins = new Array<number>(24).fill(0);

    for (const r of rawBuckets) {
      const dt = new Date(r.bucket_15m * 1000);
      const label = dt.toISOString().slice(5, 10);
      const d = dailyMap.get(label) ?? {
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
      dailyMap.set(label, d);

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
        .sort((a, b) => a.label.localeCompare(b.label))
        .map((d) => ({ ...d, cost_usd: Number(d.cost_usd.toFixed(2)) })),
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
    return c.json({ audit_events: events, ghost_hints, recommendations: [] });
  });

  app.get('/api/v1/dashboard/pricing', async (c) => {
    if (isDemoRequest(c)) {
      const d = buildDemoPayload();
      return c.json({
        demo: true,
        unpriced_models: d.model_rank.filter((m) => m.pricing_status === 'unpriced'),
        rules: [],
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
    const origin = (opts.publicBaseUrl ?? new URL(c.req.url).origin).replace(/\/$/, '');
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
      const existing = await db.queryOne<{ id: string }>(
        `SELECT id FROM members WHERE email_hmac = ?`,
        [emailHmac],
      );
      if (existing) {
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

    const origin = (opts.publicBaseUrl ?? new URL(c.req.url).origin).replace(/\/$/, '');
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
    if (typeof body.fair_share_pct === 'number') {
      sets.push('fair_share_pct = ?');
      params.push(body.fair_share_pct);
    }
    if (typeof body.hard_cap_pct === 'number') {
      sets.push('hard_cap_pct = ?');
      params.push(body.hard_cap_pct);
    }
    if (body.status && ['active', 'paused', 'revoked'].includes(body.status)) {
      sets.push('status = ?');
      params.push(body.status);
    }
    if (typeof body.max_devices === 'number') {
      sets.push('max_devices = ?');
      params.push(Math.max(1, Math.min(20, body.max_devices)));
    }
    if (sets.length === 0) return c.json({ error: 'no fields to update' }, 400);
    params.push(id);
    await db.execute(`UPDATE members SET ${sets.join(', ')} WHERE id = ?`, params);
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
    if (!body.model_id) return c.json({ error: 'model_id is required' }, 400);

    const toMicro = (usd: number) => Math.round(usd * 1_000_000);
    await db.execute(
      `INSERT INTO pricing_rules (
        model_id, effective_from, pool_id,
        input_per_m_micro_usd, cache_write_per_m_micro_usd,
        cache_read_per_m_micro_usd, output_per_m_micro_usd,
        input_gt200k_per_m_micro_usd, cache_write_gt200k_per_m_micro_usd,
        cache_read_gt200k_per_m_micro_usd, output_gt200k_per_m_micro_usd,
        pool_weight_multiplier, source_note
      ) VALUES (?, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
        body.model_id,
        body.pool_id ?? 'gemini',
        toMicro(body.input_per_m_usd),
        toMicro(body.cache_write_per_m_usd),
        toMicro(body.cache_read_per_m_usd),
        toMicro(body.output_per_m_usd),
        toMicro(body.input_gt200k_per_m_usd ?? body.input_per_m_usd * 2),
        toMicro(body.cache_write_gt200k_per_m_usd ?? body.cache_write_per_m_usd * 2),
        toMicro(body.cache_read_gt200k_per_m_usd ?? body.cache_read_per_m_usd * 2),
        toMicro(body.output_gt200k_per_m_usd ?? body.output_per_m_usd * 1.5),
        body.pool_weight_multiplier ?? 1.0,
        body.source_note ?? 'Updated by admin',
      ],
    );

    const recomputed = await recomputeModelBuckets(db, body.model_id);
    return c.json({ ok: true, recomputed_buckets: recomputed });
  });

  app.put('/api/v1/admin/settings', async (c) => {
    const body = await c.req.json<Record<string, string>>();
    const allowed = new Set([
      'min_client_version',
      'guardrail_mode',
      'unknown_account_policy',
      'poll_interval_minutes',
      'quota_retention_days',
    ]);
    const now = Math.floor(Date.now() / 1000);
    for (const [k, v] of Object.entries(body)) {
      if (!allowed.has(k)) continue;
      await db.execute(
        `INSERT INTO system_settings (key, value, updated_at) VALUES (?, ?, ?)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
        [k, String(v), now],
      );
    }
    return c.json({ ok: true });
  });

  app.post('/api/v1/admin/guardrail/waive', async (c) => {
    const body = await c.req.json<{ member_id: string; hours?: number }>();
    const now = Math.floor(Date.now() / 1000);
    const hours = Math.min(72, Math.max(1, body.hours ?? 6));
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
    const id = `alrt_${randomTokenHex(6)}`;
    const now = Math.floor(Date.now() / 1000);
    await db.execute(
      `INSERT INTO alert_configs (id, provider, name, webhook_url, secret, low_quota_threshold_pct, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      [
        id,
        body.provider,
        body.name,
        body.webhook_url,
        body.secret ?? null,
        body.low_quota_threshold_pct ?? 20,
        now,
      ],
    );
    return c.json({ ok: true, id });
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

  const now = Math.floor(Date.now() / 1000);
  const retRow = await db.queryOne<{ value: string }>(
    `SELECT value FROM system_settings WHERE key = 'quota_retention_days'`,
  );
  const retDays = Math.max(7, parseInt(retRow?.value ?? '90', 10) || 90);

  await db.batch([
    { sql: `DELETE FROM quota_snapshots WHERE captured_at < ?`, params: [now - retDays * 86400] },
    { sql: `DELETE FROM invites WHERE expires_at < ?`, params: [now - 86400] },
    { sql: `DELETE FROM auth_tickets WHERE expires_at < ?`, params: [now - 3600] },
    { sql: `DELETE FROM auth_sessions WHERE expires_at < ?`, params: [now] },
  ]);
}
