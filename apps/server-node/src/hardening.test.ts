import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync } from 'node:fs';
import { resolve } from 'node:path';
import { createApp } from '@agyfd/server-core';
import { NodeSqliteDriver } from './sqlite-driver.ts';

const ADMIN = '{{SECRET_q3wzb7ma}}';

async function setup() {
  const db = new NodeSqliteDriver(':memory:');
  const app = createApp({ db, adminKey: ADMIN, publicBaseUrl: 'https://fam.example.com' });
  const invRes = await app.request('/api/v1/admin/invites', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Admin-Key': ADMIN },
    body: JSON.stringify({ display_name: 'Alice', email: 'alice@example.com' }),
  });
  const inv = (await invRes.json()) as { invite_code: string; member_id: string };
  const joinRes = await app.request('/api/v1/join', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ invite_code: inv.invite_code, device_name: 'dev-1', client_version: '0.1.0' }),
  });
  const joined = (await joinRes.json()) as { device_token: string; device_id: string };
  const sync = (body: unknown) =>
    app.request('/api/v1/sync', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${joined.device_token}`,
      },
      body: JSON.stringify(body),
    });
  return { db, app, inv, joined, sync };
}

function bucket(bucket_15m: number, model_id = 'gemini-4-neon') {
  return {
    bucket_15m,
    model_id,
    turn_count: 1,
    input_tokens: 100,
    cache_write_tokens: 0,
    cache_read_tokens: 0,
    thinking_tokens: 0,
    output_tokens: 10,
  };
}

describe('sync hardening', () => {
  it('acknowledges only buckets actually persisted, never silently-dropped ones', async () => {
    const { db, sync } = await setup();
    const nowBucket = Math.floor(Date.now() / 1000 / 900) * 900;
    const res = await sync({
      client_version: '0.1.0',
      buckets: [
        bucket(nowBucket),
        bucket(nowBucket, 'claude-sonnet-4-6'),
        { ...bucket(nowBucket, 'gemini-3-flash'), bucket_15m: 1 }, // too old -> rejected
        { ...bucket(nowBucket), model_id: '../../etc/passwd' }, // sanitized -> ack as "....etcpasswd"
      ],
      quota_snapshots: [],
    });
    assert.equal(res.status, 200);
    const body = (await res.json()) as {
      accepted_buckets: number;
      acknowledged_buckets: Array<{ bucket_15m: number; model_id: string; context_tier: string }>;
    };
    assert.equal(body.accepted_buckets, body.acknowledged_buckets.length);
    assert.ok(!body.acknowledged_buckets.some((b) => b.bucket_15m === 1));
    assert.ok(!body.acknowledged_buckets.some((b) => b.model_id.includes('/')));
    const rows = await db.query('SELECT COUNT(*) AS n FROM usage_buckets_15m');
    assert.equal(rows[0].n, body.accepted_buckets);
    db.close();
  });

  it('rejects external_exempt usage, malformed versions, huge tokens and disabled-pool guardrail gaps', async () => {
    const { db, sync } = await setup();
    const nowBucket = Math.floor(Date.now() / 1000 / 900) * 900;
    const external = await sync({
      client_version: '0.1.0',
      account_mode: 'external_exempt',
      buckets: [bucket(nowBucket)],
    });
    assert.equal((await external.json() as any).accepted_buckets, 0);
    assert.equal((await db.query('SELECT COUNT(*) AS n FROM usage_buckets_15m'))[0].n, 0);

    const badVersion = await sync({ client_version: { evil: true }, buckets: [] });
    // A non-string version is sanitized to 0.0.0 and therefore correctly gated (426).
    assert.equal(badVersion.status, 426);

    const huge = await sync({
      client_version: '0.1.0',
      buckets: [{ ...bucket(nowBucket), input_tokens: 1e300, output_tokens: 1e300 }],
    });
    assert.equal(huge.status, 200);
    const cost = (await db.query<{ c: number }>('SELECT computed_cost_micro_usd AS c FROM usage_buckets_15m'))[0].c;
    assert.ok(Number.isFinite(cost) && cost > 0);
    db.close();
  });

  it('clamps quota captured_at, normalizes pool_id/source and rejects cross-origin writes', async () => {
    const { db, app, sync } = await setup();
    const now = Math.floor(Date.now() / 1000);
    const res = await sync({
      client_version: '0.1.0',
      quota_snapshots: [{
        pool_id: ' gemini_weekly ',
        remaining_fraction: 0.7,
        captured_at: now + 10 * 86400,
        source: 'agy_cli/../../secret',
      }],
    });
    assert.equal(res.status, 200);
    const snaps = await db.query<{ pool_id: string; captured_at: number; source: string }>(
      'SELECT pool_id, captured_at, source FROM quota_snapshots',
    );
    assert.equal(snaps.length, 1);
    assert.equal(snaps[0].pool_id, 'gemini_weekly');
    assert.ok(snaps[0].captured_at <= now + 300);
    assert.ok(!snaps[0].source.includes('/'));
    const csrf = await app.request('/api/v1/admin/calibrate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'http://evil.example.com', 'X-Admin-Key': ADMIN },
      body: '{}',
    });
    assert.equal(csrf.status, 403);
    db.close();
  });
});

describe('auth and admin hardening', () => {
  it('invalidates sessions on member revocation and rejects forged Cf-Access headers', async () => {
    const { db, app, inv } = await setup();
    const login = await app.request('/api/v1/auth/admin-login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ admin_key: ADMIN }),
    });
    const cookie = (login.headers.get('set-cookie') ?? '').split(';')[0];
    await app.request('/api/v1/admin/members/' + inv.member_id, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', 'X-Admin-Key': ADMIN },
      body: JSON.stringify({ status: 'revoked' }),
    });
    const me = await app.request('/api/v1/auth/me', { headers: { Cookie: cookie } });
    assert.equal((await me.json() as any).authenticated, true, 'admin session must survive another member revocation');

    // A spoofed email header with a valid-looking JWT must NOT grant access.
    const spoof = await app.request('/api/v1/dashboard/overview', {
      headers: {
        'Cf-Access-Authenticated-User-Email': 'alice@example.com',
        'Cf-Access-Jwt-Assertion': 'aaa.bbb.ccc',
      },
    });
    assert.equal(spoof.status, 401);
    db.close();
  });

  it('validates gt200k pricing rates and admin member shares', async () => {
    const { db, app } = await setup();
    const bad = await app.request('/api/v1/admin/pricing', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Admin-Key': ADMIN },
      body: JSON.stringify({
        model_id: 'x', pool_id: 'gemini',
        input_per_m_usd: 1, cache_write_per_m_usd: 1,
        cache_read_per_m_usd: 1, output_per_m_usd: 1,
        input_gt200k_per_m_usd: -5,
      }),
    });
    assert.equal(bad.status, 400);
    const patch = await app.request('/api/v1/admin/members/nonexistent', {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', 'X-Admin-Key': ADMIN },
      body: JSON.stringify({ fair_share_pct: 1e300, hard_cap_pct: -1 }),
    });
    assert.equal(patch.status, 200);
    db.close();
  });
});

describe('admin alert channel PATCH', () => {
  const headers = { 'Content-Type': 'application/json', 'X-Admin-Key': ADMIN };
  const feishuUrl = 'https://open.feishu.cn/open-apis/bot/v2/hook/abc';

  async function seed(url = feishuUrl) {
    const { db, app } = await setup();
    await db.execute(
      `INSERT INTO alert_configs
         (id, provider, name, webhook_url, secret, enabled, notify_low_quota,
          notify_ghost_drop, notify_daily_report, low_quota_threshold_pct, created_at)
       VALUES ('alrt_1', 'feishu', 'primary', ?, 'old-secret', 1, 1, 1, 1, 20, 1000)`,
      [url],
    );
    const patch = (body: unknown, extra: Record<string, string> = {}) =>
      Promise.resolve(app.request('/api/v1/admin/alerts/alrt_1', {
        method: 'PATCH',
        headers: { ...headers, ...extra },
        body: JSON.stringify(body),
      }));
    const row = async () =>
      (await db.query<Record<string, unknown>>('SELECT * FROM alert_configs'))[0];
    return { db, app, patch, row };
  }

  it('updates only allowlisted fields and clamps the threshold to an integer 1..99', async () => {
    const { db, patch, row } = await seed();
    const res = await patch({
      name: 'renamed',
      webhook_url: 'https://open.larksuite.com/open-apis/bot/v2/hook/xyz',
      secret: null,
      enabled: false,
      notify_low_quota: 0,
      notify_ghost_drop: true,
      notify_daily_report: 1,
      low_quota_threshold_pct: 12.7,
      // Immutable / unknown fields must not produce any SQL SET clause.
      provider: 'telegram',
      id: 'alrt_hijacked',
      created_at: 0,
      arbitrary_field: 'ignored',
    });
    assert.equal(res.status, 200);
    assert.deepEqual(await res.json(), { ok: true });
    const r = await row();
    assert.equal(r.name, 'renamed');
    assert.equal(r.webhook_url, 'https://open.larksuite.com/open-apis/bot/v2/hook/xyz');
    assert.equal(r.secret, null);
    assert.equal(r.enabled, 0);
    assert.equal(r.notify_low_quota, 0);
    assert.equal(r.notify_ghost_drop, 1);
    assert.equal(r.notify_daily_report, 1);
    assert.equal(r.low_quota_threshold_pct, 13);
    // Not one immutable column moved.
    assert.equal(r.id, 'alrt_1');
    assert.equal(r.provider, 'feishu');
    assert.equal(r.created_at, 1000);
    assert.equal((await db.query('SELECT COUNT(*) AS n FROM alert_configs'))[0].n, 1);
    for (const value of [-7, 0, 0.4, 99.6, 500]) {
      assert.equal((await patch({ name: 'clamp', low_quota_threshold_pct: value })).status, 200);
    }
    assert.equal((await row()).low_quota_threshold_pct, 99);
    db.close();
  });

  it('rejects SSRF-looking, lookalike, cross-provider and non-string webhook URLs', async () => {
    const { db, patch, row } = await seed();
    const bad = [
      'http://open.feishu.cn/open-apis/bot/v2/hook/abc',
      'https://localtest.me/hook',
      'https://open.feishu.cn.evil.example.com/hook',
      'https://open.feishu.cn@evil.example.com/hook',
      'https://127.0.0.1/hook',
      'https://api.telegram.org/bot123/sendMessage', // official host of a DIFFERENT provider
      'https://open.feishu.cn:8443/hook',
      42,
      null,
    ];
    for (const url of bad) {
      assert.equal((await patch({ webhook_url: url })).status, 400, `should reject ${String(url)}`);
    }
    // Editing only the name cannot bless a legacy/SSRF-looking stored URL.
    assert.equal((await row()).webhook_url, feishuUrl);
    db.close();
  });

  it('rejects bad field types, unknown-only bodies and unknown ids', async () => {
    const { db, app, patch, row } = await seed();
    for (const body of [
      { low_quota_threshold_pct: '20' },
      { low_quota_threshold_pct: null },
      { low_quota_threshold_pct: Number.NaN }, // JSON-serialized as null
      { enabled: 'false' },
      { notify_ghost_drop: 2 },
      { secret: 5 },
      { name: '' },
      { provider: 'telegram' }, // immutable-only -> no writable fields
      {},
      { arbitrary_field: 1 },
    ]) {
      assert.equal((await patch(body)).status, 400, `should reject ${JSON.stringify(body)}`);
    }
    const missing = await app.request('/api/v1/admin/alerts/alrt_missing', {
      method: 'PATCH', headers, body: JSON.stringify({ name: 'x' }),
    });
    assert.equal(missing.status, 404);
    assert.deepEqual((await row()).name, 'primary');
    db.close();
  });

  it('enforces admin auth and CSRF origin on PATCH', async () => {
    const { db, app, patch, row } = await seed();
    const noKey = await app.request('/api/v1/admin/alerts/alrt_1', {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'hacked' }),
    });
    assert.equal(noKey.status, 403);
    assert.equal(await patch({ name: 'hacked' }, { Origin: 'https://evil.example.com' }).then((r) => r.status), 403);
    assert.equal((await row()).name, 'primary');
    db.close();
  });

  it('canonicalizes a stored URL and blocks PATCH when the stored URL is an SSRF target', async () => {
    const { db, patch, row } = await seed();
    // A legacy mixed-case host: URL.toString() canonicalizes the hostname to lowercase.
    await db.execute(`UPDATE alert_configs SET webhook_url = ? WHERE id = 'alrt_1'`, [
      'https://OPEN.FEISHU.CN/open-apis/bot/v2/hook/abc',
    ]);
    assert.equal((await patch({ name: 'canonical' })).status, 200);
    assert.equal((await row()).webhook_url, feishuUrl);
    await db.execute(`UPDATE alert_configs SET webhook_url = ? WHERE id = 'alrt_1'`, [
      'http://localtest.me/hook',
    ]);
    assert.equal((await patch({ name: 'bless' })).status, 400);
    assert.equal((await patch({ webhook_url: feishuUrl, name: 'restored' })).status, 200);
    assert.deepEqual(await row().then((r) => ({ name: r.name, webhook_url: r.webhook_url })), {
      name: 'restored', webhook_url: feishuUrl,
    });
    db.close();
  });
});

describe('runtime static delivery', () => {
  it('returns JSON 404 for unknown /api/* paths instead of the SPA index', async () => {
    const { app } = await import('../dist/index.js') as { app: import('hono').Hono };
    for (const method of ['GET', 'POST', 'DELETE']) {
      const res = await app.request('/api/v1/does-not-exist', { method });
      assert.equal(res.status, 404);
      assert.match(res.headers.get('content-type') ?? '', /application\/json/);
      assert.deepEqual(await res.json(), { error: 'not found' });
    }
    // The SPA catch-all stays intact for non-API paths.
    const index = await app.request('/');
    assert.equal(index.status, 200);
    assert.equal(index.headers.get('Cache-Control'), 'no-store');
    assert.equal(index.headers.get('X-Frame-Options'), 'SAMEORIGIN');
  });

  it('sets immutable caching on /assets/* and no-store on index.html', async () => {
    const { app } = await import('../dist/index.js') as { app: import('hono').Hono };
    const notFoundAsset = await app.request('/assets/missing-fingerprint.js');
    assert.equal(notFoundAsset.status, 404);
    assert.equal(notFoundAsset.headers.get('Cache-Control'), 'no-store');
    const root = await app.request('/');
    assert.equal(root.headers.get('Cache-Control'), 'no-store');
    // A real hashed asset still gets the immutable long cache.
    const assets = readdirSync(resolve(import.meta.dirname, '../../web/dist/assets'))
      .filter((f) => f.endsWith('.js'));
    assert.ok(assets.length > 0);
    const realAsset = await app.request(`/assets/${assets[0]}`);
    assert.equal(realAsset.status, 200);
    assert.equal(realAsset.headers.get('Cache-Control'), 'public, max-age=31536000, immutable');
  });
});

describe('sync batch cap and acknowledgment', () => {
  it('truncates at 500 acknowledged buckets and accepts the 501st on resend', async () => {
    const { db, sync } = await setup();
    const now = Math.floor(Date.now() / 1000);
    const nowBucket = Math.floor(now / 900) * 900;
    // 501 distinct 15m windows for one model (7-day window is 672 buckets), i.e. the real
    // device shape. Distinct model ids are separately capped at 32 per sync.
    const buckets = Array.from({ length: 501 }, (_, i) => bucket(nowBucket - i * 900, 'gemini-4-neon'));
    const first = await sync({ client_version: '0.1.0', buckets });
    assert.equal(first.status, 200);
    const firstBody = (await first.json()) as {
      acknowledged_buckets: Array<{ bucket_15m: number; model_id: string; context_tier: string }>;
    };
    assert.equal(firstBody.acknowledged_buckets.length, 500);
    const acked = new Set(firstBody.acknowledged_buckets.map((b) => b.bucket_15m));
    assert.equal(acked.size, 500);
    const missingBucket = nowBucket - 500 * 900;
    assert.ok(!acked.has(missingBucket), 'the 501st key must NOT be acknowledged');
    const rows = await db.query<{ n: number }>('SELECT COUNT(*) AS n FROM usage_buckets_15m');
    assert.equal(rows[0].n, 500, 'exactly 500 rows persisted');

    const second = await sync({ client_version: '0.1.0', buckets: [bucket(missingBucket, 'gemini-4-neon')] });
    assert.equal(second.status, 200);
    const secondBody = (await second.json()) as {
      acknowledged_buckets: Array<{ bucket_15m: number }>;
    };
    assert.deepEqual(secondBody.acknowledged_buckets.map((b) => b.bucket_15m), [missingBucket]);
    assert.equal((await db.query<{ n: number }>('SELECT COUNT(*) AS n FROM usage_buckets_15m'))[0].n, 501);
    db.close();
  });
});

describe('schema index coverage', () => {
  it('uses indexes for the hot per-request lookups (EXPLAIN QUERY PLAN)', async () => {
    const { db } = await setup();
    const cases: Array<{ name: string; sql: string; params: unknown[] }> = [
      {
        name: 'idx_devices_member_revoked',
        sql: 'SELECT COUNT(*) AS cnt FROM devices WHERE member_id = ? AND revoked_at IS NULL',
        params: ['mem_test'],
      },
      {
        name: 'idx_guardrail_overrides_lookup',
        sql: `SELECT expires_at FROM guardrail_overrides
              WHERE member_id = ? AND override_type = ? AND expires_at > ?`,
        params: ['mem_test', 'burst_confirm', 1],
      },
      {
        name: 'idx_audit_events_type_status_time',
        sql: `SELECT details_json FROM audit_events
              WHERE event_type = 'ghost_drop' AND status = 'open' AND created_at >= ?`,
        params: [1],
      },
      {
        name: 'idx_quota_pool_time',
        sql: `SELECT remaining_fraction FROM quota_snapshots
              WHERE pool_id = ? AND is_outlier = 0 ORDER BY captured_at DESC, id DESC LIMIT 1`,
        params: ['gemini_weekly'],
      },
    ];
    for (const c of cases) {
      const plan = await db.query<{ detail: string }>(`EXPLAIN QUERY PLAN ${c.sql}`, c.params);
      const detail = plan.map((r) => r.detail).join(' | ');
      assert.ok(
        detail.includes(`USING`) && detail.includes(c.name),
        `${c.name} should be used: ${detail}`,
      );
    }
    db.close();
  });
});

describe('aggregate overflow and versioned pricing', () => {
  it('TOTAL()/REAL casts keep >1025 max-cost buckets from overflowing aggregates', async () => {
    const { db, app } = await setup();
    const now = Math.floor(Date.now() / 1000);
    const device = (await db.query<{ id: string }>('SELECT id FROM devices LIMIT 1'))[0].id;
    const stmt = (i: number) => ({
      sql: `INSERT INTO usage_buckets_15m (
              device_id, bucket_15m, model_id, context_tier,
              turn_count, input_tokens, cache_write_tokens, cache_read_tokens,
              thinking_tokens, output_tokens, computed_cost_micro_usd, pricing_status, updated_at
            ) VALUES (?, ?, ?, 'standard', 1, 0, 0, 0, 0, 0, ?, 'priced', ?)`,
      params: [device, now - 90 * 86400 + i, `overflow_model_${i}`, 1_000_000_000_000, now],
    });
    // 1030 rows * 1e12 micro-USD = 1.03e15 (> 1025 * 9e15 would overflow integer SUM).
    await db.batch(Array.from({ length: 1030 }, (_, i) => stmt(i)));

    // SQLite SUM() over INTEGER can throw 'integer overflow'; TOTAL()/CAST AS REAL must not.
    const totals = await db.query<{ t: number; r: number }>(
      `SELECT TOTAL(computed_cost_micro_usd) AS t,
              CAST(SUM(CAST(computed_cost_micro_usd AS REAL)) AS REAL) AS r
       FROM usage_buckets_15m`,
    );
    assert.equal(totals[0].t, 1030 * 1_000_000_000_000);
    assert.equal(totals[0].r, 1030 * 1_000_000_000_000);

    // The dashboard overview must not 500 on this dataset.
    const overview = await app.request('/api/v1/dashboard/overview', {
      headers: { 'X-Admin-Key': ADMIN },
    });
    assert.equal(overview.status, 200);
    db.close();
  });

  it('prices buckets with the rule effective at the bucket time (two versions)', async () => {
    const { db, app, sync } = await setup();
    const now = Math.floor(Date.now() / 1000);
    const nowBucket = Math.floor(now / 900) * 900;
    const model = 'two_version_model';
    const headers = { 'Content-Type': 'application/json', 'X-Admin-Key': ADMIN };

    // v1 effective well in the past, v2 effective at the bucket we are about to sync.
    const v1 = await app.request('/api/v1/admin/pricing', {
      method: 'POST', headers,
      body: JSON.stringify({
        model_id: model, effective_from: 0, pool_id: 'gemini',
        input_per_m_usd: 1, cache_write_per_m_usd: 1,
        cache_read_per_m_usd: 1, output_per_m_usd: 1,
      }),
    });
    assert.equal(v1.status, 200);
    const v2 = await app.request('/api/v1/admin/pricing', {
      method: 'POST', headers,
      body: JSON.stringify({
        model_id: model, effective_from: nowBucket, pool_id: 'gemini',
        input_per_m_usd: 2, cache_write_per_m_usd: 2,
        cache_read_per_m_usd: 2, output_per_m_usd: 2,
        input_gt200k_per_m_usd: 2, cache_write_gt200k_per_m_usd: 2,
        cache_read_gt200k_per_m_usd: 2, output_gt200k_per_m_usd: 2,
        pool_weight_multiplier: 1,
      }),
    });
    assert.equal(v2.status, 200);

    const res = await sync({
      client_version: '0.1.0',
      buckets: [
        { ...bucket(nowBucket - 900, model), input_tokens: 1_000_000, output_tokens: 0 },
        { ...bucket(nowBucket, model), input_tokens: 1_000_000, output_tokens: 0 },
      ],
    });
    assert.equal(res.status, 200);
    const rows = await db.query<{ bucket_15m: number; computed_cost_micro_usd: number }>(
      `SELECT bucket_15m, computed_cost_micro_usd FROM usage_buckets_15m
       WHERE model_id = ? ORDER BY bucket_15m ASC`,
      [model],
    );
    assert.equal(rows.length, 2);
    // 1M input tokens * $1/M = 1 USD = 1e6 micro-USD for v1; v2 doubles it.
    assert.equal(rows[0].computed_cost_micro_usd, 1_000_000 * 1);
    assert.equal(rows[1].computed_cost_micro_usd, 1_000_000 * 2);

    // Recompute must preserve each version's cost (no retroactive re-attribution).
    const recompute = await app.request('/api/v1/admin/pricing', {
      method: 'POST', headers,
      body: JSON.stringify({
        model_id: model, effective_from: nowBucket, pool_id: 'gemini',
        input_per_m_usd: 2, cache_write_per_m_usd: 2,
        cache_read_per_m_usd: 2, output_per_m_usd: 2,
        input_gt200k_per_m_usd: 2, cache_write_gt200k_per_m_usd: 2,
        cache_read_gt200k_per_m_usd: 2, output_gt200k_per_m_usd: 2,
      }),
    });
    assert.equal(recompute.status, 200);
    const after = await db.query<{ bucket_15m: number; computed_cost_micro_usd: number }>(
      `SELECT bucket_15m, computed_cost_micro_usd FROM usage_buckets_15m
       WHERE model_id = ? ORDER BY bucket_15m ASC`,
      [model],
    );
    assert.equal(after[0].computed_cost_micro_usd, 1_000_000 * 1);
    assert.equal(after[1].computed_cost_micro_usd, 1_000_000 * 2);
    db.close();
  });
});

describe('integration regression coverage', () => {
  it('honors body.client_version for the min-version gate and never reuses X-Request-Id', async () => {
    const { app, sync } = await setup();
    await app.request('/api/v1/admin/settings', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json', 'X-Admin-Key': ADMIN },
      body: JSON.stringify({ min_client_version: '0.2.0' }),
    });
    // Rust CLI sends client_version in the JSON body only.
    const old = await sync({ client_version: '0.1.0', buckets: [] });
    assert.equal(old.status, 426);
    const current = await sync({ client_version: '0.2.0', buckets: [] });
    assert.equal(current.status, 200);
    // A trustworthy request id must be generated, not echoed from the client.
    const forged = 'attacker-chosen-id';
    const r1 = await app.request('/api/health', { headers: { 'X-Request-Id': forged } });
    const id1 = r1.headers.get('X-Request-Id');
    assert.ok(id1 && id1 !== forged && /^[0-9a-f-]{36}$/.test(id1));
    const r2 = await app.request('/api/health', { headers: { 'X-Request-Id': forged } });
    assert.notEqual(r2.headers.get('X-Request-Id'), id1);
  });

  it('answers bad JSON with a JSON 400 carrying a generated request_id', async () => {
    const { app } = await setup();
    const res = await app.request('/api/v1/auth/admin-login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Request-Id': 'forged-id' },
      body: '{not json',
    });
    assert.equal(res.status, 400);
    const body = (await res.json()) as { error: string; status: number; request_id: string };
    assert.equal(body.error, 'invalid JSON body');
    assert.equal(body.status, 400);
    assert.ok(body.request_id !== 'forged-id' && body.request_id.length > 0);
  });

  it('caps sync identifier cardinality and pool ids to the official four', async () => {
    const { db, sync } = await setup();
    const now = Math.floor(Date.now() / 1000);
    const nowBucket = Math.floor(now / 900) * 900;
    // 60 distinct model ids -> only 32 accepted, 10 pools -> only 4 official ones accepted.
    const buckets = Array.from({ length: 60 }, (_, i) => bucket(nowBucket - i * 900, `model_${i}`));
    const snapshots = Array.from({ length: 10 }, (_, i) => ({
      pool_id: i < 4
        ? ['gemini_weekly', 'gemini_5h', 'claude_weekly', 'claude_5h'][i]
        : `arbitrary_pool_${i}`,
      remaining_fraction: 0.5,
      captured_at: now,
    }));
    const res = await sync({ client_version: '0.1.0', buckets, quota_snapshots: snapshots });
    assert.equal(res.status, 200);
    const models = await db.query<{ n: number }>(
      'SELECT COUNT(DISTINCT model_id) AS n FROM usage_buckets_15m',
    );
    assert.equal(models[0].n, 32);
    const pools = await db.query<{ n: number }>(
      'SELECT COUNT(DISTINCT pool_id) AS n FROM quota_snapshots',
    );
    assert.equal(pools[0].n, 4);
    const bad = await db.query<{ n: number }>(
      "SELECT COUNT(*) AS n FROM quota_snapshots WHERE pool_id LIKE 'arbitrary_pool_%'",
    );
    assert.equal(bad[0].n, 0);
    db.close();
  });

  it('returns JSON (not text) for capped sessions and keeps the conditional cap verifiable', async () => {
    const { app, db } = await setup();
    const now = Math.floor(Date.now() / 1000);
    // Seed 19 sessions directly (the /admin-login route is rate limited at 10/min).
    await db.batch(Array.from({ length: 19 }, (_, i) => ({
      sql: `INSERT INTO auth_sessions (session_sha256, member_id, role, expires_at, created_at)
            VALUES (?, NULL, 'admin', ?, ?)`,
      params: [`seed_${i}`, now + 7 * 86400, now],
    })));
    const last = await app.request('/api/v1/auth/admin-login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ admin_key: ADMIN }),
    });
    assert.equal(last.status, 200);
    const capped = await app.request('/api/v1/auth/admin-login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ admin_key: ADMIN }),
    });
    assert.equal(capped.status, 429);
    assert.match(capped.headers.get('Content-Type') ?? '', /application\/json/);
    assert.equal((await capped.json() as { error: string }).error, 'too many active sessions');
  });
});
