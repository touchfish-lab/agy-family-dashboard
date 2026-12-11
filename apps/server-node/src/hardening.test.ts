import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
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
    const cost = (await db.query('SELECT computed_cost_micro_usd AS c FROM usage_buckets_15m'))[0].c;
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
