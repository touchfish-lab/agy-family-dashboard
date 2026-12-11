import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createApp } from '@agyfd/server-core';
import { NodeSqliteDriver } from './sqlite-driver.ts';

describe('agy-family-dashboard server end-to-end flow', () => {
  it('handles one-time invite, sync, server pricing, unpriced recalc, HTTP 426, and /afd open ticket', async () => {
    const db = new NodeSqliteDriver(':memory:');
    const app = createApp({ db, adminKey: 'secret-admin-key', publicBaseUrl: 'https://fam.example.com' });

    // 1. Admin invites Alice
    const invRes = await app.request('/api/v1/admin/invites', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Admin-Key': 'secret-admin-key' },
      body: JSON.stringify({ display_name: 'Alice', email: 'alice@gmail.com', fair_share_pct: 20 }),
    });
    assert.equal(invRes.status, 200);
    const inv = (await invRes.json()) as { invite_code: string; member_id: string };
    assert.ok(inv.invite_code);

    // 2. Alice joins her Linux SSH Host with the one-time code
    const joinRes = await app.request('/api/v1/join', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        invite_code: inv.invite_code,
        device_name: 'Alice-SSH-Host',
        platform: 'linux',
        client_version: '0.1.0',
      }),
    });
    assert.equal(joinRes.status, 200);
    const joined = (await joinRes.json()) as { device_token: string; device_id: string; family_email_hmacs: string[] };
    assert.ok(joined.device_token.startsWith('agyfd_'));
    assert.equal(joined.family_email_hmacs.length, 1);

    // Reusing the same one-time invite code MUST fail
    const reuseRes = await app.request('/api/v1/join', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ invite_code: inv.invite_code, device_name: 'Attacker' }),
    });
    assert.equal(reuseRes.status, 401);

    // 3. Sync both a priced gt200k bucket and an unpriced placeholder model
    const nowBucket = Math.floor(Date.now() / 1000 / 900) * 900;
    const syncRes = await app.request('/api/v1/sync', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${joined.device_token}`,
      },
      body: JSON.stringify({
        client_version: '0.1.0',
        platform: 'linux',
        account_mode: 'family',
        account_confidence: 'verified',
        hooks_active: true,
        buckets: [
          {
            bucket_15m: nowBucket,
            model_id: 'gemini-4-neon',
            context_tier: 'gt200k',
            turn_count: 2,
            input_tokens: 100_000,
            cache_write_tokens: 0,
            cache_read_tokens: 200_000,
            thinking_tokens: 10_000,
            output_tokens: 10_000,
          },
          {
            bucket_15m: nowBucket,
            model_id: 'MODEL_PLACEHOLDER_M999',
            context_tier: 'standard',
            turn_count: 1,
            input_tokens: 500_000,
            cache_write_tokens: 0,
            cache_read_tokens: 0,
            thinking_tokens: 0,
            output_tokens: 100_000,
          },
        ],
        quota_snapshots: [
          {
            pool_id: 'gemini_weekly',
            remaining_fraction: 0.72,
            reset_at: nowBucket + 86400 * 3,
            is_disabled: false,
            captured_at: nowBucket + 30,
            source: 'agy_cli',
          },
          {
            pool_id: 'claude_5h',
            remaining_fraction: 1.0,
            reset_at: null,
            is_disabled: true,
            captured_at: nowBucket + 30,
            source: 'agy_cli',
          },
        ],
      }),
    });
    assert.equal(syncRes.status, 200);
    const synced = (await syncRes.json()) as {
      accepted_buckets: number;
      acknowledged_buckets: Array<{ bucket_15m: number; model_id: string; context_tier: string }>;
      guardrail: { tier: number };
    };
    assert.equal(synced.accepted_buckets, 2);
    assert.equal(synced.acknowledged_buckets.length, 2);
    assert.deepEqual(
      [...synced.acknowledged_buckets].sort((a, b) => a.context_tier.localeCompare(b.context_tier)),
      [
        { bucket_15m: nowBucket, model_id: 'gemini-4-neon', context_tier: 'gt200k' },
        { bucket_15m: nowBucket, model_id: 'MODEL_PLACEHOLDER_M999', context_tier: 'standard' },
      ],
    );

    // 4. Verify unpriced model appears on pricing dashboard, then price & recompute it
    const pricingBefore = await app.request('/api/v1/dashboard/pricing', {
      headers: { 'X-Admin-Key': 'secret-admin-key' },
    });
    const pbJson = (await pricingBefore.json()) as { unpriced_models: Array<{ model_id: string }> };
    assert.equal(pbJson.unpriced_models.length, 1);
    assert.equal(pbJson.unpriced_models[0].model_id, 'MODEL_PLACEHOLDER_M999');

    const setPriceRes = await app.request('/api/v1/admin/pricing', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Admin-Key': 'secret-admin-key' },
      body: JSON.stringify({
        model_id: 'MODEL_PLACEHOLDER_M999',
        pool_id: 'gemini',
        input_per_m_usd: 2.0,
        cache_write_per_m_usd: 2.5,
        cache_read_per_m_usd: 0.2,
        output_per_m_usd: 10.0,
        pool_weight_multiplier: 1.0,
      }),
    });
    const spJson = (await setPriceRes.json()) as { recomputed_buckets: number };
    assert.equal(spJson.recomputed_buckets, 1);

    // 5. Verify HTTP 426 min_client_version gate
    await app.request('/api/v1/admin/settings', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json', 'X-Admin-Key': 'secret-admin-key' },
      body: JSON.stringify({ min_client_version: '0.2.0' }),
    });
    const oldSync = await app.request('/api/v1/sync', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${joined.device_token}` },
      body: JSON.stringify({ client_version: '0.1.0', buckets: [] }),
    });
    assert.equal(oldSync.status, 426);

    // 6. Verify /afd open single-use ticket -> 302 + HttpOnly cookie -> cannot replay
    const ticketRes = await app.request('/api/v1/auth/open-ticket', {
      method: 'POST',
      headers: { Authorization: `Bearer ${joined.device_token}` },
    });
    assert.equal(ticketRes.status, 200);
    const { url } = (await ticketRes.json()) as { url: string };
    const ticketPath = new URL(url).pathname + new URL(url).search;

    const redeem1 = await app.request(ticketPath);
    assert.equal(redeem1.status, 302);
    const cookie = redeem1.headers.get('set-cookie') ?? '';
    assert.ok(cookie.includes('agyfd_session='));
    assert.ok(cookie.includes('HttpOnly'));

    const redeem2 = await app.request(ticketPath);
    assert.equal(redeem2.status, 401);

    // 7. Security: spoofed Cf-Access-Authenticated-User-Email MUST NOT bypass auth by default
    const spoofRes = await app.request('/api/v1/dashboard/overview', {
      headers: { 'Cf-Access-Authenticated-User-Email': 'alice@gmail.com' },
    });
    assert.equal(spoofRes.status, 401);

    // 8. Security: SSRF private/loopback webhook URLs MUST be rejected
    const ssrfRes = await app.request('/api/v1/admin/alerts', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Admin-Key': 'secret-admin-key' },
      body: JSON.stringify({
        provider: 'discord',
        name: 'bad',
        webhook_url: 'http://169.254.169.254/latest/meta-data/',
      }),
    });
    assert.equal(ssrfRes.status, 400);

    // 9. Admin login issues HttpOnly session cookie, and logout invalidates it
    const loginRes = await app.request('/api/v1/auth/admin-login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ admin_key: 'secret-admin-key' }),
    });
    assert.equal(loginRes.status, 200);
    const adminCookie = (loginRes.headers.get('set-cookie') ?? '').split(';')[0];
    assert.ok(adminCookie.startsWith('agyfd_session='));

    const meRes = await app.request('/api/v1/auth/me', {
      headers: { Cookie: adminCookie },
    });
    const meJson = (await meRes.json()) as { authenticated: boolean; role: string };
    assert.equal(meJson.authenticated, true);
    assert.equal(meJson.role, 'admin');

    await app.request('/api/v1/auth/logout', {
      method: 'POST',
      headers: { Cookie: adminCookie },
    });
    const meAfterLogout = await app.request('/api/v1/auth/me', {
      headers: { Cookie: adminCookie },
    });
    const meAfterJson = (await meAfterLogout.json()) as { authenticated: boolean };
    assert.equal(meAfterJson.authenticated, false);

    // 10. Calibration & ghost drop detection with historical device_heartbeats + backfill resolution
    const oldStart = Math.floor(Date.now() / 1000) - 7200;
    const oldEnd = oldStart + 1800;
    const oldBucket = Math.floor(oldStart / 900) * 900;
    await db.execute(
      `INSERT INTO device_heartbeats (device_id, bucket_15m, member_id) VALUES (?, ?, ?)`,
      [joined.device_id, oldBucket, inv.member_id],
    );
    await db.execute(
      `INSERT INTO quota_snapshots (captured_at, source_device_id, pool_id, remaining_fraction, is_disabled, is_outlier, source)
       VALUES (?, ?, 'claude_weekly', 0.90, 0, 0, 'agy_cli')`,
      [oldStart, joined.device_id],
    );
    await db.execute(
      `INSERT INTO quota_snapshots (captured_at, source_device_id, pool_id, remaining_fraction, is_disabled, is_outlier, source)
       VALUES (?, ?, 'claude_weekly', 0.80, 0, 0, 'agy_cli')`,
      [oldEnd, joined.device_id],
    );
    const calRes = await app.request('/api/v1/admin/calibrate', {
      method: 'POST',
      headers: { 'X-Admin-Key': 'secret-admin-key' },
    });
    const calJson = (await calRes.json()) as { new_audit_events: number };
    assert.equal(calJson.new_audit_events, 1);

    const auditRes = await app.request('/api/v1/dashboard/audit', {
      headers: { 'X-Admin-Key': 'secret-admin-key' },
    });
    const auditJson = (await auditRes.json()) as {
      ghost_hints: Array<{ member_id: string; online_overlap_count: number }>;
    };
    assert.equal(auditJson.ghost_hints.length, 1);
    assert.equal(auditJson.ghost_hints[0].member_id, inv.member_id);
    assert.equal(auditJson.ghost_hints[0].online_overlap_count, 1);

    db.close();
  });
});
