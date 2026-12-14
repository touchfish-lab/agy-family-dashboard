import type { SqlDriver } from './db.js';
import { LATEST_PRICING_JOIN_SQL, WEIGHTED_USAGE_AGGREGATE_SQL } from './pricing.js';

export interface AlertConfigRow {
  id: string;
  provider: 'feishu' | 'wecom' | 'dingtalk' | 'telegram' | 'discord';
  name: string;
  webhook_url: string;
  secret: string | null;
  enabled: number;
  notify_low_quota: number;
  notify_ghost_drop: number;
  notify_daily_report: number;
  low_quota_threshold_pct: number;
}

const encoder = new TextEncoder();

function toBase64(buf: ArrayBuffer): string {
  const bytes = new Uint8Array(buf);
  let binary = '';
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary);
}

async function hmacSha256Base64(keyStr: string, msgStr: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    encoder.encode(keyStr),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', key, encoder.encode(msgStr));
  return toBase64(sig);
}

/** Exact per-provider host allowlist. Workers has no DNS socket, so lexical IP/private-range
 *  denylists can always be bypassed by DNS rebinding (localtest.me, nip.io, ...). Only official
 *  provider endpoints are accepted; an exact hostname (plus https) makes rebinding impossible. */
const PROVIDER_HOSTS: Record<AlertConfigRow['provider'], readonly string[]> = {
  feishu: ['open.feishu.cn', 'open.larksuite.com'],
  wecom: ['qyapi.weixin.qq.com'],
  dingtalk: ['oapi.dingtalk.com'],
  telegram: ['api.telegram.org'],
  discord: ['discord.com', 'discordapp.com'],
};

const ALLOWED_WEBHOOK_HOSTS = new Set(Object.values(PROVIDER_HOSTS).flat());

/**
 * Validates outbound webhook URLs as https-only, exact official provider hostnames.
 * When `provider` is supplied the URL must belong to that provider; without it any officially
 * supported provider hostname is accepted (e.g. the admin create-alert route).
 */
export function validateWebhookUrl(
  raw: string,
  provider?: string,
): { ok: true; url: string } | { ok: false; error: string } {
  let parsed: URL;
  try {
    parsed = new URL(raw.trim());
  } catch {
    return { ok: false, error: 'invalid webhook URL' };
  }
  if (parsed.protocol !== 'https:') {
    return { ok: false, error: 'webhook URL must use https' };
  }
  if (parsed.username || parsed.password || parsed.port) {
    return { ok: false, error: 'webhook URL must not contain credentials or an explicit port' };
  }
  const host = parsed.hostname.toLowerCase().replace(/\.$/, '');
  if (!ALLOWED_WEBHOOK_HOSTS.has(host)) {
    return { ok: false, error: 'webhook URL host is not an official provider domain' };
  }
  if (provider && !(PROVIDER_HOSTS[provider as AlertConfigRow['provider']] ?? []).includes(host)) {
    return { ok: false, error: 'webhook URL host does not match the alert provider' };
  }
  return { ok: true, url: parsed.toString() };
}

export async function dispatchAlert(
  db: SqlDriver,
  alert: AlertConfigRow,
  title: string,
  markdownBody: string,
  dedupKey?: string,
  cooldownSec = 3600,
  /** Batched callers have already resolved cooldowns with one IN (...) query. */
  skipDedupLookup = false,
  timeoutMs = 10_000,
): Promise<{ sent: boolean; reason?: string }> {
  // Revalidate the *stored* URL against the *stored* provider: configs may predate the
  // hostname allowlist or have been inserted directly into the DB.
  const checked = validateWebhookUrl(alert.webhook_url, alert.provider);
  if (!checked.ok) {
    return { sent: false, reason: checked.error };
  }

  const now = Math.floor(Date.now() / 1000);

  if (dedupKey && !skipDedupLookup) {
    const prev = await db.queryOne<{ sent_at: number }>(
      `SELECT sent_at FROM alert_deliveries WHERE dedup_key = ?`,
      [dedupKey],
    );
    if (prev && now - prev.sent_at < cooldownSec) {
      return { sent: false, reason: 'cooldown' };
    }
  }

  let body: Record<string, unknown>;
  let url = checked.url;

  switch (alert.provider) {
    case 'feishu': {
      body = {
        msg_type: 'interactive',
        card: {
          header: { title: { tag: 'plain_text', content: title }, template: 'blue' },
          elements: [{ tag: 'markdown', content: markdownBody }],
        },
      };
      if (alert.secret) {
        const ts = String(now);
        // Feishu custom bot signing: HMAC-SHA256(key = `${timestamp}\n${secret}`, data = "")
        const sign = await hmacSha256Base64(`${ts}\n${alert.secret}`, '');
        body.timestamp = ts;
        body.sign = sign;
      }
      break;
    }
    case 'wecom':
      body = {
        msgtype: 'markdown',
        markdown: { content: `### ${title}\n${markdownBody}` },
      };
      break;
    case 'dingtalk': {
      body = {
        msgtype: 'markdown',
        markdown: { title, text: `### ${title}\n${markdownBody}` },
      };
      if (alert.secret) {
        const tsMs = String(Date.now());
        const sign = await hmacSha256Base64(alert.secret, `${tsMs}\n${alert.secret}`);
        const u = new URL(url);
        u.searchParams.set('timestamp', tsMs);
        u.searchParams.set('sign', sign);
        url = u.toString();
      }
      break;
    }
    case 'discord':
      body = {
        embeds: [{ title, description: markdownBody, color: 0x3b82f6 }],
      };
      break;
    case 'telegram': {
      // For Telegram, webhook_url is `https://api.telegram.org/bot<TOKEN>/sendMessage` and `secret` holds chat_id
      body = {
        chat_id: alert.secret ?? '',
        text: `*${title}*\n${markdownBody}`,
        parse_mode: 'Markdown',
      };
      break;
    }
  }

  const resp = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
    // Never follow redirects: a 30x to a private/metadata target would bypass URL validation.
    redirect: 'manual',
    signal: AbortSignal.timeout(timeoutMs),
  });

  if (!resp.ok) {
    return { sent: false, reason: `HTTP ${resp.status}` };
  }

  if (dedupKey) {
    await db.execute(
      `INSERT INTO alert_deliveries (dedup_key, alert_id, sent_at)
       VALUES (?, ?, ?)
       ON CONFLICT(dedup_key) DO UPDATE SET sent_at = excluded.sent_at`,
      [dedupKey, alert.id, now],
    );
  }
  return { sent: true };
}

const MAX_ALERT_CONFIGS = 20;
const MAX_LOW_QUOTA_CANDIDATES = 50;
const MAX_DEDUP_KEYS = 200; // bound IN (...) bind parameters
const BATCH_FETCH_TIMEOUT_MS = 5_000;

/**
 * Deferred, batched version of checkAndSendLowQuotaAlerts for the /sync fanout. Loads the
 * enabled configs ONCE, resolves all dedup cooldowns with one IN (...) query, and dispatches
 * concurrently (bounded config count, bounded fetch timeout). Never rejects: this runs from
 * ctx.waitUntil / setImmediate after the response has been sent.
 */
export async function dispatchLowQuotaAlertsBatched(
  db: SqlDriver,
  candidates: Array<{ pool_id: string; remaining_fraction: number; is_disabled: boolean }>,
): Promise<void> {
  const valid = candidates
    .filter(
      (c) =>
        !c.is_disabled &&
        typeof c.pool_id === 'string' &&
        c.pool_id.length > 0 &&
        typeof c.remaining_fraction === 'number' &&
        Number.isFinite(c.remaining_fraction),
    )
    .slice(0, MAX_LOW_QUOTA_CANDIDATES);
  if (valid.length === 0) return;

  try {
    const configs = (
      await db.query<AlertConfigRow>(
        `SELECT * FROM alert_configs WHERE enabled = 1 AND notify_low_quota = 1 LIMIT ?`,
        [MAX_ALERT_CONFIGS],
      )
    ).slice(0, MAX_ALERT_CONFIGS);
    if (configs.length === 0) return;

    const hourSlot = Math.floor(Date.now() / 3600_000);
    const now = Math.floor(Date.now() / 1000);
    type Task = { cfg: AlertConfigRow; poolId: string; remPct: number; dedupKey: string };
    const tasks: Task[] = [];
    for (const c of valid) {
      const remPct = Math.max(0, Math.min(100, c.remaining_fraction * 100));
      for (const cfg of configs) {
        if (remPct > cfg.low_quota_threshold_pct) continue;
        if (tasks.length >= MAX_DEDUP_KEYS) break;
        tasks.push({
          cfg,
          poolId: c.pool_id,
          remPct,
          dedupKey: `low_quota:${cfg.id}:${c.pool_id}:${hourSlot}`,
        });
      }
      if (tasks.length >= MAX_DEDUP_KEYS) break;
    }
    if (tasks.length === 0) return;

    const dedupKeys = [...new Set(tasks.map((t) => t.dedupKey))];
    const placeholders = dedupKeys.map(() => '?').join(',');
    const previous = await db.query<{ dedup_key: string; sent_at: number }>(
      `SELECT dedup_key, sent_at FROM alert_deliveries WHERE dedup_key IN (${placeholders})`,
      dedupKeys,
    );
    const lastSent = new Map(previous.map((p) => [p.dedup_key, p.sent_at]));

    await Promise.allSettled(
      tasks
        .filter((t) => now - (lastSent.get(t.dedupKey) ?? 0) >= 3600)
        .map((t) =>
          dispatchAlert(
            db,
            t.cfg,
            `⚠️ AGY 共享池低余量预警: ${t.poolId}`,
            `当前 **${t.poolId}** 剩余额度已降至 **${t.remPct.toFixed(1)}%**（阈值 ${t.cfg.low_quota_threshold_pct}%），请家庭组成员合理安排重型模型调用。`,
            t.dedupKey,
            3600,
            true,
            BATCH_FETCH_TIMEOUT_MS,
          ),
        ),
    );
  } catch {
    // Deferred delivery must never surface as an unhandled rejection.
  }
}

export async function checkAndSendLowQuotaAlerts(
  db: SqlDriver,
  poolId: string,
  remainingFraction: number,
  isDisabled: boolean,
): Promise<void> {
  if (isDisabled) return;
  const remPct = remainingFraction * 100;
  const configs = await db.query<AlertConfigRow>(
    `SELECT * FROM alert_configs WHERE enabled = 1 AND notify_low_quota = 1`,
  );
  for (const cfg of configs) {
    if (remPct <= cfg.low_quota_threshold_pct) {
      const hourSlot = Math.floor(Date.now() / 3600_000);
      await dispatchAlert(
        db,
        cfg,
        `⚠️ AGY 共享池低余量预警: ${poolId}`,
        `当前 **${poolId}** 剩余额度已降至 **${remPct.toFixed(1)}%**（阈值 ${cfg.low_quota_threshold_pct}%），请家庭组成员合理安排重型模型调用。`,
        `low_quota:${cfg.id}:${poolId}:${hourSlot}`,
        3600,
      ).catch(() => {});
    }
  }
}

export async function checkAndSendGhostDropAlerts(
  db: SqlDriver,
  poolId: string,
  deltaQ: number,
  windowStart: number,
  windowEnd: number,
): Promise<void> {
  const configs = await db.query<AlertConfigRow>(
    `SELECT * FROM alert_configs WHERE enabled = 1 AND notify_ghost_drop = 1`,
  );
  for (const cfg of configs) {
    await dispatchAlert(
      db,
      cfg,
      `👻 AGY 幽灵掉额告警: ${poolId}`,
      `**${poolId}** 在窗口 \`${windowStart}..${windowEnd}\` 掉额 **${(deltaQ * 100).toFixed(1)}%**，且宽限期后同期上报增量为 0。请检查是否有未绑定 \`agyfd\` 的设备或 SSH Host。`,
      `ghost_drop:${cfg.id}:${poolId}:${windowStart}:${windowEnd}`,
      86_400,
    ).catch(() => {});
  }
}

export async function checkAndSendDailyReport(db: SqlDriver): Promise<void> {
  const configs = await db.query<AlertConfigRow>(
    `SELECT * FROM alert_configs WHERE enabled = 1 AND notify_daily_report = 1`,
  );
  if (configs.length === 0) return;

  const now = Math.floor(Date.now() / 1000);
  const utcDay = new Date(now * 1000).toISOString().slice(0, 10);
  const since24h = now - 86_400;

  const rows = await db.query<{
    display_name: string;
    raw_cost: number;
    weighted_cost: number;
    turns: number;
  }>(
    `SELECT m.display_name,
            COALESCE(TOTAL(u.computed_cost_micro_usd), 0) AS raw_cost,
            COALESCE(${WEIGHTED_USAGE_AGGREGATE_SQL}, 0) AS weighted_cost,
            COALESCE(TOTAL(u.turn_count), 0) AS turns
     FROM usage_buckets_15m u
     JOIN devices d ON d.id = u.device_id
     JOIN members m ON m.id = d.member_id
     ${LATEST_PRICING_JOIN_SQL}
     WHERE u.bucket_15m >= ?
     GROUP BY m.id, m.display_name
     ORDER BY weighted_cost DESC`,
    [since24h],
  );

  const totalUsd = rows.reduce((acc, r) => acc + r.raw_cost / 1_000_000, 0);
  const lines =
    rows.length === 0
      ? ['过去 24 小时暂无家庭组消耗记录。']
      : rows.map(
          (r) =>
            `- **${r.display_name}**：$${(r.raw_cost / 1_000_000).toFixed(2)}（加权 $${(r.weighted_cost / 1_000_000).toFixed(2)}，${r.turns} 轮）`,
        );

  const body = `过去 24 小时等效 API 总额：**$${totalUsd.toFixed(2)}**\n\n${lines.join('\n')}`;

  for (const cfg of configs) {
    await dispatchAlert(
      db,
      cfg,
      `📊 AGY 家庭组每日战报 (${utcDay})`,
      body,
      `daily_report:${cfg.id}:${utcDay}`,
      86_400,
    ).catch(() => {});
  }
}
