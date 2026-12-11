import type { SqlDriver } from './db.js';
import { LATEST_PRICING_JOIN_SQL } from './pricing.js';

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

/**
 * Validates outbound webhook URLs to block non-HTTP(S) schemes and private/loopback/metadata SSRF targets.
 */
export function validateWebhookUrl(raw: string): { ok: true; url: string } | { ok: false; error: string } {
  let parsed: URL;
  try {
    parsed = new URL(raw.trim());
  } catch {
    return { ok: false, error: 'invalid webhook URL' };
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { ok: false, error: 'webhook URL must use http or https' };
  }
  let host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  // Normalize both IPv4-mapped IPv6 forms (::ffff:127.0.0.1 and ::ffff:7f00:1) before checks.
  if (host.includes(':')) {
    const mapped = host.match(/^::ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/)
      ?? host.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
    if (mapped?.[1] && !mapped[2]) {
      host = mapped[1];
    } else if (mapped?.[1] && mapped[2]) {
      const a = parseInt(mapped[1], 16);
      const b = parseInt(mapped[2], 16);
      host = `${a >> 8}.${a & 255}.${b >> 8}.${b & 255}`;
    }
  }
  // Any IPv6 literal that is not loopback/unspecified is not a supported webhook host;
  // rejecting it here also blocks exotic IPv6 encodings of private ranges.
  if (host.includes(':') && host !== '::1' && host !== '::') {
    return { ok: false, error: 'webhook URL must not use IPv6 literals' };
  }
  // Numeric / alternate-notation IPv4 hosts (2130706433, 0x7f000001, 0177.0.0.1) bypass
  // string prefix checks; reject any hostname that isn't a plain DNS name or IPv6 literal.
  if (/^[0-9.]+$/.test(host) && !/^(\d{1,3}\.){3}\d{1,3}$/.test(host)) {
    return { ok: false, error: 'webhook URL must not use numeric host forms' };
  }
  if (
    host === 'localhost' ||
    host === '0.0.0.0' ||
    parsed.username ||
    parsed.password ||
    (parsed.port && parsed.port !== '80' && parsed.port !== '443') ||
    host === '::1' ||
    host === '::' ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.startsWith('127.') ||
    host.startsWith('10.') ||
    host.startsWith('169.254.') ||
    host.startsWith('192.168.') ||
    host.startsWith('fe80:') ||
    host.startsWith('fc') ||
    host.startsWith('fd') ||
    /^172\.(1[6-9]|2\d|3[0-1])\./.test(host) ||
    /^100\.(6[4-9]|[7-9]\d|1[0-1]\d|12[0-7])\./.test(host)
  ) {
    return { ok: false, error: 'webhook URL must not point to private or loopback addresses' };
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
): Promise<{ sent: boolean; reason?: string }> {
  const checked = validateWebhookUrl(alert.webhook_url);
  if (!checked.ok) {
    return { sent: false, reason: checked.error };
  }

  const now = Math.floor(Date.now() / 1000);

  if (dedupKey) {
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
    signal: AbortSignal.timeout(10_000),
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
            COALESCE(SUM(CAST(u.computed_cost_micro_usd AS REAL)), 0) AS raw_cost,
            COALESCE(SUM(CAST(u.computed_cost_micro_usd AS REAL) * COALESCE(p.pool_weight_multiplier, 1.0)), 0) AS weighted_cost,
            COALESCE(SUM(u.turn_count), 0) AS turns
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
