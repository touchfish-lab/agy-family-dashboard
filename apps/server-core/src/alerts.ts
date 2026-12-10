import type { SqlDriver } from './db.js';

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

export async function dispatchAlert(
  db: SqlDriver,
  alert: AlertConfigRow,
  title: string,
  markdownBody: string,
  dedupKey?: string,
  cooldownSec = 3600,
): Promise<{ sent: boolean; reason?: string }> {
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
  let url = alert.webhook_url;

  switch (alert.provider) {
    case 'feishu':
      body = {
        msg_type: 'interactive',
        card: {
          header: { title: { tag: 'plain_text', content: title }, template: 'blue' },
          elements: [{ tag: 'markdown', content: markdownBody }],
        },
      };
      break;
    case 'wecom':
      body = {
        msgtype: 'markdown',
        markdown: { content: `### ${title}\n${markdownBody}` },
      };
      break;
    case 'dingtalk':
      body = {
        msgtype: 'markdown',
        markdown: { title, text: `### ${title}\n${markdownBody}` },
      };
      break;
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
