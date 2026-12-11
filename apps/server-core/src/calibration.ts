import type { SqlDriver } from './db.js';
import { LATEST_PRICING_JOIN_SQL } from './pricing.js';
import { checkAndSendGhostDropAlerts } from './alerts.js';

export interface CalibrationRecommendation {
  model_id: string;
  pool_id: string;
  current_multiplier: number;
  suggested_multiplier: number;
  sample_count: number;
  estimated_pool_usd: number;
}

export interface GhostIntersectionHint {
  member_id: string;
  display_name: string;
  online_overlap_count: number;
  total_ghost_events: number;
  overlap_ratio: number;
}

export interface GuardrailDecision {
  tier: number;
  member_share_pct: number;
  current_usage_pct: number;
  pool_remaining_pct: number;
  reset_at: number | null;
  message: string | null;
  heavy_models: string[];
  updated_at: number;
}

const GRACE_PERIOD_SECONDS = 1200; // 20 min finalization grace period before flagging ghost drops

/**
 * Evaluates whether a newly arriving quota snapshot is an outlier compared against
 * other active family devices in the last 20 minutes (protects shared pool curves from
 * accidental unverified external accounts).
 */
export async function detectQuotaOutlier(
  db: SqlDriver,
  poolId: string,
  remainingFraction: number,
  sourceDeviceId: string,
  capturedAt: number,
): Promise<boolean> {
  const recent = await db.query<{ remaining_fraction: number }>(
    `SELECT remaining_fraction
     FROM quota_snapshots
     WHERE pool_id = ?
       AND source_device_id != ?
       AND captured_at >= ?
       AND is_outlier = 0
       AND is_disabled = 0
     ORDER BY captured_at DESC
     LIMIT 7`,
    [poolId, sourceDeviceId, capturedAt - 1200],
  );

  if (recent.length < 2) return false;
  const sorted = recent.map((r) => r.remaining_fraction).sort((a, b) => a - b);
  const medianVal = sorted[Math.floor(sorted.length / 2)];
  return Math.abs(remainingFraction - medianVal) > 0.35;
}

/**
 * Runs periodic calibration & anti-tamper audit (invoked by CF Cron, Node interval, or admin button):
 * 1. Cross-step full-interval single-user/single-model multiplier estimation (detects coarse 20% steps
 *    and requires >=2 jumps when quantized, avoiding "last straw" misattribution)
 * 2. Requires >= 3 independent anomalous windows before raising `rate.underreport`
 * 3. Detects finalized ghost drops (delta Q >= 5% with zero reported cost after 20m grace) using
 *    historical `device_heartbeats` for accurate 14-day online member intersection
 * 4. Auto-resolves prior ghost_drop events if delayed backfill data arrived
 * 5. Persists recommendations into `calibration_recommendations` so `/dashboard/audit` renders them
 */
export async function runCalibrationAndAudit(db: SqlDriver): Promise<{
  recommendations: CalibrationRecommendation[];
  new_audit_events: number;
  resolved_by_backfill: number;
}> {
  const now = Math.floor(Date.now() / 1000);
  const since = now - 14 * 86400;
  let newAuditEvents = 0;
  let resolvedByBackfill = 0;

  // 1. Re-verify previously open ghost_drop events in case offline backfill arrived later
  const openGhosts = await db.query<{
    id: number;
    pool_id: string;
    window_start: number;
    window_end: number;
  }>(
    `SELECT id, pool_id, window_start, window_end
     FROM audit_events
     WHERE event_type = 'ghost_drop' AND status = 'open' AND created_at >= ?`,
    [since],
  );

  for (const ev of openGhosts) {
    const poolFamily = ev.pool_id.startsWith('claude') ? 'claude' : 'gemini';
    const row = await db.queryOne<{ total_cost: number }>(
      `SELECT COALESCE(SUM(CAST(u.computed_cost_micro_usd AS REAL)), 0) AS total_cost
       FROM usage_buckets_15m u
       ${LATEST_PRICING_JOIN_SQL}
       WHERE u.bucket_15m >= ? AND u.bucket_15m <= ?
         AND COALESCE(p.pool_id, 'gemini') = ?`,
      [ev.window_start - 900, ev.window_end + 900, poolFamily],
    );
    if ((row?.total_cost ?? 0) > 0) {
      await db.execute(`UPDATE audit_events SET status = 'resolved_by_backfill' WHERE id = ?`, [
        ev.id,
      ]);
      resolvedByBackfill++;
    }
  }

  // 2. Analyze weekly pools (immune to 5h rolling window expiration drift)
  const pools = ['gemini_weekly', 'claude_weekly'];
  const recommendations: CalibrationRecommendation[] = [];

  for (const poolId of pools) {
    const poolFamily = poolId.startsWith('claude') ? 'claude' : 'gemini';
    const snaps = await db.query<{
      captured_at: number;
      remaining_fraction: number;
      reset_at: number | null;
    }>(
      `SELECT captured_at, remaining_fraction, reset_at
       FROM quota_snapshots
       WHERE pool_id = ? AND captured_at >= ? AND captured_at <= ?
         AND is_outlier = 0 AND is_disabled = 0
       ORDER BY captured_at ASC`,
      [poolId, since, now - GRACE_PERIOD_SECONDS],
    );

    if (snaps.length < 2) continue;

    // Detect whether this pool reports coarse quantized steps (e.g. 20% increments)
    const nonZeroDrops: number[] = [];
    for (let i = 1; i < snaps.length; i++) {
      const diff = snaps[i - 1].remaining_fraction - snaps[i].remaining_fraction;
      if (diff > 0.005) nonZeroDrops.push(diff);
    }
    const isCoarseStep =
      nonZeroDrops.length >= 2 &&
      nonZeroDrops.every((d) => Math.abs(Math.round(d * 5) / 5 - d) < 0.025 && d >= 0.15);

    const modelSamples = new Map<string, number[]>(); // model_id -> array of drop_per_usd
    const memberRates = new Map<string, number[]>(); // member_id -> array of drop_per_weighted_usd

    let anchor = snaps[0];
    let prevSnap = snaps[0];
    let stepJumpsInWindow = 0;

    for (let i = 1; i < snaps.length; i++) {
      const cur = snaps[i];
      // Reset detected if fraction jumped upward
      if (cur.remaining_fraction > prevSnap.remaining_fraction + 0.02) {
        anchor = cur;
        prevSnap = cur;
        stepJumpsInWindow = 0;
        continue;
      }

      if (prevSnap.remaining_fraction - cur.remaining_fraction >= 0.01) {
        stepJumpsInWindow++;
      }
      prevSnap = cur;

      const deltaQ = anchor.remaining_fraction - cur.remaining_fraction;
      if (deltaQ < 0.03) {
        continue;
      }
      // For coarse quantized pools (e.g. 20% steps), require spanning >= 2 jumps for calibration
      // so the "last straw" member isn't misattributed the whole 20% block.
      const readyForCalibration = !isCoarseStep || (stepJumpsInWindow >= 2 && deltaQ >= 0.05);

      const wStart = Math.floor(anchor.captured_at / 900) * 900;
      const wEnd = Math.ceil(cur.captured_at / 900) * 900;

      const usage = await db.query<{
        member_id: string;
        model_id: string;
        cost_micro_usd: number;
        weight: number;
      }>(
        `SELECT d.member_id, u.model_id,
                SUM(CAST(u.computed_cost_micro_usd AS REAL)) AS cost_micro_usd,
                COALESCE(p.pool_weight_multiplier, 1.0) AS weight
         FROM usage_buckets_15m u
         JOIN devices d ON d.id = u.device_id
         ${LATEST_PRICING_JOIN_SQL}
         WHERE u.bucket_15m >= ? AND u.bucket_15m <= ?
           AND COALESCE(p.pool_id, 'gemini') = ?
         GROUP BY d.member_id, u.model_id`,
        [wStart, wEnd, poolFamily],
      );

      const totalCostUsd = usage.reduce((acc, r) => acc + r.cost_micro_usd / 1_000_000, 0);

      if (totalCostUsd === 0 && deltaQ >= 0.05) {
        const exists = await db.queryOne<{ id: number }>(
          `SELECT id FROM audit_events
           WHERE event_type = 'ghost_drop' AND pool_id = ? AND window_start = ? AND window_end = ?`,
          [poolId, anchor.captured_at, cur.captured_at],
        );
        if (!exists) {
          // Use historical 15m device_heartbeats to know who was actually online during [wStart, wEnd]
          const onlineMembers = await db.query<{ member_id: string }>(
            `SELECT DISTINCT member_id
             FROM device_heartbeats
             WHERE bucket_15m >= ? AND bucket_15m <= ?`,
            [wStart - 900, wEnd + 900],
          );
          await db.execute(
            `INSERT INTO audit_events (
              event_type, severity, pool_id, window_start, window_end,
              summary, details_json, status, created_at
            ) VALUES ('ghost_drop', 'warning', ?, ?, ?, ?, ?, 'open', ?)`,
            [
              poolId,
              anchor.captured_at,
              cur.captured_at,
              `${poolId} 掉额 ${(deltaQ * 100).toFixed(1)}% 但同期上报增量为 0`,
              JSON.stringify({
                delta_q: Number(deltaQ.toFixed(4)),
                online_member_ids: onlineMembers.map((d) => d.member_id),
              }),
              now,
            ],
          );
          newAuditEvents++;
          await checkAndSendGhostDropAlerts(db, poolId, deltaQ, anchor.captured_at, cur.captured_at);
        }
        anchor = cur;
        stepJumpsInWindow = 0;
        continue;
      }

      if (!readyForCalibration) {
        continue;
      }

      if (totalCostUsd >= 0.5) {
        const distinctMembers = new Set(usage.map((u) => u.member_id));
        const distinctModels = new Set(usage.map((u) => u.model_id));

        if (distinctMembers.size === 1) {
          const memberId = [...distinctMembers][0];
          const weightedUsd = usage.reduce(
            (acc, r) => acc + (r.cost_micro_usd / 1_000_000) * r.weight,
            0,
          );
          if (weightedUsd > 0) {
            const arr = memberRates.get(memberId) ?? [];
            arr.push(deltaQ / weightedUsd);
            memberRates.set(memberId, arr);
          }

          if (distinctModels.size === 1) {
            const modelId = [...distinctModels][0];
            const arr = modelSamples.get(modelId) ?? [];
            arr.push(deltaQ / totalCostUsd);
            modelSamples.set(modelId, arr);
          }
        }
      }

      anchor = cur;
      stepJumpsInWindow = 0;
    }

    // Compute relative model weight recommendations using median drop-per-USD
    const allMedians: Array<{ model_id: string; rate: number; count: number }> = [];
    for (const [modelId, rates] of modelSamples.entries()) {
      if (rates.length >= 2) {
        allMedians.push({ model_id: modelId, rate: median(rates), count: rates.length });
      }
    }
    if (allMedians.length > 0) {
      const baseRate = Math.min(...allMedians.map((m) => m.rate));
      for (const m of allMedians) {
        const rule = await db.queryOne<{ pool_weight_multiplier: number }>(
          `SELECT pool_weight_multiplier FROM pricing_rules WHERE model_id = ? ORDER BY effective_from DESC LIMIT 1`,
          [m.model_id],
        );
        const suggested = Number((m.rate / baseRate).toFixed(2));
        recommendations.push({
          model_id: m.model_id,
          pool_id: poolFamily,
          current_multiplier: rule?.pool_weight_multiplier ?? 1.0,
          suggested_multiplier: suggested,
          sample_count: m.count,
          estimated_pool_usd: baseRate > 0 ? Math.round(1 / baseRate) : 0,
        });
      }
    }

    // Require >= 3 anomalous windows before flagging rate.underreport
    const groupRates = [...memberRates.values()].flat();
    if (groupRates.length >= 4) {
      const groupMedian = median(groupRates);
      for (const [memberId, rates] of memberRates.entries()) {
        const anomalous = rates.filter((r) => r > groupMedian * 2.5);
        if (anomalous.length >= 3) {
          const exists = await db.queryOne<{ id: number }>(
            `SELECT id FROM audit_events
             WHERE event_type = 'rate.underreport' AND member_id = ? AND pool_id = ? AND created_at >= ?`,
            [memberId, poolId, now - 86400],
          );
          if (!exists) {
            await db.execute(
              `INSERT INTO audit_events (
                event_type, severity, member_id, pool_id,
                summary, details_json, status, created_at
              ) VALUES ('rate.underreport', 'high', ?, ?, ?, ?, 'open', ?)`,
              [
                memberId,
                poolId,
                `单人窗口掉池率连续 ${anomalous.length} 次高于组内中位数 2.5x`,
                JSON.stringify({
                  member_median: Number(median(rates).toFixed(6)),
                  group_median: Number(groupMedian.toFixed(6)),
                  anomalous_windows: anomalous.length,
                }),
                now,
              ],
            );
            newAuditEvents++;
          }
        }
      }
    }
  }

  // Persist recommendations so GET /api/v1/dashboard/audit always shows the latest calibration results
  if (recommendations.length > 0) {
    await db.batch(
      recommendations.map((rec) => ({
        sql: `INSERT INTO calibration_recommendations (
          model_id, pool_id, current_multiplier, suggested_multiplier,
          sample_count, estimated_pool_usd, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(model_id) DO UPDATE SET
          pool_id = excluded.pool_id,
          current_multiplier = excluded.current_multiplier,
          suggested_multiplier = excluded.suggested_multiplier,
          sample_count = excluded.sample_count,
          estimated_pool_usd = excluded.estimated_pool_usd,
          updated_at = excluded.updated_at`,
        params: [
          rec.model_id,
          rec.pool_id,
          rec.current_multiplier,
          rec.suggested_multiplier,
          rec.sample_count,
          rec.estimated_pool_usd,
          now,
        ],
      })),
    );
  }

  return { recommendations, new_audit_events: newAuditEvents, resolved_by_backfill: resolvedByBackfill };
}

/**
 * Computes 14-day ghost drop online-member intersection hints to spot unbound SSH hosts/devices.
 */
export async function computeGhostIntersection(db: SqlDriver): Promise<GhostIntersectionHint[]> {
  const since = Math.floor(Date.now() / 1000) - 14 * 86400;
  const ghosts = await db.query<{ details_json: string }>(
    `SELECT details_json FROM audit_events
     WHERE event_type = 'ghost_drop' AND status = 'open' AND created_at >= ?`,
    [since],
  );
  if (ghosts.length === 0) return [];

  const counts = new Map<string, number>();
  for (const g of ghosts) {
    try {
      const parsed = JSON.parse(g.details_json) as { online_member_ids?: string[] };
      for (const mid of parsed.online_member_ids ?? []) {
        counts.set(mid, (counts.get(mid) ?? 0) + 1);
      }
    } catch {
      // ignore malformed JSON
    }
  }

  const members = await db.query<{ id: string; display_name: string }>(
    `SELECT id, display_name FROM members`,
  );
  const nameMap = new Map(members.map((m) => [m.id, m.display_name]));

  return [...counts.entries()]
    .map(([member_id, online_overlap_count]) => ({
      member_id,
      display_name: nameMap.get(member_id) ?? member_id,
      online_overlap_count,
      total_ghost_events: ghosts.length,
      overlap_ratio: Number((online_overlap_count / ghosts.length).toFixed(2)),
    }))
    .sort((a, b) => b.online_overlap_count - a.online_overlap_count);
}

/**
 * Computes the Fair-Use Budget Guardrail Tier (0..3) for a specific member,
 * evaluated per pool family (`gemini` vs `claude`) and scaled by actual pool consumption
 * so the first active member in a fresh period is never falsely locked.
 */
export async function evaluateMemberGuardrail(
  db: SqlDriver,
  memberId: string,
): Promise<GuardrailDecision> {
  const now = Math.floor(Date.now() / 1000);
  const modeRow = await db.queryOne<{ value: string }>(
    `SELECT value FROM system_settings WHERE key = 'guardrail_mode'`,
  );
  const observeOnly = modeRow?.value === 'observe_only';

  const member = await db.queryOne<{
    fair_share_pct: number;
    hard_cap_pct: number;
  }>(`SELECT fair_share_pct, hard_cap_pct FROM members WHERE id = ?`, [memberId]);

  const fairShare = member?.fair_share_pct ?? 16.67;
  const hardCap = member?.hard_cap_pct ?? 30.0;

  // A burst_confirm is a 1h Tier 2 emergency override; ONLY an admin_waiver may lift Tier 3.
  const waiver = await db.queryOne<{ id: number }>(
    `SELECT id FROM guardrail_overrides
     WHERE member_id = ? AND override_type = 'admin_waiver' AND expires_at > ?
     LIMIT 1`,
    [memberId, now],
  );
  const burstConfirm = await db.queryOne<{ id: number }>(
    `SELECT id FROM guardrail_overrides
     WHERE member_id = ? AND override_type = 'burst_confirm' AND expires_at > ?
     LIMIT 1`,
    [memberId, now],
  );

  // Latest active (non-outlier) snapshot per pool_id. Disabled buckets are NOT excluded:
  // SPEC.md documents `disabled: true, remaining_fraction: 1` for a 5h bucket locked by an
  // exhausted weekly pool, and dropping it would make the guardrail see a fresh 100% pool.
  const latestPoolsRaw = await db.query<{
    id: number;
    pool_id: string;
    remaining_fraction: number;
    reset_at: number | null;
    is_disabled: number;
  }>(
    `SELECT q.id, q.pool_id, q.remaining_fraction, q.reset_at, q.is_disabled
     FROM quota_snapshots q
     INNER JOIN (
       SELECT pool_id, MAX(captured_at) AS max_ts
       FROM quota_snapshots
       WHERE is_outlier = 0
       GROUP BY pool_id
     ) latest ON latest.pool_id = q.pool_id AND latest.max_ts = q.captured_at
     WHERE q.is_outlier = 0
     ORDER BY q.id DESC`,
  );
  const latestPoolById = new Map<
    string,
    { remaining_fraction: number; reset_at: number | null; is_disabled: number }
  >();
  for (const row of latestPoolsRaw) {
    if (!latestPoolById.has(row.pool_id)) {
      latestPoolById.set(row.pool_id, {
        remaining_fraction: row.remaining_fraction,
        reset_at: row.reset_at,
        is_disabled: row.is_disabled,
      });
    }
  }

  // Member's calibrated weighted usage per pool family in the last 7d
  const since7d = now - 7 * 86400;
  const totals = await db.query<{ member_id: string; pool_family: string; weighted_cost: number }>(
    `SELECT d.member_id,
            COALESCE(p.pool_id, 'gemini') AS pool_family,
            SUM(CAST(u.computed_cost_micro_usd AS REAL) * COALESCE(p.pool_weight_multiplier, 1.0)) AS weighted_cost
     FROM usage_buckets_15m u
     JOIN devices d ON d.id = u.device_id
     ${LATEST_PRICING_JOIN_SQL}
     WHERE u.bucket_15m >= ?
     GROUP BY d.member_id, pool_family`,
    [since7d],
  );

  let worstTier = 0;
  let worstMyPct = 0;
  let worstPoolRemPct = 100;
  let worstReset: number | null = null;
  let worstMessage: string | null = null;

  for (const family of ['gemini', 'claude'] as const) {
    const familyRows = totals.filter((t) => t.pool_family === family);
    const sumFamily = familyRows.reduce((acc, r) => acc + r.weighted_cost, 0);
    const myFamilyWeighted = familyRows.find((t) => t.member_id === memberId)?.weighted_cost ?? 0;
    const rawSharePct = sumFamily > 0 ? (myFamilyWeighted / sumFamily) * 100 : 0;

    // Lowest remaining fraction among pools belonging to this family. A disabled 5h bucket
    // reports remaining_fraction=1 but must never raise the effective family minimum above
    // the exhausted weekly pool that locked it.
    let familyPoolRemPct = 100;
    let familyReset: number | null = null;
    let hasEnabledPool = false;
    for (const [pid, snap] of latestPoolById.entries()) {
      if (!pid.startsWith(family)) continue;
      if (snap.is_disabled === 1) continue;
      hasEnabledPool = true;
      const pct = snap.remaining_fraction * 100;
      if (pct < familyPoolRemPct) {
        familyPoolRemPct = pct;
        familyReset = snap.reset_at;
      }
    }
    // Only disabled snapshots (weekly exhaustion): fail closed to 0% remaining so Tier 2/3
    // still protects the family, rather than presenting a fake 100% available pool.
    if (!hasEnabledPool && [...latestPoolById.keys()].some((pid) => pid.startsWith(family))) {
      familyPoolRemPct = 0;
    }

    // Effective share of the *entire* pool consumed by this member = rawSharePct * poolConsumedFraction.
    // This prevents locking the very first active user of a fresh cycle (who has 100% of 1% spent).
    const poolConsumedFrac = Math.max(0, Math.min(1, (100 - familyPoolRemPct) / 100));
    const effectivePoolUsagePct = rawSharePct * poolConsumedFrac;

    if (familyPoolRemPct < worstPoolRemPct) {
      worstPoolRemPct = familyPoolRemPct;
      worstReset = familyReset;
    }
    if (effectivePoolUsagePct > worstMyPct) {
      worstMyPct = effectivePoolUsagePct;
    }

    let tier = 0;
    let msg: string | null = null;

    if (!observeOnly && !waiver) {
      if (effectivePoolUsagePct >= hardCap && familyPoolRemPct < 15) {
        tier = 3;
        msg = `已达红线保护 (Tier 3 · ${family})：个人占整池消耗 ${effectivePoolUsagePct.toFixed(1)}% (硬上限 ${hardCap}%) 且共享池余量仅剩 ${familyPoolRemPct.toFixed(1)}%。`;
      } else if (burstConfirm) {
        // Confirmed burst: downgrade Tier 2 to Tier 1 (still show a warning), never lift Tier 3.
        if (tier === 0 && effectivePoolUsagePct >= fairShare * 0.8) {
          tier = 1;
          msg = `> **agyfd 突发确认中 (${family})**：1 小时内临时放行，请留意共享池余量 ${familyPoolRemPct.toFixed(1)}%。`;
        }
      } else if (effectivePoolUsagePct >= fairShare && familyPoolRemPct < 50) {
        tier = 2;
        msg = `已触发超额确认锁 (Tier 2 · ${family})：个人占整池消耗 ${effectivePoolUsagePct.toFixed(1)}% (公平份额 ${fairShare}%) 且共享池余量 ${familyPoolRemPct.toFixed(1)}%，输入 /afd confirm-burst 可应急放行 1 小时。`;
      } else if (effectivePoolUsagePct >= fairShare * 0.8) {
        tier = 1;
        msg = `> **agyfd 预算提醒 (${family})**：本周期个人占整池消耗 ${effectivePoolUsagePct.toFixed(1)}%（份额线 ${fairShare}%），共享池余量 ${familyPoolRemPct.toFixed(1)}%。`;
      }
    } else if (effectivePoolUsagePct >= fairShare * 0.8) {
      tier = 1;
      msg = `> **agyfd 观测提醒 (${family})**：本周期个人占整池消耗 ${effectivePoolUsagePct.toFixed(1)}%（份额线 ${fairShare}%），共享池余量 ${familyPoolRemPct.toFixed(1)}%。`;
    }

    if (tier > worstTier) {
      worstTier = tier;
      worstMyPct = effectivePoolUsagePct;
      worstPoolRemPct = familyPoolRemPct;
      worstReset = familyReset;
      worstMessage = msg;
    }
  }

  return {
    tier: worstTier,
    member_share_pct: fairShare,
    current_usage_pct: Number(worstMyPct.toFixed(2)),
    pool_remaining_pct: Number(worstPoolRemPct.toFixed(2)),
    reset_at: worstReset,
    message: worstMessage,
    heavy_models: [
      'claude-opus-4-6-thinking',
      'claude-opus-5-5',
      'gemini-4-neon',
      'gemini-4-argon',
      'gemini-3-1-pro-high',
    ],
    updated_at: now,
  };
}

function median(values: number[]): number {
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 0 ? (sorted[mid - 1] + sorted[mid]) / 2 : sorted[mid];
}
