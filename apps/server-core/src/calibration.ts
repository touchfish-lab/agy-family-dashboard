import type { SqlDriver } from './db.js';
import {
  HEAVY_MODELS,
  LATEST_PRICING_JOIN_SQL,
  OFFICIAL_QUOTA_POOLS,
  WEIGHTED_USAGE_AGGREGATE_SQL,
} from './pricing.js';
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
 * Bounded Lawson-Hanson active-set NNLS: minimize ||A*x - b||^2 subject to x >= 0.
 * `A` is an m x n real matrix, `b` an m-vector; returns `{ x, converged }`.
 * The active set has at most 2^n states and each Gauss elimination is O(n^3 + m*n^2),
 * so `maxIter` bounds the work for adversarial/unidentified windows. `converged:false`
 * means the caller must NOT turn the result into pricing recommendations.
 *
 * SPEC §5.2.2 uses this for multi-model mixed windows: columns are per-model weighted
 * cost and the target is the observed pool drop, yielding non-negative relative multipliers.
 */
export function solveNnls(
  A: number[][],
  b: number[],
  opts: { maxIter?: number; tol?: number } = {},
): { x: number[]; converged: boolean } {
  const m = A.length;
  const n = A[0]?.length ?? 0;
  const maxIter = opts.maxIter ?? 100 * n + 100;
  const tol = opts.tol ?? 1e-10;
  if (m === 0 || n === 0 || b.length !== m) return { x: Array(n).fill(0), converged: n === 0 };
  if (
    A.some((row) => row.length !== n || row.some((v) => !Number.isFinite(v))) ||
    b.some((v) => !Number.isFinite(v))
  ) {
    return { x: Array(n).fill(0), converged: false };
  }
  // Column-major access keeps the normal equations and gradient cheap.
  const cols = Array.from({ length: n }, (_, j) => A.map((row) => row[j]));
  const x = Array<number>(n).fill(0);
  const passive = new Set<number>();
  const dot = (u: number[], v: number[]): number => {
    let s = 0;
    for (let i = 0; i < u.length; i++) s += u[i] * v[i];
    return s;
  };
  const residual = (): number[] => {
    const r = [...b];
    for (let j = 0; j < n; j++) if (x[j] !== 0) for (let i = 0; i < m; i++) r[i] -= cols[j][i] * x[j];
    return r;
  };
  /** Unconstrained least-squares solution on the passive set; null when rank-deficient. */
  const solvePassive = (): number[] | null => {
    const P = [...passive];
    const k = P.length;
    if (k === 0) return Array(n).fill(0);
    const G = Array.from({ length: k }, () => Array<number>(k).fill(0));
    const rhs = P.map((j) => dot(cols[j], b));
    for (let a = 0; a < k; a++) {
      for (let c = a; c < k; c++) {
        const s = dot(cols[P[a]], cols[P[c]]);
        G[a][c] = s;
        G[c][a] = s;
      }
    }
    // Gaussian elimination with partial pivoting.
    for (let c = 0; c < k; c++) {
      let piv = c;
      for (let r = c + 1; r < k; r++) if (Math.abs(G[r][c]) > Math.abs(G[piv][c])) piv = r;
      if (Math.abs(G[piv][c]) < 1e-12) return null;
      if (piv !== c) {
        [G[piv], G[c]] = [G[c], G[piv]];
        [rhs[piv], rhs[c]] = [rhs[c], rhs[piv]];
      }
      for (let r = c + 1; r < k; r++) {
        const f = G[r][c] / G[c][c];
        for (let d = c; d < k; d++) G[r][d] -= f * G[c][d];
        rhs[r] -= f * rhs[c];
      }
    }
    const z = Array<number>(k).fill(0);
    for (let r = k - 1; r >= 0; r--) {
      let s = rhs[r];
      for (let d = r + 1; d < k; d++) s -= G[r][d] * z[d];
      z[r] = s / G[r][r];
    }
    const out = Array<number>(n).fill(0);
    P.forEach((j, idx) => {
      out[j] = z[idx];
    });
    return out;
  };

  let iterations = 0;
  while (iterations < maxIter) {
    iterations++;
    const r = residual();
    let jIn = -1;
    let best = tol;
    for (let j = 0; j < n; j++) {
      if (passive.has(j)) continue;
      const w = dot(cols[j], r);
      if (w > best) {
        best = w;
        jIn = j;
      }
    }
    if (jIn === -1) return { x, converged: true }; // KKT optimality
    passive.add(jIn);
    let settled = false;
    while (iterations < maxIter) {
      iterations++;
      const s = solvePassive();
      if (!s || s.some((v) => !Number.isFinite(v))) return { x, converged: false };
      if ([...passive].every((j) => s[j] > 0)) {
        for (let j = 0; j < n; j++) x[j] = s[j];
        settled = true;
        break;
      }
      // Move towards `s` until the first passive coefficient hits zero.
      let alpha = Infinity;
      let jOut = -1;
      for (const j of passive) {
        if (s[j] <= 0) {
          const a = x[j] / (x[j] - s[j]);
          if (a < alpha) {
            alpha = a;
            jOut = j;
          }
        }
      }
      if (jOut === -1 || !Number.isFinite(alpha)) return { x, converged: false };
      for (let j = 0; j < n; j++) x[j] += alpha * (s[j] - x[j]);
      passive.delete(jOut);
      x[jOut] = 0;
      for (const j of [...passive]) if (x[j] <= 0) passive.delete(j);
    }
    if (!settled) return { x, converged: false };
  }
  return { x, converged: false };
}

/** Dedupes overlapping calibration windows into non-overlapping independent ones (by 15m bucket). */
export function countIndependentWindows(windows: Array<{ start: number; end: number }>): number {
  const ordered = windows
    .filter((w) => Number.isFinite(w.start) && Number.isFinite(w.end) && w.end > w.start)
    .map((w) => ({ start: Math.floor(w.start / 900), end: Math.ceil(w.end / 900) - 1 }))
    .sort((a, b) => a.end - b.end || a.start - b.start);
  let count = 0;
  let lastEnd = -Infinity;
  for (const w of ordered) {
    if (w.start > lastEnd) {
      count++;
      lastEnd = w.end;
    }
  }
  return count;
}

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
  const recent = await db.query<{
    remaining_fraction: number;
    source_device_id: string;
  }>(
    `SELECT remaining_fraction, source_device_id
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

  /**
   * >= 2 snapshots from >= 2 distinct other devices (SPEC §5.2.2). Counting distinct
   * devices makes one device spamming snapshots unable to manufacture a fake consensus.
   * Bootstrapping caveat: a lone device can flag nothing at all, so outlier detection is
   * deliberately conservative when only one other device is present.
   */
  const distinctDevices = new Set(recent.map((r) => r.source_device_id));
  if (recent.length < 2 || distinctDevices.size < 2) return false;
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
      `SELECT COALESCE(TOTAL(u.computed_cost_micro_usd), 0) AS total_cost
       FROM usage_buckets_15m u
       ${LATEST_PRICING_JOIN_SQL}
       WHERE u.bucket_15m >= ? AND u.bucket_15m <= ?
         AND p.pool_id = ?`,
      [ev.window_start - 900, ev.window_end + 900, poolFamily],
    );
    if ((row?.total_cost ?? 0) > 0) {
      await db.execute(`UPDATE audit_events SET status = 'resolved_by_backfill' WHERE id = ?`, [
        ev.id,
      ]);
      resolvedByBackfill++;
    }
  }

  // 2. Analyze all four official pools. Weekly pools are immune to 5h rolling window
  // expiration drift; 5h pools are usable within a reset cycle only (see below).
  const pools: readonly string[] = OFFICIAL_QUOTA_POOLS;
  const recommendations: CalibrationRecommendation[] = [];
  /** Per member/pool independent anomalous window streaks that still justify an open event. */
  const validRateWindows = new Set<string>();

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
    /** Non-overlapping independent windows per member, used by `rate.underreport`. */
    const memberWindows = new Map<string, Array<{ start: number; end: number; anomalous: boolean }>>();
    /** NNLS design rows: per-window per-model weighted cost vs observed pool drop. */
    const designRows: Array<{ costs: number[]; drop: number }> = [];
    const nnlsModels: string[] = [];

    let anchor = snaps[0];
    let prevSnap = snaps[0];
    let stepJumpsInWindow = 0;

    for (let i = 1; i < snaps.length; i++) {
      const cur = snaps[i];
      // Reset detected if fraction jumped upward, or a 5h pool crossed its reset boundary.
      // A 5h quota reset is a discontinuity of the *pool*, not consumption by the family.
      if (
        cur.remaining_fraction > prevSnap.remaining_fraction + 0.02 ||
        (poolId.endsWith('_5h') &&
          anchor.reset_at !== null &&
          cur.captured_at > anchor.reset_at)
      ) {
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
        weighted_cost_micro_usd: number;
      }>(
        `SELECT d.member_id, u.model_id,
                TOTAL(u.computed_cost_micro_usd) AS cost_micro_usd,
                SUM(u.computed_cost_micro_usd * COALESCE(p.pool_weight_multiplier, 1.0)) AS weighted_cost_micro_usd
         FROM usage_buckets_15m u
         JOIN devices d ON d.id = u.device_id
         ${LATEST_PRICING_JOIN_SQL}
         WHERE u.bucket_15m >= ? AND u.bucket_15m <= ?
           AND p.pool_id = ?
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

      // NNLS design row for multi-model mixed windows (SPEC §5.2.2). Columns are each
      // model's weighted cost in USD; the target is the observed pool drop fraction.
      // Only single-member windows with >= 2 distinct models are usable: multi-member windows
      // cannot attribute the drop to a per-model multiplier with a trustworthy design row.
      const singleMemberWindow =
        new Set(usage.map((u) => u.member_id)).size === 1 &&
        new Set(usage.map((u) => u.model_id)).size >= 2;
      if (totalCostUsd >= 0.5 && readyForCalibration && singleMemberWindow) {
        const modelsInWindow = [...new Set(usage.map((u) => u.model_id))];
        const weightedCosts = new Map<string, number>();
        for (const r of usage) {
          const v = Number(r.weighted_cost_micro_usd) / 1_000_000;
          if (Number.isFinite(v) && v > 0) {
            weightedCosts.set(r.model_id, (weightedCosts.get(r.model_id) ?? 0) + v);
          }
        }
        for (const mid of modelsInWindow) if (!nnlsModels.includes(mid)) nnlsModels.push(mid);
        // Columns may grow as new models appear; rebuild previous rows lazily below.
        designRows.push({ costs: [], drop: deltaQ });
        designRows[designRows.length - 1].costs = nnlsModels.map((mid) => weightedCosts.get(mid) ?? 0);
        // Rows added before a new column was discovered need a trailing zero.
        for (const row of designRows) {
          while (row.costs.length < nnlsModels.length) row.costs.push(0);
        }
      }

      if (totalCostUsd >= 0.5) {
        const distinctMembers = new Set(usage.map((u) => u.member_id));
        const distinctModels = new Set(usage.map((u) => u.model_id));

        if (distinctMembers.size === 1) {
          const memberId = [...distinctMembers][0];
          const weightedUsd = usage.reduce((acc, r) => acc + r.weighted_cost_micro_usd / 1_000_000, 0);
          if (weightedUsd > 0) {
            const arr = memberRates.get(memberId) ?? [];
            arr.push(deltaQ / weightedUsd);
            memberRates.set(memberId, arr);
            const windows = memberWindows.get(memberId) ?? [];
            // Anomaly is marked later once the group median is known.
            windows.push({ start: wStart, end: wEnd, anomalous: false });
            memberWindows.set(memberId, windows);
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

    // SPEC §5.2.2 NNLS multi-model calibration. Solve once per pool family with a
    // strictly bounded active-set solver; only converged, finite, non-negative solutions
    // become relative multiplier recommendations. Rank-deficient / unidentified designs
    // are ignored instead of producing a bogus rule.
    const nnlsResult = solveNnls(
      designRows.map((r) => r.costs),
      designRows.map((r) => r.drop),
    );
    if (
      nnlsResult.converged &&
      designRows.length >= Math.max(2, nnlsModels.length) &&
      nnlsModels.length >= 2
    ) {
      const positive = nnlsResult.x.filter((v) => Number.isFinite(v) && v > 0);
      if (positive.length >= 2) {
        const smallest = Math.min(...positive);
        for (let j = 0; j < nnlsModels.length; j++) {
          const modelId = nnlsModels[j];
          const coef = nnlsResult.x[j];
          if (!Number.isFinite(coef) || coef <= 0) continue;
          // The cross-interval single-user/single-model median has higher confidence.
          if (allMedians.some((m) => m.model_id === modelId)) continue;
          const rule = await db.queryOne<{ pool_weight_multiplier: number }>(
            `SELECT pool_weight_multiplier FROM pricing_rules WHERE model_id = ? ORDER BY effective_from DESC LIMIT 1`,
            [modelId],
          );
          recommendations.push({
            model_id: modelId,
            pool_id: poolFamily,
            current_multiplier: rule?.pool_weight_multiplier ?? 1.0,
            suggested_multiplier: Number((coef / smallest).toFixed(2)),
            sample_count: designRows.length,
            estimated_pool_usd: smallest > 0 ? Math.round(1 / smallest) : 0,
          });
        }
      }
    }

    // Require >= 3 consecutive INDEPENDENT anomalous windows before flagging rate.underreport.
    // Each window must not overlap the previous one (deduped by 15m bucket), and the anomalous
    // streak must remain unbroken across those windows.
    const groupRates = [...memberRates.values()].flat();
    if (groupRates.length >= 4) {
      const groupMedian = median(groupRates);
      for (const [memberId, rates] of memberRates.entries()) {
        // Pair each rate with its independent window (same insertion order) so overlapping
        // repeats of one coarse jump cannot be counted as independent evidence.
        const windows = memberWindows.get(memberId) ?? [];
        windows.forEach((w, idx) => {
          w.anomalous = rates[idx] > groupMedian * 2.5;
        });
        const anomalousWindows = countIndependentWindows(
          windows.filter((w) => w.anomalous).map((w) => ({ start: w.start, end: w.end })),
        );
        // SPEC §5.2.2: >= 3 INDEPENDENT (non-overlapping, deduped by 15m bucket)
        // anomalous windows. Overlapping repeats of the same coarse 20% jump do not count.
        if (anomalousWindows < 3) continue;
        validRateWindows.add(`${memberId}|${poolId}`);
        const anomalous = rates.filter((r) => r > groupMedian * 2.5);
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
              `单人窗口掉池率连续 ${anomalousWindows} 个独立窗口高于组内中位数 2.5x`,
              JSON.stringify({
                member_median: Number(median(rates).toFixed(6)),
                group_median: Number(groupMedian.toFixed(6)),
                anomalous_windows: anomalousWindows,
                sampled_windows: anomalous.length,
              }),
              now,
            ],
          );
          newAuditEvents++;
        }
      }
    }
  }

  // Withdraw a previously open rate.underreport event when delayed backfill has made the
  // independent anomalous window streak disappear (SPEC §5.2.2 自动复核撤回).
  const openRates = await db.query<{ id: number; member_id: string; pool_id: string }>(
    `SELECT id, member_id, pool_id FROM audit_events
     WHERE event_type = 'rate.underreport' AND status = 'open' AND created_at >= ?`,
    [since],
  );
  for (const ev of openRates) {
    if (!validRateWindows.has(`${ev.member_id}|${ev.pool_id}`)) {
      await db.execute(`UPDATE audit_events SET status = 'resolved_by_backfill' WHERE id = ?`, [
        ev.id,
      ]);
      resolvedByBackfill++;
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

  // Check active admin waiver
  const waiver = await db.queryOne<{ id: number }>(
    `SELECT id FROM guardrail_overrides
     WHERE member_id = ? AND override_type IN ('admin_waiver', 'burst_confirm') AND expires_at > ?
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
            p.pool_id AS pool_family,
            ${WEIGHTED_USAGE_AGGREGATE_SQL} AS weighted_cost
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
    heavy_models: [...HEAVY_MODELS],
    updated_at: now,
  };
}

function median(values: number[]): number {
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 0 ? (sorted[mid - 1] + sorted[mid]) / 2 : sorted[mid];
}
