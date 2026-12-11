import type { SqlDriver } from './db.js';

export interface PricingRule {
  model_id: string;
  effective_from: number;
  pool_id: string;
  input_per_m_micro_usd: number;
  cache_write_per_m_micro_usd: number;
  cache_read_per_m_micro_usd: number;
  output_per_m_micro_usd: number;
  input_gt200k_per_m_micro_usd: number;
  cache_write_gt200k_per_m_micro_usd: number;
  cache_read_gt200k_per_m_micro_usd: number;
  output_gt200k_per_m_micro_usd: number;
  pool_weight_multiplier: number;
  source_note: string | null;
}

/**
 * SQL subquery yielding the latest effective pricing rule per model_id (supports versioned pricing_rules).
 */
export const LATEST_PRICING_JOIN_SQL = `LEFT JOIN (
  SELECT pr.model_id, pr.pool_id, pr.pool_weight_multiplier
  FROM pricing_rules pr
  INNER JOIN (
    SELECT model_id, MAX(effective_from) AS max_eff
    FROM pricing_rules
    GROUP BY model_id
  ) latest_pr ON latest_pr.model_id = pr.model_id AND latest_pr.max_eff = pr.effective_from
) p ON p.model_id = u.model_id`;

export interface TokenCounts {
  input_tokens: number;
  cache_write_tokens: number;
  cache_read_tokens: number;
  thinking_tokens: number;
  output_tokens: number;
  context_tier: string;
}

/**
 * Computes integer micro-USD cost on the server using the model's standard or >=200k tier rates.
 * Thinking tokens are billed at the output token rate without double-counting response output tokens.
 */
export function computeCostMicroUsd(tokens: TokenCounts, rule: PricingRule): number {
  const isLong = tokens.context_tier === 'gt200k';
  const inputRate = isLong ? rule.input_gt200k_per_m_micro_usd : rule.input_per_m_micro_usd;
  const cacheWriteRate = isLong
    ? rule.cache_write_gt200k_per_m_micro_usd
    : rule.cache_write_per_m_micro_usd;
  const cacheReadRate = isLong
    ? rule.cache_read_gt200k_per_m_micro_usd
    : rule.cache_read_per_m_micro_usd;
  const outputRate = isLong ? rule.output_gt200k_per_m_micro_usd : rule.output_per_m_micro_usd;

  const totalOut = tokens.thinking_tokens + tokens.output_tokens;
  const cost =
    (tokens.input_tokens * inputRate +
      tokens.cache_write_tokens * cacheWriteRate +
      tokens.cache_read_tokens * cacheReadRate +
      totalOut * outputRate) /
    1_000_000;

  return Math.round(cost);
}

export async function findPricingRule(
  db: SqlDriver,
  modelId: string,
  atTimestamp: number,
): Promise<PricingRule | null> {
  return db.queryOne<PricingRule>(
    `SELECT * FROM pricing_rules
     WHERE model_id = ? AND effective_from <= ?
     ORDER BY effective_from DESC
     LIMIT 1`,
    [modelId, atTimestamp],
  );
}

/**
 * Recomputes all historical buckets for a given model (e.g. after pricing a newly discovered placeholder
 * or updating rates), cleanly bypassing any old high-watermark cost lock.
 */
export async function recomputeModelBuckets(db: SqlDriver, modelId: string): Promise<number> {
  const rows = await db.query<{
    device_id: string;
    bucket_15m: number;
    context_tier: string;
    input_tokens: number;
    cache_write_tokens: number;
    cache_read_tokens: number;
    thinking_tokens: number;
    output_tokens: number;
  }>(
    `SELECT device_id, bucket_15m, context_tier,
            input_tokens, cache_write_tokens, cache_read_tokens,
            thinking_tokens, output_tokens
     FROM usage_buckets_15m
     WHERE model_id = ?`,
    [modelId],
  );

  let updated = 0;
  const now = Math.floor(Date.now() / 1000);
  const statements = [];

  for (const r of rows) {
    const rule = await findPricingRule(db, modelId, r.bucket_15m);
    if (!rule) continue;
    const cost = computeCostMicroUsd(r, rule);
    statements.push({
      sql: `UPDATE usage_buckets_15m
            SET computed_cost_micro_usd = ?, pricing_status = 'priced', updated_at = ?
            WHERE device_id = ? AND bucket_15m = ? AND model_id = ? AND context_tier = ?`,
      params: [cost, now, r.device_id, r.bucket_15m, modelId, r.context_tier],
    });
    updated++;
  }

  if (statements.length > 0) {
    await db.batch(statements);
  }
  return updated;
}
