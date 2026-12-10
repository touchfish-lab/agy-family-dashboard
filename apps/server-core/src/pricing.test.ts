import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { computeCostMicroUsd, type PricingRule } from './pricing.ts';

const SAMPLE_RULE: PricingRule = {
  model_id: 'gemini-4-neon',
  effective_from: 0,
  pool_id: 'gemini',
  input_per_m_micro_usd: 2_500_000,
  cache_write_per_m_micro_usd: 3_125_000,
  cache_read_per_m_micro_usd: 250_000,
  output_per_m_micro_usd: 15_000_000,
  input_gt200k_per_m_micro_usd: 5_000_000,
  cache_write_gt200k_per_m_micro_usd: 6_250_000,
  cache_read_gt200k_per_m_micro_usd: 500_000,
  output_gt200k_per_m_micro_usd: 22_500_000,
  pool_weight_multiplier: 1.5,
  source_note: 'test',
};

describe('server-core unified pricing', () => {
  it('computes standard context cost accurately without double counting thinking + output', () => {
    const cost = computeCostMicroUsd(
      {
        input_tokens: 1_000_000,
        cache_write_tokens: 0,
        cache_read_tokens: 1_000_000,
        thinking_tokens: 500_000,
        output_tokens: 500_000,
        context_tier: 'standard',
      },
      SAMPLE_RULE,
    );
    // $2.50 + $0.25 + $15.00 = $17.75 = 17_750_000 micro-USD
    assert.equal(cost, 17_750_000);
  });

  it('applies gt200k rates to input, cache_read, cache_write, and output', () => {
    const cost = computeCostMicroUsd(
      {
        input_tokens: 1_000_000,
        cache_write_tokens: 0,
        cache_read_tokens: 1_000_000,
        thinking_tokens: 500_000,
        output_tokens: 500_000,
        context_tier: 'gt200k',
      },
      SAMPLE_RULE,
    );
    // $5.00 + $0.50 + $22.50 = $28.00 = 28_000_000 micro-USD
    assert.equal(cost, 28_000_000);
  });
});
