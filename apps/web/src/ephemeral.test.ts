import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { MAX_SECRET_DISPLAY_MS, secretDisplayMs } from './ephemeral.ts';

describe('one-time secret display window', () => {
  it('caps display time and never exceeds the server-side expiry', () => {
    assert.equal(secretDisplayMs(900), MAX_SECRET_DISPLAY_MS);
    assert.equal(secretDisplayMs(300), MAX_SECRET_DISPLAY_MS);
    assert.equal(secretDisplayMs(10), 10_000);
    assert.equal(secretDisplayMs(0), MAX_SECRET_DISPLAY_MS);
    assert.equal(secretDisplayMs(undefined), MAX_SECRET_DISPLAY_MS);
    assert.equal(secretDisplayMs('900'), MAX_SECRET_DISPLAY_MS);
    assert.equal(secretDisplayMs(NaN), MAX_SECRET_DISPLAY_MS);
    assert.equal(secretDisplayMs(Infinity), MAX_SECRET_DISPLAY_MS);
    assert.equal(secretDisplayMs(-3), MAX_SECRET_DISPLAY_MS);
  });

  it('respects a smaller cap and rejects non-finite results', () => {
    assert.equal(secretDisplayMs(900, 5_000), 5_000);
    assert.equal(secretDisplayMs(2, 5_000), 2_000);
    assert.equal(secretDisplayMs(900, 0), 0);
    assert.ok(Number.isFinite(secretDisplayMs(900, MAX_SECRET_DISPLAY_MS)));
  });
});
