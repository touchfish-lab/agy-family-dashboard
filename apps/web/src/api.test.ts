import { describe, it, mock } from 'node:test';
import assert from 'node:assert/strict';
import { ApiError, apiFetch, formatAgo, formatCountdown, formatTokens, num } from './api.ts';

function jsonResponse(body: unknown, init: ResponseInit = {}): Response {
  return new Response(JSON.stringify(body), {
    ...init,
    headers: { 'Content-Type': 'application/json', ...(init.headers ?? {}) },
  });
}

describe('web api.ts helpers', () => {
  it('coerces only finite values and formats tokens/countdowns', () => {
    assert.equal(num('12.5'), 12.5);
    assert.equal(num(Infinity, 7), 7);
    assert.equal(num(NaN, 3), 3);
    assert.equal(num({}, 4), 4);
    assert.equal(formatTokens(2_500_000), '2.50M');
    assert.equal(formatTokens(1_500_000_000), '1.50B');
    assert.equal(formatTokens(undefined as unknown as number), '0');
    assert.equal(formatCountdown(null), '--');
    assert.equal(formatAgo(null), '--');
    assert.match(formatAgo(Math.floor(Date.now() / 1000) - 90), /^1m ago$/);
  });

  it('parses a JSON success response and sets credentials', async () => {
    const fetchMock = mock.method(globalThis, 'fetch', async (_path: string, init?: RequestInit) => {
      assert.equal(init?.credentials, 'include');
      return jsonResponse({ ok: true });
    });
    try {
      assert.deepEqual(await apiFetch<{ ok: boolean }>('/api/health'), { ok: true });
      assert.equal(fetchMock.mock.callCount(), 1);
    } finally {
      fetchMock.mock.restore();
    }
  });

  it('rejects HTML and non-JSON success bodies with a typed ApiError', async () => {
    const fetchMock = mock.method(globalThis, 'fetch', async () =>
      new Response('<!doctype html><html>oops</html>', {
        status: 200, headers: { 'Content-Type': 'text/html' },
      }));
    try {
      await assert.rejects(
        apiFetch('/api/v1/dashboard/overview'),
        (err: unknown) => err instanceof ApiError && err.status === 200 && /HTML response/.test(err.message),
      );
    } finally {
      fetchMock.mock.restore();
    }
  });

  it('preserves status and JSON error detail on failure', async () => {
    const fetchMock = mock.method(globalThis, 'fetch', async () =>
      jsonResponse({ error: 'invalid admin key' }, { status: 401 }));
    try {
      await assert.rejects(
        apiFetch('/api/v1/auth/admin-login'),
        (err: unknown) => err instanceof ApiError && err.status === 401 && err.body === 'invalid admin key',
      );
    } finally {
      fetchMock.mock.restore();
    }
  });

  it('treats 204 and empty bodies as undefined', async () => {
    const fetchMock = mock.method(globalThis, 'fetch', async () =>
      new Response(null, { status: 204 }));
    try {
      assert.equal(await apiFetch('/api/v1/auth/logout', { method: 'POST' }), undefined);
    } finally {
      fetchMock.mock.restore();
    }
  });
});
