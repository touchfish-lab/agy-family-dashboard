import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
// The Worker entrypoint builds to dist; `pnpm test` runs `pnpm build` first (CI does too).
import worker from '../dist/index.js';

/** Minimal fake D1: enough prepared-statement API for createApp's versioned migrations. */
function fakeD1() {
  const statements: string[] = [];
  const prepare = (sql: string) => ({
    bind: () => ({
      all: async () => ({ results: [] }),
      first: async () => null,
      run: async () => ({ meta: { changes: 0 } }),
      __sql: sql,
    }),
    __sql: sql,
  });
  const db = {
    prepare: (sql: string) => {
      statements.push(sql);
      return prepare(sql);
    },
    batch: async (prepared: Array<{ __sql: string }>) => {
      statements.push(...prepared.map((p) => p.__sql));
      return [];
    },
  };
  return { db, statements };
}

const env = () => ({
  DB: fakeD1().db,
  AGYFD_ADMIN_KEY: '{{SECRET_6k0uwb9s}}',
  PUBLIC_BASE_URL: 'https://fam.example.com',
});

const ctx = () => ({ waitUntil: () => {} }) as unknown as ExecutionContext;

describe('worker entrypoint', () => {
  it('routes /api/* to createApp and answers /api/health', async () => {
    const res = await worker.fetch(new Request('https://fam.example.com/api/health'), env(), ctx());
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('Cache-Control'), 'no-store');
    const body = (await res.json()) as { ok: boolean; version: string };
    assert.equal(body.ok, true);
    assert.ok(body.version.length > 0);
    assert.match(res.headers.get('X-Request-Id') ?? '', /^[0-9a-f-]{36}$/);
  });

  it('returns JSON 404 for unknown /api/* paths', async () => {
    const res = await worker.fetch(new Request('https://fam.example.com/api/v1/nope'), env(), ctx());
    assert.equal(res.status, 404);
    assert.equal(res.headers.get('Content-Type')?.includes('application/json'), true);
  });

  it('falls back to ASSETS with an index.html for non-API paths', async () => {
    const requested: string[] = [];
    const assets = {
      fetch: async (req: Request) => {
        requested.push(new URL(req.url).pathname);
        return new Response('fallback', { status: requested.length === 1 ? 404 : 200 });
      },
    };
    const res = await worker.fetch(
      new Request('https://fam.example.com/dashboard'),
      { ...env(), ASSETS: assets },
      ctx(),
    );
    assert.equal(res.status, 200);
    assert.equal(await res.text(), 'fallback');
    assert.deepEqual(requested, ['/dashboard', '/index.html']);
  });

  it('answers non-API paths with a text response when ASSETS is unbound', async () => {
    const res = await worker.fetch(new Request('https://fam.example.com/'), env(), ctx());
    assert.equal(res.status, 200);
    assert.match(await res.text(), /API Worker running/);
  });
});
