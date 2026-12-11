import { createApp, runScheduledMaintenance, type SqlDriver, type SqlStatement } from '@agyfd/server-core';

type ServerApp = ReturnType<typeof createApp>;

export interface Env {
  DB: D1Database;
  AGYFD_ADMIN_KEY: string;
  PUBLIC_BASE_URL?: string;
  TRUST_CF_ACCESS_HEADER?: string;
  CF_ACCESS_TEAM_DOMAIN?: string;
  CF_ACCESS_AUD?: string;
  ASSETS?: Fetcher;
}

class D1SqlDriver implements SqlDriver {
  constructor(private readonly db: D1Database) {}

  async query<T = Record<string, unknown>>(sql: string, params: unknown[] = []): Promise<T[]> {
    const res = await this.db
      .prepare(sql)
      .bind(...params)
      .all<T>();
    return res.results ?? [];
  }

  async queryOne<T = Record<string, unknown>>(
    sql: string,
    params: unknown[] = [],
  ): Promise<T | null> {
    const res = await this.db
      .prepare(sql)
      .bind(...params)
      .first<T>();
    return res ?? null;
  }

  async execute(sql: string, params: unknown[] = []): Promise<{ changes: number }> {
    const res = await this.db
      .prepare(sql)
      .bind(...params)
      .run();
    return { changes: res.meta?.changes ?? 0 };
  }

  async batch(statements: SqlStatement[]): Promise<void> {
    if (statements.length === 0) return;
    const prepared = statements.map((s) => this.db.prepare(s.sql).bind(...(s.params ?? [])));
    await this.db.batch(prepared);
  }

  async exec(sql: string): Promise<void> {
    await this.db.exec(sql);
  }
}

// Cache Hono app (and its schema-initialized promise) per D1 binding inside the Worker isolate
// so `initializeSchema` does NOT run 30+ D1 queries on every single HTTP request.
const appCache = new WeakMap<D1Database, { key: string; app: ServerApp }>();

function getOrCreateApp(env: Env): ServerApp {
  const cacheKey = `${env.AGYFD_ADMIN_KEY ?? ''}|${env.PUBLIC_BASE_URL ?? ''}|${env.TRUST_CF_ACCESS_HEADER ?? ''}|${env.CF_ACCESS_TEAM_DOMAIN ?? ''}|${env.CF_ACCESS_AUD ?? ''}`;
  const cached = appCache.get(env.DB);
  if (cached && cached.key === cacheKey) {
    return cached.app;
  }
  const driver = new D1SqlDriver(env.DB);
  const app = createApp({
    db: driver,
    adminKey: env.AGYFD_ADMIN_KEY ?? '',
    publicBaseUrl: env.PUBLIC_BASE_URL,
    trustCfAccessHeader: env.TRUST_CF_ACCESS_HEADER === 'true',
    cfAccessTeamDomain: env.CF_ACCESS_TEAM_DOMAIN,
    cfAccessAud: env.CF_ACCESS_AUD,
  });
  appCache.set(env.DB, { key: cacheKey, app });
  return app;
}

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname.startsWith('/api/')) {
      return getOrCreateApp(env).fetch(request, env, ctx);
    }

    if (env.ASSETS) {
      const assetResp = await env.ASSETS.fetch(request);
      if (assetResp.status !== 404) return assetResp;
      return env.ASSETS.fetch(new Request(new URL('/index.html', request.url), request));
    }

    return new Response('agy-family-dashboard API Worker running. Deploy static assets or access /api/health.', {
      status: 200,
    });
  },

  async scheduled(_controller: ScheduledController, env: Env, _ctx: ExecutionContext): Promise<void> {
    const driver = new D1SqlDriver(env.DB);
    await runScheduledMaintenance(driver);
  },
};
