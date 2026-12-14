import { createApp, runScheduledMaintenance, type SqlDriver, type SqlStatement } from '@agyfd/server-core';

type ServerApp = ReturnType<typeof createApp>;

export interface Env {
  DB: D1Database;
  AGYFD_ADMIN_KEY: string;
  PUBLIC_BASE_URL?: string;
  TRUST_CF_ACCESS_HEADER?: string;
  CF_ACCESS_TEAM_DOMAIN?: string;
  CF_ACCESS_AUD?: string;
  AGYFD_BUILD_VERSION?: string;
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
    // D1 batch() is a single transaction and returns D1Result[] with per-statement meta. The
    // SqlDriver contract is Promise<void> (core awaits it for write durability only), so the
    // results are intentionally discarded here; `execute()` exposes `changes` for the few
    // conditional writes that need it. Awaiting the promise still surfaces any D1 error.
    await this.db.batch(prepared);
  }
}

interface AppEntry {
  key: string;
  app: ServerApp;
  driver: D1SqlDriver;
}

// Cache the Hono app, its schema-initialized promise AND its driver per D1 binding inside the
// Worker isolate: `initializeSchema` must NOT run 30+ D1 queries on every HTTP request, and the
// scheduled handler must share the same schema initialization as the fetch path.
const appCache = new WeakMap<D1Database, AppEntry>();

function getOrCreateApp(env: Env, ctx?: ExecutionContext): AppEntry {
  const cacheKey = `${env.AGYFD_ADMIN_KEY ?? ''}|${env.PUBLIC_BASE_URL ?? ''}|${env.TRUST_CF_ACCESS_HEADER ?? ''}|${env.CF_ACCESS_TEAM_DOMAIN ?? ''}|${env.CF_ACCESS_AUD ?? ''}|${env.AGYFD_BUILD_VERSION ?? ''}|${ctx ? 'fetch' : 'scheduled'}`;
  const cached = appCache.get(env.DB);
  if (cached && cached.key === cacheKey) {
    return cached;
  }
  const driver = new D1SqlDriver(env.DB);
  const app = createApp({
    db: driver,
    adminKey: env.AGYFD_ADMIN_KEY ?? '',
    publicBaseUrl: env.PUBLIC_BASE_URL,
    trustCfAccessHeader: env.TRUST_CF_ACCESS_HEADER === 'true',
    cfAccessTeamDomain: env.CF_ACCESS_TEAM_DOMAIN,
    cfAccessAud: env.CF_ACCESS_AUD,
    // CF-Connecting-IP is trustworthy ONLY at the edge, but a Worker can also be reached via
    // workers.dev (where the header is edge-injected) or invoked from a test harness. Returning
    // 'unknown' here means no client-controlled header can rotate the rate-limit bucket.
    clientIp: () => 'unknown',
    // The fetch path keeps the isolate alive for deferred webhook fanout with waitUntil.
    defer: ctx
      ? (task) => ctx.waitUntil(task())
      : (task) => {
          // Cron has no usable waitUntil; await the deferred work so it isn't dropped.
          void task().catch((err: unknown) => logError('deferred_task', 'dispatch', err));
        },
  });
  const entry: AppEntry = { key: cacheKey, app, driver };
  appCache.set(env.DB, entry);
  return entry;
}

/** Error kind only — messages/stacks may contain tokens, webhook URLs or payload fragments. */
function errorKind(err: unknown): string {
  return err && typeof err === 'object' && 'name' in err && typeof err.name === 'string'
    ? err.name.slice(0, 64)
    : 'UnknownError';
}

function logError(event: string, stage: string, err: unknown): void {
  console.error(JSON.stringify({ level: 'error', event, stage, error_kind: errorKind(err) }));
}

/** Force createApp's lazy schema promise without depending on any exported core internals. */
async function ensureSchema(entry: AppEntry, env: Env): Promise<void> {
  // `/api/health` sits behind the shared ensureSchema middleware. A single cheap request is
  // enough to trigger (and await) the once-only versioned migration for this app/driver.
  const res = await entry.app.request('/api/health', undefined, env);
  if (res.status !== 200) throw new Error('schema probe failed');
}

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname.startsWith('/api/')) {
      return getOrCreateApp(env, ctx).app.fetch(request, env, ctx);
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
    // Scheduled triggers have no usable ExecutionContext.waitUntil for deferred work: run
    // maintenance as a plain awaited sequence and report the exact failing stage.
    let stage = 'schema';
    try {
      const entry = getOrCreateApp(env);
      // Cron may be the first thing to run in an isolate; initialize schema once through the
      // cached app's schema promise (the same driver keyed by env.DB) before maintenance.
      await ensureSchema(entry, env);
      stage = 'maintenance';
      await runScheduledMaintenance(entry.driver);
    } catch (err) {
      logError('scheduled_maintenance', stage, err);
      throw err;
    }
  },
};
