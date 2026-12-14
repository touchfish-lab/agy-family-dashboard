import { existsSync, readFileSync, statSync } from 'node:fs';
import { extname, join, resolve, sep } from 'node:path';
import { serve } from '@hono/node-server';
import { getConnInfo } from '@hono/node-server/conninfo';
import { compress } from 'hono/compress';
import { secureHeaders } from 'hono/secure-headers';
import { createApp, runScheduledMaintenance } from '@agyfd/server-core';
import { NodeSqliteDriver } from './sqlite-driver.js';

const PORT = parseInt(process.env.PORT ?? '8787', 10);
const HOST = process.env.HOST ?? '127.0.0.1';
const DB_PATH = process.env.AGYFD_DB_PATH ?? './data/agyfd.db';
const ADMIN_KEY = process.env.AGYFD_ADMIN_KEY ?? '';
const PUBLIC_BASE_URL = process.env.PUBLIC_BASE_URL;
const TRUST_CF_ACCESS_HEADER = process.env.TRUST_CF_ACCESS_HEADER === 'true';
const CF_ACCESS_TEAM_DOMAIN = process.env.CF_ACCESS_TEAM_DOMAIN;
const CF_ACCESS_AUD = process.env.CF_ACCESS_AUD;
const STATIC_DIR = resolve(process.env.AGYFD_WEB_DIR ?? join(import.meta.dirname, '../../web/dist'));
const STATIC_PREFIX = STATIC_DIR.endsWith(sep) ? STATIC_DIR : `${STATIC_DIR}${sep}`;
const BUILD_VERSION = process.env.AGYFD_BUILD_VERSION || '0.1.0';
const IS_MAIN_MODULE =
  process.argv[1] !== undefined && resolve(process.argv[1]) === new URL(import.meta.url).pathname;

if (!ADMIN_KEY) {
  console.warn('[agyfd] WARNING: AGYFD_ADMIN_KEY is not set; admin endpoints will reject requests.');
}

const DRIVER = new NodeSqliteDriver(IS_MAIN_MODULE ? DB_PATH : ':memory:');
const APP = createApp({
  db: DRIVER,
  adminKey: ADMIN_KEY,
  publicBaseUrl: PUBLIC_BASE_URL,
  trustCfAccessHeader: TRUST_CF_ACCESS_HEADER,
  cfAccessTeamDomain: CF_ACCESS_TEAM_DOMAIN,
  cfAccessAud: CF_ACCESS_AUD,
  // Rate limiting must key on the socket peer, never a client-supplied X-Forwarded-For /
  // CF-Connecting-IP header (any device could otherwise rotate its bucket at will).
  clientIp: (c): string => {
    try {
      return getConnInfo(c).remote.address ?? 'unknown';
    } catch {
      // `app.request()` in tests has no node-server ConnInfo bindings.
      return 'unknown';
    }
  },
  defer: (task) => {
    setImmediate(() => {
      void task().catch((err) =>
        console.error(JSON.stringify({ level: 'error', event: 'deferred_task', error_kind: errorKind(err) })),
      );
    });
  },
});

export { APP as app, DRIVER as driver, BUILD_VERSION as buildVersion };

interface RequestLog {
  level: 'info' | 'error' | 'warn';
  event: 'http_request';
  method: string;
  path: string;
  status: number;
  duration_ms: number;
  error_kind?: string;
}

function logRequest(fields: Omit<RequestLog, 'level' | 'event'>): void {
  const line = JSON.stringify({
    level: fields.status >= 500 ? 'error' : fields.status >= 400 ? 'warn' : 'info',
    event: 'http_request',
    ...fields,
  });
  if (fields.status >= 500) console.error(line);
  else console.log(line);
}

/** Error class/constructor name only: messages and stacks may embed tokens or payloads. */
function errorKind(err: unknown): string {
  if (err && typeof err === 'object' && 'name' in err && typeof err.name === 'string') {
    return err.name.slice(0, 64);
  }
  return 'UnknownError';
}

const MIME: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.json': 'application/json',
  '.ico': 'image/x-icon',
};

/**
 * Structured, secret-free request logging. Never logs bodies, headers, query strings,
 * Authorization/Cookie values or error stacks that may embed them — only method, path,
 * status and duration. Paths are logged but query strings (which carry login tickets) are not.
 */
APP.use('*', async (c, next) => {
  const started = Date.now();
  const method = c.req.method;
  const path = c.req.path;
  try {
    await next();
    logRequest({ method, path, status: c.res.status, duration_ms: Date.now() - started });
  } catch (err) {
    logRequest({ method, path, status: 500, duration_ms: Date.now() - started, error_kind: errorKind(err) });
    throw err;
  }
});
// `/api/*` middleware is always registered before the SPA catch-all below.
APP.use('*', secureHeaders({ xFrameOptions: 'SAMEORIGIN', referrerPolicy: 'strict-origin-when-cross-origin' }));
APP.use('*', compress());

// Unknown API paths must never be swallowed by the SPA catch-all (which returns index.html
// with 200). Return a JSON 404 so clients can distinguish "no such endpoint" from a redirect.
APP.all('/api/*', (c) => c.json({ error: 'not found' }, 404));

// Fingerprinted Vite assets are immutable; the SPA shell must never be cached (it references
// them). Only a successfully served, real asset gets the year-long immutable header — a missing
// hash must never be cached, or a mis-built deploy pins its 404 for a year.
APP.use('/assets/*', async (c, next) => {
  await next();
  if (c.res.status !== 200) {
    c.header('Cache-Control', 'no-store');
    return;
  }
  let decodedPath = c.req.path;
  try {
    decodedPath = decodeURIComponent(decodedPath);
  } catch {
    c.header('Cache-Control', 'no-store');
    return;
  }
  const target = resolve(STATIC_DIR, `.${decodedPath}`);
  if (target.startsWith(STATIC_PREFIX) && existsSync(target) && statSync(target).isFile()) {
    c.header('Cache-Control', 'public, max-age=31536000, immutable');
  } else {
    c.header('Cache-Control', 'no-store');
  }
});
APP.use('*', async (c, next) => {
  await next();
  const contentType = c.res.headers.get('Content-Type') ?? '';
  if (contentType.startsWith('text/html')) {
    c.header('Cache-Control', 'no-store');
  }
});

// Serve compiled Vue SPA if present
APP.get('*', (c) => {
  if (!existsSync(STATIC_DIR)) {
    return c.text('agy-family-dashboard server running. Build apps/web to serve the UI.', 200);
  }
  let decodedPath = c.req.path === '/' ? '/index.html' : c.req.path;
  try {
    decodedPath = decodeURIComponent(decodedPath);
  } catch {
    return c.text('Bad Request', 400);
  }
  const target = resolve(STATIC_DIR, `.${decodedPath}`);
  if (
    (target === STATIC_DIR || target.startsWith(STATIC_PREFIX)) &&
    existsSync(target) &&
    statSync(target).isFile()
  ) {
    const ext = extname(target);
    return c.body(readFileSync(target), 200, {
      'Content-Type': MIME[ext] ?? 'application/octet-stream',
    });
  }
  if (c.req.path.startsWith('/assets/')) {
    return c.json({ error: 'not found' }, 404);
  }
  const fallback = join(STATIC_DIR, 'index.html');
  if (existsSync(fallback)) {
    return c.body(readFileSync(fallback), 200, { 'Content-Type': 'text/html; charset=utf-8' });
  }
  return c.text('Not Found', 404);
});

// Run periodic calibration & retention cleanup every 15 minutes
setInterval(() => {
  runScheduledMaintenance(DRIVER).catch((err) => {
    console.error(JSON.stringify({ level: 'error', event: 'scheduled_maintenance', error_kind: errorKind(err) }));
  });
}, 15 * 60 * 1000).unref();

if (IS_MAIN_MODULE) {
  serve({ fetch: APP.fetch, port: PORT, hostname: HOST }, () => {
    console.log(JSON.stringify({
      level: 'info',
      event: 'listening',
      host: HOST,
      port: PORT,
      version: BUILD_VERSION,
    }));
  });
}
