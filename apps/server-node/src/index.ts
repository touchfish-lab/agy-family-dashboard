import { existsSync, readFileSync, statSync } from 'node:fs';
import { extname, join, resolve, sep } from 'node:path';
import { serve } from '@hono/node-server';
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

if (!ADMIN_KEY) {
  console.warn('[agyfd] WARNING: AGYFD_ADMIN_KEY is not set; admin endpoints will reject requests.');
}

const driver = new NodeSqliteDriver(DB_PATH);
const app = createApp({
  db: driver,
  adminKey: ADMIN_KEY,
  publicBaseUrl: PUBLIC_BASE_URL,
  trustCfAccessHeader: TRUST_CF_ACCESS_HEADER,
  cfAccessTeamDomain: CF_ACCESS_TEAM_DOMAIN,
  cfAccessAud: CF_ACCESS_AUD,
});

const MIME: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.json': 'application/json',
  '.ico': 'image/x-icon',
};

// Serve compiled Vue SPA if present
app.get('*', (c) => {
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
  const fallback = join(STATIC_DIR, 'index.html');
  if (existsSync(fallback)) {
    return c.body(readFileSync(fallback), 200, { 'Content-Type': 'text/html; charset=utf-8' });
  }
  return c.text('Not Found', 404);
});

// Run periodic calibration & retention cleanup every 15 minutes
setInterval(() => {
  runScheduledMaintenance(driver).catch((err) => {
    console.error('[agyfd] scheduled maintenance error:', err);
  });
}, 15 * 60 * 1000).unref();

serve({ fetch: app.fetch, port: PORT, hostname: HOST }, () => {
  console.log(`[agyfd] Server listening on http://${HOST}:${PORT} (db: ${DB_PATH})`);
});
