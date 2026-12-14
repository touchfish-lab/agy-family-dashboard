---
name: agy-family-dashboard
description: Deploy, invite family members (including Desktop App SSH Hosts), audit outbound privacy payloads, and reconcile Antigravity family quota usage with agyfd.
---

# agy-family-dashboard Operator Skill

Use this skill when the user wants to deploy `agy-family-dashboard`, invite a family member or remote SSH Host, audit what data leaves the machine, or check calibrated family quota usage.

## Quick Commands

1. **Check local status & SSH Host reminders**
   ```bash
   agyfd status
   ```
2. **Verify zero-privacy-leak payload**
   ```bash
   agyfd audit
   ```
3. **Force an immediate local scan & sync**
   ```bash
   agyfd sync
   ```
4. **Open the web dashboard via 5-minute single-use link**
   ```bash
   agyfd open
   ```
5. **Admin: Invite a member or bind a new SSH Host**
   ```bash
   agyfd admin invite "Alice" --email "alice@gmail.com" --share 16.67 \
     --server "https://agyfd.yourdomain.com" --admin-key "$AGYFD_ADMIN_KEY"
   ```
   Hand the returned 15-minute one-time `agyfd://join?...` URI to the member to run on both their laptop and any Antigravity SSH Host Linux machines.

## Deploy

Three supported deployment paths; all require a strong `AGYFD_ADMIN_KEY` (`openssl rand -hex 24`) and a real HTTPS `PUBLIC_BASE_URL` (never an `example.com` placeholder — session cookies derive `Secure` from it).

### Docker Compose (local self-host)

```bash
cp .env.example .env
# Edit .env: AGYFD_ADMIN_KEY and PUBLIC_BASE_URL
docker compose up -d --build
curl -fsS http://127.0.0.1:8787/api/health
```

There is no `?demo=1` preview mode; sign in with the admin key.

### Cloudflare Workers + D1

`wrangler` is pinned in the root devDependencies; use `pnpm exec wrangler`, never `npx`.

```bash
pnpm install && pnpm build
cp wrangler.example.jsonc wrangler.jsonc
# Edit wrangler.jsonc: database_id, PUBLIC_BASE_URL
pnpm exec wrangler d1 create agy-family-dashboard
pnpm exec wrangler secret put AGYFD_ADMIN_KEY
pnpm exec wrangler deploy --dry-run -c wrangler.jsonc
pnpm exec wrangler deploy
```

`main` points at the built `apps/worker/dist/index.js`, so rebuild before every deploy.

### VPS via GitHub Actions

The `deploy` job SSHes to the host and deploys the digest-pinned GHCR image built by `docker-image` via `docker compose pull && up -d` (no third in-CI Dockerfile). Prerequisites: `/opt/agy-family-dashboard/.env` with a >=24-char non-placeholder `AGYFD_ADMIN_KEY` and `https://<your-domain>` `PUBLIC_BASE_URL`, TLS terminated at nginx/Caddy or a Cloudflare Tunnel forwarding to `127.0.0.1:8787`, and the `DEPLOY_*` repository secrets. The job validates `.env` before touching the running container, tags the current image `:previous`, smoke-tests `GET /`, a hashed static asset, the admin-login auth endpoint (exact 401 JSON) and `/api/health` (exact 200 + version), and restarts `:previous` on failure. `AGYFD_BUILD_VERSION` is injected at build time and reported by `/api/health`. Add the host key to `known_hosts` (`ssh-keyscan -H -p "$DEPLOY_PORT" "$DEPLOY_HOST" >> ~/.ssh/known_hosts`) for `StrictHostKeyChecking=yes`.

### Admin operations (X-Admin-Key)

See README.md "Admin Operations" for the full curl set. Quick reference:

```bash
BASE=https://agyfd.yourdomain.com
curl -fsS -X POST -H "X-Admin-Key: $AGYFD_ADMIN_KEY" "$BASE/api/v1/admin/calibrate"
curl -fsS -H "X-Admin-Key: $AGYFD_ADMIN_KEY" "$BASE/api/v1/admin/backup" > diagnostic-snapshot.json
```

`/api/v1/admin/pricing` writes a versioned rule (`effective_from` unix second) and recomputes history; `/api/v1/admin/guardrail/waive` grants a 1–72h waiver; `/api/v1/admin/sessions/revoke-all` logs everyone out. Calibration recommendations from `/api/v1/dashboard/audit` are **advisory** and never auto-apply. The backup endpoint returns a partial, **non-restorable** diagnostic snapshot (`kind: diagnostic_snapshot`, `truncated`, `total_buckets`, `schema_version`, no `family_salt`).

### Install the collector binary

`scripts/install.sh` (Unix, optional `--join`) and `scripts/install.ps1` (Windows) enforce `.sha256` sidecar verification and refuse unverified binaries. `AGYFD_INSTALL_DIR` overrides the default `$HOME/.local/bin` on Unix. See README.md "Install a released binary + docs" for the exact commands.

## Chat Slash Commands (`/afd`)

When `agyfd` hooks are installed in `~/.gemini/config/hooks.json`, members can type `/afd`, `/afd 7d`, `/afd devices`, `/afd audit`, `/afd sync`, `/afd open`, or `/afd confirm-burst` directly in chat with **0 LLM tokens consumed**.
