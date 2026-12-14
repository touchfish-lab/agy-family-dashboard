# agy-family-dashboard

Zero-runtime Win / macOS / Linux (`musl`) & SSH Host usage collector + calibrated dashboard for Google AI Pro / Ultra Antigravity family groups.

> Detailed architecture & security spec: [SPEC.md](./SPEC.md)

## Highlights

- **Zero-Runtime Rust Collector (`agyfd`)**: Single static binary across Windows, macOS, and Linux (`musl`). Reads `~/.gemini/antigravity*/conversations/*.db` (+ `.db-wal` via safe private-copy fallback when `-shm` is absent) with **0% API interception** and **strict allowlist outbound JSON**.
- **SSH Host Native Support**: Desktop App `SSH Host` remote Linux machines run the exact same `agyfd` binary & 10-minute `systemd --user` / `crontab` timer as any ordinary device under a member's account.
- **Persistent Local Ledger + Server-Side Unified Pricing**: Clients track `<cascade_id>:<response_id>` in local `ledger.db` (preventing same-window delete loss or column tearing) and report pure token counts per 15-minute bucket split by `standard` vs `gt200k` total context (`input + cache_write + cache_read >= 200k`). The server computes costs from versioned `pricing_rules` and can recompute historical `unpriced` placeholders anytime.
- **Dual-Mode Quota & Account Probing**: Probes local `language_server` Connect-RPC (cmdline `--csrf_token` + `ANTIGRAVITY_SERVER_CSRF_TOKEN` env) and falls back to sandboxed `agy -p /usage --output-format json` (`AGY_CLI_DISABLE_AUTO_UPDATE=true`, `disabled: true` bucket aware).
- **0-Token `/afd` Slash Commands & 3-Tier Soft Guardrail**: Integrates non-destructively into `~/.gemini/config/hooks.json` (`PreInvocation` inline `user_markdown` rendering + non-blocking detached `Stop` sync).
- **Dual Backend + 7-Tab Vue 3 / ECharts Dashboard**: Deploy on **Cloudflare Workers + D1** or self-host via **Docker / Node.js 22 `node:sqlite`**. Includes dark/light theme and **partial** Chinese/English i18n (the `EN (partial)` toggle covers navigation, settings and the guide; many labels/toasts remain Chinese), Feishu / WeCom / DingTalk / Telegram / Discord webhooks, and admin alert-channel reconfiguration via `PATCH /api/v1/admin/alerts/:id`. One-time invite codes/commands are removed from the DOM after at most 60 seconds (or an explicit dismissal / tab change / logout).

## Quick Start

### 1. Local Self-Host (Docker Compose)

```bash
cp .env.example .env
# Edit .env: set a strong AGYFD_ADMIN_KEY (openssl rand -hex 24).
# Leave PUBLIC_BASE_URL commented out for plain-http loopback; enable it only behind TLS.
docker compose up -d
```

Open `http://127.0.0.1:8787/` and sign in with your `AGYFD_ADMIN_KEY`. A demo/preview query flag does not exist; all dashboard views require an authenticated session.

### 2. Cloudflare Workers + D1

`wrangler` is pinned in the root devDependencies, so use `pnpm exec` instead of `npx` (and no global install).

```bash
pnpm install
pnpm build                       # builds apps/worker/dist/index.js and apps/web/dist
cp wrangler.example.jsonc wrangler.jsonc
# Create D1 DB and paste database_id into wrangler.jsonc; set PUBLIC_BASE_URL to your HTTPS origin
pnpm exec wrangler d1 create agy-family-dashboard
pnpm exec wrangler secret put AGYFD_ADMIN_KEY
pnpm exec wrangler deploy --dry-run -c wrangler.jsonc   # CI runs this against wrangler.example.jsonc
pnpm exec wrangler deploy
```

`wrangler.jsonc` points `main` at the built `apps/worker/dist/index.js`, so rerun `pnpm build` before every deploy. Secrets (`AGYFD_ADMIN_KEY`) are not in `.env`.

### 3. Build & Run Rust Collector (`agyfd`)

```bash
cargo build --release --bin agyfd
./target/release/agyfd join "agyfd://join?server=https://your-server&code=ONETIME_CODE"
./target/release/agyfd status
./target/release/agyfd audit
```

### 4. Install a released binary + docs

`scripts/install.sh` (Unix) and `scripts/install.ps1` (Windows) download the matching release asset, **require** its `.sha256` sidecar, refuse to install on mismatch or a missing checksum tool, then run `agyfd join` with `--join` if supplied:

```bash
# Unix: optional --join performs the one-time join immediately after install
curl -fsSL https://raw.githubusercontent.com/touchfish-lab/agy-family-dashboard/main/scripts/install.sh \
  | sh -s -- --join "agyfd://join?server=https://your-server&code=ONETIME_CODE"
# AGYFD_INSTALL_DIR overrides the default $HOME/.local/bin; AGYFD_VERSION=v0.1.0 pins a
# specific complete release if `latest` is ever published while assets are still uploading.
```

```powershell
# Windows PowerShell (install.ps1 has no --join flag yet; run join separately)
irm https://raw.githubusercontent.com/touchfish-lab/agy-family-dashboard/main/scripts/install.ps1 | iex
agyfd join "agyfd://join?server=https://your-server&code=ONETIME_CODE"
```

### VPS / TLS deployment

The GitHub Actions `deploy` job uploads a small prebuilt Node runtime bundle over SSH and runs it on the VPS at `127.0.0.1:8787` behind your TLS-terminating reverse proxy:

1. Put `/opt/agy-family-dashboard/.env` on the host with a non-placeholder `AGYFD_ADMIN_KEY` (>= 24 chars) and `PUBLIC_BASE_URL=https://<your-domain>` (must be HTTPS and not `example.com`/localhost). The job validates these **before** removing the running container, and uses `--env-file` with an explicit `AGYFD_BUILD_VERSION` so `/api/health` reports the deployed build.
2. Terminate TLS at nginx/Caddy (or a Cloudflare Tunnel) and forward to `127.0.0.1:8787`. Because `PUBLIC_BASE_URL` is HTTPS, session cookies are issued with `Secure`, CSRF origins and invite/join URIs derive from that configured public origin, and never from the `Host` header. Set `X-Forwarded-Proto: https` at the proxy if your stack needs it.
3. Add the host key to `~/.ssh/known_hosts` and use `StrictHostKeyChecking=yes` for a hardened setup (`ssh-keyscan -H -p "$DEPLOY_PORT" "$DEPLOY_HOST" >> ~/.ssh/known_hosts`); the workflow currently uses `accept-new` on its ephemeral runner and notes this in a comment.
4. Rollout keeps the current image as `agy-family-dashboard:previous`, deploys the **digest-pinned** GHCR image built by `docker-image` via `docker compose pull && up -d` (no third in-CI Dockerfile), smoke-tests `GET /`, one hashed static asset, `POST /api/v1/auth/admin-login` (exact 401 + JSON), and `/api/health` (exact 200 + version), and restarts `:previous` if any check fails. The prebuilt slim runtime bundle is still built and smoke-tested in CI but is no longer a separate production image definition.

`AGYFD_BUILD_VERSION` is injected at build time (Docker `ARG`/`ENV`, Worker env var); `/api/health` returns it or `0.1.0`.

## Admin Operations

All admin endpoints require `X-Admin-Key: $AGYFD_ADMIN_KEY` (or an admin session cookie). Replace `https://agyfd.yourdomain.com` with your real HTTPS origin.

```bash
BASE=https://agyfd.yourdomain.com
KEY='X-Admin-Key: your-strong-admin-key'

# Calibration & audit (recomputes weighted cost recommendations and ghost-drop hints)
curl -fsS -X POST -H "$KEY" "$BASE/api/v1/admin/calibrate"

# Versioned pricing: effective_from is a unix second; gt200k rates default to 2x/2x/2x/1.5x
curl -fsS -X POST -H "$KEY" -H 'Content-Type: application/json' \
  -d '{"model_id":"gemini-4-neon","effective_from":0,"pool_id":"gemini","input_per_m_usd":2.5,"cache_write_per_m_usd":3.125,"cache_read_per_m_usd":0.25,"output_per_m_usd":15,"pool_weight_multiplier":1.5}' \
  "$BASE/api/v1/admin/pricing"    # recomputes all historical buckets for that model

# Settings (allowlisted keys only; min_client_version gates /sync with HTTP 426)
curl -fsS -X PUT -H "$KEY" -H 'Content-Type: application/json' \
  -d '{"min_client_version":"0.1.0","guardrail_mode":"enforce"}' "$BASE/api/v1/admin/settings"

# Temporary guardrail waiver (1..72 hours) and emergency session revocation
curl -fsS -X POST -H "$KEY" -H 'Content-Type: application/json' \
  -d '{"member_id":"mem_...","hours":6}' "$BASE/api/v1/admin/guardrail/waive"
curl -fsS -X POST -H "$KEY" "$BASE/api/v1/admin/sessions/revoke-all"

# Reconfigure an existing alert channel (allowlisted fields only; webhook URL is
# revalidated against the stored provider's official hostname allowlist). provider/id
# are immutable. Boolean notify_* flags, enabled, secret (string|null) and
# low_quota_threshold_pct (finite number, clamped to 1..99) are accepted.
curl -fsS -X PATCH -H "$KEY" -H 'Content-Type: application/json' \
  -d '{"name":"feishu-main","enabled":true,"notify_low_quota":false,"low_quota_threshold_pct":15,"webhook_url":"https://open.feishu.cn/open-apis/bot/v2/hook/..."}' \
  "$BASE/api/v1/admin/alerts/alrt_..."

# Partial diagnostic snapshot (NOT a restorable backup: 4 tables, buckets truncated to 5000,
# no family_salt); check truncated/total_buckets/schema_version before filing an issue
curl -fsS -H "$KEY" "$BASE/api/v1/admin/backup" > diagnostic-snapshot.json
```

Calibration **recommendations are advisory** — the server never automatically changes `pool_weight_multiplier`; `/api/v1/dashboard/audit` exposes them for human review. The diagnostic snapshot is **non-restorable**; there is no import/restore route.

## Development & Tests

```bash
# Rust unit tests + outbound privacy allowlist tests
cargo test --workspace --locked

# TypeScript build & end-to-end server integration tests
pnpm install
pnpm typecheck
pnpm build
pnpm test          # builds server-core first, so tests never run stale dist/
```

Current automated suite (Node's built-in runner, no extra test framework): TypeScript tests in `apps/server-core` (pricing + versioned migrations/SSRF/calibration + `solveNnls`/`countIndependentWindows`), `apps/server-node` (auth/sync hardening + admin alert PATCH integration + e2e flow), `apps/worker` (fake-D1 entrypoint) and `apps/web` (`api.ts` helpers + one-time secret TTL), plus Rust `#[test]` cases (18 `agyfd-cli` + 11 `agyfd-core`). `pnpm test:coverage` gates line/branch/function coverage; `pnpm typecheck:test` includes test files in typechecking. No full per-route integration or Canary-privacy matrix — see the "已实现/未实现范围" section in SPEC.md and the status-annotated backlog in REVIEW.md.

## License

MIT
