# agy-family-dashboard

Zero-runtime Win / macOS / Linux (`musl`) & SSH Host usage collector + calibrated dashboard for Google AI Pro / Ultra Antigravity family groups.

> Detailed architecture & security spec: [SPEC.md](./SPEC.md)

## Highlights

- **Zero-Runtime Rust Collector (`agyfd`)**: Single static binary across Windows, macOS, and Linux (`musl`). Reads `~/.gemini/antigravity*/conversations/*.db` (+ `.db-wal` via safe private-copy fallback when `-shm` is absent) with **0% API interception** and **strict allowlist outbound JSON**.
- **SSH Host Native Support**: Desktop App `SSH Host` remote Linux machines run the exact same `agyfd` binary & 10-minute `systemd --user` / `crontab` timer as any ordinary device under a member's account.
- **Persistent Local Ledger + Server-Side Unified Pricing**: Clients track `<cascade_id>:<response_id>` in local `ledger.db` (preventing same-window delete loss or column tearing) and report pure token counts per 15-minute bucket split by `standard` vs `gt200k` total context (`input + cache_write + cache_read >= 200k`). The server computes costs from versioned `pricing_rules` and can recompute historical `unpriced` placeholders anytime.
- **Dual-Mode Quota & Account Probing**: Probes local `language_server` Connect-RPC (cmdline `--csrf_token` + `ANTIGRAVITY_SERVER_CSRF_TOKEN` env) and falls back to sandboxed `agy -p /usage --output-format json` (`AGY_CLI_DISABLE_AUTO_UPDATE=true`, `disabled: true` bucket aware).
- **0-Token `/afd` Slash Commands & 3-Tier Soft Guardrail**: Integrates non-destructively into `~/.gemini/config/hooks.json` (`PreInvocation` inline `user_markdown` rendering + non-blocking detached `Stop` sync).
- **Dual Backend + 6-View Vue 3 / ECharts Dashboard**: Deploy free on **Cloudflare Workers + D1** or self-host via **Docker / Node.js 22 `node:sqlite`**. Includes `?demo=1` preview mode, dark/light theme, Chinese/English i18n, and Feishu / WeCom / DingTalk / Telegram / Discord webhooks.

## Quick Start

### 1. Local Self-Host (Docker Compose)

```bash
cp .env.example .env
# Edit .env and set a strong AGYFD_ADMIN_KEY
docker compose up -d
```

Open `http://127.0.0.1:8787/?demo=1` to explore the 6-page dashboard immediately, or sign in with your `AGYFD_ADMIN_KEY`.

### 2. Cloudflare Workers + D1

```bash
pnpm install
pnpm build
cp wrangler.example.jsonc wrangler.jsonc
# Create D1 DB and paste database_id into wrangler.jsonc
npx wrangler secret put AGYFD_ADMIN_KEY
npx wrangler deploy
```

### 3. Build & Run Rust Collector (`agyfd`)

```bash
cargo build --release --bin agyfd
./target/release/agyfd join "agyfd://join?server=https://your-server&code=ONETIME_CODE"
./target/release/agyfd status
./target/release/agyfd audit
```

## Development & Tests

```bash
# Rust unit tests + Canary privacy firewall tests
cargo test --workspace

# TypeScript build & end-to-end server integration tests
pnpm install
pnpm build
pnpm test
```

## License

MIT
