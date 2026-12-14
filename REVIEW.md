# agy-family-dashboard — 状态化 Review Backlog

早期全仓深度 Review（12 个审查视角 + 逐文件人工复核）去重后共 170 条问题（critical 12 / high 64 / medium 83 / low 11）。完整逐条表格已归档在 git 历史中（`git show HEAD:REVIEW.md`）；本文件只保留**仍未完成**的短 backlog，并标注已修复项的状态，避免把历史问题误读成现状。

## 状态图例

- `FIXED` — 已修复并有全套 CI 验证（`pnpm typecheck` · `pnpm build` · `pnpm test` · `pnpm typecheck:test` · `pnpm test:coverage` · `cargo fmt --check` · `cargo clippy --workspace --all-targets --locked -- -D warnings` · `cargo test --workspace --locked` · `git diff --check`）
- `OPEN` — 仍未完成，需按列明的下一步处理
- `DEFERRED` — 设计取舍或未实现范围，已在 SPEC.md「已实现 / 未实现范围」中如实记录

## 已修复（归档）

数据丢失（服务端 `acknowledged_buckets` 精确确认 + 客户端只清已确认脏桶）；认证（CF Access JWT 走 JWKS RS256 校验、撤销成员即失效 cookie、CSRF Origin 校验、ticket/join URI 不再取 Host 头）；隐私出境（生产路径 `sanitize_outbound_payload`、protobuf 模型名/probe pool_id/parser_health 白名单净化、禁止明文令牌与 30x 重放）；算账正确性（版本化计价 join 按 bucket 时间生效、成本钳制、disabled 池不再伪装 100%、external_exempt 不计费、burst_confirm 服务端生效）；数值/资源（token、cost、pricing、settings、reset_at、captured_at 有限性与上界、请求体上限、认证端点限流、维护任务清理过期表）；客户端（HMAC 密钥原子生成 + 账本 0600、dedup key 稳定化、uninstall 只删自建文件、crontab/systemd 路径转义、Windows SQLite URI）；CI/部署（release job checkout、移除破坏镜像的 `pnpm prune --prod`、替换已退役 macos-13、部署串行化、安装脚本强制 SHA256、部署回滚与冒烟测试、actions SHA pin、`Swatinem/rust-cache`、`--locked`、双架构 `:latest`、`.dockerignore`）；前端（请求时序、logout 数据清理、ResizeObserver、浅 watch、移除未经认证的 `?demo=1`）；schema 版本化迁移与索引；依赖升级与 catalog；文档事实性（Workers 快速上手、`pnpm exec wrangler`、测试数量、已实现/未实现范围、VPS/TLS 说明、install 脚本、SKILL.md Deploy、CI Canary 步骤名）。

## 集成修复轮

发布原子性（draft release → 上传 → 校验 → 发布 + 安装器 `AGYFD_VERSION` 版本固定）；单一生产镜像定义（Dockerfile/GHCR digest/`docker compose pull && up -d`）；CLI 校验服务端返回的 ticket URL origin；D1 条件写用存在性 SELECT 复核；`/api/v1/sync` 恢复 body `client_version` 回退、保留原始时钟钳制窗口；模型/池标识基数与四个官方池白名单；请求 ID 不可伪造、`onError` 只记 error_kind；Worker 不信任 `CF-Connecting-IP`；静态资源 404 不再 immutable 缓存；定价种子/管理端共享 gt200k 公式与加权 SQL 常量；`NodeSqliteDriver` 有界语句缓存；部署 smoke 断言精确 HTTP 状态与 JSON 片段；`cargo fmt --check`、Windows `cargo check`、覆盖率门禁、测试文件类型检查、`wrangler deploy --dry-run`、web/worker 单测；管理员运维 runbook 与文档计数校正。

## 收尾修复轮

`PATCH /api/v1/admin/alerts/:id` 告警通道重配置（严格字段白名单；`provider`/`id`/`created_at` 不可变；显式或库中 webhook URL 一律按**已存 provider** 重新走 `validateWebhookUrl`；布尔/有限数值/字符串类型校验与 `low_quota_threshold_pct` 钳制）；一次性邀请码/入组命令不再无限期留在 DOM（60 秒上限且不超过服务端 `expires_in`、显式隐藏按钮、切换 Tab / 退出登录 / 会话失效立即清空），`apps/web/src/ephemeral.test.ts` 覆盖 TTL 计算；英文切换明确标注 `EN (partial)` 而非暗示完整翻译。ECharts 懒加载与 a11y 标记保持不变。

## 集成复修轮（FIXED 归档）

| 状态 | 位置 | 修复内容与验证 |
| --- | --- | --- |
| FIXED | `crates/agyfd-cli/src/hooks.rs` / `sync.rs` | `PreInvocation` 为纯 `pre_invocation_decision`（只做有界 `kv_state` 读），`/afd sync` / `confirm-burst` 不再 spawn/发网络，`refresh_window_summary` 只在 `run_sync` 里跑 GROUP BY；有界 + stale 标签渲染。单测覆盖无网络/无账本/无 spawn 路径。 |
| FIXED | `crates/agyfd-cli/src/probe.rs` | `danger_accept_invalid_certs(true)` 仅存在于 loopback 专用 client（`https_only` + `no_proxy` + 禁重定向），URL 主机保持 `127.0.0.1`（Host/SNI 与 SPEC §3.4 一致）；`verify_language_server_port` 要求 `Connect-Protocol-Version: 1` + `application/json` 对象体，拒绝 HTML/标量/Connect error；只探测 loopback-bound 端口；macOS `ps -axo pid,uid,args`、Windows `GetOwner().User` 同用户过滤，lsof/netstat 地址只接受回环/通配。单测覆盖主机、scope、shape、解析。 |
| FIXED | `crates/agyfd-cli/src/scheduler.rs` / `main.rs` | `crontab -l` 区分 `NoCrontab`/`Content`/`Failed`，真实错误拒绝重写；重写前写 0700 目录 / 0600 逐字备份（空 crontab 不建文件、最多 3 份轮转、失败信息带备份路径），`remove` 复用 `write_crontab` 并校验 `wait().success()`；`agyfd uninstall` 清除自建备份。单测覆盖分类、权限、轮转与清除。 |
| FIXED | `apps/server-core/src/calibration.ts` | 有界 Lawson–Hanson `solveNnls` + `countIndependentWindows`（15m 桶非重叠窗口）、四个 `OFFICIAL_QUOTA_POOLS` 带 5h reset 边界、`rate.underreport` 需 ≥3 独立异常窗口且延迟补传自动撤回、离群值需 ≥2 台其他设备；`apps/server-core/src/core-support.test.ts` 补 `solveNnls` / `countIndependentWindows` 单测。 |
| FIXED | `crates/agyfd-cli/src/sync.rs` / `crates/agyfd-core/src/ledger.rs` | 队列策略 48 次 / 7d TTL / 50 行 + `queue_discarded_count`（`agyfd status` 展示），CLI 对 24h 以上 `sent_at` 快照丢弃；`SyncError::Protocol` + `classify_success_body` 使 200 非 JSON/非对象/未知形状成为永久错误；`discover_conversation_dbs_outcome.errors` 计入 `parser_health.parse_error_count`。单测覆盖分类、队列过期与发现错误。 |
| FIXED | `crates/agyfd-core/src/protobuf.rs` / `scanner.rs` | `ProtoError` 显式变体、10 字节 varint / 4096 字段 / 4096 packed varint / 4 层深度上限、全链路 `?` 传播；时间戳恢复链不再用最新 step 时间兜底；`optional_drift_count` 让损坏的 timing/kv 兄弟字段计入 `parse_errors` 但**不丢** `usage_stats` 的可计费 Token（单测验证）。`mtime_ns` 时钟错误不再退化为 0，`read_dir` 错误上抛，`immutable=1` / WAL-copy 分支有针对性单测。 |
| FIXED | `apps/server-core/src/app.ts` / `apps/web/src/App.vue` / `apps/server-node/src/hardening.test.ts` | PATCH 可在看板内联编辑（不发送不可变字段），POST 的 `low_quota_threshold_pct` 也做整数钳制；`hardening.test.ts` 新增 5 个 PATCH 集成用例：白名单字段 + 钳制/不可变性、SSRF/lookalike/跨 provider URL、坏类型/未知 id、admin key + CSRF Origin、库中旧 URL 规范化与拒绝「洗白」，并用 `SELECT *` 复核。 |
| FIXED | `.github/workflows/ci.yml` | Windows-only Job Object 代码在 `windows-latest` 原生 MSVC job 中以 `cargo check --locked --target x86_64-pc-windows-msvc` 覆盖（Linux 跨编译缺 `lib.exe`）。 |

## 未完成 Backlog

| 状态 | 级别 | 位置 | 待办 |
| --- | --- | --- | --- |
| DEFERRED | MEDIUM | `apps/server-core/src/calibration.ts` (SPEC §5.2.2) | 多人共享池跳变的多成员混合窗口归因与滑动中位数高精度浮点读数尚未实现：NNLS 目前只用于单人 ≥2 模型且已识别/收敛的设计，系数为相对建议值。「如何在成员间分摊一次共享池下跌」需产品决策与 schema/报告变更。 |
| DEFERRED | MEDIUM | `apps/web/src/App.vue` | 英文模式为**部分覆盖**（导航/设置/指南与部分提示；`EN (partial)` 如实标注），其余可见字面量/toast 的 `i18n` 全量化与单文件组件拆分均为范围决策，本轮不处理。 |
| DEFERRED | — | `?demo=1` 演示模式 | 已移除；不计划恢复。 |
| DEFERRED | — | 完整可恢复备份 | `GET /api/v1/admin/backup` 明确为部分**诊断快照**（`restorable:false`、`truncated`、`schema_version`）；完整导出/导入为范围决策。 |
| DEFERRED | — | Rust 依赖大版本升级 | `rusqlite 0.44` / `reqwest 0.13` / `dirs 7` 需在独立 PR 中分阶段升级，当前 `--locked` 构建与 host/Windows `cargo check` 均通过。 |
| DEFERRED | — | 逐路由集成测试矩阵 / 完整 Canary 隐私矩阵 | 当前是核心路由集成 + 关键单测 + 覆盖率门禁，非全路由/全 Canary 矩阵；如需宣称全覆盖需补齐。 |
