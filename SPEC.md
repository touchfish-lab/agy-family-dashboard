# agy-family-dashboard 技术架构与实施方案 (SPEC.md v2)

- **目标仓库**：`https://github.com/touchfish-lab/agy-family-dashboard`
- **客户端二进制 / CLI 命令**：`agyfd`
- **IDE / Desktop App / CLI 斜杠指令**：`/afd`（通过 `hooks.json` `PreInvocation` 原生 `user_markdown` 0-Token 渲染）
- **支持平台**：macOS (`arm64` / `x64`)、Linux (`x64` / `arm64` `musl` 静态链接)、Windows (`x64`)
- **开源协议**：MIT License

---

## 1. 项目定位与融合设计目标

Google AI Pro / Ultra 家庭组（最多 6 人）共享 Antigravity（AGY）5 小时限额与 7 天周限额总池，官方客户端仅展示全组总剩余比例，缺乏分成员、分设备、分模型的透明账单。

`agy-family-dashboard` 融合社区代表项目的工程长板，并针对**三端混用（Desktop App `2.34+` / IDE / `agy` CLI `1.2.2+`）、App 连接 SSH Host 远端落盘、服务端统一计价与防误判校准**进行统一设计：

| 核心能力域 | 融合设计要点 |
| :--- | :--- |
| 客户端分发与运行时 | 纯 Rust 编译 Win / Mac / Linux (`musl`) 静态单文件 `agyfd`，本机与远端 Linux 免装 Node 22 直接运行 |
| 触发与同步链路 | `Stop` Hook 异步后台实时同步为主（不阻塞对话循环）+ 系统级 10 分钟定时任务兜底 + 本机单实例互斥锁 |
| 本地持久化账本与计价 | 客户端本地 SQLite 持久化 `<cascade_id>:<response_id>` 已观测账本，防同小时删库丢增量与列间撕裂；按 **15 分钟时间桶 + 上下文阶梯 (`standard` / `gt200k`)** 上报纯 Token，服务端按版本化价格表统一计价并支持 `unpriced` 历史重算 |
| 新版配额与账号识别 | 优先探测同用户 `language_server`（命令行 `--csrf_token` + 环境变量 `ANTIGRAVITY_SERVER_CSRF_TOKEN` 双源提取，带 macOS Hardened Runtime 探测失败降级与 `127.0.0.1` 自签名证书隔离），回退 `agy -p /usage --output-format json` 安全沙盒（识别 `disabled: true` 失效 5h 桶） |
| 多设备与 SSH Host | 零特殊 SSH 协议：App 连接的联网 SSH Host 作为该成员名下一台普通 Linux 设备执行标准入组命令，由 10 分钟定时任务静默同步 |
| 防篡改与预算护栏 | 区分**硬审计**（服务端单调累计 + `session.wipe` + 跨跳变完整区间/多元回归 `rate.underreport` + 延迟宽限期幽灵交集）与**软护栏**（`PreInvocation` 三级预算软锁 + `hooks_active` 心跳可见） |

### 安全与零隐私红线

1. **绝不触碰请求链路与凭证转发**：100% 旁路只读采集，不拦截代理 API 请求、不修改官方签名二进制、绝不读取或上传 Google OAuth Refresh/Access Token。
2. **严格白名单出境**：离开采集机的字段仅限设备认证令牌、设备专属 HMAC 匿名会话里程数、UTC 15 分钟桶时间戳、归一化模型 ID、上下文阶梯标识 (`standard` | `gt200k`)、五类纯数值 Token 与轮次计数、账号归属状态与置信度、四档官方共享池剩余比例/禁用态/重置时间，以及解析器健康度计数（零 Prompt、零代码、零工作区路径、零明文邮箱）。
3. **随时可自证**：客户端内置 `agyfd audit`（与 `/afd audit`）打印最近一次实际发出的 JSON 载荷；生产出境路径使用 `sanitize_outbound_payload` 白名单净化，并由 Rust 单测覆盖隐私字段。CI 目前**没有**独立的 Canary 隐私阻断测试矩阵，也不覆盖本地离线队列与错误日志序列化通道——见 §6「已实现/未实现范围」。

---

## 2. 整体系统架构与 Monorepo 目录规划

```mermaid
flowchart LR
    subgraph Local["成员桌面机 (Win / macOS / Linux)"]
        DB1["~/.gemini/antigravity*/conversations/*.db (+ .db-wal)"]
        LS["Desktop App language_server (127.0.0.1 Connect-RPC)"]
        CLI["agy CLI 1.2.2+ (-p /usage --output-format json)"]
        HOOK["~/.gemini/config/hooks.json (PreInvocation / Stop)"]
        LEDGER["本地持久化账本 & 离线队列 SQLite"]
        AGENT["agyfd (单实例互斥锁 + 10min 定时兜底)"]
    end

    subgraph SSHHost["App 连接的 SSH Host (联网 Linux)"]
        RDB["~/.gemini/antigravity/conversations/*.db (+ .db-wal)"]
        RAGENT["同一份 Linux agyfd (systemd/cron 定时扫描)"]
    end

    subgraph Cloud["私有汇总后端 (Cloudflare Workers + D1 或 Docker Node SQLite)"]
        API["Hono API (白名单校验 / 版本门禁 426 / 统一计价)"]
        CAL["校准与审计引擎 (跨跳变区间拟合 / 宽限期幽灵归因)"]
        WEB["Vue 3 + ECharts 七页（7 个 Tab）响应式看板"]
        ALERT["告警推送 (飞书 / 企微 / 钉钉 / TG / Discord)"]
    end

    DB1 --> AGENT
    LS --> AGENT
    CLI --> AGENT
    HOOK <--> AGENT
    AGENT <--> LEDGER
    RDB --> RAGENT
    AGENT -- "HTTPS 批量同步脏 15m 桶" --> API
    RAGENT -- "HTTPS 批量同步脏 15m 桶" --> API
    API --> CAL
    CAL --> WEB
    CAL --> ALERT
```

### 仓库目录结构

```text
agy-family-dashboard/
├── Cargo.toml                      # Rust Workspace 根配置
├── package.json                    # 前端与服务端 Monorepo (pnpm workspaces)
├── SPEC.md                         # 本文档
├── wrangler.example.jsonc          # Cloudflare Workers + D1 部署模板
├── Dockerfile                      # 自托管多阶段构建镜像 (linux/amd64, linux/arm64)
├── docker-compose.yml              # VPS 一键部署编排
├── crates/
│   ├── agyfd-core/                 # 纯 Rust 核心库：多目录发现、WAL 副本安全只读、Protobuf 解码、本地账本、出境白名单测试
│   └── agyfd-cli/                  # agyfd CLI：入组、单实例锁、Hook 处理、配额探测、定时任务注册、离线同步
├── apps/
│   ├── server-core/                # TypeScript 共享后端：统一异步 Repo 抽象、Hono API、服务端计价、校准与审计、Webhook
│   ├── worker/                     # Cloudflare Workers + D1 + Cron Triggers 适配入口
│   ├── server-node/                # Node.js >= 22.13 内置 node:sqlite 自托管服务端入口
│   └── web/                        # Vue 3 + TypeScript + ECharts 七页（7 个 Tab）仪表盘 (明暗主题、中英双语)
└── skills/                         # 标准 Agent Skill (见 skills/agy-family-dashboard/SKILL.md)

注：`fixtures/` 目录未落地，合成 Protobuf / SQLite 测试样本内嵌于 Rust 单测。
```

---

## 3. 客户端底层采集规范 (`crates/agyfd-core` & `crates/agyfd-cli`)

### 3.1 多客户端会话目录发现、增量指纹与入组基准水位

默认以 `~/.gemini`（若设置了 `GEMINI_CLI_HOME` 则优先使用，支持 `extra_roots`）为根扫描：
1. `antigravity/conversations/*.db`（Desktop App 2.19+ 及 SSH Host 远端 `~/.antigravity-hub-server`）
2. `antigravity-cli/conversations/*.db`（终端 `agy` CLI）
3. `antigravity-ide/conversations/*.db` 与 `antigravity-acp/conversations/*.db`

**防坑与过滤规则**：
- **排除非历史库**：校验 `sqlite_master` 是否存在表 `gen_metadata`，自动跳过 `conversation_summaries.db`、`state.vscdb` 与备份目录。
- **跨平台增量指纹**：记录 `(path_hash, db_size, db_mtime_ns, wal_size, wal_mtime_ns)`（Unix 额外校验 `inode`，Windows 使用路径规范哈希/文件索引），未变化会话直接跳过。
- **首次入组基准水位 (`join_baseline_at`)**：`agyfd join` 时写入当前 UTC 时间戳作为默认采集下界（支持 `--backfill-hours <N>` 显式回溯），**绝不把成员入组前数月的个人陈年历史 `.db` 灌入家庭组账单**。

### 3.2 SQLite WAL 副本安全只读与 Protobuf 精确解码

- **彻底规避 WAL 缺少 `-shm` 的只读失败**：
  1. 若 `.db-wal` 存在且非空，且直接 `SQLITE_OPEN_READONLY` 因缺少 `-shm` 报 `SQLITE_CANTOPEN` / `SQLITE_READONLY`，**绝不回退 `immutable=1`**（否则会忽略 `-wal` 丢数据），而是将 `.db` 与 `.db-wal` 原子校验拷贝到 `0700` 临时目录后打开读取，用完立即删除，拷贝前后校验 `(size, mtime)` 防读写撕裂。
  2. 仅当确认不存在 `-wal` 文件时才允许使用 `mode=ro&immutable=1` 读取。遇到 `SQLITE_BUSY` 则跳过该库留待下一轮重试，绝不阻塞活跃会话。
- **实测验证的 `gen_metadata.data` Protobuf 线缆结构**：
  - 顶层消息：`Field 1` = `ChatModel`，`Field 2` = packed varint `step_indices`，`Field 4` = generation UUID。
  - `ChatModel`：
    - `Field 19`：显式模型名字符串（如 `gemini-4-neon`、`gemini-4-hydrogen`），**最高优先级模型名来源**。
    - `Field 20`：重复 `(key, value)` 元数据项，包含 `model_enum`（如 `MODEL_PLACEHOLDER_M532`）、`last_step_index`、`cascade_id`、`used_claude`、`used_non_gemini_model`。
    - `Field 3`：整型 `model_enum_id`（兜底映射为 `MODEL_PLACEHOLDER_M<id-1000>` 或保留原始编号）。
    - `Field 4` (`ModelUsageStats`)：
      - `Field 1`：`model_enum_id`
      - `Field 2`：`input_tokens`（未命中缓存的新鲜输入 Token）
      - `Field 3`：`total_output_tokens`（兜底总输出）
      - `Field 4`：`cache_write_tokens`
      - `Field 5`：`cache_read_tokens`
      - `Field 9`：`thinking_output_tokens`（绝不与 Field 10 重复相加）
      - `Field 10`：`response_output_tokens`（若 9 和 10 均缺失则回退 `Field 3`）
      - `Field 11`（回退 `Field 7`）：`response_id`，与 `<cascade_id>` 构成 `<cascade_id>:<response_id>` 全局幂等去重键。
- **长上下文阶梯准确判定**：
  - 单次生成记录的上下文阶梯按总输入上下文 `total_context = input_tokens + cache_write_tokens + cache_read_tokens` 判定：`< 200_000` 归入 `standard`，`>= 200_000` 归入 `gt200k`。
- **精确时间戳恢复链**：
  - 优先取 `ChatModel.Field 9` 中内嵌时间戳；若缺失则按 `ChatModel.Field 20["last_step_index"]` 或顶层 `Field 2` 首步索引查 `steps.metadata` 的 `Field 1.Field 1`（`google.protobuf.Timestamp.seconds`）。禁止使用 `.db` 文件 `mtime` 充当历史事件时间。
- **解析协议漂移自检**：
  - 若某批记录解析失败或出现 `turn_count > 0` 但全部 Token 为 0 的异常，客户端在心跳中上报 `parse_error_count` 与 `schema_warnings`，在看板告警提示协议变更。

### 3.3 本地持久化去重账本（解决同小时删库丢增量与列间撕裂）

客户端在本地状态目录（Linux `~/.local/share/agyfd`、macOS `~/Library/Application Support/agyfd`、Windows `%LOCALAPPDATA%\agyfd`，目录权限 `0700`）维护 `ledger.db`：
1. 表 `observed_turns(dedup_key PRIMARY KEY, bucket_15m, model_id, context_tier, input_tokens, cache_write_tokens, cache_read_tokens, thinking_tokens, output_tokens, account_mode, account_confidence, observed_at)`。
2. 每次扫描只把新发现的 `dedup_key` 写入 `observed_turns`，并标记对应 `(bucket_15m, model_id, context_tier)` 为脏桶。
3. 上报给服务端的桶汇总值始终由 `observed_turns` 中属于 `account_mode = 'family'` 的记录聚合得出——**即使成员删除刚跑完的 `.db` 文件并在同一时间段继续新建会话，本地账本依然保留已观测记录，新旧消耗正确累加，彻底消除列间撕裂与漏计**。
4. 同时在 `session_snapshots` 表记录活跃会话的 `session_hmac`（使用本机持久化随机密钥计算，权限 `0600`）与步数/Token 里程碑，供服务端检测批量删库 `session.wipe`。

### 3.4 新版双端配额采样与多号切换免计

1. **首选：本地 `language_server` Connect-RPC 探测**
   - 定位带 `--app_data_dir antigravity` 的同用户 `language_server` 进程（排除 IDE 扩展进程）。
   - **双源 CSRF 提取**：先查命令行 `--csrf_token` / `--extension_server_csrf_token`；若不存在（如新版 Linux/macOS Desktop App `2.34+` / `2.37+`），在 Linux 读取 `/proc/<pid>/environ`、在 macOS 尝试读取目标进程环境中的 `ANTIGRAVITY_SERVER_CSRF_TOKEN`（若因 macOS Hardened Runtime 权限被内核剥离，记录降级原因并平滑回退方案 2）。
   - 向 `https://127.0.0.1:<port>`（仅对回环地址放行本地自签名 TLS 证书）调用 `RetrieveUserQuotaSummary` 与 `GetUserStatus`，提取四档池余量及登录邮箱。
2. **次选：`agy` CLI `1.2.2+` 安全沙盒查询**
   - 独立 `0700` 临时目录下执行 `agy -p /usage --output-format json`，强制注入 `AGY_CLI_DISABLE_AUTO_UPDATE=true`。
   - **跨平台防弹窗与孤儿清理**：Unix 使用 `PATH` 拦截 `open`/`xdg-open` + `BROWSER` + `setsid`/`killpg` 进程组清理；Windows 先校验本地凭证存在性并使用 Win32 Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) 回收子进程。
   - **正确处理 `disabled: true` 桶**：实测当周池归零时，5h 池会返回 `disabled: true, remaining_fraction: 1`；客户端显式上报 `is_disabled = true`，服务端与看板将其展示为“受周池耗尽锁定”而非 100% 可用。
3. **多号切换免计与置信度标注**
   - 服务端下发家庭组固定盐 `family_salt` 及合法成员邮箱 `HMAC-SHA256(family_salt, lowercase(trim(email)))` 集合。
   - 在 `Stop` Hook（进程在线）时立即刷新 `last_known_account`（带 30 分钟 TTL）。定时扫描若进程已退出无法实时探测，则继承 TTL 内最近已知账号状态（`account_confidence = "inherited"`）；若超时未知，则遵循管理员配置的 `unknown_account_policy`（默认 `family`，标记 `account_confidence = "unknown"` 供审计识别），绝不静默黑盒丢失 SSH Host 最后一段消耗。

---

## 4. `hooks.json` 集成、`/afd` 指令集与三级预算软锁

经实测官方 `hooks.json` 协议（`~/.gemini/config/hooks.json`）：
- **所有 Hook 均同步执行且阻塞 Agent 循环**，因此必须遵守严格的性能红线：
  - `PreInvocation`：执行耗时 `< 30ms`，**纯读本地缓存文件**，绝不发起网络请求或扫库；入参直接包含 `lastUserInput` 与 `modelName`。
  - `Stop`：在 `< 10ms` 内以 detached 后台模式拉起 `agyfd sync --background` 并立刻返回 `{"decision": "allow"}`，绝不卡住用户下一轮输入。
- **本机单实例互斥锁**：`agyfd sync` 获取本地 `sync.lock`（Unix `flock` / Windows 互斥锁），避免 `Stop` Hook 与 10 分钟定时任务同时跑两份 `agy -p /usage`。
- **`/afd` 零 Token 原生渲染**：当 `PreInvocation` 检测到 `lastUserInput` 以 `/afd` 开头时，直接输出：
  ```json
  {
    "injectSteps": [{
      "systemMessage": {
        "systemMessage": "",
        "metadata": { "user_markdown": "..." }
      }
    }],
    "terminationBehavior": "terminate"
  }
  ```
  支持 `/afd`、`5h|7d|30d`、`/afd devices`、`/afd audit`、`/afd open`、`/afd sync`、`/afd confirm-burst`。
- **三级预算软锁（防跑飞君子协议）**：
  - Tier 0：正常放行。
  - Tier 1（达到个人份额 80%）：通过 `metadata.user_markdown` 注入单行提醒并放行（`terminationBehavior: ""`）。
  - Tier 2（超 100% 且全组对应池 `< 50%`）：返回 `errorMessage` + `terminationBehavior: "terminate"`，成员输入 `/afd confirm-burst`（1 小时有效期）即可继续。
  - Tier 3（超硬上限且全组对应池 `< 15%`）：根据 `PreInvocation` 入参的 `modelName` 拦截重型模型（未超额成员不受影响），直至池恢复或管理员在看板豁免。
  - 心跳附带 `hooks_active: bool`，看板透明可见本机是否开启了软锁与实时 Hook。

---

## 5. 服务端架构、完整表结构与校准/审计算法

服务端以 `apps/server-core`（Hono + 统一异步 `StorageAdapter`）为核心，同时提供：
- `apps/worker`：Cloudflare Workers + D1（批量写入使用 `db.batch()`）+ Cron Triggers
- `apps/server-node`：Node.js `>= 22.13` 内置 `node:sqlite`（同步包装为异步 `StorageAdapter`，开启 WAL + `busy_timeout`）

### 5.1 核心表结构（16 张表）

1. `members`：家庭成员、`email_hmac`、角色、公平份额、硬上限、状态。
2. `devices`：成员名下多设备（含 SSH Host）、`token_sha256`、`client_version`、`account_mode`、`hooks_active`、`parse_error_count`、心跳与待下发指令。
3. `invites`：**短效一次性邀请交换码**（默认 15 分钟有效、单次使用即作废，限制单成员最大设备数，防命令行历史泄露永久令牌）。
4. `auth_tickets`：`/afd open` 5 分钟一次性免密跳转票据（校验后 `302` 去除 URL 参数并签发 `HttpOnly; Secure; SameSite=Lax` Cookie）。
5. `usage_buckets_15m`：**15 分钟级 + 上下文阶梯用量账本**，主键 `(device_id, bucket_15m, model_id, context_tier)`，仅存纯 Token 与轮次，更新条件加变化过滤降低 D1 写入行数；服务端按 `pricing_rules` 实时/重算微美元金额。
6. `session_odometers`：匿名会话里程表（检测 `session.wipe`）。
7. `quota_snapshots`：官方共享池快照（含 `is_disabled` 字段与去重逻辑，保留 90 天自动清理）。
8. `pricing_rules`：版本化模型单价（包含标准与 `gt200k` 的输入、缓存写、缓存读、输出全套单价与 `pool_weight_multiplier`）。
9. `audit_events`：防篡改与对账事件流（`ghost_drop`、`session.wipe`、`rate.underreport`、`quota.outlier`、`parser.drift`，支持延迟补传到达后自动标记 `resolved_by_backfill`）。
10. `guardrail_overrides`：Tier 2 突发确认（1h）与 Tier 3 管理员豁免记录。
11. `alert_configs` & `alert_deliveries`：飞书 / 企微 / 钉钉 / Telegram / Discord Webhook 配置与告警冷却去重记录。

### 5.2 修正后的校准与防篡改算法

1. **服务端统一计价与历史 `unpriced` 重算**：客户端只传 `(bucket_15m, model_id, context_tier, tokens)`，服务端查对应生效时间的 `pricing_rules` 计算标准/长上下文费用；新模型定完价后一键重算历史 `unpriced` 桶，不受任何 `MAX()` 锁死影响。
2. **抗阶梯误差的跨跳变区间校准**：
   - 仅采用有高精浮点读数（如 `agy -p /usage` 或 `RetrieveUserQuotaSummary` 连续小数变化）的区间，或在检测到粗粒度步长跳变时，将区间拉长至**完整跨跳变周期**（至少跨越两次跳变且总掉额 $\ge 5\%$），且等待 20 分钟数据终态宽限期后异步运行。
   - 对单人单模型样本取滑动中位数，多模型混合窗口使用非负最小二乘（NNLS）估计各模型 `pool_weight_multiplier`，避免“最后一根稻草”成员被 20% 跳变误判作弊。
   - `rate.underreport` 必须连续至少 3 个独立窗口超过组内中位数 `2.5x` 才触发告警，且延迟补传到达后自动复核撤回。
3. **14 天幽灵消耗跨时段交集**：对宽限期后仍存在 $\Delta Q \ge 3\%$ 且上报增量为 0 的窗口记录在线设备快照，输出 14 天交集辅助排查漏装 `agyfd` 的 SSH Host。

---

## 6. 交付与验证策略

- **Phase 1（当前仓库状态）**：
  - `crates/agyfd-core` + `crates/agyfd-cli` 实现完成；合成 Protobuf 线格式与 SQLite/WAL 相关 Rust 单测通过（29 个 `#[test]`：18 `agyfd-cli` + 11 `agyfd-core`）；不宣称覆盖真实 Antigravity 全量协议分支或完整 Canary 隐私矩阵。
  - `apps/server-core` + `apps/worker` (CF D1) + `apps/server-node` (`node:sqlite`) 的 API、校准/审计引擎、Webhook 推送已实现；TypeScript 测试覆盖 server-core（计价/迁移/SSRF/校准/NNLS/独立窗口）、server-node（加固/端到端/告警 PATCH 集成）、worker（fake-D1 入口）与 web（api.ts、一次性密钥 TTL），并由 `pnpm test:coverage` / `pnpm typecheck:test` 把覆盖率与测试文件类型检查纳入 CI，**不是**逐路由的完整集成测试矩阵。
  - `apps/web` Vue 3 + TypeScript + ECharts 七页（7 个 Tab）响应式看板（明暗主题、中英双语）；无 `?demo=1` 演示模式，所有看板视图均要求认证。
  - `Dockerfile`、`.dockerignore`、`docker-compose.yml`、`wrangler.example.jsonc`、GitHub Actions 跨平台发布流水线、`skills/agy-family-dashboard/SKILL.md` 及安装脚本。

### 已实现 / 未实现范围

| 能力 | 状态 |
| :--- | :--- |
| 15m 桶 / 上下文阶梯上报、服务端版本化计价、`unpriced` 重算、精确 `acknowledged_buckets` 确认 | 已实现 |
| CF Access JWT (JWKS RS256) 校验、会话撤销感知、CSRF Origin 校验、限流与请求体上限、出境白名单净化 | 已实现 |
| 四个官方共享池快照、guardrail 三级软锁、告警 webhook 官方域名白名单 | 已实现 |
| 告警 webhook 官方域名白名单、`PATCH /api/v1/admin/alerts/:id` 通道重配置（允许字段白名单 + 按已存 provider 重校验 URL）、一次性邀请码 DOM 限时清理 | 已实现 |
| `?demo=1` 合成数据演示模式 | **未实现**（已移除）；不提供未经认证的 admin 视图 |
| 每路由集成测试矩阵、完整 Canary 隐私阻断矩阵 | **未实现**（当前为核心路由集成 + 关键单测 + 覆盖率门禁） |
| Node 内置 runner 的 web/worker 单测（含 `ephemeral.test.ts`）、覆盖率门禁、测试文件类型检查、`wrangler deploy --dry-run` | **已实现** |
| 有界 Lawson–Hanson NNLS 单人多模型校准（收敛设计的相对倍率建议）、四个官方池按 5h reset 边界分析、≥3 个独立窗口的 `rate.underreport` 判定 + 延迟补传自动撤回、`PATCH /api/v1/admin/alerts/:id` 集成用例 | **已实现**（NNLS / 独立窗口 / 告警 PATCH 均有单测或集成测试覆盖） |
| 多成员混合窗口的共享池跳变归因与滑动中位数高精度浮点校准（§5.2.2 全量） | **未实现**（范围决策：需先决定成员间分摊口径及 schema/报告变更） |
| 完整可恢复备份（16 张表 + 分页/流式导出 + `family_salt`） | **未实现**；`GET /api/v1/admin/backup` 是部分**诊断快照**，仅导出 members、pricing_rules、最多 5000 条 usage_buckets_15m 与不含 `family_salt` 的 settings，不可用于完整恢复 |
| `i18n` 全部字面量覆盖（英文模式为 partial）、备份恢复流程、`App.vue` 单文件拆分 | **未实现**（范围决策）；ECharts 懒加载与 a11y 标记已实现 |

> 未实现项的逐条来源与优先级见 [REVIEW.md](./REVIEW.md) 的状态化 backlog。
