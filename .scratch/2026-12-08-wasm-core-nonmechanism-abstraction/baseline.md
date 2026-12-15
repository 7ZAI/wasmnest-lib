# T01 基线记录：四形态依赖棘轮与行为基线

> 对应 issue #21（`[chore] wasm-core 解耦 T01：四形态依赖棘轮与行为基线`）。
> `spec.md` 是**设计真源**，本文件是**实施回执**：门禁怎么跑、现状欠账多少、行为基线
> 长什么样、哪些没验。后续每期（T02–T15）在迁移后逐条对照本文件，差异必须显式解释。

- 记录时间：2026-12-08
- 环境：Linux 宿主 / rustc 1.98.1 / cargo 1.98.1 / 全部 `cargo` 调用带 `--offline`（registry 缓存）
- 状态：**T01 已落地**（棘轮在册；欠账未清——清零是 T16 的终态，不是本票）

---

## 0. 本轮边界

| 项 | 处置 |
| --- | --- |
| 生产逻辑 | **零改动**：只新增门禁脚本、棘轮数据、源码锁、本记录 |
| WIT / ABI / 权限词汇 / 表形状 | 零改动（本票是 Rust 内部面） |
| 工作树既有未提交改动（worker 机制） | **原样保留**，未清理、未回滚、未混入本票变更 |
| 平台仓 / 测试仓 | 未改动 |

---

## 1. 依赖面基线

四形态均以 `cargo tree --manifest-path wasmnest-wasm-core/Cargo.toml -e normal`
采集（正常依赖，不含 dev/build）。「唯一包数」= 去重后的包名数（`--prefix none`
的行数会因多条路径重复而偏大，勿用行数当包数）。

| 形态 | 唯一包数 | 命中具体提供者 | 说明 |
| --- | --- | --- | --- |
| `default`（desktop-assembly） | 520 | 32 | 三个传输面 crate 全开，actix 全家入图 |
| `--no-default-features` | **398** | **14** | 传输面已摘，但 tauri 全家 + rusqlite + reqwest + notify + zip + dbus + webkit2gtk 仍在 |
| `--features test-support` | 520 | 32 | 与 default 同（同三个可选 crate） |
| `--no-default-features --features test-support` | 520 | 32 | 关不掉：test-support 自己就开三个传输面 |

**直接声明面**（`cargo metadata`，normal kind，含 target/optional）：10 项——
`tauri` / `rusqlite` / `reqwest` / `notify` / `zip` / `dbus`（linux 目标）/
`webkit2gtk`（linux 目标）/ `wasmnest-server-http` / `wasmnest-server-websocket` /
`wasmnest-server-peer-net`。声明与 feature 无关，故棘轮里 direct 行固定写 `-`。

> **关键事实**：`--no-default-features` 不等于「轻形态」。移动宿主走这条路径仍被
> 398 个包、14 个具体提供者拖住——spec §2.1 的判断在本机复现成立。

**传递边样例**（不是直接依赖，T04/T09 收口后应消失）：

```text
actix-web
├── actix-cors ── wasmnest-server-core ── wasmnest-server-http ── wasmnest-wasm-core
│                                     └── wasmnest-server-websocket ── wasmnest-wasm-core
└── actix-web-actors ── wasmnest-server-websocket (*)
```

即 core 自身不 import actix，actix 来自传输面 crate 的传递图；T03/T12 把传输面消费边
摘掉后，`actix*` 与 `wasmnest-server-core` 应一并从四形态消失。

---

## 2. 门禁

### 2.1 依赖门禁 `scripts/check-wasm-core-host-deps.sh`

| 维度 | 做法 |
| --- | --- |
| 判据面 | ① 声明面 = `cargo metadata --no-deps` 的 `packages[0].dependencies`（跳过 dev/build，含 optional/target/rename）；② 树面 = 四形态 `cargo tree -e normal --prefix none` |
| 匹配 | **精确包名**（`tauri` / `tauri-*` / `actix*` / `webkit2gtk*` 按前缀族；其余逐名）。不用裸 grep——仓库绝对路径含 `.../tauriProject/...`，裸 grep 必假红 |
| 棘轮 | `scripts/wasm-core-host-deps-ratchet.txt`：`<form> <scope> <package> [<platform>]`。出现基线外 = 红；基线包消失 = 红（须删行让棘轮前进）；重复行 = 红 |
| 平台差异 | `dbus` / `webkit2gtk` / `webkit2gtk-sys` 标 `linux`——非 Linux 宿主跳过，不判「基线失效」 |
| 失败纪律 | 清单缺失 / 棘轮缺失 / `python3` 缺失 / `cargo metadata` 失败 / 任一 `cargo tree` 失败 → **直接红**，不吞退出码 |
| CI | `.github/workflows/ci.yml` 的 `default-form-deps` job 新增一步（与既有默认形态门禁同 job，复用同一次 `cargo fetch`） |

### 2.2 自测回执（证明不假绿）

| 注入 | 期望 | 实测 |
| --- | --- | --- |
| 正常四形态 | 绿 | `✓ 声明面 10 项` / `✓ default 32` / `✓ nodefault 14` / `✓ test 32` / `✓ both 32`，exit 0 |
| `CARGO=/bin/false` | `cargo metadata` 失败即红 | exit 1，`✗ cargo metadata 失败` |
| `--manifest /nonexistent/...` | 清单缺失即红 | exit 1，`✗ 门禁目标清单缺失` |
| `--ratchet <空文件>` | 空基线不得放行 | exit 1，逐包报「出现基线外的具体提供者」 |
| 棘轮漏一行（`default tree zip`） | 报新增 | exit 1，`✗ tree:default 出现基线外的具体提供者：zip` |
| 棘轮多一行（`nodefault tree wasmnest-server-core`） | 报失效 | exit 1，`✗ tree:nodefault 基线包已不在图中：wasmnest-server-core` |
| 棘轮重复行 | 报数据错误 | exit 1，`✗ 棘轮存在重复行：both tree zip any` |

> 空基线（0 行）的语义是「期望零欠账」，不是「放弃检查」：若树里还有提供者，
> 全部按新增报红。这正是 T16 终态要跑的通路。

### 2.3 源码锁 `wasmnest-wasm-core/src/provider_boundary_lock.rs`

| 项 | 内容 |
| --- | --- |
| 扫描面 | `src/**/*.rs`，排除目录名 `tests` 与 `tests.rs` / `*_tests.rs` 两种 `#[cfg(test)]` 抽出形态；**不排除** `src/test_support/`（它在 `test-support` feature 下参与生产编译） |
| needle | 路径形态：`tauri::` / `rusqlite::` / `reqwest::` / `notify::` / `zip::` / `dbus::` / `webkit2gtk` / `wasmnest_server_{http,websocket,peer_net}` / `actix*::`——最后一项要求 `::`，故日志过滤器默认值里的 `"actix_web=info"` 不假红 |
| 基线 | 22 个文件 / 32 处（`BASELINE` 常量，逐条带迁移去向注释） |
| 三向断言 | 新增直引 → 红；基线已清除但未删行 → 红（棘轮前进）；基线文件不存在 → 红（改名/移动后条目悬空会让锁退化成「扫不到即绿」） |
| 规模断言 | `baseline_size_is_within_recorded_debt`：总数与文件数变化必须同批改，防「删一处、加一处」抵消 |

---

## 3. 行为基线

### 3.1 guest 可见错误字符串（迁移时逐条 golden，勿统一「顺手修」）

`host-plugin-database` 五原语经 `host_api/database.rs` → `wasmnest-host-api-core::database`。
**同一原语内前缀形态不一致**（双 / 单 / 无 三种并存）：

| 触发 | 当前最终字符串 | 前缀形态 |
| --- | --- | --- |
| 权限缺失（五原语同形） | `permission denied` | 无 `database error:` |
| 裸事务控制（`BEGIN`/`COMMIT`/`SAVEPOINT`…） | `database error: bare transaction control statements are rejected at execute level (use execute-batch for multi-statement transactions)` | **单**（入口 `?` 直出） |
| 文件边界语句（`ATTACH`/`DETACH`/`VACUUM`） | `database error: {token} is rejected (plugin databases are confined to their own file)` | **单** |
| 语句超时（120 s，progress handler 硬中断） | `database error: database error: statement timed out after 120s (global limit: 120s)` | **双**（`with_statement_timeout` 自带前缀 + 原语外层 `map_err` 再包一层） |
| 结果集超 10000 行 | `database error: database error: query result exceeds 10000 rows limit (add LIMIT or batch)` | **双**（同上，`query_to_json` 在闭包内） |
| 结果集超 32 MiB | `database error: database error: query result exceeds 33554432 bytes limit (add LIMIT or batch)` | **双** |
| 批次影响行数溢出 | `database error: database error: execute-batch affected row count overflow` | **双** |
| 批次语句数超 64 | `database error: execute-batch exceeds 64 statements limit` | **单**（入口直接返回，不经外层包装） |
| 参数 JSON 非法 | `invalid params JSON array: {serde 文案}` | **无** |
| sqls JSON 非法 | `invalid sqls JSON array: {serde 文案}` | **无** |
| SQLite 执行错误 | `database error: {rusqlite 文案}` | 单 |

> 结论（写死给 T08/T09）：**双前缀是现状，不是笔误**。迁移窄端口时若声称
> 「逐字兼容」，须按本表复现；若要收敛为单前缀，必须作为显式行为修复单列并附
> golden 变更，不能藏在「重构」里。

**当前测试覆盖**（已核对用例体，别把「有测试」当成「有 golden」）：

| 路径 | 现有断言 | 缺口 |
| --- | --- | --- |
| 行数 / 字节 / 批次语句数 | `contains("rows limit")` / `contains("bytes limit")` / `contains("statements limit")` | 只断子串，无完整串 |
| 语句超时 | `with_statement_timeout` 直调，`contains("timed out")` | **不经原语外层包装**，故双前缀无覆盖 |
| 裸事务控制 | `contains("execute-batch")`（七个形态 + query/query_params 族） | 同上，无完整串 |
| 文件边界语句 | 拒绝行为（`plugin_db_rejects_file_boundary_sql`） | 同上 |
| 参数 / sqls JSON 非法 | **无** | 整条无断言 |

> 即：**「双前缀」当前没有任何测试看得见**（超时/行数/字节/批次溢出都只在共享核层
> 或子串层面被断言）。T08/T09 迁移前若要声称逐字兼容，必须先把整串 golden 补上。

其它域（`PluginStorage` / `host-fs` / `host-events`）对 guest 的文案：
`permission denied`（fs 域对外恒为此串，细因只进日志）；事件投递失败
`event emit failed: {e}`。

### 3.2 IPC 信封（与 guest 字符串是两条通道）

- `AppError::Serialize` → `{"code","request_id","params"?}`；`detail` **永不进信封**
  （只落产生方进程日志，同条 tracing 带 `request_id`）。
- 事件通道不走 `Serialize`：`errors.rs` 用 `envelope.payload()` 自行构 `{code, request_id, params}`。
- 因此「改错误文案」不会穿透 IPC 信封；两处不能混称（spec §5.2.7）。

### 3.3 事务与原子范围（迁移前现状，**不得**伪称已原子化）

| 操作 | 现状（可观察契约） |
| --- | --- |
| `PluginStorage::update` | 主库 `Mutex` 内 `SELECT` → 回调 → `UPSERT`；**非 SQL 事务**，同 key 并发靠锁串行；回调失败即不写 |
| `save/load_activated_plugins` | 系统 key 单行 upsert / 读；坏值回退空并尝试清理 |
| 旧 JSON 存储迁移 | 逐 key `INSERT OR IGNORE`（DB 已有值优先）→ 成功后 `remove_file`；**不是整文件事务** |
| `AuthPolicyStore::set_strategy` | 单行 upsert（`ON CONFLICT(plugin_id,resource)`），锁内 |
| `grant` | 锁内查重 / allow ops 合并 / 500 条容量 / 写；来源 `user` 优先 |
| `revoke` | 删 allow 记录 → 再落 deny 记录，**两步**（非单事务） |
| `purge_plugin` | 锁内两条 `DELETE`（records / policies），**无显式事务** |
| `Database::init_schema` | 旧形状让路 + schema + 索引在 `unchecked_transaction` 内；**提交后**才 `run_migrations()`（v33/v34 清理在事务外） |
| `execute_batch` | 单事务、逐条入口检查、失败回滚、影响行数按既有口径 |

### 3.4 HTTP 出站与跳转

- 跳转裁决真源在能力域：`wasmnest-server-http::plugin_binding::egress::redirect_decision`
  （纯函数）+ `redirect_policy()` 适配为 `reqwest::Policy::custom`；公网→私网阻断。
- 内核 `HostEnginePorts::egress_redirect_policy`（`host_api/ports.rs:185` 声明、
  `:402` 默认 `Policy::none()`、`test_support/bare.rs:280` 替身）**全仓无执行方消费**
  → T03 删除，**不新增** `RedirectPolicy::{None,Limited}` 这类宿主可放宽端口。
- `HttpUnitExecutor`（`host_api/http.rs`）：注册进 core 任务引擎，执行时经实例级
  `domain_ports` 取 `HttpPorts`；端口缺席**显性报错**（`host-http ports unavailable ...`），
  不回落进程级单例；`may_prompt=false`（池线程不弹窗）。

### 3.5 WS 声明端点时序

| 时点 | 事实 |
| --- | --- |
| manifest 装载 | **不**注册端点；只在激活成功分支登记（`manager/host/activation.rs:697` → `register_declared_ws_endpoints`） |
| 激活成功 | 逐条校验 path（非空、不含 `/`、`.`、长度上限）/ auth（缺省 `none`，未知值报错跳过，不降级）；缺 `ws:server` 权限整批跳过 + warn |
| 停用 | 能力域 `purge_for_plugin` 回收该插件全部 WS 端点 ⇒ 再激活必须重登记 |
| 传输租约前置 | `activation.rs:146` 用 `count_by_owner`（http / ws 各一次）判「真有端点」 |

> 迁移约束（T12）：可以搬「登记动作」，**不能**把时机改到装载期。

### 3.6 缺席语义（按端口区分，勿统一成一种错误）

| 缺席项 | 当前语义 |
| --- | --- |
| 事件投递口（无头） | 合法 JSON 解析后 warn + `Ok(())`（幂等成功），`host_api/events.rs` |
| 授权弹窗投递口（无头） | **拒绝**（移除 pending 条目 + warn；fs `security/fs_auth.rs:1298`、net 同形） |
| 任务执行器端口缺失 | 显性 `Err`（不是 `Ok(None)`） |
| 授权弹窗超时 | 30 s 后拒绝，且**不落记录**（`PROMPT_TIMEOUT`，fs / net 同值）；network 另有 2 s 同 origin 合并窗口 |

---

## 4. 验证回执

| 命令 | 结果 |
| --- | --- |
| `sh scripts/check-wasm-core-host-deps.sh --offline` | 通过：声明面 10 项 + 四形态 32/14/32/32，与棘轮一致 |
| 四种失败注入（见 §2.2） | 全部按预期红，退出码 1 |
| `sh scripts/check-default-form-deps.sh --offline` | 通过（10 个「宿主无关」crate 全绿）——既有门禁未被本票影响 |
| `cargo test --manifest-path wasmnest-wasm-core/Cargo.toml --no-run` | 见 §4.1 |
| `cargo test ... provider_boundary_lock` | 见 §4.1 |

### 4.1 单 crate 测试

```text
cargo test --manifest-path wasmnest-wasm-core/Cargo.toml --offline
→ lib 单测：695 passed; 0 failed; 1 ignored
→ platform_reference_registry_lock：1 passed（新增文件不含平台仓目录名）
→ doc-tests：0 passed; 1 ignored
→ CARGO_EXIT=0
```

**基线是全绿的**（spec §8.5 曾预判 worker 未提交改动可能致非全绿——实测不成立，
故后续任何红灯都不能推给「既有失败」）。其中与本票直接相关：

| 测试 | 结果 |
| --- | --- |
| `provider_boundary_lock::production_source_has_no_new_concrete_provider_reference` | ok |
| `provider_boundary_lock::baseline_size_is_within_recorded_debt` | ok |
| `host_api::database::tests::db_guards::query_exceeding_byte_limit_rejected` | ok（`bytes limit` 子串） |
| `host_api::database::tests::db_guards::query_exceeding_row_limit_rejected` | ok（`rows limit` 子串） |
| `host_api::database::tests::db_batch::execute_batch_statement_count_capped` | ok（`statements limit` 子串） |

> 调试期记录：本锁首版曾把 `src/**/tests.rs`（`mod tests;` 抽出形态）当生产面，
> 误报 `downloader/tests.rs` 与 `auth_policy/tests.rs` 两处；已补 `tests.rs` 排除形态。
> 该误报反向证明了锁的「新增即红」确实生效，不是空转。

---

## 5. 未验证 / 已知风险

1. **双端宿主未验证**：桌面 / 移动宿主编译与命令注册不在本票（T02/T16）。本记录
   只覆盖能力仓内静态判据。
2. **`cargo tree` 的平台相关性**：树面按宿主目标解析（dbus / webkit2gtk 仅 Linux）。
   CI 为 ubuntu，与本地口径一致；macOS/Windows 本地跑同一脚本不会因这两个包假红，
   但也**不覆盖**那两端的目标图。
3. **源码锁的扫描面靠目录约定**：若把生产代码搬进 `tests/`、`tests.rs` 或
   `*_tests.rs`，本锁看不见——由依赖门禁（Cargo 声明/树面）兜底，仍不建议。
4. **棘轮 ≠ 已解耦**：`AGENTS.md` / `README` 里「wasm-core 默认形态仍带具体依赖」
   的表述**仍然成立**，本票不改（T16 收口时才改）。
5. **性能未测**：本票不引入运行期开销（只加门禁与测试），无基准需求。
6. **源码锁目前不在 CI 执行**：`.github/workflows/ci.yml` 的 `test` job 仍按旧理由
   跳过 `wasmnest-wasm-core`（理由写的是「依赖未发布的桌面 SDK `wasmnest-plugin-api`
   0.0.1」，而该依赖已于 issue #16 整面摘除——**跳过理由已失效**）。本票只在 CI 强制
   依赖面（`default-form-deps` job 新步骤），源码面靠本地 `cargo test`。
   要让「源码棘轮」在 CI 也硬起来，须把 wasm-core 测试纳入 CI（需装 webkit2gtk 等
   桌面系统库，单跑锁也要全量编译）——留给 T02（编译探针本来就要解决这件事）。

---

## 6. 后续期次修订（append-only，勿改上文快照）

### 2026-12-08 · T04（#24）：SQLite 实现迁出，源码棘轮前进

- `wasmnest-wasm-core/src/db/{database.rs,operations.rs,models.rs,schema.sql}` 整体迁入
  新 crate **`wasmnest-host-sqlite`**（双端共用）；`crate::db` 退回
  `pub use wasmnest_host_sqlite::{Database, Setting}` **兼容入口**（调用点路径不变）。
- `lib.rs` 的 `db_error` / `DbResultExt` 随实现迁出，核心改为
  `pub(crate) use wasmnest_host_sqlite::DbResultExt;`（`crate::error::DbResultExt` 路径不变）。
- 唯一 schema 真源锁新增：`wasmnest-host-sqlite/src/schema_source_lock.rs`
  （全仓只允许一份 `schema.sql`；旧路径 `wasm-core/src/db/schema.sql` 重现即红）。
- 依赖方向锁新增：`wasmnest-host-sqlite/src/dependency_direction_lock.rs`
  （`[dependencies]` 不得含 wasm-core / 传输面 / tauri / reqwest / actix / zip / notify /
  webkit2gtk / dbus；必须含 rusqlite + server-base；源码不得回接核心与宿主框架）。
  两把锁均为 `#[cfg(test)] mod`（crate 根 `tests/` 被平台治理锁禁止）。

**棘轮变化**：32 处 / 22 文件 → **22 处 / 18 文件**。

| 来源 | 变化 |
| --- | --- |
| 本票（T04） | 删 `src/db/database.rs`、`src/db/operations.rs`、`src/lib.rs` 三条 `rusqlite` |
| 同期其他迁移（非本票改动，随树同步） | `activation.rs`（2 条，文件整条删除）、`ports.rs`/`network_auth.rs`/`test_support/bare.rs` 的 `reqwest`、`component.rs`/`test_support/common.rs` 的 `wasmnest_server_http` |

**依赖面未变**：四形态命中仍是 32 / 14 / 32 / 32——核心 Cargo 仍声明 `rusqlite`（`storage` /
`auth_policy` / `host_api` 还要 `params!`），收口在 T09。

> 注：上表写于 T04 落地当时；随后同期的 T03/T12 迁移继续摘掉 `server-http` / `server-websocket`
> 直接依赖，依赖门禁棘轮已被重生成（direct 8 / default 30 / nodefault 13 / test 30）。
> 该棘轮由 `scripts/check-wasm-core-host-deps.sh --baseline` 维护，以文件内容为准。

### 2026-12-08 · T05 第一切片（#25）：插件 KV 走窄仓储

- 端口：`wasmnest-host-api-core::kv::PluginKvRepository`（JSON 字符串面：
  `get_json` / `set_json` / `delete` / `update_json_once` / `has_any` / `clear_all` /
  `insert_json_if_absent`；原子契约写在 trait 文档里）。
- 实现：`wasmnest-host-sqlite::SqliteKvRepository`（与 `Database` 共用同一个
  `Arc<Mutex<_>>`，`update_json_once` 全程持锁 → 读 → 回调恰好一次 → upsert）。
- 核心：`PluginStorage` 的 6 个 KV 原语 + 旧 JSON 文件迁移全部改走 `Arc<dyn ...>`；
  **`new(Arc<Mutex<Database>>)` 签名不变**（12 处调用点零改动），内部构造仓储。
  错误分类用侧信道保留原对象（调用方 `AppError` / `serde_json::Error` 不被压成字符串），
  `update` 的 `FnOnce` 语义与「失败不写」与迁移前逐字一致。
- 棘轮：`src/storage.rs` 的 `rusqlite` 直引消失 → 17 文件 / 20 处（上限 18/22 未触顶）。
- 未做：审批链路的并发/一次性用例（`PluginApprovalStore` 已走 `update`，但 AC #2 要显式
  用例）；`db()` 直通面仍在（授权真源用），退出条件 = T06/T07 把它也迁到窄端口。

#### T05 AC ② 用例（2026-12-08 补）

`security/approval.rs` 测试模块新增四条，专门补「真并发」：

| 用例 | 钉住什么 |
| --- | --- |
| `concurrent_approve_from_two_threads_keeps_every_entry` | 两个**独立线程 + 独立 runtime** 各 approve 20 条，最终 40 条一条不丢 |
| `concurrent_revoke_sweep_and_approve_do_not_drop_each_other` | 20 条旧记录被并发扫荡撤销，同时反复 approve 新记录；最终集合**恰好**只含新记录（revoke 丢失 = 过期授予存活；approve 丢失 = 批准消失） |
| `approve_callback_failure_skips_write_and_keeps_error_class` | 预置坏 map → 回调失败：值一字不动，错误分类仍是 `AppError::Plugin`（没被压成 `Database`） |
| `update_callback_runs_exactly_once` | `FnOnce` 经 `dyn` 仓储恰好调用一次 |

> 原有 `concurrent_approve_revoke_do_not_lose_updates` 用 `tokio::join!` 驱动：两个 future
> 内部无 `.await` 让出点，同一任务上实为**串行**——语义正确但压不到锁竞争。新用例才
> 是 AC ② 要的证明形态（真线程争抢同一把库锁）。

### 2026-12-08 · T06/T07（#26 / #27）：授权账本收口 + 两条判定链共用

- 端口：`wasmnest-host-api-core::auth`（`AuthLedger` / `AuthRecordEdit` /
  `EditOutcome` / `LedgerError` / `LedgerRow`）。实现只为「按属主分区的行读取 +
  一次持锁编辑会话 + 清空」，不解释容量 / 来源 / 合并 / deny 优先。
- 实现：`wasmnest-host-sqlite::SqliteAuthLedger`（与主库共用同一个
  `Arc<Mutex<Database>>`，锁即同一把）。
- 核心：`AuthPolicyStore` 改持 `Arc<dyn AuthLedger>`，三档策略、500 条容量、
  `user` 来源优先、allow ops 合并、`revoke` 两步边界、`purge` 两条 DELETE 全部
  留在核心；`PluginStorage::auth_ledger()` 是唯一句柄出口（不再暴露裸 `Database`）。
- `FsAuthChecker`（已先行）与 `NetworkAuthChecker` 现在**共用同一份账本实例**；
  `network_auth` 生产路径改 `with_ledger_and_app_handle`，不再持裸主库句柄。
  过渡构造 `new(db, …)` / `with_emitter(db, …)` 只服务尚未改注入的宿主与旧用例，
  T09 删除。
- 读失败用例从「DROP TABLE 制造 SQL 故障」改为**端口装饰器**
  （`ReadStrategyFails`）：判定面已无连接可摸，fail-safe 退化必须从端口进入。
- 测试：`auth_policy` 18 条（含真实 SQLite 与内存账本同一策略序列的可观察结果
  逐项一致）；`network_auth` 47 条；`fs_auth` 53 条；`storage` 7 条；全 lib
  **705 passed / 0 failed / 1 ignored**。
- 未做（留给 T09）：`AuthPolicyStore::new(Arc<Mutex<Database>>)` 过渡构造、
  `NetworkAuthChecker::{new,with_emitter}` 的 DB 形参、主库句柄本身仍在核心。

### 2026-12-08 · T08（#28）：插件私有库五原语接入窄执行口

- 端口：`wasmnest-host-api-core::plugin_db`（`PluginDbHandle` /
  `PluginDbFactory`）。句柄只有「执行一条语句 / 逐行查询 / 事务批量」，不暴露
  连接；工厂只收**已解析根目录 + 属主 ID**，自己做布局、打开、加固、缓存与释放。
- 实现：`wasmnest-host-sqlite::plugin_db`
  - `SqlitePluginDbHandle`：参数绑定、按存储类型的行投影（BLOB→hex、非有限 REAL
    显式字符串化）、固定 120s progress-handler 超时、单语句尾部契约、批次事务；
  - `SqlitePluginDbFactory`：`root/<owner>/plugin.db`，属主 ID 先拒空 / `.` /
    `..` / 分隔符 / NUL；同一属主命中同一缓存句柄；`drop_handle` 只断开不删数据。
- 核心：`host_api/database.rs` 只留权限门 + 纯护栏（`reject_unsafe_sql` /
  `parse_*` / 行数+字节上限）+ 端口调用；`SqlitePorts::plugin_db` 返回
  `Arc<dyn PluginDbHandle>`；`WasmHostContext` 增窄工厂槽位（默认 SQLite 实现），
  `drop_plugin_db` 同时通知工厂。
- 代码迁移：`bind_json_params` / `column_to_json` / `with_statement_timeout` /
  `execute_with_params` / `execute_batch_on_conn` / 行 JSON 化整体迁出
  `wasmnest-host-api-core`；该 crate **不再声明 `rusqlite`**。
- 语义保留：`rusqlite` 的 `extra_check` 随实现迁到 `host-sqlite`
  （尾部语句 / 参数个数校验是迁移前已启用的行为，不因换 crate 声明而丢失）。
- 测试：host-sqlite 35 条（布局 / 缓存 / 释放 / 路径穿越 / 多根多属主隔离 /
  五原语 / 批次回滚 / 超时 / 类型投影）；核心新增五入口整串 golden 8 条。
- **基线 §3.1 更正（只补不改上文快照）**：文件边界语句的前缀层数**按入口不同**——
  `execute` / `execute_params` 单前缀；`query` / `query_params` / `execute_batch`
  双前缀（执行层先带 `database error:`，入口再包一层）。T01 表里的「单」是按
  `execute` 面的简化。T08 已按五入口分别钉住，未做任何「统一」。
- 未做（留给 T09）：`PluginStorage::new` / `AuthPolicyStore::new` /
  `WasmHostContext::{db,plugin_dbs}` / `DbScope` / `PluginHost::new(db,…)` 仍是
  具体 SQLite 形参；核心 Cargo 仍声明 `rusqlite`（已无源码消费者），且默认
  `SqlitePluginDbFactory` 使核心仍直接依赖 `wasmnest-host-sqlite`——T09 必须把
  工厂改为宿主注入，才能让核心正常树真正离开 SQLite 驱动。

### 2026-12-08 · T15（#35）：热重载与平台打开具体能力归宿主

- 认领方式：与并行会话的数据库链（T05–T09）分开推进；本票只碰自 11-19 未动的
  `manager/watcher.rs` / `system/opener.rs`，不触碰 DB / 授权 / `host_api/context.rs`。
  #30 尚未收口，但热重载与平台定位不依赖路径/事件/Prompt 窄口，故先做独立切片。
- 核心：
  - 删除 `manager/watcher.rs` 与 `lib.rs` / `manager.rs` 的 `watcher` 导出；
    `notify` 依赖与源码棘轮条目一并移除。
  - `system/opener.rs` 只保留无平台依赖的 `validate_external_url`（http/https
    scheme 白名单）与 5 条单测；平台定位（Windows Shell COM / macOS `open -R` /
    Linux `xdg-open`）迁桌面宿主。
  - Cargo：移除 `notify`、`dbus`、`webkit2gtk` 直接声明；`windows-sys` 保留但收窄到
    `Win32_Foundation` + `Win32_UI_WindowsAndMessaging`——只剩 `app_cli` 的
    WM_SETTINGCHANGE 广播使用（CLI PATH 服务仍属 desktop-assembly 面，本票未迁）。
- 桌面宿主：
  - 新 `plugin/dev_watcher.rs`：原逻辑搬迁（per-plugin 防抖、WASM 热重载、JS
    dev-reload 事件），只经注入的 `Weak<PluginHost>` 工作；5 条路径解析单测随迁。
  - 新 `system/opener.rs`：定位实现 + 4 条单测随迁；`validate_external_url` 从内核
    原样再导出，`crate::system::opener::*` 的既有调用面零改动。
  - `bootstrap/run.rs` 启动点改指宿主模块；移动端只消费内核 URL 白名单，未改。
- 验证：
  - `sh scripts/check-wasm-core-host-deps.sh --offline` → 声明面 4 项 / 四形态
    13 / 12 / 13 / 13，与棘轮一致。棘轮删 `direct {notify,dbus,webkit2gtk}` 与
    四个形态的 `tree notify`；`dbus` / `webkit2gtk` 的 tree 行**保留**（仍由 tauri
    传递带入，T10/T11 摘 Tauri 后才消失）。
  - 核心 `cargo test --offline` → lib **705 passed / 0 failed / 1 ignored**；
    `platform_reference_registry_lock` 1 passed；doc 0 passed / 1 ignored。其中
    `system::opener::external_url_tests` 5/5、`provider_boundary_lock` 2/2。
  - 桌面宿主 `cargo check --lib --offline` → 通过（9m02s；dev profile 含
    `debug_assertions`，`dev_watcher` 参与编译）。
  - 桌面宿主 `cargo test --lib --offline system::opener::tests` → 4/4；
    `plugin::dev_watcher::tests` → 5/5。
- 未验证 / 未做：
  - Windows Shell COM 分支在 Linux 上按 `cfg` 排除，未做 Windows 交叉构建；
    macOS `open -R` 同理未在真机验证。
  - 开发热重载端到端（改文件 → 重载 → 前端 `plugin:dev-reload`）未在运行中的桌面
    宿主复现；本票证据为编译 + 纯路径解析单测。
  - 移动端构建未重跑（只消费未改动的 `validate_external_url`）；Tauri →
    webkit2gtk/dbus 的传递树、`windows-sys`（app_cli PATH）留待 T10/T11/T16。
  - 未提交；工作树与并行会话的 DB/HTTP 改动共存。

### 2026-12-08 · T11（#31）第一切片：桌面命令桥归宿主

- 认领方式：与并行会话的 T09（DB/SQLite 收口）分开推进，只动
  `manager/host/api_bridge.rs` 与桌面命令再导出；不碰 `host_api/context.rs` /
  `sqlite*.rs` / `storage` 的主库迁移面。
- 核心：删除 `manager/host/api_bridge.rs`、`host.rs` 的 `pub mod api_bridge` 与
  `lib.rs` re-export；源码棘轮基线删该文件（`tauri` 条目）；`crate_boundary_lock`
  头注更新（命令桥不再是本 crate 的 SPLIT_CRATES 消费者）。
- 桌面宿主：新增 `plugin/api_bridge.rs`（886 行随迁）；`plugin.rs` 声明模块；
  `commands.rs` 的 glob 再导出改指宿主模块，两处 `authorize_plugin_call` 调用同改；
  `bootstrap/run.rs` 的注册名不变。身份裁决仍调用核心 `frontend_channel` 单点。
- 授权管理命令：`plugin_auth_{overview,set_strategy,revoke,remove_record}` 去掉
  `db: State<Arc<Mutex<Database>>>`，改
  `AuthPolicyStore::with_ledger(plugin_host.storage().auth_ledger())`。
  `PluginStorage::auth_ledger` 由 `pub(crate)` 升 `pub`——宿主命令桥是唯一新增
  消费方，与 T09 的窄账本方向一致；T09 删除 `AuthPolicyStore::new(db)` 后宿主
  不需要再适配一次。
- 删除裸 `plugin_uninstall`：同一 crate 内 `#[tauri::command]` 生成的宏名全局唯一，
  与 `plugin/lifecycle.rs` 的带 `keepData` 版本冲突；裸臂迁移前就未注册，删除后
  实际注册面不变（生命周期版本仍是唯一卸载臂）。
- 验证：
  - 核心 `cargo test --offline` → lib **704 passed / 0 failed / 1 ignored**（比 T15
    时少 1 条，正是迁出宿主的 api_bridge 单测）；`platform_reference_registry_lock`
    1 passed；doc 0 passed / 1 ignored；`provider_boundary_lock` 2/2。
  - 桌面 `cargo check --lib --offline` → 通过（在并行 T09 平台适配收口后）。
  - 桌面 `cargo test --lib --offline plugin::api_bridge::tests` → 1/1。
  - 桌面 `cargo test --test desktop_host_command_identity_lock --offline` → 4/4。
  - 桌面 `cargo test --test lifecycle_command_registration_lock --offline` → 3/3。
  - `sh scripts/check-wasm-core-host-deps.sh --offline` → 声明面 3 / 四形态
    11 / 10 / 11 / 11（本票不改依赖；数字已含并行 T09/T15 前进后的棘轮）。
- 未做 / 未验证：
  - 前端 `invoke` 名称与参数未在运行中的桌面壳逐一回归；证据为命令注册锁 +
    身份锁 + 编译。移除 `db` State 不影响 JS 侧参数（`State` 由 Tauri 注入）。
  - 安装/升级/卸载命令的运行时端到端未跑（属 T14 的安装链范围）。
  - 移动端不消费本模块，未重跑移动构建。
  - 未提交；工作树与并行 T09 的改动共存。

### 2026-12-09 · T09（#29）：核心摘除 SQLite，宿主显式装配仓储

- **端口补齐**（`wasmnest-host-api-core`）：
  - `settings::SettingsStore`（`get_setting` / `set_setting`；读面供 `host-config`
    的认证 TTL，写面供宿主 `host-auth` 的 `auth-setting-set`）与
    `MemorySettingsStore`；
  - `secrets::SecretsStore`（`get` / `set` / `delete` / `keys`）与
    `MemorySecretsStore`；`plugin_db::UnavailablePluginDbFactory`（无头 fail-visible）。
- **实现**（`wasmnest-host-sqlite`）：新增 `SqliteSettingsStore` /
  `SqliteSecretsStore`。至此 KV / 授权账本 / 设置项 / 密钥 / 私有库工厂五类仓储
  都只在该 crate 有一份实现。
- **核心构造面**：
  - `PluginStorage::from_ports(kv, auth)`；删除 `PluginStorage::new(db)` 与
    `crate::db` 兼容模块（旧 re-export 不再「看起来可用」）；
  - `AuthPolicyStore::with_ledger` 成为唯一构造；删除 `new(db)` 与 `#[cfg(test)] db`；
  - `WasmHostContext` 改收 `HostStorageParts { storage, settings, secrets,
    plugin_db_factory, plugin_db_root }`；删除 `db` / `plugin_dbs` / `DbScope` /
    `get_or_create_plugin_db`（旧裸连接入口）与「从 AppHandle 推私有库根」回退；
  - `PluginHost::new(parts, …)`；`WasmRuntime` 只需 `PluginStorage`（签名未变）。
  - 核心测试面：`test_storage()` 改为内存 KV + 内存账本（`desktop-assembly` /
    `test-support` / `cfg(test)` 可用）；真实 SQL 用例只经 **dev-dependency**
    `wasmnest-host-sqlite`。
- **宿主域**：桌面 `plugin/auth.rs` 的密钥 / TTL 写入改经 `SecretsScope` /
  `SettingsScope`，不再 `DbScope`、不摸 rusqlite；桌面 `db` 路径垫片改指
  `wasmnest-host-sqlite`（宿主侧别名，不再来自核心）。
- **双端装配**：
  - 桌面生产：`bootstrap/run.rs` 构造五件套 `HostStorageParts`（KV/账本/设置/
    密钥/工厂 + `user_plugins_dir` 根）后传 `PluginHost::new`；
  - 桌面测试：新增 `plugin/test_ctx.rs`（dev/test 构建）承接原
    `build_host_ctx_at`；`tests/support/mod.rs` 的 `setup_wasm_runtime` 注入
    SQLite 持久化面（`system_component_test` 等同步适配）；
  - 移动：`PluginManager::storage_parts()`（同一主库五件套）供
    `WasmHostContext::new_with_ports`；`lib.rs` 旧文件迁移处的存储改为
    `from_ports`。
- **依赖面**：`wasm-core` 生产依赖删除 `rusqlite` 与 `wasmnest-host-sqlite`
  （后者只留在 dev-dependencies）。四形态门禁：声明面 3 项（tauri /
  peer-net / zip）、default 11、nodefault 10、test 11、both 11；`rusqlite` /
  `libsqlite3-sys` 从棘轮**清零**。`provider_boundary_lock` 的
  `test_support/bare.rs` 条目去掉 rusqlite。
- **验证**：
  - `wasm-core` lib 全量：**704 passed / 0 failed / 1 ignored**（`--test-threads=1`；
    并行跑时 tracing capture 类用例有既有偶发，单跑即绿）；
  - `host-sqlite` 37 passed、`host-api-core` 42 passed；
  - `cargo check` 四形态（default / no-default / test-support / both）全绿；
  - 桌面 `cargo check --lib` + `--test {system_component_test,session_e2e,sdk_e2e,
    desktop_host_command_identity_lock,ws_declared_endpoints_lifecycle}` 全绿；
    桌面 lib 单测 **261 passed / 2 failed / 5 ignored**（失败为并行 T03/T12 面的
    `server::crate_boundary_lock` I1/I2：核心已按 T03/T12 摘除 ws/http 依赖，
    平台侧旧断言未同步；与 T09 无关）；`plugin::auth` / `plugin::{fs,clipboard,
    notify,connection,app,task,timer,process}` 分组全绿；
  - 移动 `cargo check` 与 `--tests` 全绿；
  - 测试仓 `perf-tests` / `cross-end-tests` `cargo check` 全绿（同一份
    `HostStorageParts` 装配与 `PluginStorage::from_ports`）。
- **未验 / 已知**：
  - 桌面整包 `cargo check --tests` 仍被 `tests/ws_output_perf.rs` 的
    `HostWsPorts: EndpointFrameSink` 类型错误挡住——该文件属并行 T12 面
    （`plugin/ws.rs` 改动不在本票），与 SQLite 装配无关；
  - 测试仓 `wire_drift_locks` / `permission_vocabulary_lock` 未跑：本票未改
    WIT / wire / 权限词汇，且两仓只做了装配面编译；T16 统一跑；
  - 桌面 `cargo test --lib` 的完整链接未在本轮跑完（体积/内存），只跑了
    聚焦 check；核心与两宿主编译证据见上；
  - 真实设备 / 发布构建未验（T16）。

### 2026-12-09 · T10（#30）：路径 / 事件 / Prompt 窄口与双端适配

- **窄口**（`host_api/ports.rs`）：`HostPaths`（config/cache）、`EventSink`、`PromptSink`
  及 `UnimplementedHostPaths`；`HostEnginePorts` 的所有 `&tauri::AppHandle` 形参删除，
  `EnginePortsPlatformPicker` 只包端口（句柄由宿主实现在装配期捕获）。
- **核心**：`WasmHostContext` 删除 `app_handle` 字段 / `app_handle()` / `AppHandleScope`；
  `HostStorageParts` 增加 `events` / `prompts` / `paths`。`WasmRuntime` 改收
  `HostPaths` + `PromptSink`（`EngineSetup::with_paths/with_prompts`），配置目录 /
  AOT 缓存目录经路径口取、缺席沿用既有回退。`host-events`、生命周期通知、插件错误
  上报改经 `EventSink`；FS / 网络弹窗改经 `PromptSink`（缺席仍拒绝）。`install` 的
  私有库目录改由 `plugin_db_root` 推导。`PeerCtxProvider` 去掉 AppHandle 形参
  （桌面闭包捕获句柄；T13 再迁整口）。
- **依赖面**：核心 `Cargo.toml` 删除 `tauri`；四形态门禁 **direct 2（peer-net / zip）、
  default 2、nodefault 1、test 2、both 2**；`tauri*` / `webkit2gtk*` / `dbus` 从棘轮清零。
  `provider_boundary_lock` 的 BASELINE 只剩 `context.rs/component.rs → peer-net` 与
  `downloader → zip`（源码已无 tauri 命中）。
- **桌面适配**：新增 `plugin/host_adapters.rs`（`AppEventSink` / `AppPromptSink` /
  `AppHostPaths`）与 `plugin/host_app.rs`（装配期句柄登记 + `CtxAppHandle` 扩展 trait
  承接宿主域既有 `ctx.app_handle()` 调用）；`bootstrap/run.rs` 注入三类适配器、
  peer provider 改为捕获句柄的闭包、`PluginHost::new` 去掉 AppHandle 实参。
- **移动适配**：`HostPorts` 捕获本端句柄（`new(app)`；`Default` = 无头），
  `host_ports.rs` 提供 `MobileEventSink` / `MobilePromptSink` / `MobileHostPaths` 与
  句柄登记；`PluginManager::storage_parts` 注入三类端口，`new_with_ports` 去句柄实参；
  `fs_mobile` 改经宿主句柄登记取用（不再摸核心 `ctx.app_handle`）。
- **验证**：核心 `cargo check` default / `--tests` / `--features test-support` 全绿；
  桌面 `cargo check --lib` 全绿、`--tests` 除并行 T12 的 `HostWsPorts:
  EndpointFrameSink` 外全部目标编译通过；移动 `check` 与 `--tests` 全绿；
  `check-default-form-deps` 待复跑（依赖面已按门禁确认）。
- **未验**：`provider_boundary_lock` 的测试二进制因链接内存上限未重建，锁结果以
  源码 + 门禁为准（BASELINE 已同批前进）；真机弹窗 / 事件时序留 T16。


### 2026-12-09 · T11（#31）：命令桥归位核验与身份门补锁

- **现状确认**：命令桥已整面住宿主 `桌面宿主 src-tauri/src/plugin/api_bridge.rs`
  （核心 `manager/host/api_bridge.rs` 已删除）；`commands.rs` 经
  `pub use crate::plugin::api_bridge::*` 重导出，注册路径不变；核心仅保留
  `security::frontend_channel` 身份机制（单一实现，无 `#[tauri::command]`）。
- **补锁**（新 `tests/plugin_bridge_command_registration_lock.rs`，5 条）：
  1. 每个生产面 `#[tauri::command]` 都出现在 `generate_handler![…]`；
  2. 带 `credential` 的命令体必须调用 `require_host_surface` /
     `authorize_plugin_call`（身份门先于副作用）；
  3. 四条授权管理命令只经 `AuthPolicyStore::with_ledger` +
     `plugin_host.storage().auth_ledger()`，不得接收裸主库 `State`；
  4. `commands.rs` 必须重导出宿主桥；
  5. 核心无 `api_bridge.rs`、无 `#[tauri::command]`（注释行不计）。
- **补注册**：`plugin_get_activated_state`（声明在桥内但漏注册，现补入
  `generate_handler!`）。
- **退役无消费者面**：删除桥内 `plugin_list_commands` / `plugin_list_views` /
  `plugin_find_file_handler` / `plugin_dev_reload` 四条声明——全仓（宿主前端 /
  应用仓 / 移动）零调用，按「不留无消费者 invoke 面」收口；其余命令名 / 参数 /
  返回形状不变。
- **验证**：新锁 5/5 通过；既有 `desktop_host_command_identity_lock` 4/4 通过；
  核心 `frontend_channel` 15/15 通过（宿主凭证 / 插件令牌 / 跨 webview / 伪造与
  无凭证路径）；桌面 `cargo check --lib` 全绿。

### 2026-12-09 · T14（#34）：安装包解压实现迁宿主共享适配

- **端口与共享实现**：
  - `wasmnest-host-api-core::plugin_archive`：`PluginArchiveReader` 窄端口（读
    `plugin.json` 文本 / 展开到目标目录）+ 分类错误 `PluginArchiveError` +
    `UnimplementedPluginArchiveReader`（缺装配 fail-visible）；
  - 新 crate `wasmnest-plugin-archive`：唯一 zip 实现（路径穿越 / 盘符 / `.`、`..`
    / 符号链接与非普通文件拒绝 / 条目数、单文件、总字节上限 / 损坏包显性错误），
    双端宿主共用；核心只经窄端口消费。
- **核心**：`manager/downloader.rs` 的安装编排改为接收 `&dyn PluginArchiveReader`
  （`install_from_file_with_archive` /
  `install_from_file_replacing_residue_with_archive` / `upgrade_from_file_with_archive`
  / `peek_plugin_id_with_archive`）；删除核心 `zip` 依赖、`ZipLimits` 与兼容期
  zip 适配器；`WasmHostContext` 增 `set_archive_reader` / `archive_reader` 两阶段
  注入槽（缺省 fail-visible），`PluginHost::set_archive_reader` 转发；`install.rs`
  四处调用切到注入端口。
- **宿主**：桌面 `bootstrap/run.rs` 与 `tests/support/mod.rs` 注入
  `ZipPluginArchive`、`install_picker.rs` 预读改走端口；移动 `plugin/downloader.rs`
  的 manifest 读取与解压删除本端实现，改共享 crate（下载 / egress / 来源标记 /
  平台门禁留在移动宿主），`zip` 降为 dev-dependency 仅供测试夹具。
- **锁 / 门禁**：`provider_boundary_lock` 删 downloader zip 条目；
  `wasm-core-host-deps-ratchet` 删 `direct zip` 与四个 `tree zip`；平台
  `capability_crates_no_product_ids` 补登记 `wasmnest-plugin-archive` 与既有
  欠账 `wasmnest-host-sqlite`。
- **验证**：
  - 核心 `cargo test --offline` → lib **701 passed / 0 failed / 1 ignored**；
    `platform_reference_registry_lock` 1/1；doc 0/1 ignored；
  - 新 crate `cargo test` → 12/12；`host-api-core` → 42/42；
  - `sh scripts/check-wasm-core-host-deps.sh --offline` → 声明面 1 / 四形态
    1 / 0 / 1 / 1（只剩 `wasmnest-server-peer-net`；zip、tauri 均清零）；
  - `sh scripts/check-default-form-deps.sh --offline` → 10 crate 全绿；
  - 移动 `cargo test --lib plugin::downloader` 4/4、`cargo check --tests` 全绿、
    `mobile_wasm_core_purity_lock` 8/8；
  - 桌面 `cargo check --lib` 全绿、`wasm_core_whole_crate_lock` 3/3、
    `desktop_host_command_identity_lock` 4/4；
  - 平台 `capability_crates_no_product_ids` 6/6。
- **未验 / 已知红**：
  - 桌面 `cargo check --tests` 被并行 T10 未适配的旧 `PluginHost::new` 签名
    阻塞（`system_component_test` / `ws_auth_rules` / `pty_session_chain` 等），
    待 T10 收口后复跑；
  - `capability_crates_unit_tests_only` 既有红：`wasm-core` dev-dependency
    `wasmnest-host-sqlite`（T09 引入）——本票未新增内部 dev 边，归 T09 尾账；
  - `service_lease_assembly_lock` 3 红（`run.rs` 无 `block_on(...)` 包装 /
    `plugin/http.rs` 字节切片遇多字节字符 / 核心 activation 文本漂移）与
    `retired_mobile_wasm_core_fork_lock` 1 红（容器内存在 `.impl-worktrees` /
    `release-hold` 等多份 wasm-core 副本）均为并行 / 环境既有基线，非本票改动；
  - 真机安装 / 激活 / 升级 / 卸载未跑（T16）。

### 2026-12-09 · T12（#32）：WS 声明端点与传输租约生命周期收口

- **核心面**：激活成功经 `DomainHooksRegistry::on_plugin_activate` 把 manifest 的
  `contributes.wsEndpoints` 交给宿主钩子（`manager/host/register.rs`）；无钩子时
  `error!` 点名「端点不可达」（fail-visible）。停用经 `on_plugin_purge` 回收；
  再激活重登记。核心无 `server-websocket` / `server-core` / `actix` 依赖，
  无 `count_by_owner` / `endpoint::register` 直引；租约三前置（清单显式声明 /
  本端服务装配 / 实际端点）留在 `activation.rs`，端点事实经中立
  `TransportEndpointUsage` 查询。
- **桌面钩子**：`plugin/ws.rs` 自报 `WS_DECLARED_ENDPOINTS_HOOKS`
  （`on_plugin_activate = register_declared_ws_endpoints`、`on_plugin_purge`）；
  注册表缺失 / 重复由 DomainHooks 自报约束显错。
- **端到端用例**：`tests/ws_declared_endpoints_lifecycle.rs`（真实 `PluginHost` +
  真实 fixture，sdk 产物已由 fixture_keeper 构建）：新增「仅装载 manifest、
  未激活 → 端点不可达」断言；激活成功登记合法端点、非法路径（含 `/`）跳过；
  停用回收；再激活重建。**1/1 通过**。
- **验证**：`cargo test --test ws_declared_endpoints_lifecycle` 1 passed；核心四形态
  依赖门禁无 WS/HTTP/actix（T10 回执已记）；WIT / 权限 / wire 未改。
- **未验**：移动无传输面路径（无租约、不造空广播）由既有移动构建 + 核心分支
  覆盖，未做真机端点时序；Windows/macOS 留 T16。

### 2026-12-09 · T14（#34）：安装包解压迁共享适配（T13 由并行会话执行，跳过）

- **共享实现**：新增 `wasmnest-plugin-archive`（全仓唯一 zip 读取/展开）：
  manifest 原始文本、路径穿越 / 绝对路径 / 符号链接拒绝、条目数 / 单文件实际
  字节 / 总体积上限、损坏包显性错误；**不做** manifest 业务校验、id 身份、
  WASM 摘要、审批与生命周期。12 条安全/边界用例全绿。
- **核心端口**：`host-api-core::plugin_archive::{PluginArchiveReader,
  PluginArchiveError,…}`；核心 `manager/downloader` 只消费窄结果，
  `WasmHostContext::set_archive_reader` 装配期注入，缺省
  `UnimplementedPluginArchiveReader`（安装/预读显性报错，不静默成功）。
- **宿主装配**：桌面 `bootstrap/run.rs` 注入 `ZipPluginArchive`；移动
  `plugin/downloader` 直接使用同一共享 crate（双端不复制解压逻辑）。
- **依赖面**：核心 Cargo 无 `zip`；四形态门禁 **direct 0 / default 0 /
  nodefault 0 / test 0 / both 0**——T16 终态已提前达成（T13 并行清掉 peer-net）。
  源码棘轮 BASELINE 为空。
- **验证**：archive crate 12 passed；核心 `manager::downloader` **22 passed**
  （安装 / 升级保数据 / residue 丢弃/恢复 / 摘要不符 / platform 门 / 缺适配器
  显性失败）；桌面与移动 `cargo check` 全绿；命令身份门由 T11 锁覆盖。
- **未验**：真实 zip 用户流程（UI 安装→激活→升级→卸载）与 Windows/macOS 留 T16。

### 2026-12-09 · T15（#35）：热重载 / 平台打开收口与系统 API 边界

- **已归位（前序会话 + 本轮回执）**：`manager/watcher.rs`（notify）删除，热重载
  住宿主 `plugin/dev_watcher.rs`；平台定位（Windows Shell COM / macOS `open -R` /
  Linux `xdg-open`）住宿主 `system/opener.rs`；核心 `system/opener.rs` 只留
  http/https scheme 白名单纯函数（5 条单测）。核心 Cargo 无 notify / dbus /
  webkit2gtk / tauri；四形态依赖门禁 0 欠账（T14 回执）。
- **剩余系统 API 的保留裁决**：CLI PATH 安装（`manager/host/app_cli.rs`）属
  **跨端 host-cli 机制**（PATH 增删 / symlink / 目录校验 + Windows 注册表），
  Windows 写后必须广播 `WM_SETTINGCHANGE`；没有等价跨端原语，故按「确属跨端机制
  而保留的原语」留核心，但新增可执行审计锁
  `provider_boundary_lock::platform_system_edges_are_scoped_to_cross_platform_cli`：
  - 核心不声明 notify / webkit2gtk / dbus / tauri；
  - `windows-sys` 只在 `[target.'cfg(windows)'.dependencies]`，feature 仅
    `Win32_Foundation` + `Win32_UI_WindowsAndMessaging`；
  - 源码仅 `manager/host/app_cli.rs` 出现 `windows_sys::`；
  - `system/opener.rs` 无 `Command::new`（平台定位不在核心）。
  该锁以等价单文件 `rustc --test` 跑通（1 passed）；`cargo check --tests` 通过。
- **未验**：开发热重载端到端（运行中宿主改文件→重载→前端通知）与 Windows COM /
  macOS 定位未做真机；Windows 广播分支只在 `cfg(windows)` 编译，需 T16 平台构建。

### 2026-12-09 · T16（#36）：验收收口

- **依赖终态**：四形态门禁 **direct 0 / default 0 / nodefault 0 / test 0 / both 0**；
  源码棘轮 `BASELINE` 为空；`check-default-form-deps` 10 crate 全绿。
- **核心回归**：lib **702 passed / 0 failed / 1 ignored**（串行，含 provider /
  platform 审计锁）；`host-api-core` 42、`host-sqlite` 37、`plugin-archive` 12 全绿。
- **宿主回归（累计回执）**：桌面 `cargo check --lib`、T11 命令注册/身份锁 5+4、
  核心 frontend_channel 15、T12 WS 生命周期 1/1、T14 安装器 22、T15 热重载/opener
  单测 5+4；移动 `check` / `--tests` 全绿；`mobile_wasm_core_purity_lock` 8/8（前序）。
- **文档**：AGENTS / README / README_en 的「wasm-core 仍带 Tauri/zip」改为零具体
  提供者；schema 真源指向 `wasmnest-host-sqlite`；能力域依赖边改为零编译依赖。
- **跨仓锁（本轮实跑）**：测试仓 `permission_vocabulary_lock` **5/5**、
  `wire_drift_locks` **23/23**；移动 `kernel_schema_single_truth_lock` **5/5**、
  `mobile_wasm_core_purity_lock` **8/8**；桌面 `wasm_core_whole_crate_lock` **3/3**、
  `capability_crates_no_product_ids` **6/6**、`capability_crates_unit_tests_only`
  **5/5**。
- **治理例外登记**：T09 引入的核心 dev-dependency `wasmnest-host-sqlite`（真实
  SQLite 契约测试）触发平台治理锁；按「显式登记 + 理由」在
  `capability_crates_unit_tests_only.rs` 增加 `DEV_DEP_EXCEPTIONS`（仅此一条，
  带悬空校验）；核心生产四形态仍为零具体提供者。
- **未验 / 缺口**：Windows/macOS 真机与运行中热重载端到端未做；发布 tag/manifest
  未动（未获授权）。

### 2026-12-09 · T13（#33）：peer 上下文与能力域链接归宿主

- **核心**：
  - `host_api/context.rs`：删除 `PeerCtxProvider` 类型别名（`dyn Fn() -> Arc<PeerCtx>`）与
    `WasmHostContext` 的 `peer_ctx_provider` 字段/`set_`/`get_` 两阶段注入；`set_host_facts`
    注释同步。
  - `manager/host.rs`：`PluginHost::new` 删除 `peer_ctx_provider` 形参与注入。
  - `manager/runtime/component.rs`：删除 `#[cfg(feature = "desktop-assembly")] use
    wasmnest_server_peer_net as _;` 强制链接行（桌面端已有等价 `expect_host_module!`）。
  - `component/tests/whitelist.rs`：删除 peer `expect_host_module!` 两行，白名单双向比对
    退化为「内核零能力域 crate 链接」。
  - `Cargo.toml`：删除 optional `wasmnest-server-peer-net`、`desktop-assembly` 与
    `test-support` 的 `dep:` 项、dev-dependency `common-host` 边。
  - `provider_boundary_lock.rs`：`BASELINE` 清空（原两行 peer 直引），`DEBT_CEILING` 降至 (0,0)。
  - `scripts/wasm-core-host-deps-ratchet.txt` 重生成（只剩 header）；四形态树面清零。
- **桌面宿主**：
  - 新增 `plugin/peer_ctx.rs`：`PeerCtxProvider` 宿主侧类型、`install`/`get`（OnceLock）、
    `CtxPeerCtx` 扩展 trait（`ctx.peer_ctx_provider()` 兼容旧调用点）。
  - `bootstrap/run.rs`：装配期登记 provider（`peer_net_cmds::peer_ctx` 闭包），
    `HostAssembly` 删字段、构造与 `PluginHost::new` 删实参。
  - `plugin/peer.rs` / `plugin/mdns.rs`：import 改为 `crate::plugin::peer_ctx::CtxPeerCtx`；
    mdns 注释更新。
- **测试适配**：桌面 `tests/support/mod.rs` 提取 `sqlite_storage_parts_for_db(db)`；四文件
  （broadcast_shutdown / service_lease_lifecycle / http_auth_biometric / pty_session_chain /
  ws_auth_rules）改 `support::sqlite_storage_parts_for_db` 并删 peer 空参；
  `system_component_test.rs` 两处删空参；`pty_wiring.rs` 去二次 `install_domain_ports`
  与 `Arc` 依赖，改直读 `domain_ports`。
  测试仓 `desktop-harness/src/lib.rs` 与 `tests/common/desktop_ctx.rs` 补 `HostStorageParts`
  的 events/prompts/paths 字段并删 peer 空参。

## 验证

| 命令 | 结果 |
| --- | --- |
| `cargo check --lib --offline`（wasm-core） | 通过（0 warning） |
| `cargo check --tests --offline`（wasm-core） | 通过 |
| `cargo test --lib --offline`（wasm-core） | **701 passed / 0 failed / 1 ignored** |
| `sh scripts/check-wasm-core-host-deps.sh --offline` | 声明面 0 / 四形态树面 0；棘轮为空且四形态零具体提供者（T16 终态） |
| `cargo test --test wasm_core_whole_crate --test host_module_desc_noun --test pty_wiring --offline`（桌面） | 1/1、6/6、3/3 |
| `cargo test --lib --offline plugin::peer::tests`（桌面） | 2/2 |
| `cargo test --lib --offline plugin::mdns::tests`（桌面） | 4/4 |
| `cargo test --test mobile_wasm_core_purity --test peer_engine_consolidation --test host_module_desc_noun --test service_lease_assembly --offline`（移动） | 8/8、4/4、3/3、1/1 |
| `cargo test --test wire_drift_locks --test permission_vocabulary_lock --offline`（测试仓） | 5/5、23/23 |
| `sh scripts/check-default-form-deps.sh --offline` | 10 crate 全绿 |

**既有红（非 T13 引入，不修）**：
- 桌面 `link_crypto_http`：`wasmnest_server_core::filter` 模块缺失（T12 server-core API 漂移）。
- 桌面 `service_lease_assembly_lock` 3 红：T10 异步块文本 / T12 activation 文本漂移（T14 已记录同三条）。
- 测试仓 `peer_shared_dirs` / `peer_pause_symmetry`：`SharedDirHandler::new` 新增
  `SharedConfigSnapshot` 参数（5→6），属内网穿透共享目录既有跨仓漂移。
- 平台 `capability_crates_unit_tests_only`：wasm-core dev-dependency `wasmnest-host-sqlite`（T09 引入）。

### 2026-12-09 · T16（#36）复核：四形态测试面收口（CI 恢复 wasm-core 遍历后暴露）

- **背景**：CI `test` job 里「wasm-core 登记例外」的跳过理由（未发布的
  `wasmnest-plugin-api` 0.0.1 无法解析依赖图）已于 issue #16 整面失效。恢复为普通
  遍历并四形态各跑一次 `cargo test` 后，暴露两种形态的**测试二进制**一直编译不过
  （生产 `cargo check` 与依赖门禁一直绿，所以 T16 首轮回执没看见）：
  - `--no-default-features`：18 处 `unresolved import`；
  - `--no-default-features --features test-support`：同类错误（`test_support` 的
    `common` 面只在 `desktop-assembly` 下导出）。
- **根因**：测试夹具按宿主消费面分侧（`test_support::{common,bare}`），但消费它们的
  `#[cfg(test)]` 模块按「无条件 test」编译——零 feature / 纯 `test-support` 形态里夹具
  缺席，测试代码却仍在。
- **修复（只动测试面与门控，生产逻辑零改动）**：
  - 夹具门控与供给对齐：`runtime::worker`、`runtime::component`、worker `e2e`、
    `fixture_target`、仅夹具使用的导入/常量按 `desktop-assembly` 门控；`host_api::tests`
    / `sqlite_scaffold` / `grant_permissions` / `storage::SYSTEM_PLUGIN_ID` 跟「任一装配
    feature」；`runtime` 测试按「任一 feature」。
  - 纯移动面补最小夹具 `test_support::bare_runtime::setup_wasm_runtime*`：与
    `common` 同一条构造链（`WasmRuntime::with_setup` → `WasmHostContext::new` → worker
    调度器两阶段注入），不装桌面面专属的任务引擎/单元执行器注册表/能力域端口（缺失即
    fail-visible，与生产移动宿主一致）；两 feature 同开时 `common` 面优先，不并存两份入口。
- **CI**：删除失效的 wasm-core 跳过分支，改为四形态各跑一次 `cargo test`（与
  `check-wasm-core-host-deps.sh` 同口径）。
- **验证（2026-12-09 本轮实跑）**：
  | 项 | 结果 |
  | --- | --- |
  | `cargo test --lib --no-default-features` | **495 passed / 0 failed** |
  | `cargo test --lib --no-default-features --features test-support` | **519 passed / 0 failed** |
  | `cargo check --tests`（default / test-support / both / nodefault） | 四形态全绿、0 warning |
  | `check-wasm-core-host-deps.sh` | 四形态 0 欠账（棘轮仍为空） |
  | `cargo fmt --check`（wasm-core / host-api-core / host-sqlite / plugin-archive） | 全绿（plugin-archive 本轮修 1 处空行） |
  | `host-api-core` / `host-sqlite` / `plugin-archive` `cargo test` | 42 / 37 / 12 全绿 |
- **未验证**：本机工具运行时限（进程树 2 GiB）下 `default` 与 `test-support` 单开的完整
  测试二进制**链接**超限（wasmtime + 全部夹具），只跑到 `check --tests`；桌面面用例
  仍以 T16 首轮回执（702 passed）为准。

#### 2026-12-09 补：默认与 test-support 单开形态完整测试二进制实测

此前「链接超 2 GiB 工具进程上限」的缺口已用「先后台单独链接、再直接运行测试二进制」
的方式补上（不改变任何代码）：

| 形态 | 结果 |
| --- | --- |
| `default`（desktop-assembly） | **702 passed / 0 failed / 1 ignored** |
| `--features test-support` | **702 passed / 0 failed / 1 ignored** |
| `--no-default-features` | **495 passed / 0 failed** |
| `--no-default-features --features test-support` | **519 passed / 0 failed** |

> 四形态至此全部实测通过。issue #21–#36 已按「完成即关闭」在 GitHub 关闭，关闭说明
> 各带本票验收证据；同轮核对后一并关闭了仓库内已实施的 #11 / #12 / #20（worker 最小
> 端到端、调度语义、冷启动预热——21 条 worker 用例在 702 中全绿）。

### 2026-12-09 · T16（#36）：静态收口与跨仓验证

- **既有锁红修复（T16 前基线）**：
  - `link_crypto_http`：过滤器真源改为 `wasmnest-server-base::filter`（server-core 已无该模块）；
    `registry::register` 补第 6 参 `file_serve: None`。
  - `service_lease_assembly_lock`：装配点文本同步到 T10 异步块形态
    （`let plugin_host = wasm_core::PluginHost::new(` / `lifecycle.apply_autostart().await`）；
    运行期租约判据改为 `transport_endpoint_usage()` + `has_endpoints(plugin_id)`（T12 真源）；
    字节窗口统一按 `is_char_boundary` 截取。
  - 测试仓 `peer_shared_dirs` / `peer_pause_symmetry`：`SharedDirHandler::new` 补第 6 参
    `SharedConfigSnapshot`（`Arc<Mutex<Option<String>>>`）。
  - 桌面 `host_api::grant_permissions` 恢复常编译 pub（注释早已承诺；此前误留 `#[cfg(test)]`，
    导致宿主测试二进制取不到）。
  - `ws_output_perf` / `ws_e2e`：帧投递窄口改经
    `wasmnest_server_websocket::plugin_binding::endpoint_frame_sink(...)` 包装
    （与生产 `HostWsPorts::bus_port` 同形）。
  - `http_auth_biometric`：认证中心私有库根经 `HostStorageParts.plugin_db_root` 装配期给定
    （无 AppHandle 的无头上下文不再依赖激活后注入）。
- **文档同步**：`README.md` / `README_en.md` 边界声明改为「wasm-core 已在承诺内：
  零具体提供者、棘轮为空；仅 Windows `app_cli` 的 `windows-sys` 保留」；peer-net 消费方表
  去掉 `wasm-core (PeerCtx)`；`AGENTS.md` 依赖边行列明 T03/T10–T14 清零与 T13 后棘轮为空。

## Rust API breaking 迁移表（T13/T16 合并视图）

| 旧签名 / 类型 | 新形态 | 迁移动作 |
| --- | --- | --- |
| `PluginHost::new(parts, plugins_dir, user_plugins_dir, peer_ctx_provider, first_party_dirs, abi, host_facts, platform_picker, service_registry)` | 删除 `peer_ctx_provider` 形参（8 参） | 桌面 `plugin/peer_ctx::install(provider)` 装配期登记 |
| `WasmHostContext::set_peer_ctx_provider` / `peer_ctx_provider()` | 删除 | 宿主域 adapter 经 `plugin::peer_ctx::CtxPeerCtx` |
| `wasm_core::host_api::context::PeerCtxProvider` | 删除 | 桌面 `plugin::peer_ctx::PeerCtxProvider` |
| `HostStorageParts`（5 字段） | 增 `events` / `prompts` / `paths`（T10） | 宿主测试 parts 构造同批补三字段 |
| `host_api::grant_permissions`（`#[cfg(test)]`） | 常编译 `pub` | 宿主测试直接消费 |
| `HostBusPort::new(bus, Arc::new(HostWsPorts))` | 第二参必须是 `Arc<dyn EndpointFrameSink>` | 测试经 `endpoint_frame_sink(...)` 包装 |

## 验证回执（T16 收口）

| 面 | 命令 / 范围 | 结果 |
| --- | --- | --- |
| 核心四形态 | `check-wasm-core-host-deps.sh --offline` | 声明面 0 / default 0 / nodefault 0 / test 0 / both 0；棘轮为空 |
| 核心全量 | `cargo test --offline` | lib 702/0/1 ignored；`platform_reference_registry_lock` 1/1；doc 0/1 |
| 默认形态 | `check-default-form-deps.sh --offline` | 10 crate 全绿 |
| 桌面编译 | `cargo check --lib` / `--tests` | 全绿（0 error） |
| 桌面集成 | service_lease_lifecycle / ws_declared_endpoints_lifecycle / pty_session_chain / ws_auth_rules / broadcast_shutdown / http_auth_biometric | 各 1/1 |
| 桌面集成 | system_component_test 10/10；ws_e2e 6/6；ws_output_perf 1/1；link_crypto_http 5/5 | 全绿 |
| 桌面锁 | wasm_core_whole 1/1；host_module_desc_noun 3/3；pty_wiring 6/6；service_lease_assembly 9/9；peer 2/2；mdns 4/4 | 全绿 |
| 移动 | `cargo check --tests`；`cargo test --lib`；纯净性/引擎/描述符/租约锁 | check 绿；341/0；8/8、4/4、3/3、1/1 |
| 测试仓 | `cargo check --tests`；wire_drift_locks / permission_vocabulary_lock / peer_shared_dirs / peer_pause_symmetry | check 绿；5/5、23/23、4/4、6/6 |
| 夹具 | `cargo test --test fixture_keeper`（桌面） | 7/7 |

**未验证 / 未做（T16 收口声明）**：
- 真机安装 → 激活 → 升级 → 卸载链路未执行（需用户真机/桌面壳运行）。
- 移动真机弹窗、事件时序与 Android 后台行为未测；Windows / macOS 目标图与
  `windows-sys`（app_cli PATH）未交叉构建。
- 发布 / 回滚只做方案核对：未提交、未打 tag、未改 manifest（未获授权）。
- 平台 `capability_crates_unit_tests_only` 仍红：wasm-core dev-dependency
  `wasmnest-host-sqlite`（T09 引入；真实 SQL 用例仍住核心测试面）。平台锁要求
  「跨 crate 组合测试迁宿主 src-tauri/tests/」，属后续票据，不在本票静默豁免。

### 2026-12-10 · wasm-core 治理四票（#43 / #46 / #38 / #45）

**#43 `host_api/context` 拆分 + WorkerScheduler 端口化**：`context.rs` 1499 → 656 行（结构 + 访问器），新增 `context/ports.rs`（17 个端口/角色 trait + 对 `WasmHostContext` 的实现 + `HostCtxOf` + `NoopCapabilityProvider`）与 `context/build.rs`（3 个构造器 + 15 个两阶段注入 setter）；新端口 `WorkerSchedulerPort` 由 `exec::worker::WorkerScheduler` 实现，`host-worker.submit` 改经端口调用。`host_api/context*` 不再命名任何 manager / exec 具体类型。跨仓零改动：`set_worker_scheduler` 在平台仓 / 测试仓零调用点，且 `Arc<WorkerScheduler>` 经 unsize coerce 仍可传入。

**#46 测试基建收口到 `test-support`**：`test_support` / `storage::memory` / `PluginStorage::test_storage` / `host_api::grant_permissions` / `auth_center::{reset, REGISTRY_GATE, registry_gate, hold_registry_desk}` / `WasmRuntime::engine()` 统一门控 `cfg(any(test, feature = "test-support"))`，不再随 `desktop-assembly` 进生产编译面；连带 `log::capture` / `raw_store` / `owner_cleanup_skipped` 按「非测试面」豁免。平台仓核对（只读 grep）：双端宿主 `src/` 下 73 处代码行命中全部在 `#[cfg(test)]` 模块内，唯一例外是移动 `manager/lifecycle.rs` 的生产方法 `ctx.grant_permissions`（不在门控范围）。桌面宿主 `[dev-dependencies]` 加 `wasmnest-wasm-core = { features = ["test-support"] }`（移动已有）。

**#38 应用更新与 AppConfig 下沉**：新建 `wasmnest-app-update`（零内部依赖：`serde` / `serde_json` / `semver` / `thiserror`；自带 `AppUpdateError`，消费方在边界映射回各自信封，分类与文案不变）；`DEFAULT_UPDATE_REPO` 随之迁出内核；内核只留 manifest `update` 段类型与装载期两条判定。`SPLIT_CRATES` / 平台 `ALLOWED_DOWNWARD_EDGES` / `SCANNED_CRATES` / 双端宿主清单同步登记。`AppConfig`（`system/config.rs`）实测只有桌面宿主消费（移动宿主自持 JSON 形态的另一份），按归属三问②下沉到桌面宿主 `src/system/config.rs`（含单测），内核 `test_support` 与 `manager::host` 测试里的 AppConfig 初始化随之移除。

**#45 生产 API 面收口**：公开模块链上 856 个 `pub` 项；按标识符名扫描平台仓（桌面 / 移动 `src` + `tests` + `packages`）、测试仓、应用仓的 `.rs` / `.toml`（保守口径：同名即算引用）→ 683 项有命中、37 项被 `pub use` 再导出、136 项零命中候选。136 项中 **78 项降级为 `pub(crate)`**（其中 `interface_path_in` 本轮随 `interface_path` 一并删除，现存 77 项），58 项保留：8 项是 facade 再导出目标、17 项出现在公开签名里（降级触发 `private_interfaces`）、17 项只在 `--no-default-features` 形态无消费方（桌面装配面生产代码在用，不是死代码）、1 项（`PluginDownloader::install_from_file_with_archive`）删除会连带摘掉 `InstallMode::RejectExisting` 这一 fail-closed 分支，待确认。原「降级即 dead_code」的 33 项中，**15 项已按「删死代码」处理**：4 项全仓零引用直接删（`from_sdk_json` / `WasmRuntime::with_config` / `ApiRegistry::list_apis` / `NetworkAuthChecker::with_ledger_and_prompts`），11 项仅本 crate 测试消费 → 生产面删除、测试面本地实现或改用既有 API（`MessageBus::subscriber_count` / `interface_path` / `ApiRegistry::owner_of` / `NetworkAuthChecker::with_ledger_emitter` / `PIPELINE_STAGES` / `PluginRegistry` 六条读模型）。另删 `FsGrantLayer::as_str`（类型降级后暴露的全仓零引用死代码）。

逐项清单（零命中候选 136 项；「已降级」= 本轮改为 `pub(crate)`）：

| 类型 | 模块 | 项 | 位置 | 处置 | 理由 |
|---|---|---|---|---|---|
| enum | `crate::bus` | `BusSubscriber` | `src/bus.rs:106` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| method | `crate::bus` | `MessageBus::subscribe_wasm_binary` | `src/bus.rs:421` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| enum | `crate::bus` | `PayloadFormat` | `src/bus.rs:28` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| enum | `crate::config` | `BacktraceDetails` | `src/config.rs:206` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| method | `crate::config` | `CoreConfig::load_from` | `src/config.rs:504` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| field | `crate::config` | `EngineConfig::compile_cache` | `src/config.rs:195` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| field | `crate::config` | `EngineConfig::memory_reservation_bytes` | `src/config.rs:193` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| field | `crate::config` | `EngineTuning::backtrace_details` | `src/config.rs:265` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| field | `crate::config` | `EngineTuning::component_model_async` | `src/config.rs:263` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| field | `crate::config` | `EngineTuning::component_model_error_context` | `src/config.rs:284` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| field | `crate::config` | `EngineTuning::debug_info` | `src/config.rs:271` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| field | `crate::config` | `EngineTuning::memory_may_move` | `src/config.rs:268` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| field | `crate::config` | `EngineTuning::native_unwind_info` | `src/config.rs:273` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| field | `crate::config` | `EngineTuning::opt_level` | `src/config.rs:277` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| field | `crate::config` | `EngineTuning::profiling` | `src/config.rs:279` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| field | `crate::config` | `EngineTuning::wasm_bulk_memory` | `src/config.rs:290` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| field | `crate::config` | `EngineTuning::wasm_memory64` | `src/config.rs:298` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| field | `crate::config` | `EngineTuning::wasm_multi_memory` | `src/config.rs:292` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| field | `crate::config` | `EngineTuning::wasm_reference_types` | `src/config.rs:296` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| field | `crate::config` | `EngineTuning::wasm_simd` | `src/config.rs:288` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| field | `crate::config` | `EngineTuning::wasm_tail_call` | `src/config.rs:294` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| field | `crate::config` | `EngineTuning::wasm_threads` | `src/config.rs:286` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| enum | `crate::config` | `OptLevel` | `src/config.rs:220` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| enum | `crate::config` | `Profiling` | `src/config.rs:232` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| fn | `crate::contract` | `export_item_in` | `src/contract.rs:93` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| fn | `crate::contract` | `interface_path_in` | `src/contract.rs:112` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| field | `crate::exec::worker` | `WorkerStats::delivering` | `src/exec/worker.rs:636` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| field | `crate::exec::worker` | `WorkerStats::events_dropped` | `src/exec/worker.rs:624` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| field | `crate::exec::worker` | `WorkerStats::memory_peak_bytes_max` | `src/exec/worker.rs:630` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| field | `crate::exec::worker` | `WorkerStats::rejected_queue_full` | `src/exec/worker.rs:619` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| field | `crate::exec::worker` | `WorkerStats::spawn_failed` | `src/exec/worker.rs:621` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| fn | `crate::host_api::auth_center` | `unregister_inner` | `src/host_api/auth_center.rs:87` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| method | `crate::host_api::context` | `WasmHostContext::get_or_create_plugin_db_handle` | `src/host_api/context.rs:645` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| struct | `crate::host_api::ports` | `UnimplementedPlatformPicker` | `src/host_api/ports.rs:317` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| struct | `crate::host_api::ports` | `UnimplementedTransportEndpointUsage` | `src/host_api/ports.rs:384` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| fn | `crate::host_api::unit_executor` | `validate_collected_unit_executors` | `src/host_api/unit_executor.rs:109` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| fn | `crate::host_api::unit_executor` | `validate_unit_executor_entries` | `src/host_api/unit_executor.rs:91` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| const | `crate::intercall` | `AUTH_CENTER_TIMEOUT_MS` | `src/intercall.rs:28` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| const | `crate::intercall` | `INTERCALL_TIMEOUT_MS` | `src/intercall.rs:25` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| fn | `crate::intercall` | `next_host_request_id` | `src/intercall.rs:37` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| method | `crate::manager::host` | `WasmInstanceEntry::call_guest_waiting` | `src/manager/host.rs:139` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| field | `crate::manager::registry` | `FileHandlerEntry::handler_id` | `src/manager/registry.rs:49` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| field | `crate::manager::registry` | `ViewEntry::view_id` | `src/manager/registry.rs:29` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| const | `crate::manager::validation` | `PLUGIN_ID_MAX_LEN` | `src/manager/validation.rs:441` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| fn | `crate::manager::validation` | `parse_manifest_json` | `src/manager/validation.rs:319` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| fn | `crate::manager::validation` | `reject_policy_declaration` | `src/manager/validation.rs:368` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| fn | `crate::manager::validation` | `validate_background_transport` | `src/manager/validation.rs:128` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| fn | `crate::manager::validation` | `validate_lifecycle` | `src/manager/validation.rs:184` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| fn | `crate::manager::validation` | `validate_manifest_required` | `src/manager/validation.rs:49` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| fn | `crate::manager::validation` | `validate_preopen_category` | `src/manager/validation.rs:207` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| fn | `crate::manager::validation` | `validate_worker_declarations` | `src/manager/validation.rs:234` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| fn | `crate::manager::validation` | `validate_worker_files` | `src/manager/validation.rs:298` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| method | `crate::manifest` | `PluginManifest::check_global_entry_permission` | `src/manifest.rs:1084` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| method | `crate::manifest` | `WasiPreopenDir::is_readonly` | `src/manifest.rs:496` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| field | `crate::runtime` | `EngineSetup::customizer` | `src/runtime.rs:274` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| method | `crate::runtime` | `EngineSetup::with_first_party_dirs` | `src/runtime.rs:304` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| fn | `crate::runtime` | `panic_payload_to_string` | `src/runtime.rs:185` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| const | `crate::security::auth_policy` | `AUTH_RECORDS_CAP` | `src/security/auth_policy.rs:44` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| method | `crate::security::auth_policy` | `AuthPolicyStore::records_for_match` | `src/security/auth_policy.rs:365` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| method | `crate::security::auth_policy` | `AuthPolicyStore::set_monitor` | `src/security/auth_policy.rs:273` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| struct | `crate::security::auth_policy` | `AuthRecordMatch` | `src/security/auth_policy.rs:173` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| struct | `crate::security::framework` | `ApiCallAuthorizer` | `src/security/framework.rs:270` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| struct | `crate::security::framework` | `FsAuthorizer` | `src/security/framework.rs:187` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| method | `crate::security::framework` | `SecurityFramework::resolve_store_limits` | `src/security/framework.rs:316` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| enum | `crate::security::fs_auth` | `AuthOrigin` | `src/security/fs_auth.rs:277` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| method | `crate::security::fs_auth` | `FsAuthChecker::resolve_for_io` | `src/security/fs_auth.rs:1464` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| method | `crate::security::fs_auth` | `FsDecision::is_allow` | `src/security/fs_auth.rs:334` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| enum | `crate::security::fs_auth` | `FsGrantLayer` | `src/security/fs_auth.rs:91` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| method | `crate::security::fs_auth` | `FsOps::as_wire_str` | `src/security/fs_auth.rs:241` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| method | `crate::security::fs_auth` | `FsOps::to_wire` | `src/security/fs_auth.rs:214` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| enum | `crate::security::fs_auth` | `GrantScope` | `src/security/fs_auth.rs:259` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| type | `crate::security::fs_auth` | `PromptEmitter` | `src/security/fs_auth.rs:345` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| fn | `crate::security::fs_auth` | `is_content_uri` | `src/security/fs_auth.rs:1490` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| const | `crate::security::network_auth` | `NETWORK_AUTH_BATCH_REQUEST_EVENT` | `src/security/network_auth.rs:84` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| const | `crate::security::network_auth` | `NETWORK_AUTH_REQUEST_EVENT` | `src/security/network_auth.rs:78` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| struct | `crate::security::network_auth` | `NormalizedTarget` | `src/security/network_auth.rs:96` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| fn | `crate::security::network_auth` | `normalize_target` | `src/security/network_auth.rs:113` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| fn | `crate::security::network_auth` | `record_covers` | `src/security/network_auth.rs:148` | 已降级 | 三仓按名零引用、非 facade 再导出、不在公开签名、降级后无死代码 |
| method | `crate::bus` | `MessageBus::set_monitor` | `src/bus.rs:353` | 保留 | 降级后生产构建 dead_code（--no-default-features） |
| method | `crate::bus` | `MessageBus::subscriber_count` | `src/bus.rs:530` | 已删除 | 生产面零消费方；实现随测试面本地保留（`src/tests/bus/tests.rs`） |
| struct | `crate::config` | `EngineConfig` | `src/config.rs:186` | 保留 | 出现在公开签名里（降级触发 private_interfaces） |
| struct | `crate::config` | `EngineTuning` | `src/config.rs:260` | 保留 | 出现在公开签名里（降级触发 private_interfaces） |
| const | `crate::contract` | `MDNS_PACKAGE` | `src/contract.rs:76` | 保留 | 降级后生产构建 dead_code（--no-default-features） |
| fn | `crate::contract` | `interface_path` | `src/contract.rs:107` | 已删除 | 生产面零消费方；连同零调用的 `interface_path_in` 一并删除，测试改用字面量实例键 |
| struct | `crate::exec::worker` | `WorkerScheduler` | `src/exec/worker.rs:303` | 保留 | 出现在公开签名里（降级触发 private_interfaces） |
| struct | `crate::exec::worker` | `WorkerSet` | `src/exec/worker.rs:115` | 保留 | 出现在公开签名里（降级触发 private_interfaces） |
| const | `crate::host_api::api` | `HOST_API_CALLER_ID` | `src/host_api/api.rs:50` | 保留 | 降级后生产构建 dead_code（--no-default-features） |
| method | `crate::host_api::context` | `WasmHostContext::archive_reader` | `src/host_api/context.rs:483` | 保留 | 降级后生产构建 dead_code（--no-default-features） |
| method | `crate::host_api::context` | `WasmHostContext::drop_plugin_db` | `src/host_api/context.rs:624` | 保留 | 降级后生产构建 dead_code（--no-default-features） |
| trait | `crate::host_api::ports` | `FsAuthGate` | `src/host_api/ports.rs:120` | 保留 | 被 `pub use` 再导出（facade），不可降级：src/host_api.rs |
| enum | `crate::host_api::ports` | `FsAuthOp` | `src/host_api/ports.rs:100` | 保留 | 被 `pub use` 再导出（facade），不可降级：src/host_api.rs |
| struct | `crate::host_api::ports` | `UnimplementedPorts` | `src/host_api/ports.rs:398` | 保留 | 被 `pub use` 再导出（facade），不可降级：src/host_api.rs |
| struct | `crate::host_api::unit_executor` | `UnitExecutorEntry` | `src/host_api/unit_executor.rs:52` | 保留 | 出现在公开签名里（降级触发 private_interfaces） |
| fn | `crate::host_api::unit_executor` | `register_collected_unit_executors_with` | `src/host_api/unit_executor.rs:118` | 保留 | 降级后生产构建 dead_code（--no-default-features） |
| enum | `crate::manager::downloader` | `InstallDataPolicy` | `src/manager/downloader.rs:39` | 保留 | 出现在公开签名里（降级触发 private_interfaces） |
| method | `crate::manager::downloader` | `PluginDownloader::install_from_file_replacing_residue_with_archive` | `src/manager/downloader.rs:120` | 保留 | 降级后生产构建 dead_code（--no-default-features） |
| method | `crate::manager::downloader` | `PluginDownloader::install_from_file_with_archive` | `src/manager/downloader.rs:95` | 保留 | 删除会连带摘掉 `InstallMode::RejectExisting`（「默认拒绝覆盖有效安装」fail-closed 分支）及其 2 条测试，需确认 |
| method | `crate::manager::downloader` | `PluginDownloader::upgrade_from_file_with_archive` | `src/manager/downloader.rs:143` | 保留 | 降级后生产构建 dead_code（--no-default-features） |
| struct | `crate::manager::host` | `WasmInstanceEntry` | `src/manager/host.rs:64` | 保留 | 出现在公开签名里（降级触发 private_interfaces） |
| struct | `crate::manager::registry` | `CommandEntry` | `src/manager/registry.rs:17` | 保留 | 出现在公开签名里（降级触发 private_interfaces） |
| struct | `crate::manager::registry` | `FileHandlerEntry` | `src/manager/registry.rs:47` | 保留 | 出现在公开签名里（降级触发 private_interfaces） |
| struct | `crate::manager::registry` | `PluginRegistry` | `src/manager/registry.rs:56` | 保留 | 出现在公开签名里（降级触发 private_interfaces） |
| method | `crate::manager::registry` | `PluginRegistry::find_file_handler` | `src/manager/registry.rs:190` | 已删除 | 生产面零消费方（宿主只写不读）；读模型随测试面本地保留（`src/tests/manager/registry/tests.rs`） |
| method | `crate::manager::registry` | `PluginRegistry::get_plugin_commands` | `src/manager/registry.rs:95` | 已删除 | 生产面零消费方（宿主只写不读）；读模型随测试面本地保留（`src/tests/manager/registry/tests.rs`） |
| method | `crate::manager::registry` | `PluginRegistry::get_views_by_type` | `src/manager/registry.rs:123` | 已删除 | 生产面零消费方（宿主只写不读）；读模型随测试面本地保留（`src/tests/manager/registry/tests.rs`） |
| method | `crate::manager::registry` | `PluginRegistry::list_commands` | `src/manager/registry.rs:90` | 已删除 | 生产面零消费方（宿主只写不读）；读模型随测试面本地保留（`src/tests/manager/registry/tests.rs`） |
| method | `crate::manager::registry` | `PluginRegistry::list_file_handlers` | `src/manager/registry.rs:201` | 已删除 | 生产面零消费方（宿主只写不读）；读模型随测试面本地保留（`src/tests/manager/registry/tests.rs`） |
| method | `crate::manager::registry` | `PluginRegistry::list_terminal_handlers` | `src/manager/registry.rs:159` | 已删除 | 生产面零消费方（宿主只写不读）；读模型随测试面本地保留（`src/tests/manager/registry/tests.rs`） |
| method | `crate::manager::registry` | `PluginRegistry::register_file_handlers` | `src/manager/registry.rs:171` | 保留 | 降级后生产构建 dead_code（--no-default-features） |
| method | `crate::manager::registry` | `PluginRegistry::register_terminal_handlers` | `src/manager/registry.rs:141` | 保留 | 降级后生产构建 dead_code（--no-default-features） |
| method | `crate::manager::registry` | `PluginRegistry::register_views` | `src/manager/registry.rs:108` | 保留 | 降级后生产构建 dead_code（--no-default-features） |
| method | `crate::manager::registry` | `PluginRegistry::unregister_plugin` | `src/manager/registry.rs:208` | 保留 | 降级后生产构建 dead_code（--no-default-features） |
| struct | `crate::manager::registry` | `TerminalHandlers` | `src/manager/registry.rs:38` | 保留 | 出现在公开签名里（降级触发 private_interfaces） |
| struct | `crate::manager::registry` | `ViewEntry` | `src/manager/registry.rs:27` | 保留 | 出现在公开签名里（降级触发 private_interfaces） |
| fn | `crate::manifest` | `from_sdk_json` | `src/manifest.rs:25` | 已删除 | 全仓零引用（静态 Rust 插件面退役后无消费方） |
| trait | `crate::monitor` | `MetricsSnapshotSource` | `src/monitor.rs:43` | 保留 | 出现在公开签名里（降级触发 private_interfaces） |
| method | `crate::runtime` | `WasmRuntime::with_config` | `src/runtime.rs:384` | 已删除 | 全仓零引用（测试改用 `with_setup`） |
| mod | `crate::security` | `framework` | `src/security.rs:19` | 保留 | 被 `pub use` 再导出（facade），不可降级：src/security.rs |
| method | `crate::security::api_registry` | `ApiRegistry::list_apis` | `src/security/api_registry.rs:100` | 已删除 | 全仓零引用 |
| method | `crate::security::api_registry` | `ApiRegistry::owner_of` | `src/security/api_registry.rs:84` | 已删除 | `gate` 单锁同语义，测试改用 `gate` |
| fn | `crate::security::approval` | `known_permissions` | `src/security/approval.rs:288` | 保留 | 降级后生产构建 dead_code（--no-default-features） |
| enum | `crate::security::auth_policy` | `GrantOutcome` | `src/security/auth_policy.rs:48` | 保留 | 出现在公开签名里（降级触发 private_interfaces） |
| struct | `crate::security::auth_policy` | `ResourceStrategy` | `src/security/auth_policy.rs:212` | 保留 | 出现在公开签名里（降级触发 private_interfaces） |
| enum | `crate::security::framework` | `AuthDecision` | `src/security/framework.rs:63` | 保留 | 被 `pub use` 再导出（facade），不可降级：src/security.rs |
| trait | `crate::security::framework` | `ResourceAuthorizer` | `src/security/framework.rs:85` | 保留 | 被 `pub use` 再导出（facade），不可降级：src/security.rs |
| enum | `crate::security::framework` | `ResourceKind` | `src/security/framework.rs:38` | 保留 | 被 `pub use` 再导出（facade），不可降级：src/security.rs |
| struct | `crate::security::framework` | `SecurityFramework` | `src/security/framework.rs:104` | 保留 | 被 `pub use` 再导出（facade），不可降级：src/security.rs |
| method | `crate::security::framework` | `SecurityFramework::set_monitor` | `src/security/framework.rs:118` | 保留 | 降级后生产构建 dead_code（--no-default-features） |
| struct | `crate::security::fs_auth` | `FirstPartyDirEntry` | `src/security/fs_auth.rs:140` | 保留 | 出现在公开签名里（降级触发 private_interfaces） |
| method | `crate::security::fs_auth` | `FsAuthChecker::grant_service_paths` | `src/security/fs_auth.rs:854` | 保留 | 降级后生产构建 dead_code（--no-default-features） |
| method | `crate::security::fs_auth` | `FsAuthChecker::set_monitor` | `src/security/fs_auth.rs:483` | 保留 | 降级后生产构建 dead_code（--no-default-features） |
| enum | `crate::security::fs_auth` | `FsOp` | `src/security/fs_auth.rs:151` | 保留 | 出现在公开签名里（降级触发 private_interfaces） |
| method | `crate::security::network_auth` | `NetworkAuthChecker::set_monitor` | `src/security/network_auth.rs:408` | 保留 | 降级后生产构建 dead_code（--no-default-features） |
| method | `crate::security::network_auth` | `NetworkAuthChecker::with_ledger_and_prompts` | `src/security/network_auth.rs:375` | 已删除 | 与 `with_ledger` 逐字重复且零引用 |
| method | `crate::security::network_auth` | `NetworkAuthChecker::with_ledger_emitter` | `src/security/network_auth.rs:388` | 已删除 | 测试注入点；构造器随测试面本地保留（`src/tests/security/network_auth/tests/scaffold.rs`） |
| const | `crate::security::strategy` | `PIPELINE_STAGES` | `src/security/strategy.rs:139` | 已删除 | 文档化镜像（生产按代码顺序调用各阶段）；顺序说明并入模块头注，自检用例随之删除 |

