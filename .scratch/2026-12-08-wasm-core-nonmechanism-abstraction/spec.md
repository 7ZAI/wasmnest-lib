# wasm-core 非机制面解耦（HTTP / DB / 宿主平台）Rust 架构修订 spec（2026-12-08）

> **状态**：**T01–T16 全部落地**（端口 / 实现 / 行为回执逐票见同目录 `baseline.md` §6，含 2026-12-09 的四形态测试面收口复核）。除已落地票覆盖的接口外，本文其余示意签名仍须在对应实施票里先编译/行为验证，不能把全文当成已通过验收的代码；Windows/macOS 真机与运行中端到端仍未验收，见 `baseline.md` 各票「未验证」段。
> **范围**：`wasmnest-wasm-core` 与 HTTP、SQLite、Tauri 等实现的依赖反转，以及保持现有机制语义的迁移和验证。
> **不在范围**：WIT / ABI / 权限词汇 / wire 形状 / 数据库表形状 / 产品语义。
>
> **一句话结论**：**有条件可行（Conditional Go）**。核心在**所有生产 feature 组合**中只认识机制与必要的窄端口，不直接依赖 HTTP / SQLite / 平台框架的具体提供者；宿主作为组合根装配 `server-http`、共享 SQLite 实现与平台适配。`wasmtime/WASI`、core WIT 绑定、权限与授权裁决、生命周期和任务路由仍是一份核心实现。保留 `host-plugin-database` 的 SQL 字符串契约意味着**驱动可替换，但 SQL/SQLite 语义不可能完全消失**；不借本票修改 WIT。
>
> **Rust 设计口径**：借鉴依赖反转，而非照搬 Spring：不引入反射、注解扫描、自动装配容器或 Java 风格层层 `Service`/`Factory`；优先显式构造与所有权、窄 trait/有界枚举、`Result` 错误和现有 `HostModule` 注册。仅在真实替换点使用 `dyn Trait`；具体类型与泛型仍可留在内部。安全不变量不可因适配器可换而变成宿主可放宽的策略。

> **架构定稿前置条件**：下文列出的 SQL 原子更新回调/错误映射与双端装配顺序必须用 Rust 编译探针和真实 SQLite/内存适配器测试证明；未证明前不把示意接口当成可直接实现的签名。
>
> **基线事实**（代码探索，2026-12-08）：
> - `wasmnest-wasm-core` 生产模块及其内联测试合计约 5 万行（历史粗估，实施前重新统计），直接依赖 `tauri` /
>   `rusqlite` / `reqwest` / `notify` / `zip` / `dbus` / `webkit2gtk` 等平台与
>   具体实现依赖。
> - `wasmnest-host-api-core` 的 `database.rs` 直接依赖 `rusqlite`。
> - `wasmnest-server-http` 默认依赖树含 `actix-web` 与 `reqwest`，但出站执行本体
>   （`plugin_binding::egress`）已经在该 crate；内核还持 `HttpUnitExecutor` 和
>   HTTP 具体依赖边，此外存在端口类型泄漏。
> - 移动宿主以 `default-features = false` 依赖 `wasm-core`，但仍被 `wasm-core`
>   的无条件依赖拖入 `tauri` / `rusqlite` / `reqwest`。
> - 现有架构已有可复用的抽象资产：`wasmnest-host-api-core` 的域实现层 +
>   `wasmnest-host-kit` 的 `HostPorts` / `PortKey` / `DomainPortSlots` +
>   各能力域 crate 的 `HttpPorts` 等端口模式。

---

## 1. 结论（Go / No-Go）

### 1.1 总判断

| 判断 | 说明 |
| --- | --- |
| **有条件 Go** | 目标架构成立，且与仓库既有「纯引擎 + 端口」方向一致；但不能一次大爆炸重构，必须分阶段、先立门禁。 |
| **HTTP：条件 Go** | 执行本体已在 `wasmnest-server-http`；删除未用于出站执行的 `HostEnginePorts::egress_redirect_policy`，**不得**用宿主可配置的 `None/Limited` 代替能力域现有 SSRF 自定义跳转裁决。`http.fetch` 的任务执行器由宿主注册，核心仅保留执行器契约与路由。 |
| **DB：条件 Go（最高风险，需先证明签名）** | Repository 级窄端口，不仿 `rusqlite::Connection`；SQLite 连接/schema/执行在共享实现 crate，授权策略、记录容量/合并来源、读模型及权限门留核心。SQL 字符串契约不变。 |
| **Tauri：条件 Go（跨仓）** | 宿主适配器捕获 AppHandle，核心持事件、路径、弹窗等窄端口；`api_bridge` 的 Tauri 命令包装迁宿主，身份裁决仍调用核心唯一实现。旧构造器只能在宿主兼容层，不留核心。 |
| **传输面（ws / peer / http 残留）：条件 Go** | 核心对能力域的具体类型/直接依赖清零；WS 声明端点继续在**激活成功时**登记、停用回收、再激活重登记；内核的宿主钩子只规定生命周期时点，不做具体传输操作。 |
| **其他非机制：条件 Go（可后置）** | watcher/notify、downloader(zip)、opener 等不能只靠 `desktop-assembly` 门控具体依赖；将具体动作迁宿主/共享实现，核心留必要机制。`app_update` 虽纯逻辑，仍须按产品语义/机制归属审查，不因依赖树目标顺手搬走。 |

### 1.2 推荐目标（一句话）

> **`wasm-core` 只留可复用机制与必要窄端口（不直接依赖具体提供者）；SQLite 实现集中在共享 crate；Tauri 适配与组合根在平台宿主；HTTP 执行在 `server-http`，由宿主注册到核心任务接口。安全判定链、权限门、路由与生命周期继续由核心固定；具体适配器只履行能力，不自行定义放行策略。**
>
> **目标强度**：不仅 `--no-default-features`，默认 `desktop-assembly`、`test-support` 和两者组合的**核心直接依赖与生产源码**也不得点名具体 HTTP/SQLite/Tauri 提供者；最终二进制经宿主依赖这些实现属于预期。`wasmtime`/`wasmtime-wasi`/`tokio`/`inventory` 等机制基础设施不在此禁表。对确属平台组合的现有核心装配方法，先判归属再搬，不能以 feature 重新包装直接实现依赖冒充解耦。

### 1.3 工作量重新估算节点

| 阶段 | 内容 | 量级 |
| --- | --- | --- |
| P0 | 读基线、编译探针、安全行为锁与棘轮 | 待重新估算 |
| P1 | HTTP 安全裁决保留 + 执行器从核心解耦 | 待重新估算 |
| P2 | DB 持久化窄端口 + `wasmnest-host-sqlite` + 原子更新探针 | 待重新估算 |
| P3 | Tauri 宿主端口 + 命令包装迁出（身份裁决不复制） | 待重新估算 |
| P4 | WS/peer 生命周期钩子与其他传输引用收口 | 待重新估算 |
| P5 | 其余非机制依赖归属/门控收口 | 待重新估算 |
| P6 | 全链路回归、发布前验证（跨仓接线在前期逐片完成） | 待重新估算 |

> 旧版 38–59 人日 / 8–12 周只覆盖了较弱的「no-default-features + 直接依赖部分收口」假设；本版将默认装配面的直接实现依赖也移出核心，且新增必须验证的跨仓生命周期与签名探针，**该估算已不适用**。实施票拆出并核对宿主消费面后重新估算；P2/P3/P4 的接口与组合根存在依赖，未经验证不能承诺并行提速。

---

## 2. 问题陈述

### 2.1 边界承诺与现状的差距

仓库对 `wasm-core` 的定位是「插件机制整核 + 端口抽象」，但当前依赖图仍然是
「桌面宿主全家桶」：

- `wasm-core/Cargo.toml` 无条件声明 `tauri`、`rusqlite`、`reqwest`、`notify`、`zip`；此外 `dbus` / `webkit2gtk` / `windows-sys` 按 target 条件声明。目标平台的正常依赖图须逐项核对，不把 target-specific 声明说成所有平台都会链接；
- `wasmnest-host-api-core` 的 `database.rs` 直接依赖 `rusqlite`，使所有消费它的 crate 把 SQLite 驱动加入依赖图；是否实际以 bundled 方式链接由全图 feature 合并决定（`wasm-core` 当前启用 bundled）；
- `wasm-core` 的 `host_api/ports.rs` 把 `tauri::AppHandle` 与
  `reqwest::redirect::Policy` 写进端口签名；
- `wasm-core` 的 `security/network_auth.rs` 直接用 `reqwest::Url` 做归一化；
- 桌面专属的 Tauri 命令面（`manager/host/api_bridge.rs`）仍在 `wasm-core` 内；
- 移动宿主 `default-features = false` 仍被上述无条件依赖拖入桌面依赖。

这不是现状违反了 `AGENTS.md` 的现行例外：该文件明确记载 `wasm-core` 默认形态仍带具体依赖。本文旨在**提高未来的架构目标**，把例外逐步消除；未经实施验证，不能把目标写成已成立的事实。

### 2.2 直接依赖证据（代码探索）

| 依赖 | 当前生产使用点（非注释） | 归属判断 | 目标 |
| --- | --- | --- | --- |
| `tauri` | `host_api/context.rs`（`AppHandle` 字段 / 构造参数 / 访问器）、`host_api/ports.rs`（端口方法参数）、`manager/runtime.rs`（路径 / 缓存）、`manager/host.rs`（emit）、`manager/host/install.rs`（app data dir）、`manager/host/api_bridge.rs`（Tauri 命令）、`manager/watcher.rs`（emit）、`host_api/events.rs`（emit）、`security/fs_auth.rs` / `network_auth.rs`（弹窗 emit）、`test_support/*` | 宿主平台 | **移出**：必要时 `HostPaths` / `EventSink` / `PromptSink` 窄口；`api_bridge` Tauri 包装迁桌面宿主；无 `as_any` 平台句柄出口 |
| `rusqlite` | `db/database.rs`、`db/operations.rs`、`storage.rs`、`security/auth_policy.rs`、`lib.rs`（`DbResultExt`）、`host_api/sqlite_ports.rs`（句柄类型）、`test_support/*` | 持久化实现 | **移出**：新增 `wasmnest-host-sqlite`；内核只留 Repository 端口 |
| `reqwest` | `host_api/ports.rs`（闲置 redirect policy）、`security/network_auth.rs`（URL 解析）、`test_support/bare.rs`；出站执行与自定义跳转裁决在 `server-http` | HTTP 具体实现 | **移出核心**：URL 解析类型改 `url::Url`（行为测试）；删除闲置 redirect policy，不新增可放宽的策略端口；HTTP 执行器迁宿主注册 |
| `notify` | `manager/watcher.rs` | 桌面 dev 工具 | 具体监听迁宿主；默认开的桌面 feature 门控本身不算解耦 |
| `zip` | `manager/downloader.rs` | 插件安装实现 | 包解析/解压实现迁宿主或共享适配，核心保留安装安全门与生命周期 |
| `dbus` / `webkit2gtk` | 无直接源码引用（Cargo 平台依赖） | 桌面平台 | 随 Tauri 面审计后删除直接边或迁入宿主；只门控在默认 `desktop-assembly` 下不能满足目标 |
| `windows-sys` / `libc` | `system/opener.rs`、`manager/host/app_cli.rs`、`host_api/context.rs`（进程组 kill） | 平台原语/机制待逐处判定 | 端专属操作迁宿主；确属共用进程机制的 `libc` 用法才在核心保留并记录理由 |
| `actix*` | 核心无直接源码 import；目前经可选 `wasmnest-server-*` 传递 | 传输面 | 核心删除直接域依赖后由宿主组合引入；正常依赖树、features 与测试图分别验收 |
| `wasmtime` / `wasmtime-wasi` | 运行时壳 / WASI | **机制** | **保留** |

### 2.3 为什么这不是「搬文件」

下列机制不能直接搬，另有两项现状必须先准确描述：

1. **安全判定链是机制，不是宿主适配**。`FsAuthChecker` / `NetworkAuthChecker` 的
   判定顺序（硬拒绝记录 → 第一方目录 → 策略档位 → 授权记录 → 旧记录回退 →
   弹窗）是双端单一真源；把它们整体搬进宿主 lib 会产生两份安全语义，且两端的
   档位/记录/拒绝文案必然漂移。**只搬持久化，不搬判定。**
2. **数据库 schema / 迁移是单一事实源**。`wasm-core/src/db/schema.sql` 目前是主库五张表的真源；迁移需单一实现。移动端 `kernel_schema_single_truth_lock` 的现行路径须在实施前从锁源码确认，再同批同步；不得只改文档或保留双份 DDL。
3. **同步/异步桥是实测产物**。`runtime_util::block_on_async` 处理 wasmtime-wasi ambient runtime 与 current-thread 自锁规避；宿主适配器复用该函数，不另抄一份桥。`block_on_any` 只留给同步 WIT 与异步执行真正相遇的边界。
4. **出站 HTTP 安全裁决不是普通宿主配置**。`server-http::egress` 使用自定义重定向判定；`HostEnginePorts::egress_redirect_policy` 在现有执行路径上没有被消费。迁走未使用的方法，不能以 `None/Limited` 可选项取代公网→私网拦截。
5. **WS 声明端点有生命周期时序**。它在激活成功时注册，停用回收，再激活重注册；把具体登记操作迁宿主可以，把时机改为 manifest 装载期不可以。

---

## 3. 现状盘点

### 3.1 模块分层（当前）

```text
wasmnest-wasm-core
├── manager/            运行时壳 / 插件生命周期 / 任务 / worker / 能力路由
├── manager/runtime/    wasmtime Engine / Linker / Store / core binding / WASI
├── host_api/           host-* 域实现 + 端口 + 单元执行器
│   ├── context.rs      WasmHostContext（上帝对象：db / storage / app / fs_auth / net_auth …）
│   ├── ports.rs        HostEnginePorts（含 tauri / reqwest 类型）
│   ├── sqlite.rs       HostSqlitePorts（借用上下文）
│   ├── sqlite_ports.rs SqlitePorts（返回 Arc<Mutex<Database>>）
│   ├── database.rs     插件私有库 5 原语
│   └── http.rs         HttpUnitExecutor（现状；目标迁宿主自报，内核只留 UnitExecutor trait）
├── security/           权限门 / fs_auth / network_auth / auth_policy / approval / framework
├── db/                 Database（rusqlite）+ schema.sql + settings
├── storage.rs          PluginStorage（主库 KV）
├── bus.rs / intercall.rs / monitor.rs / config.rs / manifest.rs / permission.rs
├── system/             config（properties）/ opener（平台）
├── app_update.rs       Release 语义（纯逻辑）
└── test_support/       无头装配 / 假端口 / mock ws
```

### 3.2 关键耦合点

| 耦合点 | 位置 | 影响 |
| --- | --- | --- |
| `WasmHostContext` 持有 `Arc<Mutex<Database>>`、`Arc<PluginStorage>`、`Option<Arc<tauri::AppHandle>>` | `host_api/context.rs` | 所有域实现、移动宿主 adapter、测试夹具都直接摸这些字段；改造成本最高 |
| `PluginHost::new(db, app_handle, …)` | `manager/host.rs` | 桌面装配面的现有入口；DB 具体类型泄漏到公开 Rust API |
| `WasmRuntime::new(storage, app_handle, …)` | `manager/runtime.rs` | 运行时壳直接依赖 `PluginStorage` 与 Tauri 路径 |
| `FsAuthChecker::new(storage, app_handle, …)` | `security/fs_auth.rs` | 安全闸门直接持 Tauri 句柄与 SQLite 存储 |
| `NetworkAuthChecker::new(db, app_handle)` | `security/network_auth.rs` | 同上，且用 `reqwest::Url` |
| `AuthPolicyStore::new(db)` | `security/auth_policy.rs` | SQL 与判定类型同文件 |
| `SqlitePorts::plugin_db` 返回 `Arc<Mutex<Database>>` | `host_api/sqlite_ports.rs` | 端口暴露具体 SQLite 类型 |
| `HostEnginePorts` 方法带 `&tauri::AppHandle` / 返回 `reqwest::Policy` | `host_api/ports.rs` | 端口面被平台类型污染 |
| `manager/host/api_bridge.rs` 含 Tauri 命令和身份校验复用 | 桌面装配面 | 迁 Tauri wrapper，核心身份/授权机制不复制 |

### 3.3 可复用的抽象资产（不要重造）

| 资产 | 位置 | 复用方式 |
| --- | --- | --- |
| `HostPorts` marker + `PortKey<T>` + `DomainPortSlots` | `wasmnest-host-kit/src/ports.rs` | 新增端口继续用强类型 key；实例级下发，避免全局单例 |
| `HostModule` / `inventory` 自报 | `wasmnest-host-kit` | 能力域端口装配（`expect_host_module!` / `submit_domain_ports_installer!`） |
| `PermissionGate` | `wasmnest-host-api-core/src/gate.rs` | 权限词汇经参数传入，内核不依赖 SDK |
| `StoragePorts` / `FsHostPorts` / `BusPorts` | `wasmnest-host-api-core/src/*` | Repository 端口沿用「实现层只认端口」形态 |
| `HttpPorts` | `wasmnest-server-http/src/plugin_binding/ports.rs` | 出站执行与安全跳转裁决已在此；保留授权与事件端口，不增加宿主可放宽的 redirect policy |
| `UnitExecutor` / `submit_unit_executor!` | `wasm-core/src/host_api/unit_executor.rs` | 核心维持稳定执行器接口；宿主按现有静态自报机制注册 HTTP 实现，不增运行期容器 |
| `AppError` / `Result` | `wasmnest-server-base` | 跨端口错误先标识归属，再在唯一边界映射；guest 文案/IPC 信封按独立 golden 验证，不盲目叠前缀 |

### 3.4 不能动的部分（硬约束）

- **WIT / ABI / 权限词汇 / wire 形状 / 事件形状**：本票不改；端口是 Rust 内部面。
- **数据库表形状 / 迁移语义**：五张表（`settings` / `plugin_storage` / `plugin_secrets` / `plugin_auth_policies` / `plugin_auth_records`）与 `idx_auth_records_lookup` 不变；schema 与迁移移到同一 SQLite 实现 crate。现有事务范围先记录，任何扩大原子范围须列为独立行为修复，不伪称逐字迁移。
- **错误分类**：WIT guest 返回字符串的权限/DB/存储/HTTP 前缀按现有调用路径逐项 golden；Tauri 命令的 `AppError` 仍经信封序列化且技术详情不出进程，两种边界不能混称。端口内部 `Result<_, String>` 可先做最小实现，禁止重复叠加 `database error:`；须证明来源与映射只在一处。安全/身份失败默认拒绝。
- **权限门与裁决位置**：权限判定在域函数入口、弹窗之前；网络出站授权链、FS 判定链、记录容量/来源优先级、跳转 SSRF 规则不得变成适配器的可选放行项。
- **wasmtime / WASI 单形态**：运行时壳仍是一份，不按端 `#[cfg]` 分叉。
- **缺席语义按端口区分**：授权弹窗缺席拒绝；需要的任务执行器/DB 缺席显性报错；历史上无头事件投递合法 JSON 后 `Ok(())` 的幂等契约不因抽象统一成错误。

---

## 4. 目标架构

### 4.1 分层与 crate 布局（箭头表示编译期依赖，不表示运行期调用）

```text
平台宿主组合根（桌面 / 移动）
  ├──→ wasmnest-wasm-core（wasmtime/WASI、core WIT、任务路由、安全判定/生命周期）
  │       ├──→ wasmnest-host-api-core（纯机制/窄持久化 trait 与共享原子状态转移）
  │       └──→ wasmnest-host-kit（状态 / 装配契约）
  ├──→ wasmnest-host-sqlite（单一 schema/迁移，连接与 SQL 执行；仅依赖 host-api-core/contract）
  ├──→ wasmnest-server-http（出站 HTTP/SSRF/流；宿主侧适配并注册 UnitExecutor）
  ├──→ 其他能力域实现（WS/peer 等，宿主侧生命周期适配）
  └──→ Tauri/路径/事件/Prompt 适配（AppHandle 由宿主捕获）

严格禁止：wasmnest-wasm-core ──→ host-sqlite / server-http / server-websocket /
           server-peer-net / Tauri / rusqlite / reqwest / actix 等具体提供者。
```

核心到 `host-api-core` 的依赖仅承载**共享机制代码与接口/纯值**；SQLite 实现不得依赖核心，否则循环。平台宿主将同一套端口实例装入上下文并在调用 guest 之前验证必需项已接线。`HttpPorts` 属 `server-http` 自己的出站接口，不出现在核心类型签名中；核心任务层只消费自身 `UnitExecutor`，宿主 HTTP adapter 将 `HttpPorts` 和 `egress::http_fetch` 封在该执行器实现内部。新 crate 若不在本仓落地，必须先证明没有反向跨仓源码读取且不产生双份 schema，再单独裁决。

### 4.2 依赖方向规则

1. **接口由使用方持有**：机制通用且 SQLite 实现也需命名的窄 trait/DTO 定义在 `host-api-core`；只有核心用到的任务、Prompt/路径/生命周期 trait 定义在 `wasm-core`。宿主组合根实现或注入适配器，绝不为放进 `host-api-core` 而搬安全策略。
2. **实现不回流**：`wasmnest-host-sqlite` 可依赖 `host-api-core` / `contract`，不得依赖 `wasm-core` / Tauri / HTTP/WS。`server-http` 同样不依赖核心；通过宿主侧 `UnitExecutor` 适配。
3. **平台适配只住宿主**：Tauri 句柄、Webview、命令宏和平台选择器在宿主。`api_bridge` 迁走的是命令/State 包装；`frontend_channel` 的身份校验继续复用核心实现，不在双端各写一份。
4. **能力域注册复用现有机制**：宿主按 `HostModule` / `PortKey` 和 `submit_unit_executor!` 的真实约束接线；不新造全局 IoC 容器。HTTP 的已存在进程级 `OnceLock` 不在本票暗改（见 5.1 的多上下文验证）；新增端口不使用全局单例。
5. **错误按边界定型**：实现侧错误可暂用 `Result<T, String>` 与现有端口兼容，但要对五个 WIT 原语、存储、授权读写和 Tauri 命令分别建错误映射表与 golden；`AppError` 分类、guest 字符串及信封不是同一件事。
6. **装配 fail-before-use**：先构造且验证全部必需端口、检查自报执行器/钩子，才扫描或激活插件；允许无头行为的场景单列，不以 `None` 混淆“未接线”和“该功能本来缺席”。

### 4.3 端口所有权原则

| 原则 | 说明 |
| --- | --- |
| **最窄真实接口** | 只有具体驱动需替换（生产 SQLite + 内存契约适配器）才设端口；不为每个方法套一层 trait。对象安全仅用于实际 `dyn` 消费边，异步/同步交汇处复用既有桥。 |
| **实例作用域** | Repository / Prompt / 路径/事件随 `WasmHostContext` 或 Runtime 实例注入；不把多实例库绑定进全局单例。 |
| **安全职责固定** | 核心拥有权限、授权状态转移、容量与读模型；SQLite 端口只能提供带明确原子契约的存取与执行；HTTP SSRF 裁决固定在 `server-http`。 |
| **缺席分类** | 必需 DB/授权/任务端口缺席拒绝或报错；Prompt 缺席拒绝；无头事件缺席保持原有合法 JSON 后幂等成功并记日志。 |
| **类型不泄漏** | 核心签名不含 `tauri::AppHandle` / `reqwest::Policy` / `rusqlite::Connection`；不提供通用 `as_any` 宿主句柄后门。 |
| **契约测试** | 内存替身证明核心判定链，SQLite 真实连接证明原子性/约束，宿主组合根证明 wiring 与时序；不以只测 mock 替代行为。 |

### 4.4 与现有 `host-api-core` / `host-kit` 的关系

- `wasmnest-host-kit` 继续只装**装配期**机制（状态 / 模块契约 / 注册表 / 端口槽），不装运行期域实现。
- `wasmnest-host-api-core::database` 当前含 SQLite 绑定、行转换、超时与纯护栏：按实际函数逐个拆分。纯解析/限额与安全阈值留机制侧；SQLite 参数绑定、进度回调、事务、单语句尾部处理与 row conversion 放在 `host-sqlite`，但调用方仍从核心固定权限门/结果集上限和批次最大量。移动现有实现与新 crate 的真实 SQL 行为必须由同一份测试证明。
- `wasm-core::host_api` 保留 core WIT 原语、权限门与向 `host-api-core` 的适配；`sqlite_ports.rs` 应收成只暴露 `PluginDbHandle` 等窄句柄，不再返回 `Arc<Mutex<Database>>`。传输域与 Tauri 的具体适配在宿主，不能通过 re-export 或 `as_any` 混回核心。

---

## 5. 分域设计

### 5.1 HTTP

#### 5.1.1 现状

- 出站执行本体已在 `wasmnest-server-http::plugin_binding::egress`：
  非流式请求 / SSE 流 / 上游限广 / 重定向再校验 / 错误前缀都在能力域。
- 内核只剩 `HttpUnitExecutor`（`host_api/http.rs`）：注册进 `manager/task` 的
  `http.fetch` 执行器，执行时经 `HostPorts::domain_ports` 取 `HttpPorts`。
- 类型泄漏：
  - `host_api/ports.rs` 的 `HostEnginePorts::egress_redirect_policy` 返回
    `reqwest::redirect::Policy`；
  - `security/network_auth.rs` 用 `reqwest::Url` 做归一化；
  - `test_support/bare.rs` 实现上述端口。
- `wasmnest-server-http` 对核心是可选依赖，但默认 `desktop-assembly` 会启用它，核心自身的 `reqwest` 又是无条件依赖；所以只验证移动形态树无 `server-http` 并不能证明核心默认装配面已解耦。

#### 5.1.2 目标

1. 核心生产源码、直接依赖在默认与无默认 feature 下都零 `reqwest` / `server-http`；`server-http` 的自定义 `redirect_decision` 保留，公网→私网跳转受阻，允许的跳转仍按原规则运行。`HostEnginePorts::egress_redirect_policy` 当前无执行方消费，删除它而不新增 `RedirectPolicy::{None, Limited}`。
2. 核心 `network_auth` 只把 `reqwest::Url` 换为 `url::Url`（版本/行为探针核对默认端口、IPv6、userinfo、query/fragment 排除）；授权判定链不迁。新依赖若来自 crates.io，实施前依仓规先征询新增依赖裁决。
3. `HttpUnitExecutor` 实现放桌面宿主 adapter，注册进核心的 `UnitExecutor` 接口；核心保留 `submit_unit_executor!` 收集与分发，不 import `HttpPorts`/`egress`。移动端现有 `host_domains/http` 仍按其宿主接线，不产生两份核心决策。
4. `HttpPorts::authorize_outbound` 的宿主 adapter **调用同一份核心** `NetworkAuthChecker`；`server-http` 自己的 `check_permission` 等接口不因本票改 WIT，`may_prompt=false` 保持不弹窗。

#### 5.1.3 Rust 接线草图（不新增 HTTP 重定向端口）

```rust
// 核心只持现有 trait / 自报入口；HTTP 类型只出现在桌面宿主 adapter 中。
struct HostHttpUnitExecutor;

// 宿主 adapter 内实现 wasm_core::host_api::unit_executor::UnitExecutor：
// execute 从本次上下文取 HttpPorts，再调用 egress::http_fetch(..., false)。
// 宿主用 wasm_core::submit_unit_executor!("http.fetch", make_executor) 自报；
// 工厂返回无状态执行器，不把某一实例的 ports 固定成全局字段。
```

> **编译阻断前置**：现有 `UnitExecutor::execute` 签名持 `&Arc<WasmHostContext>`，宿主从中可访问 `HostPorts::domain_ports` 的实例槽；实现此 trait 所需的公开可达性、宏在宿主侧展开的路径与 `inventory` 链接需先由编译探针验证。若还需中立窄适配，只在核心增加读取当前上下文 HTTP 槽的中立出口，不能让核心 import `server-http`。然后再更新锁中对 `HttpUnitExecutor` 的原位置要求。`server-http` 现有 `OnceLock` 为 WIT 路径历史实现；不把它当作任务单元多上下文取端口来源。

#### 5.1.4 迁移步骤与判据

1. 先验证自报执行器能由宿主注册（core lib 单测原有“HTTP 自报在核心”断言应改成 core 无 HTTP、宿主接线测试有 HTTP，并防未链接时静默漏装）；再迁 `host_api/http.rs` 实现与域具体依赖。
2. 删除核心 `egress_redirect_policy` 及假端口方法；`network_auth` 用 `url::Url` 代替解析类型，做 URL 等价样本断言；去核心直接 `reqwest` 依赖。
3. 宿主 HTTP adapter 将出站授权接到核心 `NetworkAuthChecker`，保留 `server-http` 内执行期 SSRF 裁决与连接池；多上下文、缺失端口、`may_prompt=false`、公网→私网跳转与允许跳转都需实测。
4. 门禁对 `wasm-core` 的**每个生产 feature**做直接依赖与正常树检查，确认无 `server-http` / `reqwest` / `actix`；宿主最终图允许经自己的 HTTP 依赖引入它们。

### 5.2 DB（主库 / 插件私有库 / KV / 授权记录）

#### 5.2.1 两类数据库，三种用途

> 下表中的主库/插件私有库文件名是现有描述候选，实施时必须按两端真实装配代码核实布局；不以表格名称推断目录或跨端一致性。

| 数据库 | 用途 | 当前持有者 | 目标持有者 |
| --- | --- | --- | --- |
| **宿主主库**（`wasmnest_plugins.db` / `plugin.db`） | `settings` / `plugin_storage` / `plugin_secrets` / `plugin_auth_policies` / `plugin_auth_records` | `WasmHostContext.db` + `PluginStorage` + `AuthPolicyStore` | `wasmnest-host-sqlite` 的 `Database` 实现；内核只持 Repository 端口 |
| **插件私有库**（`plugins/<id>/plugin.db`） | `host-plugin-database` 五原语（每插件独立库） | `WasmHostContext.plugin_dbs` + `HostSqlitePorts` | `PluginDbFactory` / `PluginDbHandle` 端口；实现住 `wasmnest-host-sqlite` |
| **设置项**（`settings` 表） | `host-config` 的 `app.*` 认证 TTL 等 | `Database::get_setting` / `set_setting` | `SettingsStore` 端口；实现住 `wasmnest-host-sqlite` |

**关键判断**：主库与插件私有库都有机制契约和具体 SQLite 实现，但不是所有操作都能划为“纯机制”。核心固定权限门、属主隔离、授权状态转移、SQL 入口拒绝规则、结果集上限与批次上限；`host-sqlite` 实现连接/路径隔离、绑定/行转换、单语句尾部契约、progress handler 超时、**真实 SQLite 事务**、schema/迁移。事务的**可观察契约**由核心调用方要求并在 SQLite 与内存实现共测；不要把 SQL 语义伪装成数据库无关。

#### 5.2.2 端口边界：按操作语义分窄接口，不仿 `rusqlite::Connection`

**两种形态对比（先用编译与行为探针裁决回调签名）**：

- **候选 A：裸连接端口**，把 `prepare/query_map/Row/Transaction` 都映射成 trait。拒绝：它仍把 SQLite 对象协议暴露给核心，替身难写、安全护栏可被调用方绕过。
- **候选 B：操作级仓储端口**，核心持授权状态转移与配置读模型，持久化端口提供按属主分区的行读取、**在同一锁/事务内执行一次回调**、插件私有 SQL 执行与逐行回调。推荐作为实施探针起点；若回调的所有权或错误转换不能在不泄露 SQLite 类型的条件下编译，先在独立小切片验证替代形状，再定最终签名，不扩大到 Spring 式容器。

**示意接口（不是最终可直接编译的 API）**：

```rust
// host-api-core::persistence：仅放真正需要跨 crate 命名的 trait/纯 DTO。
// 错误泛型、FnOnce 的适配方式先在 P0 编译探针中定稿。
pub trait PluginKvRepository: Send + Sync {
    fn get(&self, owner: &str, key: &str) -> Result<Option<serde_json::Value>, String>;
    fn set(&self, owner: &str, key: &str, value: serde_json::Value) -> Result<(), String>;
    fn delete(&self, owner: &str, key: &str) -> Result<(), String>;
    fn update_once(
        &self, owner: &str, key: &str,
        f: &mut dyn FnMut(Option<serde_json::Value>) -> Result<serde_json::Value, String>,
    ) -> Result<(), String>; // 实现必须恰好调用 f 一次，禁止重试/无锁 get+set
    fn has_any(&self, owner: &str) -> Result<bool, String>;
    fn clear_all(&self, owner: &str) -> Result<(), String>;
    fn insert_if_absent(&self, owner: &str, key: &str,
        value: serde_json::Value) -> Result<(), String>; // 旧文件逐 key 迁移用
}

pub trait AuthLedger: Send + Sync {
    fn read_strategy(&self, owner: &str, resource: AuthResource) -> Result<Option<String>, String>;
    fn read_records(&self, owner: &str, resource: AuthResource) -> Result<Vec<AuthRecord>, String>;
    fn write_strategy(&self, owner: &str, resource: AuthResource, value: &str) -> Result<(), String>;
    // 实现持同一连接锁/事务调用核心定义的闭包完成一次授权记录状态转移；
    // 回调负责容量、ops 合并、source 优先级与效果；实现只执行必要行操作。
    fn edit_records(&self, owner: &str, resource: AuthResource,
        edit: &mut dyn AuthRecordEdit) -> Result<LedgerOutcome, String>; // 一次编辑会话内的单目标操作
    fn purge(&self, owner: &str) -> Result<(usize, usize), String>; // 同锁顺序删，是否升级事务另审
}

// AuthRecordEdit / LedgerOutcome 为待编译验证的非 SQLite 值/操作约束：
// 同一编辑会话锁住对应行/连接，单目标读取/插入/更新/删除不被并发交错；
// 不给调用方裸 Connection；不要顺手把现有 revoke/purge 跨步骤变为新事务。
// 探针还须证明旧记录读取、拒绝优先与多实例并发行为不变。

pub trait SettingsStore: Send + Sync {
    fn get_setting(&self, key: &str) -> Result<Option<String>, String>;
    fn set_setting(&self, key: &str, value: &str) -> Result<(), String>;
    fn get_all_settings(&self) -> Result<Vec<Setting>, String>;
}

pub trait PluginDbFactory: Send + Sync {
    fn plugin_db<'a>(&'a self, owner: &'a str)
        -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<
            std::sync::Arc<dyn PluginDbHandle>, String>> + Send + 'a>>;
    fn drop_plugin_db(&self, owner: &str); // 释放缓存句柄，不删除磁盘数据
}

pub trait PluginDbHandle: Send + Sync {
    fn execute(&self, sql: &str, params: &[serde_json::Value]) -> Result<u32, String>;
    fn query(&self, sql: &str, params: &[serde_json::Value],
        on_row: &mut dyn FnMut(serde_json::Value) -> Result<(), String>) -> Result<(), String>;
    fn execute_batch(&self, sqls: &[String]) -> Result<u32, String>;
    // 超时取现有固定 PLUGIN_DB_STATEMENT_TIMEOUT_SECS；不允许 guest 或端口调用者放宽。
}
```

示例的 `FnMut` 仅为对象安全形态候选：核心公开 `PluginStorage::update<F: FnOnce>` **不能**未经证明就改签名。探针需设计一次性包装以确保回调只调用一次、不从锁内逃逸，错误类型保留 `AppError` 分类或精确映射；失败回滚/不留下部分状态。`PluginDbFactory::plugin_db` 暂以 boxed future 展示现有 async 懒加载形态，**不要**把同步打开 SQLite 等同于调用入口同步：现有路径解析/锁/桥依赖异步接口；由 P0 的目标平台编译及时序探针定最后签名。`load_activated/save_activated` 仍可由 `PluginStorage` 用保留的系统 key 经 `get/set` 实现；旧 JSON 文件迁移属于核心的文件迁移编排 + 仓储原子 `insert-if-absent`，不让 SQLite 适配器解释产品文件名或在部分写入时删文件。数据库文件布局由宿主传入**预校验的根路径与属主 ID**，实现防路径穿越；不能以 `plugin_id` 直接拼接路径。

**为何拒绝裸 `SqlConnection` 接口（与上文候选 A 同一方案）**：

- 会把 `prepare` / `query_map` / `params!` / `Row` 的 SQL 语义泄漏到 `wasm-core`，
  端口只是换了名字，仍然耦合 SQLite；
- 假实现必须模拟 statement / row / 事务，测试成本高；
- 结果集护栏 / 超时 / 事务边界会分散在调用点，容易漏。

**为什么不是方案 C（把 `fs_auth` / `network_auth` / `auth_policy` 整体搬宿主）**：

- 双端安全判定链会变成两份，档位 / 记录 / 弹窗 / 拒绝文案必然漂移；
- 与「机制单点」和「纯引擎 + 端口」方向相反；
- 未来新增能力域（如新的授权资源）无法复用。

**为什么不是方案 D（保持现状 + 文档例外）**：

- 移动构建仍被 bundled SQLite / Tauri 拖慢；
- 继续保留现有 `AGENTS` 记载的例外，不能满足本票新增的“核心无具体提供者依赖”目标；
- 供应链面无法收窄。

#### 5.2.3 核心包装层与 DTO 归属

`PluginStorage` 与 `AuthPolicyStore` **留在 `wasm-core`**：前者持 `Arc<dyn PluginKvRepository>`，后者持 `Arc<dyn AuthLedger>` 与现有 `RwLock<Option<Arc<MetricsRegistry>>>`；使用方继续经它们执行 `get/set/delete/update` 与授权判定，不获得主库裸句柄。现有 `PluginStorage::db()` 访问方式须拆成显式共享 `AuthLedger` 注入，避免适配器通过 shim 仍能绕过权限/安全机制。

- `PluginStorage::update<F: FnOnce>` 的调用方含审批 approve/revoke；保持外部签名和并发语义作为目标，转换到对象安全端口需要编译探针（`Option<F>::take` 的一次性包装或等价做法）。内存替身/SQLite 实现须保证回调一次、持同一原子域、异常不落半状态。
- `AuthPolicyStore` 负责解释 `AuthStrategy::Default` 的缺行/非法值、deny 优先、allow ops 合并、来源优先级、500 条容量丢弃与计数；SQLite 实现仅提供带原子读写会话的行级能力。`records_for_match(owner, resource)` 不加 `target`，目标/path 匹配继续由核心 FS/Network 判定函数完成；`overview(name, first_party_dirs)` 仍由核心装配，仓储只返回持久化行。
- `AuthRecordEdit` 的功能面只能覆盖当前行为实际需要的行操作；若原子回调使接口变浅/复杂，允许按安全不变量拆一个**固定不可配置**的共享状态转移函数到 `host-api-core`，SQLite 适配器在锁内调用它，而不是在两个适配器各自写一套策略。`AuthLedger::read_records` 可服务判定而 `overview` 需要全部记录/策略的稳定排序；两种读取应使用**同一**可验证的行投影，不让两个适配器各自实现排序/字段解释。
- **跨 crate 的纯值**（`AuthResource` / `AuthStrategy` / 记录行/变更结果、`Setting`）可以下沉 `host-api-core` 并在核心旧路径明确 re-export；`PluginAuthOverview` 含 `FirstPartyDirEntry`（当前定义在 `fs_auth`）与其他核心读模型，不可简单整体移入 `host-api-core` 引入反向依赖。只将端口真正需要的纯持久化行类型下沉。
- `PluginStorage::test_storage()` 目前用真实 SQLite，删除该内部构造前盘点消费者，提供内存测试适配器与真实 SQLite 契约测试两条路；不在生产库默认 feature 中引入测试依赖。

#### 5.2.4 schema / 迁移归属

- `schema.sql` 从 `wasm-core/src/db/schema.sql` 移到
  `wasmnest-host-sqlite/src/schema.sql`（或 `schema/`）。
- `Database::init_schema` / `run_migrations` / `auth_records_shape` /
  `harden_connection`（`SQLITE_LIMIT_ATTACHED = 0` + authorizer）整体迁
  `wasmnest-host-sqlite`。
- 迁移**行内容/错误分类**按现有测试与必要 golden 保留：
  - 旧形状 `plugin_auth_records`（无 `id`、有 `decision`）改名让路 → 建规范表
    → 按列语义搬回 → 删让路表；全程单事务；
  - `v33` 清理 `host` 属主 `jwt.key`；`v34` 清理 `biometric:%` 行；
  - 无法识别的形状显性报错，不静默重建。
- **原子范围先分清现状与修复**：当前 `Database::init_schema` 的旧形状对账、schema 执行、索引处理在一个事务内，但随后 `run_migrations()` 在**该事务提交后**运行。新 crate 的迁移首先原样保持幂等/失败显性与各步错误文案；如果要把后续清理也并进同一事务，另列显式行为修复及故障注入测试。
- **跨仓锁同步**：从移动宿主 `kernel_schema_single_truth_lock` 实际源码核对原路径后，同批改指向新唯一 schema；更新 `AGENTS.md` §2.2/§5 与其他实际读取 schema 的锁。禁止根据本文猜测路径直接改测试。

#### 5.2.5 原子性与迁移行为对照（不可用“理想语义”冒充现状）

| 操作 | 当前已观察到的边界 | 本票保持/新增的验收 |
| --- | --- | --- |
| `PluginStorage::update` | 同一主库锁内读、回调、写；审批并发不丢更新 | `update_once` 由适配器持同一原子域且回调恰好一次；保留外部 `FnOnce`，错误时不写 |
| `save_activated_plugins` / `load_activated_plugins` | 系统 key 的单行 upsert；激活状态坏值回退空并尝试清理 | 优先在核心包装层经 KV 原语保持，不在适配器新增专用状态语义 |
| 旧 JSON 存储迁移 | 逐 key `INSERT OR IGNORE`，成功后删除旧文件；读/解析异常有既有 best-effort 规则 | 引入 insert-if-absent 原子操作，保留逐 key 及跳过规则；不要误写成“整文件事务” |
| `AuthPolicyStore::grant` | 同锁查重/合并/容量/写，来源用户确认优先 | 核心状态转移函数与 `AuthLedger::edit_records` 同锁编辑会话共测；异常不写部分行，超限只丢留痕，监控留核心 |
| `deny` / `remove_deny` | 单目标 upsert 或单次删除 | 保留相同效果、数量与错误分类 |
| `revoke` | 目前删 allow 与后续落 deny **分两步** | 本票先保持语义和异常可观察结果；如要合并事务须独立列修复及注入故障用例 |
| `purge_plugin` | 当前同一主库锁内删两表，但未开启显式事务 | 不虚称已有事务；两表原子化若新增也列单独修复 |
| `Database::init_schema` | 旧形状让路+schema 的事务先提交，随后迁移清理 | 同 5.2.4；幂等/未知形状显错是硬约束 |
| `execute_batch` | 每条入口检查、同一事务顺序执行、失败回滚、影响行数按现有口径 | 真 SQLite 端到端验证，单语句/批次差异必须保留 |

#### 5.2.6 SQL 护栏归属

| 护栏 | 归属 | 说明 |
| --- | --- | --- |
| 裸事务控制拒绝（`BEGIN` / `COMMIT` / `ROLLBACK` / `SAVEPOINT`…） | `wasmnest-host-api-core::database`（纯函数） | 与 SQLite 无关，可单测 |
| 文件边界语句拒绝（`ATTACH` / `DETACH` / `VACUUM`） | `wasmnest-host-api-core::database`（纯函数） | 同上 |
| `SQLITE_LIMIT_ATTACHED = 0` + authorizer | `wasmnest-host-sqlite` | 连接级加固，必须与具体 `rusqlite` 同侧 |
| 语句超时（progress handler 硬中断） | `wasmnest-host-sqlite`（`PluginDbHandle` 实现） | 固定使用契约真源的上限，不把可放宽 `Duration` 暴露给 guest/任意调用者；超时须硬中断并释放 handler |
| 结果集行数 / 字节上限 | `wasm-core` 或 `host-api-core` 的纯累加器 | 逐行检查，超限报错；SQLite adapter 只逐行交付，不全量物化 |
| 表名前缀 / 主库属主校验 | 已随 `host-database` 退役；插件私有库无前缀约束 | 不复活 |

> **实现纪律**：`execute` / `query` 的单语句契约（只执行第一条语句，尾部不执行）
> 必须由 `PluginDbHandle` 实现保证；内核侧 `reject_unsafe_sql` 仍在调用前执行，
> 形成纵深防御。

#### 5.2.7 错误边界

- WIT `host-plugin-database` 五原语返回 `Result<_, String>`，现有纯护栏 `reject_unsafe_sql`、`push_row_capped`、超时中断路径有的**已经**包含 `database error:`，而外层原语也有 `map_err(format!("database error: {e}"))`。先从当前测试记录每条路径的最终真实字符串（包括历史双前缀），再决定如何保持或显式修复；绝不能简单在新端口外一律叠前缀并声称逐字兼容。
- `PluginStorage` / `AuthPolicyStore` 的 `AppError` 类型与上下游 `?` 映射单独对账；SQLite 错误到 `AppError::Database`、JSON 解析错误到既有类别，不用统一 `String` 抹平异常来源。公共 trait 若确需暴露错误类型，先编译证明类型归属、`Send + Sync` 和信封兼容性。
- 未知 schema 形状错误仍带实际列名；失败恢复不会删除库或伪造成功。`AppError::Serialize` 只输出 `{code, request_id, params?}`，不得把具体错误原文、路径或凭据写入 IPC；与 WIT guest 错误不是同一通道。

### 5.3 Tauri 宿主平台

#### 5.3.1 现状

生产代码直接引用 `tauri::*` 的文件约 10 个：

| 文件 | 用途 | 目标 |
| --- | --- | --- |
| `host_api/context.rs` | `AppHandle` 字段 / 构造参数 / 访问器 / `app_data_dir` | 改只含必要路径、事件、Prompt 窄口/预解析值的实例上下文 |
| `host_api/ports.rs` | `&tauri::AppHandle` 参数、`PlatformPickerPort` 包装 | 端口方法去句柄；宿主实现捕获句柄 |
| `manager/runtime.rs` | `app_config_dir` / `app_cache_dir` | 注入 `HostPaths` 或宿主预解析路径值 |
| `manager/host.rs` | `tauri::Emitter`（`plugin:error` 通知） | 走 `EventSink` |
| `manager/host/install.rs` | `tauri::Manager`（`app_data_dir`） | 走 `HostPaths` 数据目录与显式错误处理 |
| `manager/host/api_bridge.rs` | Tauri 命令面（`State` / `Webview` / `#[tauri::command]`） | Tauri 包装迁桌面宿主；核心身份/授权裁决保单点 |
| `manager/watcher.rs` | `tauri::Emitter`（dev reload） | 具体 `notify` 监听与投递迁宿主；核心仅留可复用状态机（若需要） |
| `host_api/events.rs` | `tauri::Emitter` | 走可选 `EventSink`，无头事件幂等语义不变 |
| `security/fs_auth.rs` | `tauri::Emitter`（授权弹窗） | `PromptSink` 缺席拒绝 |
| `security/network_auth.rs` | `tauri::Emitter`（网络授权弹窗） | `PromptSink` 缺席拒绝 |
| `test_support/bare.rs` | 假端口实现 | 假 `HostPaths` / `EventSink` / `PromptSink`，无 Tauri 实例 |

#### 5.3.2 显式装配的窄接口草案

```rust
// 定义在 wasm-core 的使用方附近（运行期路径/投递），不在 host-api-core 添平台容器。
pub trait HostPaths: Send + Sync {
    fn data_dir(&self) -> Result<std::path::PathBuf, String>;
    fn config_dir(&self) -> Result<std::path::PathBuf, String>;
    fn cache_dir(&self) -> Result<std::path::PathBuf, String>;
}

pub trait EventSink: Send + Sync {
    fn emit(&self, event: &str, payload: serde_json::Value) -> Result<(), String>;
}

// FsAuthChecker / NetworkAuthChecker 的安全询问专用口；无头时 None = 拒绝，
// EventSink 的无头缺席语义仍由 host-events 的既有约定决定。
pub trait PromptSink: Send + Sync {
    fn emit_prompt(&self, event: &str, payload: serde_json::Value) -> Result<(), String>;
}
```

- 平台宿主各自持有/克隆 `AppHandle` 并在装配时构造 `HostPaths`、`EventSink`、`PromptSink` 适配器；`PlatformPickerPort`、SAF、peer 等同样在宿主自身捕获句柄。**不提供 `as_any` 回取 AppHandle 的出口。**
- `HostPaths` 不是“应用对象接口”：路径失败和缺省规则按 `CoreConfig` / AOT 缓存的现有场景定义；已有无头配置可用默认值、缓存可禁用，不误把它当成授权端口缺失。`EventSink` 可选与 `PromptSink` 必需性分别由核心调用方决定。
- 仅保留实际有两个消费者的接口；若 `HostPaths` 三方法只用在 Runtime 构造，可由宿主直接提供三个预解析 `PathBuf`（含各自缺席语义），避免为一个实现引入薄 trait。编译探针后选接口更小的方案。

#### 5.3.3 关键改造

1. **`WasmHostContext`**：`db`/`plugin_dbs` 字段改为 `SettingsStore`、`PluginKvRepository`、`AuthLedger`、`PluginDbFactory` 等按职责分组的端口；`storage` / `fs_auth` / `net_auth` 继续是核心具体机制对象。`app_handle` 改成路径/事件/Prompt 的窄值或端口；`DbScope`、`AppHandleScope` 不得继续暴露具体类型。先列出 `core_binding`/宿主所有读取点，迁完才能删除旧 accessor。构造用 `HostContextParts`（有必需端口校验的 fallible 构造），不要把 `Option` 堆成无法判断是否接线的容器。
2. **`WasmRuntime`**：仍持唯一 `Arc<FsAuthChecker>`，由核心构造并注入唯一 `PluginStorage`/`AuthLedger`；配置与缓存目录从宿主值/路径口取得。Runtime 的 `CoreConfig` 默认回退和 AOT 缓存禁用语义按现状分别保留；先解决已有 `EngineSetup` 与新 parts 的职责重叠，不能增加第二个装配入口。
3. **`PluginHost`**：构造从具体 DB/AppHandle 改收 `PluginHostParts`（只放启动前需固定的依赖与端事实），仍在核心按一个顺序装配、预检端口、扫描与激活；旧签名若必须暂时兼容，由**桌面宿主**定义兼容构造包装，核心无 `#[cfg]` 具体 SQLite/Tauri 构造器。涉及 `PluginHost::new` 的移动宿主消费与测试夹具同批适配。
4. **`api_bridge`**：将 Tauri 命令包装/State/Webview 移桌面宿主 `src-tauri/src/plugin/api_bridge.rs`；不在能力仓写平台仓目录名。**命令名、IPC 参数及宿主身份/插件身份裁决不变**：调用核心 `frontend_channel::require_host_identity`/`authorize` 的单一实现。具体主库由宿主持有，但授权读写仍通过核心 `AuthPolicyStore`，不可绕过记录容量、撤销或密钥隔离。宿主 `commands.rs` 的实际注册/re-export 从真实源码核对后改。
5. **`PeerCtxProvider`**：移平台宿主，在宿主回调中直接捕获 `AppHandle` 与 `PeerCtx`，核心只持中立的操作接口；不引入通用宿主句柄 `as_any` 或通过 trait 向下转型。
6. **测试支持**：提供假路径、事件、Prompt、内存仓储，不构造 Tauri `AppHandle`；涉及 SQL 护栏/schema 的测试仍使用真实 SQLite；宿主集成测试覆盖命令身份门和 feature 装配。

#### 5.3.4 兼容策略

- 先落新端口与核心 fallible parts，再同一集成切片更新双端宿主；若外部仍消费旧构造签名，在**平台宿主**提供迁移期包装（可 deprecated），核心不得留接收 `tauri::AppHandle` 或 `rusqlite::Database` 的旧构造器，否则“核心全部生产 feature 解耦”自相矛盾。
- `WasmHostContext::app_handle()`、`WasmRuntime::new`、`PluginHost::new` 与 Tauri 命令路径为 Rust API breaking；版本只在发布时改，必须列出旧/新签名与迁移顺序。**这与 WIT 不变不矛盾**：Rust 内部/宿主源码需同批迁移，但 guest ABI 不改。
- 不承诺“一个发布周期后自动删除兼容层”；先查消费方与目标 tag/manifest 验收。迁移期不得保留第二份核心安全判定或通过具体依赖 feature 伪装解耦。

### 5.4 其他非机制

| 项 | 当前 | 建议 | 优先级 |
| --- | --- | --- | --- |
| `manager/watcher.rs`（`notify`） | 桌面 dev 热重载 | 监听/平台操作迁桌面宿主；核心若保留热重载状态机则只收事件/通知端口，**不得**仅 feature 门控具体 `notify` 依赖 | P5 |
| `manager/downloader.rs`（`zip` / `sha2`） | 插件 zip 安装 | 核心保留安装前的哈希、权限/生命周期判定；zip 解压放可替换的安装包读取适配器（优先宿主，或单独的共享实现 crate），不以 `desktop-assembly` 门控具体 zip 冒充所有 feature 解耦 | P5 |
| `system/config.rs`（properties） | 应用配置 | 保留 `CoreConfig`（引擎配置）；文件定位改 `HostPaths` 或宿主预解析值；`AppConfig` 若属应用语义独立审归属 | P3 |
| `system/opener.rs`（`windows-sys` / `xdg-open`） | 平台打开 | 迁宿主并检查目标平台条件；核心不持直接平台句柄 | P5 |
| `app_update.rs`（`semver`） | Release 语义 | 若为应用更新策略应按归属三问迁应用仓；确属通用版本比较才留纯函数，不能因无 I/O 直接判为机制 | P5 |
| `dbus` / `webkit2gtk` | Cargo 平台依赖 | 审计后删除核心直接边，需用时在桌面宿主声明；不靠默认开的 feature 门控 | P3 |
| `libc`（进程组 kill） | 机制或平台原语 | 先核两端调用与约束；纯机制才保留，端专属操作迁宿主，不因依赖少直接豁免 | P5 |
| `test_support/*` | 测试 | 改纯假实现；SQL 测试迁 `wasmnest-host-sqlite` | P2/P3 |

### 5.5 传输面残留（ws / peer / http）

当前生产引用：

- `host_api/http.rs`：`HttpUnitExecutor` → `server-http::plugin_binding::egress`；
- `host_api/context.rs`：`PeerCtxProvider` 用 `server-peer-net::PeerCtx`；
- `manager/runtime/component.rs`：`use wasmnest_server_{http,peer_net,websocket} as _;`
  强制引用（白名单）；
- `manager/host/register.rs`：`server-websocket::endpoint::register`；
- `manager/host/activation.rs`：`server-http::registry::count_by_owner` +
  `server-websocket::endpoint::count_by_owner`；
- `test_support/common.rs`：ws / http 端口替身。

目标：

1. 核心在**激活成功**时调用由宿主装配的声明端点钩子，在停用/失败回收时调用同一已注册域的回收钩子；WS 具体 `register`/解析 `EndpointAuth` 由桌面宿主 adapter/能力域完成。manifest 装载期可校验结构，但**不得提前注册对外端点**。`DomainHooks::on_manifest_load` 是否适合登记仅以真实钩子语义为准；不为迁移强行挪时机。
2. `backgroundTransport` 的“已声明 + 本端服务已装配 + 插件已成功激活并实际有端点”三前置留核心。宿主提供只读 `TransportUsage` 或复用实际已有窄端口报告“有实际端点”，不得在适配器里自行 acquire/release 租约；没有传输面的合法宿主仍按原有装配差异处理。
3. `manager/runtime/component.rs` 的具体域 `use … as _;` 移宿主，同时将注册表白名单与 DomainHooks 存在性做宿主编译/链接+启动探针：漏链接必须报错；核心 `host_module_whitelist` 只消费中立自报结果。
4. `PeerCtxProvider`、`HttpUnitExecutor` 的具体类型/执行体迁宿主；核心保留安全门/生命周期与 `UnitExecutor`，无编译期 `server-http`/`-websocket`/`-peer-net` 依赖。
5. **验证**：核心所有生产 feature 的直接与传递依赖树均不含这些具体域、`actix*`、`reqwest`；宿主最终图按其装配引入 server crate 属预期。WS 声明端点 load→activate→deactivate→reactivate 与激活失败的可见状态做时序测试。

### 5.6 「宿主依赖的 lib」落点（直接回答）

| 具体实现 | 落点 | 理由 |
| --- | --- | --- |
| SQLite 主库 / 插件私有库 / KV/授权**行存取** / schema / 迁移 | **新增 `wasmnest-host-sqlite`**（能力仓内的共享具体适配 crate，双端宿主共同依赖） | 一份 DDL/迁移与执行；授权状态转移、读模型、容量和计数仍在核心/共享机制层，不是 SQLite adapter 可改的策略。若考虑置于平台仓，先解决本仓不能反向依赖/读取平台源码与两端唯一实现问题，不能仅因目录偏好直接搬。 |
| Tauri `AppHandle` / `Webview` / 命令宏 / 选择器 / SAF | **平台宿主 lib**（桌面宿主 / 移动宿主 `src-tauri`） | 只有宿主捕获平台句柄；核心持 `HostPaths` / `EventSink` / `PromptSink` 等必要窄接口。 |
| HTTP 出站执行 / 固定 SSRF 跳转 / SSE / 批量授权询问 | **`wasmnest-server-http`**（已是能力域 crate） | 执行本体不动；任务执行器 adapter 由宿主注册到核心，不由核心链接该 crate。 |
| 端口 trait | `wasmnest-host-api-core`（纯机制）或 `wasm-core`（消费方定义） | 消费方定义接口；实现方注入；不新增全局单例 |
| 安全判定链 / 权限门 / 路由 / 生命周期 / 运行时壳 | **留在 `wasm-core`** | 机制单点；搬走会造成双端漂移 |

### 5.7 文件级迁移映射（实施索引）

| 当前 | 目标 | 动作 |
| --- | --- | --- |
| `wasm-core/src/db/{database.rs,schema.sql,models.rs,operations.rs}` | 新共享 SQLite crate + 纯 DTO | 连接/DDL/迁移/SQL 实现迁出；只保留确有消费方的纯类型，不在核心 re-export SQLite `Database`。 |
| `wasm-core/src/storage.rs` | 核心 `PluginStorage` | 改持 `PluginKvRepository`；激活状态/旧文件迁移编排仍在核心，外部 `FnOnce` 经探针保留。 |
| `wasm-core/src/security/auth_policy.rs` | 核心 `AuthPolicyStore` | 状态转移、记录容量/来源、读模型保留；SQL 行存取迁 `host-sqlite`；跨 crate DTO 只下沉必需字段。 |
| `wasm-core/src/security/{fs_auth,network_auth}.rs` | 保留两条判定链 | AppHandle → `PromptSink`；网络 URL 解析改中立 `url::Url`，匹配仍留核心。 |
| `wasm-core/src/host_api/{sqlite_ports,sqlite}.rs` | 核心访问器 / 适配层 | `Arc<Mutex<Database>>` → `Arc<dyn PluginDbHandle>`；只转发当前实例的仓储，路径/连接由宿主/SQLite crate 提供。 |
| `wasm-core/src/host_api/database.rs` | 核心五原语 | 权限/纯护栏/行数上限留核心，执行/超时/事务委托窄句柄；逐字节错误回归。 |
| `wasm-core/src/host_api/context.rs` | 保留 `WasmHostContext` | 字段/DbScope/AppHandleScope 换窄口；parts 构造检查必需项，不向外露具体 DB。 |
| `wasm-core/src/host_api/ports.rs` | 保留实际使用的端口 | 删除 `tauri::AppHandle`、闲置 `egress_redirect_policy`/`reqwest::Policy` 与下转型需求。 |
| `wasm-core/src/manager/host/api_bridge.rs` | 桌面宿主 `src-tauri/src/plugin/api_bridge.rs` | Tauri 命令/State 包装迁出；身份授权继续调用核心单点。 |
| `wasm-core/src/manager/{host.rs,runtime.rs}` | 保留机制 | 用 parts 显式装配、收 `Arc<FsAuthChecker>` 和路径/事件/Prompt 窄口；旧具体构造器不留核心。 |
| `wasm-core/src/manager/watcher.rs` | 桌面宿主 | `notify` 实现迁出；有核心热重载状态机时仅经中立事件口。 |
| `wasm-core/src/host_api/events.rs` | 保留 host-events 语义 | 事件投递走 `EventSink`，无头合法载荷原有幂等语义不变。 |
| `wasm-core/src/host_api/http.rs` | 桌面宿主执行器 adapter | 核心只留 `UnitExecutor` 接口/路由，自报链接/缺席验证同步迁。 |
| `wasm-core/src/manager/host/{register,activation}.rs` | 核心时序 + 宿主 WS adapter | 激活成功注册、停用回收、重激活重注册；租约三前置仍核心检查。 |
| `wasm-core/src/manager/runtime/component.rs` | 核心注册表检查 | 域具体 `use ... as _` 移宿主，链接白名单/Hook 双向校验保留。 |
| `wasm-core/src/test_support/*` | 核心内存适配器 | SQLite 真实测试迁实现 crate，核心判定链保留内存/故障注入测试。 |
| `wasmnest-host-api-core/src/database.rs` | 纯护栏 + 新 SQLite crate 的具体执行 | 移出 `rusqlite`；所有公开方法消费方迁移，锁与文档同批核对。 |
| `wasmnest-server-http/src/plugin_binding/ports.rs` | 不新增 redirect 端口 | SSRF 自定义跳转判定留原实现；HTTP adapter 仍消费原授权接口。 |
| 平台桌面 / 移动宿主 | 组合根 | 同批适配构造器、命令/端口、显式链接与生命周期钩子。 |

---

## 6. 可行性评估

### 6.1 分域矩阵

| 域 | 技术可行性 | 主要风险 | 工作量 | 依赖 |
| --- | --- | --- | --- | --- |
| HTTP 具体依赖与执行器迁出 | **有条件** | 高；宿主自报接口/多上下文与 SSRF 行为 | 待估 | 编译探针 + 宿主同批接线 |
| DB 持久化窄端口 | **有条件** | 高；回调对象安全/安全状态转移/事务/schema | 待估 | SQLite 真实适配 + 核心状态转移契约 |
| Tauri 宿主窄端口 | **有条件** | 高；公开 Rust API breaking、命令身份门 | 待估 | 平台宿主同批 |
| 传输面残留 | **有条件** | 高；WS 激活时序/链接回收 | 待估 | 生命周期钩子与宿主验证 |
| 其他非机制 | **有条件** | 中；watcher/zip/platform 归属 | 待估 | 前四期收敛后 |
| **整体** | **Conditional Go（先探针再定稿）** | 见 §9 | 实施拆票后重新估算 | 跨仓协调 |

### 6.2 关键难点

1. **`WasmHostContext` 是事实上的上帝对象**：它同时持有 DB、存储、Tauri、
   权限、fs_auth、net_auth、bus、capabilities、domain_ports、metrics、worker
   等。直接改字段会波及所有域实现与两端宿主 adapter。**对策**：引入
   `HostContextParts` 并显式校验必需端口，先盘点读者、按域替换访问，再删除具体类型 accessor；不在核心保留旧具体类型访问器跨发布兼容。
2. **`PluginStorage` / `AuthPolicyStore` 的 API 面广**：`PluginStorage` 被
   `approval` / `fs_auth` / `manager/host` / 测试夹具消费；`AuthPolicyStore` 被
   `strategy` / `fs_auth` / `network_auth` / `framework` / `install` / `api_bridge`
   消费。**对策**：保留核心包装层与真正可保持的公开方法，先用 `FnOnce` / 对象安全 / 错误类别编译探针固定调用契约；不能为凑端口强迫所有调用点转 `String`。
3. **schema 单一事实源跨仓**：移动 `kernel_schema_single_truth_lock` 的实际读路径须核对。**对策**：schema 移到 `wasmnest-host-sqlite` 时同批改锁；检查旧 DDL 路径失效会显错，把单一源/迁移步骤纳入验收。
4. **错误文本兼容**：guest 可见字符串与 `AppError` IPC 信封不同。**对策**：先提取真实每类错误样本，再把端口错误的归属/映射固定在唯一调用边；golden 用例防重复前缀、错误类别被吞与技术详情出信封。
5. **多上下文串库**：无头测试每个用例一份上下文，生产可能多实例。**对策**：
   Repository / Factory 实例随上下文，不用进程级 `OnceLock`；`PluginDbFactory`
   按 `plugin_id` 分区；加并发测试。
6. **Tauri API breaking**：`app_handle()` / `WasmRuntime::new` / `PluginHost::new` 都是宿主直接消费的公开面。**对策**：双端同批适配；需要 deprecated 旧签名时仅放平台宿主兼容层，核心零 Tauri/SQLite 旧构造器；发版说明列 breaking changes。
7. **测试迁移**：现有 SQL 测试（`db/database.rs` 的 schema / ATTACH / 迁移、
   `storage.rs`、`auth_policy/tests.rs`、`host_api/database/tests/*`）会随实现
   迁 `wasmnest-host-sqlite`。**对策**：核心内存/故障注入假实现验证机制；SQL 测试跟随新 crate 运行，跨两者保留端到端行为测试（不因迁移删除涉及安全副作用的用例）。

### 6.3 不建议的方案

| 方案 | 结论 | 原因 |
| --- | --- | --- |
| 裸 SQL 连接端口（仿 rusqlite API） | ❌ 不推荐 | 泄漏 SQL 语义；假实现成本高；护栏分散 |
| 把安全判定链整体搬宿主 | ❌ 不推荐 | 双端漂移；违反机制单点；未来能力域无法复用 |
| 大爆炸式一次改完 | ❌ 不推荐 | 回归面过大；无法定位；跨仓不可协调 |
| 保留 Tauri 依赖 + 只改文档 | ❌ 不推荐 | 移动构建成本不变；本票目标无法达成 |
| 在核心加 Spring 式容器、反射/注解与万能宿主对象接口 | ❌ 不做 | Rust 静态类型/所有权优势丢失；安全策略通过 downcast 回流 |
| 把 `wasmtime` 也抽象掉 | ❌ 不做 | 运行时是机制核心；抽象无收益 |
| 改 WIT / ABI 来「顺便」统一 | ❌ 不做 | 本票是 Rust 内部抽象；WIT 变更需独立 bump 流程 |

---

## 7. 实施阶段（每期以跨仓可编译的纵向切片验收）

### Phase 0：基线、接口探针和棘轮

- 记录当前各 feature 的 `cargo tree -e normal`/直接依赖、guest 错误黄金样本、SQL/授权/WS 激活时序与宿主构建基线；工作树现有改动只记录，**不得清理或回滚**。
- 用最小 Rust 编译探针证明：`UnitExecutor` 宿主 impl + 自报可链接；`FnOnce` 更新到 `dyn` 仓储恰好调用一次且错误类型不丢；`AuthRecordEdit` 原子会话可表达现有 grant/revoke；双端各自能在启动前完成必需端口装配。探针失败就回到接口选择，不实施生产重构。
- 引入精确包名依赖门禁与源类型锁；先列出现有命中作为棘轮基线（CI 禁新违规），每期移除对应项，终态为空；默认、`--no-default-features`、`test-support`、`--no-default-features --features test-support` 均为目标图。新增 crates.io 依赖须先按仓规裁决。

**退出标准**：探针编译/行为可复现，锁不吞 `cargo tree` 失败，禁止列表覆盖直接具体 provider 与传递依赖，记录每期移除计划。

### Phase 1：HTTP + 任务执行器

- 删除核心闲置 redirect-policy 端口与 `reqwest` 类型，把网络授权 URL 解析改为中立解析；保留 `server-http` 固定 SSRF 跳转规则。
- `HttpUnitExecutor` 由桌面宿主自报实现，核心只见 `UnitExecutor`；移动现有 host-http 绑定及 HTTP 执行保持原行为。核心删除直接 `server-http` 边后同步更新原“HTTP 执行器须在核心”锁的正面锚点为“宿主注册可用、核心无具体实现”。

**退出标准**：核心所有生产 feature 正常树无 `reqwest`/`server-http`/`actix`；宿主实际注册 `http.fetch` 且缺席显错；SSRF/重定向/SSE、授权询问与无询问单元 golden 全绿。

### Phase 2：DB 持久化抽象与唯一 SQLite 实现

- `host-api-core` 加经 P0 证明的窄持久化 trait/纯值，`rusqlite` 执行迁共享 SQLite crate；核心 `PluginStorage`/`AuthPolicyStore` 继续实现激活状态、授权判定/记录状态转移/读模型，具体 SQL 与 DDL/迁移落新 crate。
- 双端宿主同一切片提供具体 repository/Factory；`WasmHostContext` 不再外露 DB 连接，移动当前私有库布局在宿主传入校验后的路径值；跨仓 schema 锁指向新唯一文件。`host-api-core` 与 `wasm-core` 移除 `rusqlite` 直接依赖。

**退出标准**：真实 SQLite 与内存契约测试覆盖同锁更新、属主隔离、旧文件迁移、授权容量/来源、SQL 护栏/超时/事务/行数上限/迁移幂等；guest/IPC 错误分别核对；核心所有 feature 正常树无 `rusqlite`，移动 schema 锁与启动路径绿。

### Phase 3：Tauri 接口与命令桥归位

- 核心改收路径/事件/Prompt 窄口，宿主捕获 Tauri 句柄；把 `api_bridge` 的命令/State 包装迁桌面宿主，命令身份检查经核心唯一 `frontend_channel`；旧签名若需兼容只在宿主侧包装。
- 同步迁出/隔离实际仍引用 Tauri 的上下文、运行时、安装、异常上报、事件与平台选择器；无头事件与授权弹窗按各自既有缺席语义验收。

**退出标准**：核心全部生产 feature 代码/树无 Tauri 具体依赖；桌面/移动构建及命令注册、前端身份门、Prompt 事件 payload/超时测试全绿。

### Phase 4：WS/peer 残留与生命周期

- 宿主具体 WS 注册、HTTP/WS 端点计数、peer 上下文与强制链接移出核心；核心保留“激活成功后注册、停用回收、租约需真实端点”的时序/前置规则。将链接/白名单/DomainHooks 存在性校验放在宿主组合根，保持漏链接显错。

**退出标准**：核心全部生产 feature 代码与正常树无 `server-{http,websocket,peer-net}`、`actix`、`reqwest`；宿主 load→activate→deactivate→reactivate/失败回收 + 租约用例绿。

### Phase 5：其余具体依赖收口

- 按 §5.4 处理 watcher/notify、zip 解压、opener、dbus/webkit/windows 依赖；保持必要 `libc`/`wasmtime` 等机制原语，不为追求依赖树“全 std”而抽象它们。
- 更新 AGENTS/README/README_en 的已达成边界、crate 清单和路径；棘轮违规清零。

**退出标准**：核心各生产 feature 的禁用依赖树、直接清单、源码锁均绿；文档描述与实际图一致。

### Phase 6：全链路验证与可发布性（**不是推迟前几期的宿主适配**）

- 按改动面跑本仓 crates + 平台双端 + 测试仓真实跨端锁；确认新 crate 治理登记、可发布的 tag/manifest 策略、回滚兼容性和 breaking API 清单。
- **实际 tag、manifest 指针或提交/推送须另获明确请求并按仓规操作**；本 spec 的验收计划不等于当前可打 tag，也不要求执行发布动作。实施中的跨仓代码修改在确定范围并获得对应指令后按每期纵向切片推进，不能以 Phase 6 才适配。

**退出标准**：全链路测试/锁结果逐项记录，回滚策略针对旧/新 schema 的真实升级兼容性审查；无法验证的端点或目标平台要标记为未验收，不用“No-Go”之外的模糊措辞放行。

---

## 8. 测试与门禁

### 8.1 结构锁（可执行判据）

| 锁 | 位置 | 判据 |
| --- | --- | --- |
| 生产源码无具体提供者 | `wasm-core/src/backflow_lock_tests.rs` 或专用新锁 | 按 Rust 源结构扫描非测试实现代码：`tauri` / `rusqlite` / `reqwest` / `actix` 及具体 `wasmnest_server_http`/`_websocket`/`_peer_net` 引用不在核心；别以排除整个 `test_support` 允许其生产 feature 重新引入依赖。 |
| 直接依赖与正常树 | `scripts/check-wasm-core-host-deps.sh` | Cargo metadata 精确解析直接依赖（含可选/重命名/target-specific），cargo tree 精确包名匹配正常树；默认、no-default、test-support 单开与组合均禁 provider，命令失败直接红。 |
| 宿主链接 | 平台宿主集成锁 | `http.fetch` 执行器与 HostModule/DomainHooks 的预期注册表双向校验，漏链接/重复注册显错；不能靠核心硬连具体 crate。 |
| `host-api-core` 边界 | `wasmnest-host-api-core/src/boundary_lock.rs` | 仍有各域机制模块，直接和正常树均无 `rusqlite`；纯护栏测试能独立运行。 |
| `host-sqlite` 边界 | 新 crate `src/boundary_lock.rs` | 不依赖 `wasm-core`/Tauri/actix/reqwest；允许 `rusqlite`；schema 唯一、迁移与 SQL 执行测试在场。 |
| 端口可编译 | P0 编译探针 + 各端口模块 | 实际 `dyn` 接口 object safety、Send/Sync、回调恰好一次、旧调用路径可达（不能仅贴伪代码）。 |
| 多上下文隔离 | 核心/SQLite/平台各侧测试 | 两份上下文库/授权/任务端口隔离，HTTP WIT 路径进程级单例另测；不能拿单一上下文测试假装证明隔离。 |
| 无新增全局持久化端口 | 源码/装配锁 | 新 Repository/Factory 不用进程级 `OnceLock`；原 HTTP `OnceLock` 属存量机制需单列覆盖，`DomainPortSlots` 为实例级。 |

### 8.2 依赖门禁（安全的执行口径）

**实现脚本而不是复制裸 grep**。从能力仓根对每个目标 feature 组合分别执行 `cargo tree --manifest-path wasmnest-wasm-core/Cargo.toml --offline -e normal --prefix none [feature 参数]`；先保存/检查退出码，任何 `cargo tree` 失败都作为门禁失败，禁止 `... | grep ... && exit 1 || true` 把失败吞掉。仿 `scripts/check-default-form-deps.sh` 只从包名 token 提取并精确匹配（本仓绝对路径包含 `tauriProject`，裸 grep 会假红）。用 Cargo metadata 检查核心包声明的直接依赖（含 target/optional/重命名），而非未经说明地声称 metadata 自身会解析依赖合法性；禁止核心直接声明 server-http/websocket/peer-net、Tauri/rusqlite/reqwest/actix/zip/notify/dbus/webkit2gtk 等；树面还包含其它 `actix*` 与指定 `server-*` 提供者。若命中，诊断时再调用 `cargo tree -i <精确包名>` 打印反向路径，`-i` 无匹配是**诊断状态**不是自动验收通过；host-api-core 另做树与直接清单检查。

> CI 有网环境按现有门禁用法不用 `--offline`，本地缓存可用时才用 offline。`cargo test` 和 `cargo tree` 所需工具链若不可用，应明确未验证，不以依赖清单阅读代替实际编译。

### 8.3 行为回归（按域）

| 域 | 必测 |
| --- | --- |
| `PluginStorage` | get / set / delete / `update` 同锁与一次回调 / `has_any` / `clear_all` / 激活状态 / 旧 JSON 文件迁移（逐 key 幂等、已导入后才删文件、异常记录可见） |
| `AuthPolicyStore` | 三档策略 / 实时记录命中 / allow 合并 ops / deny / revoke / remove_deny / purge / overview 第一方项与稳定排序 / 500 条容量 / 监控计数 |
| `FsAuthChecker` | 硬拒绝优先 / 第一方目录 / 策略档位 / 记录 ops / 旧记录回退 / 弹窗超时 / content URI 语义 / 规范化 / 批量 |
| `NetworkAuthChecker` | URL 归一化（默认端口/IPv6/去 query/fragment/userinfo）/ origin 去重 / 出站授权 / 批量 / 同 origin 合并窗口 / `may_prompt=false` 不弹窗 / 错误文案 |
| `host_api/database` | 权限门 / 裸事务拒绝 / ATTACH / VACUUM 拒绝 / 语句超时 / 结果集行数+字节上限 / 批次事务回滚 / 错误文本 |
| `Database` | schema 幂等 / 旧形状 `plugin_auth_records` 对账 / `v33` `jwt.key` 清理 / `v34` `biometric:%` 清理 / ATTACH 加固 |
| HTTP | 出站授权 / 现有自定义跳转裁决（公网→私网禁行、允许跳转继续）/ SSE / 上游限广 / 错误前缀 / 宿主任务执行器自报与缺席错误 |
| WS / 传输租约 | manifest 装载不提前开放端点；激活成功才注册、停用回收、再激活恢复；三前置后才申请租约，失败回收可见 |
| Tauri | 弹窗事件名与 payload / `app_data_dir` / `app_config_dir` / `app_cache_dir` / 命令名/参数与 `frontend_channel` 身份门；无头事件原语幂等语义不变 |
| 多上下文 | 两份上下文并行读写、权限/记录/存储与 http.fetch 端口互不干扰 |
| 性能 | 只有测得基线与相同负载后才评估额外动态派发/锁成本；不能预断“可忽略” |

### 8.4 跨仓验证（命令模板；实施时先核实存在的路径、测试名与运行环境）

- **能力仓单 crate 执行**：在能力仓根分别执行 `cd wasmnest-wasm-core && cargo test --offline`，切回根目录后从同一 crate 重跑 `--no-default-features`、`--features test-support`、`--no-default-features --features test-support`；`host-api-core`、新 `host-sqlite`、`server-http`、`host-kit` 同理各自在 crate 目录跑聚焦测试。新 crate 不存在前**不得执行**其命令并声称通过。
- **平台仓**：从能力仓根以 `../wasmnest` 定位后，先展开 `wasmnest-{desktop,mobile}` 再核对各宿主 `src-tauri/Cargo.toml` 和 `tests/<锁名>.rs` 是否在场；分别跑桌面/移动宿主构建与 `mobile_wasm_core_purity_lock`、`kernel_schema_single_truth_lock`、命令/注册/端点时序集成测试。能力仓文本不得出现平台仓完整目录名字面量。
- **测试仓**：核对 `../wasmnest-test/cross-end-tests` 的真实 lock 测试名与相应 feature 后跑 `wire_drift_locks` / `permission_vocabulary_lock` 等受影响套件；新增 crate 同步 `SPLIT_CRATES`、平台 `SCANNED_CRATES`、宿主生产依赖等治理登记，并跑相应锁。若迁移只改内部 Rust 面，WIT 版本与权限词汇不改，但仍应记录“为何相关锁未受影响”而非无条件省略。
- **格式/代码门禁**：每个改动 crate 的 `cargo fmt --check`、该 crate 聚焦测试与结构锁；执行结果附命令、feature、平台及已知既有失败。实施前的现有未提交改动只作基线记录，不清理/覆盖。

### 8.5 回归基线（实施前先记录）

- `wasm-core` 现有测试通过数 / 失败数（当前仓库有 worker 机制未提交改动，
  基线可能非全绿；先记录，避免把既有失败算到本票）。
- 默认、无默认、`test-support` 与组合四种核心形态的 `cargo tree -e normal` 当前违规包名与反向依赖路径（棘轮初始条目）；不把宿主最终图混为核心自身图。
- 桌面 / 移动宿主当前编译状态。
- guest 可见错误文本 golden 样例（权限 / DB / 存储 / HTTP）。

---

## 9. 风险与缓解

| 风险 | 可能性 | 影响 | 缓解 |
| --- | --- | --- | --- |
| 安全判定链漂移（授权状态转移被移进 SQLite adapter） | 中 | 高 | 核心保留判定/容量/来源，`AuthLedger` 只承载原子行存取；内存+真实 SQLite 同一组行为契约 |
| HTTP SSRF 政策被 `None/Limited` 取代 | 中 | 高 | 不新增跳转策略端口；保留 server-http 自定义裁决并跑公网→私网/允许跳转实测 |
| guest 错误前缀重复或 IPC 技术详情泄漏 | 中 | 高 | WIT 错误与 `AppError` 分类分别 golden，映射只有一处且不得把详情写进信封 |
| `FnOnce` / 原子性/事务丢失 | 中 | 高 | P0 编译探针定一次性回调；同锁更新/失败不写、授权 grant、SQL batch 测试；既有 revoke/purge 非显式事务不伪称已原子化 |
| schema 单一事实源分裂 | 中 | 高 | 只保留新 crate 唯一 schema + 迁移代码；跨仓锁先核路径、再同步，未知形状显错 |
| 多上下文串库/HTTP 端口错绑 | 中 | 高 | 实例级 Repository/Factory/任务端口；HTTP WIT 的存量 `OnceLock` 另列验证，不作为任务执行器回退 |
| Tauri API breaking / 旧签名保留具体依赖 | 高 | 高 | 核心无旧具体构造器；宿主兼容层可 deprecated，双端同批编译，发布说明给迁移表 |
| WS 端点提前开放或再激活后丢失 | 中 | 高 | 核心固定“激活成功时注册”，停用回收、再激活重注册；错误/租约端到端测试 |
| 移动构建回归（TLS/openssl） | 中 | 中 | HTTP 的 reqwest 仍 `default-features = false`，TLS 由宿主声明；CI 交叉编译 |
| 测试迁移导致安全覆盖下降 | 高 | 中 | 核心假端口机制测试 + SQLite 真实 SQL 测试 + 宿主 wiring/身份/时序测试，不以只测 mock 放行 |
| 性能退化（动态派发/锁） | 未测 | 中 | 同负载基线对比后再判断，不预言“可忽略” |
| 范围蔓延到 `server-core` actix 拆分 | 中 | 中 | 明确非目标；本票只使核心不依赖 server-core 的传递图 |
| 平台仓未同批适配导致不可编译 | 中 | 高 | 每期按跨仓纵向切片完成；tag/manifest 变更另经授权，回滚需核 schema 兼容性 |
| 既有 worker 未提交改动干扰基线 | 中 | 低 | 记录现有工作树与失败，保护改动，不清理/回滚用户文件 |

---

## 10. 非目标（Out of Scope）

- **WIT / ABI / 权限词汇 / wire / 事件形状 / 数据库表形状**：不变。
- **`wasmnest-server-core` 与 actix 解耦**：独立票据；本票只处理 `wasm-core`
  对传输面的消费边。
- **`wasmnest-server-http` / `-websocket` 的 engine 拆分**：独立票据；本票只收口 `wasm-core` 侧。由于现有 HTTP 能力 crate 默认含 actix、reqwest，它本身不被声称为“纯宿主无关”——只是核心不再编译期引用它。
- **产品语义**（会话 / 终端 / 文件传输 / AI / Agent）：仍归应用仓。
- **`wasmtime` / WASI 抽象**：运行时是机制核心，不抽象。
- **完整异步化 / 重写 `WasmHostContext`**：只做必要的端口化与构造器整理。
- **`AppError` 域错误分层 / `Serialize` 纯化**：独立票据。
- **wire 副本 codegen / 契约房合并**：独立票据。
- **性能优化**：除必要基准外不做。

---

## 11. 验收清单

### 11.1 依赖与结构

- [ ] P0 的 `UnitExecutor` 宿主自报、`FnOnce` 原子更新、`AuthRecordEdit` 会话、双端启动前装配**可编译、可观察行为**的探针通过；若不通过先修接口草案。
- [ ] `wasm-core/Cargo.toml` 的直接/target/optional 依赖不含 `tauri` / `rusqlite` / `reqwest` / `actix*` / `zip` / `notify` / `dbus` / `webkit2gtk` / `server-http` / `server-websocket` / `server-peer-net` 等具体提供者；`libc` 若用于可复用机制需附归属说明。
- [ ] 核心四种生产 feature 组合的 `cargo tree -e normal` 与源码锁均无上述具体实现（包含 `test-support` 功能源码，不能只在扫描中排除）；宿主最终二进制按其显式装配引入实现属于预期。
- [ ] `host-api-core` 无 `rusqlite`，新 SQLite crate 不反向依赖 `wasm-core`，schema/迁移只有一个真源；新 crate 治理锁及发布/宿主登记（若确需）通过。
- [ ] `http.fetch`、HostModule、DomainHooks 的宿主注册与漏装配 fail-visible；核心对 HTTP/WS/peer 只保留中立接口与生命周期规则，棘轮清空。

### 11.2 行为

- [ ] `PluginStorage` 的 `FnOnce` 更新在同一原子域恰好调用一次、失败不写、并发审批无丢更新；激活状态坏值修复与旧 JSON 迁移逐 key/成功后删文件语义一致。
- [ ] `AuthPolicyStore` 策略三档、deny 优先、allow ops 合并、来源优先级、500 条容量丢弃与监控、`overview` 第一方目录投影/排序/归属不变；SQLite 适配不自行裁决这些规则。现有 `revoke/purge/init_schema` 事务范围依 5.2.5 标明，任何增强另有故障注入证据。
- [ ] `FsAuthChecker` / `NetworkAuthChecker` 的声明门、实时记录、弹窗事件/payload/超时、记录落账与无询问路径仍由核心同一份机制提供。
- [ ] `host-plugin-database` 五原语：权限门、ATTACH/DETACH/VACUUM/裸事务拒绝、真实 SQLite 连接加固、固定超时与结果集行/字节上限、批次回滚/单语句尾部行为，guest 字符串与 `AppError` 分类分别 golden。
- [ ] schema 幂等、已知旧形状让路/索引修复、未知形状显错、v33/v34 清理与当前原子范围按现状；任何改表/迁移语义另立票。
- [ ] HTTP 出站授权、固定 SSRF 重定向规则（公网→私网阻断/允许的跳转继续）、SSE、错误文本及 `http.fetch` 自报/无端口失败；不新增宿主可放宽的 redirect policy。
- [ ] WS 声明端点装载→激活→停用→再激活/激活失败全过程、传输租约三前置和资源回收行为一致。
- [ ] Tauri 命令名/IPC 签名与 `frontend_channel` 身份门不变；`AppError` 信封不泄技术细节；无头事件与 Prompt 缺席语义分别一致。
- [ ] 两上下文的库/授权/事件/任务 HTTP 端口互不串；性能只有取相同负载可比实测后才能断言无回归。

### 11.3 跨仓

- [ ] **每期**桌面/移动宿主与本仓相关 crate 同一修改集可编译、聚焦集成测试通过，不把宿主适配全部推迟到 Phase 6。
- [ ] 平台 `mobile_wasm_core_purity_lock`、`kernel_schema_single_truth_lock`、能力 crate 治理锁与新增 HTTP/WS 接线锁依真实路径/测试名跑过且通过；前者 schema 路径指向唯一真源。
- [ ] 测试仓受影响的 `wire_drift_locks` / `permission_vocabulary_lock` 等验证，记录无 WIT/词汇变更的事实；不能以断言未改替代需要跑的边界锁。
- [ ] 如进入发布，完成明确授权后的 tag/manifest、Rust API breaking 迁移清单与升级/回滚兼容性验证；本轮修 spec **不执行**这些动作。

### 11.4 文档

- [ ] `AGENTS.md` crate 表 / §2.2 schema 真源 / §3.2 边界 / §5 路由更新。
- [ ] `README.md` / `README_en.md` 的「wasm-core 仍带 Tauri / actix / rusqlite」
      表述改为新边界。
- [ ] 新 crate 的 `Cargo.toml` description 与 `src/lib.rs` 头注写明定位。
- [ ] 本 spec 状态从「可行性」改为「已实施」或归档。

---

## 12. 约束已定与实施前待证明项

**本轮确认的用户目标**：借鉴解耦思想而不照搬 Spring；以 Rust 显式组合根/所有权/窄 trait 与固定核心机制实现。本文采用默认和无默认 feature 均不直接链接 HTTP/SQLite/Tauri 等具体提供者的强目标，实施前由编译探针验证其可行性；失败须回报而非默默降级为只清理 no-default 形态。以下不再当偏好问题反复询问：

1. **共享 SQLite 实现的落点**：优先新增本能力仓的 `wasmnest-host-sqlite`，由双端宿主直接依赖；schema/迁移一处维护。本仓禁止向平台仓读取/反向依赖源码，不能仅因路径偏好把它搬过去。实施前核对新增 crate 的 `SPLIT_CRATES`、平台 `SCANNED_CRATES` 与宿主依赖治理判据。
2. **Rust API breaking**：本方案明确需要同步改现有公开 Rust 构造面；实施阶段作为跨仓纵向切片，平台仓文件在得到对应改动授权与核实真源后同批适配。旧具体构造器只可留宿主侧兼容层。是否实际发布/打 tag、修改平台仓及提交不在本轮修订 spec 的范围。
3. **feature 默认**：本票不以更改 `default = ["desktop-assembly"]` 作为绕开问题的办法；**该默认组合也必须通过核心无具体 provider 门禁**。是否最终把默认切为空单独评估，不改变本票验收强度。
4. **命令兼容**：保持 Tauri `api_bridge` 命令名、IPC 参数与前端调用结果；只是平台包装搬宿主，身份判定仍在核心单点。
5. **待实测/待原型证明**：宿主 `UnitExecutor` 自报与链接所需可见性；`FnOnce` → 对象安全端口的一次性回调/错误分类；授权行原子编辑接口是否足够深；SQLite 文件布局/主库共享连接同一事务域；`dbus` / `webkit2gtk` / `windows-sys` 各目标真实依赖。探针不过就回到接口设计，不得用 downcast、万能容器或取消安全门禁快速放行。

---

## 13. 参考（代码坐标）

| 主题 | 路径 |
| --- | --- |
| 内核 facade / 模块边界 | `wasmnest-wasm-core/src/lib.rs` |
| 宿主上下文 | `wasmnest-wasm-core/src/host_api/context.rs` |
| 宿主引擎端口 | `wasmnest-wasm-core/src/host_api/ports.rs` |
| 插件私有库端口 | `wasmnest-wasm-core/src/host_api/sqlite_ports.rs` |
| 插件私有库原语 | `wasmnest-wasm-core/src/host_api/database.rs` |
| SQLite 适配器 | `wasmnest-wasm-core/src/host_api/sqlite.rs` |
| 主库 / schema | `wasmnest-wasm-core/src/db/{database.rs,schema.sql,operations.rs}` |
| 插件 KV | `wasmnest-wasm-core/src/storage.rs` |
| 授权策略 | `wasmnest-wasm-core/src/security/auth_policy.rs` |
| 文件授权 | `wasmnest-wasm-core/src/security/fs_auth.rs` |
| 网络授权 | `wasmnest-wasm-core/src/security/network_auth.rs` |
| 桌面命令桥 | `wasmnest-wasm-core/src/manager/host/api_bridge.rs` |
| 运行时壳 | `wasmnest-wasm-core/src/manager/runtime.rs` |
| 插件宿主 | `wasmnest-wasm-core/src/manager/host.rs` |
| 端口槽 | `wasmnest-host-kit/src/ports.rs` |
| host_api 实现核 | `wasmnest-host-api-core/src/{database,storage,fs,gate,bus}.rs` |
| HTTP 能力域 | `wasmnest-server-http/src/plugin_binding/{egress,ports,consent}.rs` |
| 结构锁 | `wasmnest-wasm-core/src/backflow_lock_tests.rs` |
| 默认形态门禁 | `scripts/check-default-form-deps.sh` |
