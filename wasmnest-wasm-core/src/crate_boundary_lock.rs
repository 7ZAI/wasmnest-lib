//! crate 边界锁共享面（整 crate 拆分落点：登记表唯一化）
//!
//! 原 `SPLIT_CRATES` / `server_lib_src_roots()` 定义在 lib `server/crate_boundary_lock.rs`，
//! 被 wasm_core 的退役面锁（`wasm_flow_test.rs`）与 lib 侧的全图断言共同消费。
//! 整核抽出后该消费方随 `wasm_core/` 迁入本 crate，而 lib 的锁仍在
//! lib——crate 不能反向依赖 lib（循环），故**登记表的单一事源上提本 crate**：lib 侧的
//! `server/crate_boundary_lock.rs` 经 `wasmnest_wasm_core::crate_boundary_lock` 取本模块
//! （lib → crate 方向合法，单向引用）。新增/改名拆分产物只需改本表一处。
//!
//! 本模块是只读磁盘路径的工具面（`std` 自带），不引入任何生产依赖；常编译（非
//! `#[cfg(test)]`）是因为 lib 侧的锁在**非 test 构建**里也要经它取登记表。

/// 拆分产物清单（`(crate 名, 相对本 crate manifest 目录的父目录的路径)`）——**单一事实源**。
///
/// **路径列现在只有一类**：能力域 / 传输面 crate、机制内核 `wasmnest-host-kit` 与
/// 本 crate `wasmnest-wasm-core` 自身全部落**仓库根**（2026-10-08 整核本体迁根，
/// 与 2026-10-07 迁根的 8 个能力域 crate 同根；无 `packages/` 中转目录），记作裸 crate 名。
/// 基准目录两种写法都必须能解析到真实目录——
/// 断言① 会逐条扫 `src`，路径写错会退化成「扫不到即无命中」的假绿灯。
///
/// 含 `wasmnest-wasm-core` 自身：整核抽出后它也是拆分产物（宿主 bin → 可复用 crate），
/// 登记进来让 lib 侧全图断言（断言① 无横向边 / 断言③ 宿主清单声明全部拆分产物）
/// 把它一并纳入检查——否则本 crate 的依赖清单不受边界锁管辖。
/// 含 `wasmnest-pty-engine`：纯净性收口时从本 crate 迁出的 PTY
/// 引擎面（宿主**直接**依赖它：端口 adapter / 强制引用行 /
/// 白名单条目同落 `src-tauri/src/plugin/pty.rs`，本 crate 与它的依赖边已摘——
/// lib 侧 ALLOWED_DOWNWARD_EDGES / REQUIRED_DOWNWARD_EDGES 同步摘除）。
pub const SPLIT_CRATES: &[(&str, &str)] = &[
    // 共享基底：错误 / 常量 / 端口 traits / 指标 + `transport` feature 的
    // TransportFace 契约与单面服务端启动（原 server-core / transport-api 已并入）。
    ("wasmnest-base", "wasmnest-base"),
    // 链路加密宿主域：策略 / 身份 / 会话密码 / 过滤执行，http 与 websocket 共用。
    ("wasmnest-server-link-crypto", "wasmnest-server-link-crypto"),
    ("wasmnest-server-http", "wasmnest-server-http"),
    ("wasmnest-server-websocket", "wasmnest-server-websocket"),
    ("wasmnest-server-peer-net", "wasmnest-server-peer-net"),
    // libp2p 机制引擎（传输栈换轨引入，peer-net 的传输底座）：纯机制、
    // 零产品语义、零内部 crate 依赖；入表即纳入本锁的退役面扫描面。
    ("wasmnest-p2p-engine", "wasmnest-p2p-engine"),
    ("wasmnest-crypto-engine", "wasmnest-crypto-engine"),
    ("wasmnest-host-kit", "wasmnest-host-kit"),
    // 组播发现能力域：宿主直接依赖（adapter 在
    // `src-tauri/src/plugin/mdns.rs`），本 crate 与它已无边。
    ("wasmnest-discovery-engine", "wasmnest-discovery-engine"),
    // host-pty 能力域（迁引擎体后整面迁出）：引擎面 + WIT 接线 +
    // 域机制全在 wasmnest-pty-engine（自带 `bindgen!` + `HostModule` 自报，不依赖本
    // crate）；端口 adapter 住宿主
    // `src-tauri/src/plugin/pty.rs`（宿主直接依赖，本 crate 与它已无边）。
    ("wasmnest-pty-engine", "wasmnest-pty-engine"),
    // 本 crate 自身（整 crate 拆分：拆分产物清单含整核抽出本体）
    ("wasmnest-wasm-core", "wasmnest-wasm-core"),
    // 应用更新判定的共享纯逻辑（自本 crate `app_update.rs` 下沉）：零内部依赖，
    // 内核只取 manifest `update` 段类型与装载期两条判定，双端宿主取完整判定面。
    ("wasmnest-app-update", "wasmnest-app-update"),
];

/// 拆分产物的 `src` 扫描根（供 crate / lib 两侧退役面防回接锁共用）
///
/// 基准 = 本 crate 的 manifest 目录（`wasmnest-wasm-core`，2026-10-08 迁根）的
/// **父目录**（= 仓库根；表中裸 crate 名条目据此直接解析，无中间目录）。
/// lib 侧 `server_lib_src_roots()` 输出相同路径集合。
pub fn server_lib_src_roots() -> Vec<std::path::PathBuf> {
    let packages_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    SPLIT_CRATES
        .iter()
        .map(|(_, rel)| packages_dir.join(rel).join("src"))
        .collect()
}
