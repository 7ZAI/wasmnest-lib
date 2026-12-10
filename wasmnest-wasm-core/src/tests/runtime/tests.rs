//! 单元测试面（从 `runtime.rs` 内联 `mod tests` 抽出）
//!
//! 模块路径与内联形态等价（`runtime::tests`）；各域测试文件仍在
//! `tests/` 目录内，经 `use super::*` 继承本模块的导入。
use super::*;
// 测试基建上提（wasm-core 纯净性收口后）：无头运行时装配 / 插件私有库根 /
// 会话中心串行锁 / 认证中心注册表闸门迁至 `crate::test_support`（常编译 pub，
// lib 集成测试同源消费）。本 mod 及各域测试文件（`use super::*` 继承）经此 glob
// 继续可见同名符号。
use crate::test_support::*;

// async store 前置探针：兼容性 + 资源限制 async 语义 + 性能基线。
// （只读探针，不碰生产路径）
#[path = "tests/async_store_probe.rs"]
mod async_store_probe;
// 终端输出消费插件化性能前置验证已迁宿主
// `src-tauri/tests/terminal_output_perf.rs`（跨 crate 集成测试一律住宿主；
// 本 crate 已不依赖 wasmnest-pty-engine）。
// WS 终端输出路径吞吐探针（性能门禁：插件 ring-fetch + WIT binary + WS send）
// 认证中心热路径性能探针（fail-closed 裁决的每请求成本：
// 宿主原生验签 vs 认证中心往返），只读探针
// 域拆分：测试函数自本文件拆至 tests/（各域测试文件仍在
// 本 mod 声明内），共享脚手架留在下方；各域文件 `use super::*` 复用，
// fixture 互斥与产物构建语义不变
// component_e2e / sdk_e2e / http_e2e 与 engine_{config,limits} 的夹具功能态用例
// 已迁桌面宿主 `src-tauri/tests/{component_e2e,sdk_e2e,http_e2e,engine_e2e}.rs`
// （wasm-core 不再持有全 world 绑定后，本测试二进制无法实例化 SDK 夹具）；
// 留本文件的 engine_{config,limits} 只含形态无关纯机制用例。
//
// 夹具自持：SDK 夹具的 keeper 与构建器随夹具 crate 全部归位
// 桌面宿主 `src-tauri/tests/`（宿主 e2e 只读产物、keeper 负责构建）；本 crate
// 只保留两份**自持夹具**（`fixtures/wasi-test` wasip2 preopen /
// `fixtures/wasip3-test` async store 探针），绑定能力仓自己的 `wit/core.wit`，
// 不读平台仓任何目录。
#[path = "tests/engine_config.rs"]
mod engine_config;
#[path = "tests/engine_limits.rs"]
mod engine_limits;
// 的属主任务用例（owner_e2e）随迁桌面宿主 `src-tauri/tests/
// owner_e2e.rs`——经 test_support 的属主转发面（spawn_test_owner 一族）直接
// 驱动属主，内核侧不再持有该测试。
#[path = "tests/async_host_import_probe.rs"]
mod async_host_import_probe;
// host-pty 端到端矩阵（pty_e2e）已迁宿主
// `src-tauri/tests/pty_e2e.rs`（本 crate 已不依赖 wasmnest-pty-engine）。
// host-task 闭环（task_e2e）已迁宿主 `src-tauri/tests/task_e2e.rs`
// ——WIT impl 迁出后内核测试二进制不再注册 host-task import，task 夹具无法
// 在内核实例化（产物由桌面宿主 keeper 用例构建供给宿主，见该文件）。
#[path = "tests/preopen_e2e.rs"]
mod preopen_e2e;
// WASI 面配置开关（用户裁决 2026-10-12：住核心、双端默认全开、外部配置可关）：
// 关掉后 wasip2 夹具实例化必失败——开关落在 linker 注册面上的可见证据
#[path = "tests/wasi_config.rs"]
mod wasi_config;

// ==================== Component Model 测试 ====================

// SDK 夹具的构建与断言助手（`build_test_component` / `build_sdk_test_component` /
// `build_ws_test_component` / `build_http_test_component` + ws 串行锁 / 兜底超时 /
// 快照轮询）已全部迁桌面宿主 `src-tauri/tests/`：宿主侧 support 有同形副本
// （宿主测试只读夹具、不承担构建，构建由桌面宿主 `src-tauri/tests/fixture_keeper.rs` 负责）。

// host-pty 一族测试助手（串行锁 `lock_pty_fixture_e2e` / 构建器
// `build_pty_test_component` / 断言助手 `pty_command_error` 等）随 wasm-core
// 已迁宿主 `src-tauri/tests/{pty_e2e,terminal_output_perf}.rs`
// ——本 crate 已不依赖 `wasmnest-pty-engine`，也不链接 pty fixture。

// host-task fixture 闭环（task_e2e，6 用例）已迁宿主
// `src-tauri/tests/task_e2e.rs`：host-task 的 WIT impl 迁宿主后内核测试二进制
// 不再注册该 interface，携带其 import 的 task 夹具无法在内核实例化
// （与 crypto 探针同判据）。产物由桌面宿主 keeper 用例构建
// （`src-tauri/tests/fixture_keeper.rs` 的 task keeper，宿主 e2e 只读）。
// host-task 消费派发测试替身（MockTaskServices）与 `task_fixture_plugin_id`
// 同批随用例迁宿主。
//
// 原 `build_sdk_test_component`（与 `build_test_component` 同产物同语义）随其
// 消费者（sdk/engine_limits 等夹具用例）迁宿主一并删除——宿主经只读
// 夹具产物读取面（桌面 `tests/support/` 的 `sdk_fixture_artifact_bytes`）取产物。

/// 构建 wasm32-wasip2 测试组件（WASI preopen E2E / 配置开关用例）
///
/// 夹具 = 能力仓自持 `fixtures/wasi-test`（绑定本 crate `wit/core.wit`），
/// 目标为 WASI preview2（std::fs 直连预打开目录），依赖宿主当前机器
/// 已安装 wasm32-wasip2 target（rustup target add）。产物直接是组件
/// （wasm-component-ld 内嵌），无需再编码。
fn build_wasi_test_component() -> Vec<u8> {
    let manifest_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let plugin_dir = manifest_dir.join("fixtures/wasi-test");

    let module_path =
        fixture_target::artifact("wasm32-wasip2", "release", "wasmnest_plugin_wasi_test");

    if module_path.exists() {
        // 源文件含契约真源：夹具绑定 `wit/core.wit`，契约变了必须重建，
        // 否则「测试全绿但跑的是旧产物」（漏文件清单是历史踩坑点）
        let src_files = [
            plugin_dir.join("src/lib.rs"),
            plugin_dir.join("Cargo.toml"),
            plugin_dir.join("plugin.json"),
            manifest_dir.join("wit/core.wit"),
        ];
        let module_modified = std::fs::metadata(&module_path)
            .and_then(|m| m.modified())
            .unwrap_or(std::time::SystemTime::UNIX_EPOCH);

        let needs_rebuild = src_files.iter().any(|f| {
            std::fs::metadata(f)
                .and_then(|m| m.modified())
                .map(|t| t > module_modified)
                .unwrap_or(true)
        });

        if !needs_rebuild {
            return std::fs::read(&module_path).expect("Failed to read WASI test component module");
        }
    }

    let manifest_path = plugin_dir.join("Cargo.toml");
    let status = std::process::Command::new("cargo")
        .env("CARGO_TARGET_DIR", fixture_target::dir())
        .args([
            "build",
            "--target",
            "wasm32-wasip2",
            "--release",
            "--manifest-path",
            manifest_path.to_str().unwrap(),
        ])
        .status()
        .expect("Failed to run cargo build for WASI test component");
    assert!(status.success(), "WASI test component WASM build failed");

    // 注：preopen 目前只在 wasip2 上真正可用。曾尝试迁到 wasip3（统一夹具
    // target 着想），但实测两个 preopen E2E 均 trap 于
    // `filesystem_method_descriptor_open_at`——p3 linker 虽接上，预打开目录
    // 的能力没建到 p3 filesystem 接口上。故本夹具固定 wasip2。
    // **preopen 仅 worker 类别可用**：本夹具是 worker 预留能力的
    // 机制守门测试（在策略闸门之下，不走 manifest 校验路径）。注意 worker
    // 产物 2026-12-07 起已是 wasip3（`fixtures/{worker-main,worker-guest}`），
    // 本夹具的 wasip2 形态与 worker 实际产物**不同源**：worker 启用 preopen
    // 的专项必须先解决 p3 filesystem 的预打开装配，再谈把本夹具迁过去。
    std::fs::read(&module_path).expect("Failed to read WASI test component after build")
}

// 构建 wasm32-wasip3 测试组件（async 闭环探针用）
///
/// 夹具 = 能力仓自持 `fixtures/wasip3-test`（绑定本 crate `wit/core.wit`），
/// target 产物 cdylib 直接是 Component（magic \0asm 0d，免
/// componentize）；pinned nightly 经 RUSTUP_TOOLCHAIN 注入（与
/// scripts/wasip3-toolchain.sh health 子命令同构）。产物缺失（本地未装工具链）
/// 时返回 None，测试跳过。
///
/// 工具链预检真源 = [`fixture_target::wasip3_toolchain_ready`]（worker 夹具构建
/// 消费同一份，探针结果进程内只探一次）。
fn build_wasip3_test_component() -> Option<Vec<u8>> {
    if !fixture_target::wasip3_toolchain_ready() {
        return None;
    }
    let manifest_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let plugin_dir = manifest_dir.join("fixtures/wasip3-test");
    let module_path =
        fixture_target::artifact("wasm32-wasip3", "release", "wasmnest_plugin_wasip3_test");

    if module_path.exists() {
        let src_files = [
            plugin_dir.join("src/lib.rs"),
            plugin_dir.join("Cargo.toml"),
            plugin_dir.join("plugin.json"),
            // test-only world（core + 可选导出 events-binary）
            plugin_dir.join("wit/wasip3-fixture.wit"),
            manifest_dir.join("wit/core.wit"),
        ];
        let module_modified = std::fs::metadata(&module_path)
            .and_then(|m| m.modified())
            .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
        let needs_rebuild = src_files.iter().any(|f| {
            std::fs::metadata(f)
                .and_then(|m| m.modified())
                .map(|t| t > module_modified)
                .unwrap_or(true)
        });
        if !needs_rebuild {
            return Some(
                std::fs::read(&module_path).expect("Failed to read cached wasip3 test component"),
            );
        }
    }

    let status = std::process::Command::new("cargo")
        .env("RUSTUP_TOOLCHAIN", WASIP3_NIGHTLY)
        .env("CARGO_TARGET_DIR", fixture_target::dir())
        .args([
            "build",
            "--target",
            "wasm32-wasip3",
            "--release",
            "--manifest-path",
            plugin_dir.join("Cargo.toml").to_str().unwrap(),
        ])
        .status()
        .expect("Failed to run cargo build for wasip3 test component");
    assert!(status.success(), "wasip3 test component WASM build failed");
    Some(std::fs::read(&module_path).expect("Failed to read wasip3 test component after build"))
}

// ==================== WASI preopen E2E ====================

// ==================== host-task 闭环（ABI v20） ====================
//
// task_e2e（含 MockTaskServices / task_fixture_plugin_id 脚手架）已随迁移
// 迁宿主 `src-tauri/tests/task_e2e.rs`（本文件 task 段的指路注释）。

// ==================== 无头 harness 的认证边界 ====================
//
// 「为什么 harness 里没有正向认证用例 / 正向认证去哪儿跑」的记录与
// `positive_auth_needs_dedicated_binary` 跳过助手随 WS / HTTP 用例迁桌面宿主
// `src-tauri/tests/support/mod.rs`（同文）；本 crate 剩余用例（owner / preopen /
// a03 探针）不含认证路径。

// ==================== 会话中心互调 api 清单（已上提 test_support） ====================
