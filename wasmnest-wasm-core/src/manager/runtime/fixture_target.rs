//! 能力仓自持夹具的**共享 target 目录**（单一事实来源）
//!
//! # 为什么存在
//!
//! 本仓库无根 workspace，`wasmnest-wasm-core/fixtures/` 下的夹具 crate 各自独立
//! workspace。`cargo build --manifest-path <夹具>/Cargo.toml` 未指定 target 目录时，
//! cargo 把产物写进**该夹具 crate 根下**的 `target/` —— 于是 SDK / wit-bindgen /
//! serde 这份相同依赖图被逐夹具重复编译。
//!
//! 改为共享本 crate 自己的 target 子目录（`<wasm-core>/target/fixtures`）后，同
//! triple + 同 profile 下 cargo 按产物指纹复用，依赖图只编译一次；同时与宿主
//! `cargo test` 的主 target 桶分开（防 `cargo clean` 互相牵连，也防把夹具产物
//! 混进宿主产物统计）。
//!
//! # 三仓拆分的语义变化
//!
//! 拆分前本模块指向平台仓桌面宿主的 `target/fixtures`（夹具 crate 与 SDK
//! 都住平台仓）；批次三把「机制验证用夹具」收进能力仓自持后，夹具产物随能力仓
//! 自己的 target 桶走——能力仓单克隆 `cargo test` 不再读平台仓任何目录。
//!
//! # 构建目标（2026-12-07 起）
//!
//! worker 夹具（`worker-main` / `worker-guest` / `worker-host-import`）按
//! **`wasm32-wasip3`** 构建：worker 契约目标 = WASI 0.3，运行时只给 worker linker
//! 装配 p3 面（见 [`super::wasi::add_to_linker_for_worker`]），p2 产物在实例化期
//! 即失败。构建工具链因此是 pinned nightly（[`super::WASIP3_NIGHTLY`]），与桌面
//! 插件产物同一份 pin。
//!
//! # 安全性
//!
//! `cargo test` 运行测试期间**不持有** target 目录锁（2026-09-26 探针实测：测试
//! 睡眠期间并发 `cargo build` 真实重编译 0.04s 完成，无 `Blocking waiting for
//! file lock`），因此夹具构建与父 `cargo test` 共用目录不会死锁。

use std::path::PathBuf;

use super::WASIP3_NIGHTLY;

/// 夹具共享 target 根目录：`<wasm-core crate 根>/target/fixtures`
///
/// 由 `CARGO_MANIFEST_DIR` 定位，不依赖 cwd，因此测试以任意 cwd 启动都能命中
/// 同一目录；`cargo clean`（在 crate 根）会连带清掉，重建即可。
pub(crate) fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/fixtures")
}

/// 夹具产物路径：`<dir>/<target>/<profile>/<lib_name>.wasm`
///
/// `lib_name` 用 crate 名（`[lib] name` / `package.name` 的下划线形式），例如
/// `wasmnest_fixture_worker_guest`；`target` 与 `profile` 分别是 cargo 的 `--target`
/// 与 release/debug。
///
/// 共享目录后产物名仍由各夹具自己的 crate 名决定 → 不同夹具不会互相覆盖。
pub(crate) fn artifact(target: &str, profile: &str, lib_name: &str) -> PathBuf {
    dir()
        .join(target)
        .join(profile)
        .join(format!("{lib_name}.wasm"))
}

/// worker 夹具的构建目标 triple：WASI 0.3（`wasm32-wasip3`）
///
/// 与桌面插件产物同一目标（契约目标 p3）；p2 不再是 worker 的产物目标
/// （p2 只保留 [`build_wasip2_fixture`] 的负例产物）。
pub(crate) const WORKER_TARGET: &str = "wasm32-wasip3";

/// wasip3 工具链（pinned nightly + `wasm32-wasip3` target）是否可用
///
/// 版本真源 = [`WASIP3_NIGHTLY`]（与桌面插件同一份 pin）。CI（stable 工具链）无
/// 该 target ⇒ `false`，调用侧据此决定跳过或显性失败；本地经
/// `scripts/wasip3-toolchain.sh install` 后为 `true`。结果惰性缓存（每次探针都是
/// 一次 `rustup run` 子进程，测试内多处消费）。
pub(crate) fn wasip3_toolchain_ready() -> bool {
    use std::sync::OnceLock;
    static READY: OnceLock<Option<bool>> = OnceLock::new();
    match READY.get_or_init(|| {
        let out = std::process::Command::new("rustup")
            .args([
                "run",
                WASIP3_NIGHTLY,
                "rustup",
                "target",
                "list",
                "--installed",
            ])
            .output()
            .ok()?;
        Some(
            String::from_utf8_lossy(&out.stdout)
                .lines()
                .any(|l| l == "wasm32-wasip3"),
        )
    }) {
        Some(ready) => *ready,
        None => false,
    }
}

/// 构建 `fixtures/<fixture>` 的 **wasip3** 组件产物并读回字节（缺 / 陈旧则重编）
///
/// 产物落共享夹具 target 的 `wasm32-wasip3/release/<lib_name>.wasm`；构建经
/// `RUSTUP_TOOLCHAIN` 注入 pinned nightly（与 [`super::WasmRuntime`] 的
/// `build_wasip3_test_component` 同构）。新鲜度判据：夹具源码、清单、锁文件、
/// 夹具自带 WIT、crate 契约真源（`wit/` 全部）里任一文件比产物新就重编——契约变了
/// 必须重建，否则「测试全绿但跑的是旧产物」。
///
/// # Panics
///
/// **需要重编**且工具链未就绪、cargo 构建失败或产物读不回时 panic（测试前置条件
/// 不满足）：worker 机制用例**只能**跑 wasip3 产物（p2 产物已被 worker linker
/// 拒绝），静默跳过等于 worker 调度器零覆盖。
///
/// 产物已存在且新鲜（源码 / 契约未变）时**不要求工具链**：这种情况不需要编译，
/// 没有 pinned nightly 的机器也应该能跑既有产物——前缀产物不该被一条永远不会执行
/// 的构建路径卡住。
pub(crate) fn build_wasip3_fixture(fixture: &str, lib_name: &str) -> Vec<u8> {
    build_fixture_with(fixture, lib_name, WORKER_TARGET, Some(WASIP3_NIGHTLY))
}

/// 构建 `fixtures/<fixture>` 的 **wasip2** 组件产物并读回字节（**仅负例**）
///
/// 用途单一：证明 worker linker 不再装配 p2 面——同一份 worker 夹具按 wasip2 构建
/// 后，job 必须在实例化期失败（缺 `wasi:*@0.2.x` 实现），而不是悄悄跑起来。
/// 因此这里**不**做工具链预检：stable 的 `wasm32-wasip2` target 是既有夹具
/// （`wasi-test`）的常规前置，缺失时由 cargo 构建失败显性报出。
///
/// # Panics
///
/// cargo 构建失败或产物读不回时 panic（测试前置条件不满足）。
pub(crate) fn build_wasip2_fixture(fixture: &str, lib_name: &str) -> Vec<u8> {
    build_fixture_with(fixture, lib_name, "wasm32-wasip2", None)
}

/// 构建并读回夹具产物的唯一实现（`toolchain` 为 `None` = 用当前默认工具链）
fn build_fixture_with(
    fixture: &str,
    lib_name: &str,
    target: &str,
    toolchain: Option<&str>,
) -> Vec<u8> {
    const PROFILE: &str = "release";

    let crate_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let fixture_dir = crate_dir.join("fixtures").join(fixture);
    let module_path = artifact(target, PROFILE, lib_name);

    // 新鲜度判据的源文件清单（夹具结构固定为 src/ 与 wit/；契约真源是 crate 的 wit/）
    let mut sources = vec![
        fixture_dir.join("src/lib.rs"),
        fixture_dir.join("Cargo.toml"),
        fixture_dir.join("Cargo.lock"),
    ];
    for wit_dir in [fixture_dir.join("wit"), crate_dir.join("wit")] {
        if let Ok(entries) = std::fs::read_dir(wit_dir) {
            sources.extend(
                entries
                    .filter_map(|entry| entry.ok())
                    .map(|entry| entry.path()),
            );
        }
    }

    let module_modified = std::fs::metadata(&module_path)
        .and_then(|meta| meta.modified())
        .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
    let stale = sources.iter().any(|source| {
        std::fs::metadata(source)
            .and_then(|meta| meta.modified())
            .map(|modified| modified > module_modified)
            .unwrap_or(true)
    });
    if !stale {
        return std::fs::read(&module_path).expect("Failed to read cached fixture component");
    }

    // 真到了要重编这一步才要求工具链：缓存命中时上面的早退已经返回，
    // 不因为缺少一个本轮用不到的 nightly 而失败。
    if let Some(toolchain) = toolchain {
        if !wasip3_toolchain_ready() {
            panic!(
                "worker 夹具 `{fixture}` 需要重建，但工具链未就绪（{WASIP3_NIGHTLY} + wasm32-wasip3）：\
                 先执行 sh scripts/wasip3-toolchain.sh install（worker 产物只按 wasip3 构建，无 p2 退路）"
            );
        }
    }

    let mut command = std::process::Command::new("cargo");
    command
        .env("CARGO_TARGET_DIR", dir())
        .args(["build", "--target", target, "--release", "--manifest-path"])
        .arg(fixture_dir.join("Cargo.toml"));
    if let Some(toolchain) = toolchain {
        command.env("RUSTUP_TOOLCHAIN", toolchain);
    }
    let status = command
        .status()
        .expect("Failed to run cargo build for fixture");
    assert!(
        status.success(),
        "fixture `{fixture}` WASM build failed (target: {target})"
    );
    std::fs::read(&module_path).expect("Failed to read fixture component after build")
}
