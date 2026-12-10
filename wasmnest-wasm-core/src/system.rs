//! 引擎面 system 模块（wasmnest-wasm-core 整核抽出：src-tauri `system/` 只留
//! 组合根 app_context 与 lib 侧 shim，本目录是引擎级配置与工具）
//!
//! 归属纪律：引擎级配置（`AppConfig`）、文件定位
//! （`opener`）都是**应用无关引擎**，随机制整核迁入本 crate（进程创建垫片
//! `process` 已随无消费者退役，2026-10-10：真源 `wasmnest-base::process`
//! 由宿主 `system/wsl.rs` 与 `wasmnest-pty-engine` 直连）；
//! lib 的 `system.rs` 保留组合根与业务无关宿主胶水（`app_context` / `info` /
//! `lifecycle` / `logging` / `power` 等），经 `pub use` 垫片零改动消费本 crate。

pub mod config;
pub mod opener;
// `wsl` 已随 host-platform-desktop WIT impl 迁宿主（v36 交集切片）：
// WSL 发行版列举是桌面平台语义（host-platform.wsl-distros 的支撑），不属双端
// 一致的核心机制面。宿主落点 = `src-tauri/src/system/wsl.rs`。

pub use config::AppConfig;

// `constants` / `error` / `error_boundary` 的真源是 `wasmnest-base`，本 crate
// 内部与宿主一律直引 `wasmnest_base::{constants,error,error_boundary}`——不再经
// `crate::system::*` 做路径兼容再导出（同一类型只保留一条路径）。
