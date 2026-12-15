//! 执行引擎（core-exec）——host-task / host-worker 的执行面
//!
//! 2026-12-10 自 `manager::{task, worker}` 上提：两者都是**执行引擎**，与「插件
//! 管理」（加载 / 注册 / 校验 / 生命周期装配）在概念上平级，混在 `manager` 下会
//! 掩盖「哪些是双端机制、哪些是桌面装配」的边界。
//!
//! - [`task`]：host-task 执行引擎（专用 OS 线程池 + 任务注册表 + 事件管道；
//!   桌面装配面专属，随 `desktop-assembly` 门控）
//! - [`worker`]：内嵌 worker 调度器（一 job 一线程一 Store，用完即弃；双端机制层，
//!   常编译——主插件的 `host-worker` 入口在 core 绑定层，两端共用；终态投递经
//!   `PluginServices` 端口回到各端宿主）

// host-task 执行引擎：桌面装配面专属（移动宿主不开 `desktop-assembly`）。
#[cfg(feature = "desktop-assembly")]
pub(crate) mod task;

// worker 调度器属双端机制层（常编译）：主插件的 `host-worker` 入口在 core 绑定层，
// 两端共用；终态投递经 `PluginServices` 端口回到各端宿主。
pub mod worker;
