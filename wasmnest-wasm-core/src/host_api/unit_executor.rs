//! 任务单元执行器策略接口（core-task 只依赖接口，不依赖具体域函数）
//!
//! `exec::task` 的 execute_unit 原本按 kind 字符串直调 `host_api::{fs,http,
//! process}` 具体函数（manager → host_api 具体实现的横向耦合）。本 trait 由各
//! 能力域实现（fs / process / http 执行器），`exec::task` 经注册表（组合根 /
//! 测试装配注入）按 kind 分发——依赖方向收束为「host_api 定义接口、manager 组合
//! 实现」，单元执行语义零变化（wire 不变量不变，params 原样透传）。
//!
//! ## 为什么接口留在内核（对清单的修正）
//!
//! 本 trait 的**消费方是留内核的任务引擎**（`exec::task` 的执行器注册表与
//! dispatch）—— 的「消费方定义接口」判据下，引擎不迁则接口不迁。随域迁出的是
//! **执行器实现**：`FsUnitExecutor` 留内核域文件；`ProcessUnitExecutor` 与
//! `HttpUnitExecutor` 随各自域迁宿主。它们的**注册**走下方「自报收集」面：
//! 域文件 `submit_unit_executor!` 自报，内核装配点遍历收集——内核注册点不点名
//! 任何具体执行器，宿主侧执行器（`process.run-sync` / `http.fetch`）与内核
//! 执行器共用同一个收集/校验入口。

use std::any::Any;
use std::sync::Arc;

use crate::host_api::context::WasmHostContext;

/// 单元执行器（策略）：按 kind 匹配 + 执行既有域原语
///
/// - `matches(&kind)`：本执行器是否负责该 kind（fs 执行器为 `fs.` 前缀）
/// - `execute`：执行单元。授权预检属于各域自己的契约（fs 执行器先做「声明闸门 +
///   fs_auth 已授权校验」，**绝不从池线程触发弹窗**；需要新授权时插件须先经
///   `host-fs.request-auth`）。返回值是单元原语返回值的 JSON 编码。
///
/// `Any` 超接口用于注册表按具体类型幂等去重（组合根与测试装配都可能注册）。
pub trait UnitExecutor: Any + Send + Sync + 'static {
    /// 本执行器是否负责该 kind
    fn matches(&self, kind: &str) -> bool;

    /// 执行一个 kind 单元（permission 门禁由目标域函数内部再把守）
    fn execute(
        &self,
        host_ctx: &Arc<WasmHostContext>,
        owner: &str,
        kind: &str,
        params: &serde_json::Value,
    ) -> Result<Option<String>, String>;
}

// ==================== 执行器自报（域自报、内核收集；与 host-kit 钩子/端口同范式） ====================

/// 执行器自报条目（域文件提交；内核装配点遍历注册）
///
/// `make` 是工厂而非实例：`UnitExecutor: Any` 的幂等去重要按具体类型取 `type_id`，
/// 每次注册现造实例即可（进程级注册表按类型去重后只留一份）。
pub struct UnitExecutorEntry {
    /// 执行器名（装配日志可读；kind 前缀即名，如 `"fs."` / `"http.fetch"`）
    pub name: &'static str,
    /// 构造执行器实例
    pub make: fn() -> Arc<dyn UnitExecutor>,
}

inventory::collect!(UnitExecutorEntry);

/// 域侧提交宏：把本域的任务单元执行器自报进全局收集表
///
/// 用法（域实现文件内）：
/// ```ignore
/// crate::submit_unit_executor!("fs.", || Arc::new(FsUnitExecutor));
/// ```
#[macro_export]
macro_rules! submit_unit_executor {
    ($name:expr, $make:expr) => {
        ::inventory::submit! {
            $crate::host_api::unit_executor::UnitExecutorEntry { name: $name, make: $make }
        }
    };
}

/// 遍历全部已自报的单元执行器条目（内核装配点唯一入口——**调用方不得点名任何
/// 具体执行器**；内核测试二进制只见内核内自报，宿主二进制另见宿主侧自报）
pub fn collected_unit_executors() -> impl Iterator<Item = &'static UnitExecutorEntry> {
    inventory::iter::<UnitExecutorEntry>.into_iter()
}

/// 校验一批自报条目的装配唯一性（重复名 = 装配期编程错误）
///
/// 为什么按 `name` 判重：`name` 是装配日志与 kind 前缀的人读锚点，也是宿主声明
/// 「本执行器负责哪类单元」的唯一显式标识。同名两条会让 `execute_unit` 的
/// `find` 结果取决于 inventory 链接顺序——同一份源码在不同链接布局下可能把
/// kind 分发给不同实现，属于不可接受的隐性非确定。
///
/// 工厂类型不同但 name 相同的条目同样判重：去重按 `type_id` 只能挡住「同一
/// 执行器被注册两次」，挡不住两个不同实现抢同一个名字。
pub(crate) fn validate_unit_executor_entries<'a>(
    entries: impl IntoIterator<Item = &'a UnitExecutorEntry>,
) -> std::result::Result<(), String> {
    let mut seen: Vec<&'static str> = Vec::new();
    for entry in entries {
        if seen.contains(&entry.name) {
            return Err(format!(
                "unit executor self-report name `{}` appears more than once — each kind namespace \
                 must be claimed by exactly one executor",
                entry.name
            ));
        }
        seen.push(entry.name);
    }
    Ok(())
}

/// 校验当前二进制里全部自报执行器的名称唯一性
pub(crate) fn validate_collected_unit_executors() -> std::result::Result<(), String> {
    validate_unit_executor_entries(collected_unit_executors())
}

/// 收集并注册全部自报执行器（组合根唯一装配入口；校验失败即返回 Err）
///
/// 宿主 crate 与内核组合根共用本函数：`register` 回调只负责把实例放进本侧
/// 注册表（生产是 `exec::task::register_unit_executor`，探针/测试可换成
/// 局部收集器）。返回实际注册的条目数，便于装配日志与漏链接诊断。
pub fn register_collected_unit_executors_with(
    mut register: impl FnMut(&'static str, Arc<dyn UnitExecutor>),
) -> std::result::Result<usize, String> {
    validate_collected_unit_executors()?;
    let mut count = 0usize;
    for entry in collected_unit_executors() {
        register(entry.name, (entry.make)());
        count += 1;
    }
    Ok(count)
}

#[cfg(test)]
#[path = "../tests/host_api/unit_executor/tests.rs"]
mod tests;
