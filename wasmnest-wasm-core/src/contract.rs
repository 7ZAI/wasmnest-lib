//! 契约包名的**单点派生**（`wit-package-semver` 机制）
//!
//! ## 为什么运行期全部走这里，而不是各写一个字面量
//!
//! 组件模型的 import / export 名带包版本（`ns:pkg/iface@version`），wasmtime 对
//! import 名做**含版本的精确匹配** ⇒ 任何拼错版本都是**编译面全绿、运行期实例化
//! 才炸**的静默断链。所以导出名的版本部分是**构造参数**，在本模块集中注入一次，
//! 30 余个消费点只传「接口名 + 函数名」两个词汇。
//!
//! ## 派生形态（由 wasmtime 48 + wit-parser 0.256 实测定死，勿凭直觉改）
//!
//! - 组件**导出实例**的键 = `ns:pkg/iface@version`（**版本在末尾**）；
//! - 实例**内部**函数名的键 = **平名**（`on-message`），故 `ItemName` 的两段查找
//!   （顶层按接口实例 → 实例内按平名）是唯一可用机制；
//! - `ItemName` 字面量的版本**只能写在末尾**：`wasmnest:plugin@<version>/events.on-message`
//!   解析失败（wit-parser 在 `ns:pkg` 后强制要求 `/`），
//!   `wasmnest:plugin/events.on-message@<version>` 才合法且命中。
//!
//! ## 版本真源
//!
//! [`PACKAGE_NAME`] / [`PACKAGE_VERSION`] / [`PACKAGE`] 由 `wasmnest-contract`
//! crate 提供（全仓唯一手写处）。本模块只做 re-export + 运行期派生——改版本只改
//! 那个 crate；编译器、Cargo、rust-analyzer 都看得见这条依赖边，`cargo package`
//! 也不再因跨目录 `include!` 失败。散落副本仍由
//! `桌面宿主 src-tauri/tests/wit_package_version_lock.rs` 钉住。

use std::sync::{Mutex, OnceLock};

pub use wasmnest_contract::{PACKAGE, PACKAGE_NAME, PACKAGE_VERSION, WORKER_INTERFACE};

/// 派生缓存（进程内唯一；条目数为导出词汇的常数上界，构造期一次性填齐）
///
/// 返回 `&'static str` 而非 `String`：调用面（`owner.rs` 的 `OpKind::export`、
/// `capability.rs` 的闭表、探测表）大量位置期望 `&'static [&'static str]`，
/// 派生函数返回拥有所有权的 `String` 会把整条链改成 `Vec<String>`，与既有闭表锁
/// （按 `&[&str]` 比对）的形态冲突。池化后同一 (iface, func) 恒返回同一指针。
static DERIVED: OnceLock<Mutex<Vec<(String, &'static str)>>> = OnceLock::new();

/// 单点派生入口：返回池中已有的 `&'static str`，无则构造并存入
///
/// `make()` 必须在**锁外**执行：它经 [`package_version`] 对缺 `@` 的包名 panic，
/// 持锁 panic 会把 `DERIVED` 永久毒化——一次拼错包名就让进程内**所有**建核 / 实例化
/// 路径连坐（注释点名的历史路径）。锁中毒后也从内部值恢复（`PoisonError::into_inner`）：
/// 池里只有只读派生结果，不存在被写坏的可变状态。
fn derive(key: String, make: impl FnOnce() -> String) -> &'static str {
    let pool = DERIVED.get_or_init(|| Mutex::new(Vec::new()));
    // 快速路径：命中已有条目（锁只包住查找）
    {
        let pool = pool
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((_, value)) = pool.iter().find(|(k, _)| *k == key) {
            return value;
        }
    }

    // 构造在锁外：make() panic 不影响池锁；并发同 key 时后到者丢弃自己的副本
    // 并返回先到的指针（池内条目恒定不变，先到先得只影响一次性的泄漏量）。
    let made: &'static str = Box::leak(make().into_boxed_str());
    let mut pool = pool
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((_, value)) = pool.iter().find(|(k, _)| *k == key) {
        return value;
    }
    pool.push((key, made));
    made
}

/// `host-mdns` 所在 WIT 包（按能力域拆包后的独立包全名）
///
/// 能力域接口不再属于 `wasmnest:plugin`：导出键的包段与版本段都变成该域自己的。
/// 值由 `wasmnest-discovery-engine` 的 `EXPORTS` 字面量经内核
/// `manager::capability` 的对偶锁逐字钉住（两侧各自持编译期常量，`concat!` 不能
/// 插常量，故靠锁而非宏）。
pub const MDNS_PACKAGE: &str = "wasmnest:mdns@0.0.1";

/// 导出项名（`ItemName` 路径语法）：`ns:pkg/<interface>.<func>@<version>`
///
/// 组件的接口导出是「接口实例」嵌套形态，实例内函数名按**平名**查找 ⇒ 必须用
/// 点号路径语法，平名 `iface#func` 恒不命中（wasmtime 47 实证，本仓曾因此让
/// 二进制导出从未真正被发现）。
///
/// 本函数派生 **`wasmnest:plugin` 包内**的接口；拆包后的能力域接口用
/// [`export_item_in`] 显式给包。
pub fn export_item(interface: &str, func: &str) -> &'static str {
    export_item_in(PACKAGE, interface, func)
}

/// 导出项名（指定包）：`<package>/<interface>.<func>@<version>`
///
/// `package` 是含版本的包全名（`ns:pkg@version`，如 [`MDNS_PACKAGE`]）。
pub fn export_item_in(package: &str, interface: &str, func: &str) -> &'static str {
    let key = format!("{package}/{interface}.{func}");
    derive(key, || {
        format!(
            "{}/{interface}.{func}@{}",
            package_name(package),
            package_version(package)
        )
    })
}

/// 接口全名（`ns:pkg/<interface>@<version>`）——组件**导出实例**的键形态
///
/// 用于按接口整体探测（而非逐函数）；与 [`export_item`] 同池，重复派生返回同一指针。
pub fn interface_path(interface: &str) -> &'static str {
    interface_path_in(PACKAGE, interface)
}

/// 接口全名（指定包）：`<package 的 ns:pkg>/<interface>@<version>`
pub fn interface_path_in(package: &str, interface: &str) -> &'static str {
    let key = format!("iface:{package}/{interface}");
    derive(key, || {
        format!(
            "{}/{interface}@{}",
            package_name(package),
            package_version(package)
        )
    })
}

/// `ns:pkg@version` → `ns:pkg`（拆包后多包共用同一派生逻辑）
fn package_name(package: &str) -> &str {
    package
        .rsplit_once('@')
        .map(|(name, _)| name)
        .unwrap_or(package)
}

/// `ns:pkg@version` → `version`（无 `@` 即红：派生名会缺版本而静默不命中）
fn package_version(package: &str) -> &str {
    package
        .rsplit_once('@')
        .unwrap_or_else(|| panic!("WIT 包全名缺版本段 `@x.y.z`：{package}"))
        .1
}

#[cfg(test)]
#[path = "tests/contract/tests.rs"]
mod tests;
