//! 插件私有库的窄执行口
//!
//! ## 边界
//!
//! 端口只暴露**操作级**能力：执行一条语句、逐行流式查询、事务内批量执行。
//! 不暴露 `rusqlite::Connection` / `Statement` / `Row`，调用方无法经端口拿到
//! 连接对象，也无法自行拼「先 prepare 再 step 再 commit」的协议。
//!
//! 归属划分：
//!
//! - **纯护栏留机制侧**（`wasmnest-host-api-core::database`）：裸事务控制拒绝、
//!   文件边界语句拒绝、参数/批次 JSON 解析、结果集行数/字节上限。与 SQLite 无关，
//!   两种实现（SQLite / 内存假实现）共用。
//! - **SQLite 相关留实现侧**（`wasmnest-host-sqlite`）：连接打开与加固、参数绑定、
//!   行投影、单语句尾部契约、progress handler 超时、真实事务。
//! - **权限门与生命周期留核心**（`wasm-core::host_api`）：五原语入口先过
//!   `storage` 权限，再取句柄；属主私库懒加载、停用/卸载释放句柄归 [`PluginDbFactory`]。
//!
//! ## 为什么固定超时不在端口参数里
//!
//! 语句超时是安全边界，不是调用方可调项。`PluginDbHandle` 的实现固定使用
//! [`crate::database::PLUGIN_DB_STATEMENT_TIMEOUT_SECS`]，不为 guest 或任意调用者
//! 提供 `Duration` 形参——否则「上一层已经把上限收紧」就成了可以被下一层放宽的
//! 假象。测试需要缩短超时时，走实现 crate 的测试构造（`cfg(test)`），不从端口开口。

use std::path::Path;
use std::sync::Arc;

use serde_json::Value;

/// 插件私有库句柄（对象安全；`Send + Sync` 支持多实例/多线程）
///
/// 方法错误串是**实现侧原样文案**（如 `prepare: ...` / `database error: ...`），
/// 由核心在唯一调用边决定是否再加 `database error:` 前缀——迁移期必须保留既有
/// guest 可见字符串（含历史双前缀），不得在端口层「顺手统一」。
pub trait PluginDbHandle: Send + Sync {
    /// 执行单条 SQL，返回受影响行数（饱和到 `u32`）
    ///
    /// 单语句契约：只执行第一条语句，尾部语句按既有行为处理（无参数入口对尾部
    /// 显性报错；有参数入口忽略尾部）。批处理请用 [`Self::execute_batch`]。
    fn execute(&self, sql: &str) -> Result<u32, String>;

    /// 执行单条参数绑定 SQL，返回受影响行数（饱和到 `u32`）
    fn execute_params(&self, sql: &str, params: &[Value]) -> Result<u32, String>;

    /// 查询并按行回调（逐行交付，**不得**先全量物化再交给调用方）
    ///
    /// 回调返回 `Err` 时立即停止读取并把该错误原样返回（核心用它实现行数/字节上限）。
    fn query(
        &self,
        sql: &str,
        on_row: &mut dyn FnMut(Value) -> Result<(), String>,
    ) -> Result<(), String>;

    /// 参数绑定查询并按行回调（语义同 [`Self::query`]）
    fn query_params(
        &self,
        sql: &str,
        params: &[Value],
        on_row: &mut dyn FnMut(Value) -> Result<(), String>,
    ) -> Result<(), String>;

    /// 事务内顺序执行多条 SQL：任一句失败整体回滚，返回影响行数合计
    ///
    /// 每条语句先做裸事务控制 / 文件边界拒绝；语句数上限由核心在调用前检查
    /// （实现不重复解释批次上限的业务口径）。
    fn execute_batch(&self, sqls: &[String]) -> Result<u32, String>;
}

/// 插件私有库工厂（懒加载 + 缓存 + 释放）
///
/// 核心只给出**已解析的根目录**与**属主 ID**；目录拼接、文件名、打开参数、
/// 连接加固与缓存都由实现负责。实现必须拒绝路径穿越（属主 ID 含分隔符 / `..`
/// 等）——核心的属主来自插件清单，仍不假设它天然安全。
pub trait PluginDbFactory: Send + Sync {
    /// 取（或懒创建）某属主的私有库句柄；`root` 是已解析的私有库根（通常是
    /// `app_data_dir/plugins`），实现负责 `root/<owner>/plugin.db` 的布局。
    fn open(&self, owner: &str, root: &Path) -> Result<Arc<dyn PluginDbHandle>, String>;

    /// 释放缓存句柄（不删除磁盘数据）；卸载前必须先释放文件句柄
    fn drop_handle(&self, owner: &str);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 端口对象安全 + Send/Sync（`Arc<dyn ...>` 能跨线程装配的最小证据）
    #[test]
    fn ports_are_object_safe_and_send_sync() {
        fn assert_object_safe(_: &dyn PluginDbHandle, _: &dyn PluginDbFactory) {}
        fn assert_send_sync<T: Send + Sync + ?Sized>() {}
        assert_send_sync::<dyn PluginDbHandle>();
        assert_send_sync::<dyn PluginDbFactory>();
        let _ = assert_object_safe;
    }
}

/// 未装配的私有库工厂：任何打开请求都显性报错（fail-visible）
///
/// 无头 / 测试上下文默认用它：插件真调 `host-plugin-database` 时拿到「工厂未
/// 装配」而不是一个看似成功实则写不进去的空句柄。宿主装配真实现（SQLite 或
/// 内存）后覆盖。
#[derive(Debug, Default)]
pub struct UnavailablePluginDbFactory;

impl PluginDbFactory for UnavailablePluginDbFactory {
    fn open(&self, owner: &str, _root: &Path) -> Result<Arc<dyn PluginDbHandle>, String> {
        Err(format!(
            "plugin database factory not wired for owner '{owner}' (host must install PluginDbFactory before activation)"
        ))
    }

    fn drop_handle(&self, _owner: &str) {}
}
