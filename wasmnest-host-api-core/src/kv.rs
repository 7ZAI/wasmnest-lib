//! 插件 KV 窄仓储端口
//!
//! ## 为什么是「JSON 字符串」而不是 `Value`
//!
//! 序列化失败的分类（`AppError::Serialization`）与数据库失败的分类
//! （`AppError::Database`）在 guest 可观察面上是两件事。若端口收 `Value`，
//! 实现侧就得自己把 serde 错误压成数据库错误，分类被抹平。这里让端口只搬
//! **已经序列化好的 JSON 字符串**：核心负责 `Value ⇄ String` 与分类，实现只负责
//! 存取与原子性——与 `StoragePorts::kv_*` 的既有口径一致。
//!
//! ## 原子契约（实现必须满足，不得降级为「无锁 get + set」）
//!
//! [`PluginKvRepository::update_json_once`] 必须在**同一把锁 / 同一事务**内完成
//! `读 → 回调 → 写`，且：
//!
//! - 回调**恰好调用一次**（重试会重复副作用）；
//! - 回调返回 `Err` 时**不写**（不落半状态）；
//! - 并发对同一 `(owner, key)` 的更新不丢更新（读到的必是最近提交值）。
//!
//! 公开的 `PluginStorage::update<F: FnOnce>` 由调用方包装成 `FnMut` 一次性适配
//! （`wasm-core` 的 `storage::tests::kv_port_contract` 已用真实 SQLite 与内存替身
//! 证明该形状可对象安全地承载，且回调只执行一次），端口本身只认 `FnMut`。
//!
//! ## 属主隔离
//!
//! `owner` 就是 `plugin_id`（系统空间为 `__system__`）。实现只能按 `owner` 分区
//! 存取，**不得**自行判断「谁能读谁」——权限门与系统空间守卫在核心。

/// 插件 KV 窄仓储（对象安全：核心持 `Arc<dyn PluginKvRepository>`）
///
/// 错误一律 `String`（实现侧细节），核心在唯一调用边包成 `AppError::Database`，
/// 文案与迁移前逐字一致。
pub trait PluginKvRepository: Send + Sync {
    /// 读一个键的原始 JSON 串（无行 = `None`）
    fn get_json(&self, owner: &str, key: &str) -> Result<Option<String>, String>;

    /// 写入（upsert）
    fn set_json(&self, owner: &str, key: &str, json: &str) -> Result<(), String>;

    /// 删除（幂等）
    fn delete(&self, owner: &str, key: &str) -> Result<(), String>;

    /// 原子读-改-写：实现必须**恰好调用一次** `f`，`f` 返回 `Err` 时不写
    fn update_json_once(
        &self,
        owner: &str,
        key: &str,
        f: &mut dyn FnMut(Option<String>) -> Result<String, String>,
    ) -> Result<(), String>;

    /// 该属主是否还有任何存储行（重装前置判定）
    fn has_any(&self, owner: &str) -> Result<bool, String>;

    /// 清空该属主全部存储行（卸载）
    fn clear_all(&self, owner: &str) -> Result<(), String>;

    /// 旧文件逐 key 迁移：已存在则**保留现有值**（insert-if-absent，不回写更新值）
    fn insert_json_if_absent(&self, owner: &str, key: &str, json: &str) -> Result<(), String>;
}
