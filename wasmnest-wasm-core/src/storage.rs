//! Plugin Storage（中立层）
//!
//! 插件持久化存储 — SQLite plugin_storage 表
//! 按 plugin_id 隔离，插件只能读写自己的空间
//! 同时存储系统级数据（如插件激活状态）
//!
//! **位置纪律（wasm_core 依赖单向化）**：原定义在
//! `crate::manager::storage`，使 `security` / `host_api` 只为用它就
//! 反向依赖 manager（见 `.scratch/2026-09-24-wasm-core-decouple/spec.md` C6）。
//! 归位到本中立层后可被 `manager` / `host_api` / `security` 任意引用，
//! 自身不依赖任何 wasm_core 兄弟模块。
//!
//! **T09起只持窄仓储**：KV 与授权账本都是宿主注入的
//! `Arc<dyn …>`（`wasmnest_host_api_core::{kv,auth}`），本类型不再认识 SQLite，
//! 也不再提供「传主库句柄」的构造。

use std::collections::HashMap;
use std::sync::Arc;
use wasmnest_host_api_core::auth::AuthLedger;
use wasmnest_host_api_core::kv::PluginKvRepository;

#[cfg(any(test, feature = "test-support", feature = "desktop-assembly"))]
mod memory;
#[cfg(any(test, feature = "test-support", feature = "desktop-assembly"))]
pub use memory::{MemoryAuthLedger, MemoryKvRepository};

/// 系统级 plugin_id，用于存储非插件私有的全局数据
///
/// **真源随 host-storage 实现层上移共享核**（`wasmnest-host-api-core::storage`，
/// 双端单点，fail-closed 消费方 `ensure_not_system_space` 同侧）；本模块仍是
/// 系统级数据的写入方（激活状态等），经再导出保既有路径（垫片先例）。
pub(crate) use wasmnest_host_api_core::storage::SYSTEM_PLUGIN_ID;
/// 插件激活状态持久化 key
const ACTIVATION_STATE_KEY: &str = "activation_state";

/// 插件存储管理器
///
/// **T05起 KV 面走窄仓储**：读写全部经
/// [`PluginKvRepository`]（`Arc<dyn>`）；**T09起授权账本也由宿主
/// 注入**。本类型只保留机制语义——系统空间 key、旧文件迁移编排、损坏值恢复、
/// `AppError` 分类；不拼 SQL、不认识连接。
pub struct PluginStorage {
    repo: Arc<dyn PluginKvRepository>,
    auth: Arc<dyn AuthLedger>,
}

impl PluginStorage {
    /// 以宿主装配好的两个窄仓储构造（双端宿主唯一入口）
    ///
    /// 两个端口**必须绑定同一份主库**（同一把锁）才能保持既有的跨面原子性：
    /// KV 与授权记录共用主库，宿主用同一个 `Arc` 构造两个实现即可。
    pub fn from_ports(repo: Arc<dyn PluginKvRepository>, auth: Arc<dyn AuthLedger>) -> Self {
        Self { repo, auth }
    }

    /// 测试构造（内存 KV + 内存授权账本）——跨模块测试共用夹具
    ///
    /// 不再开真实 SQLite：核心测试面与移动宿主 `test-support` 消费面
    /// 都不再需要 SQLite 驱动。需要真实 SQL 语义的用例随实现住
    /// `wasmnest-host-sqlite`，不在这里复制。
    #[cfg(any(test, feature = "test-support", feature = "desktop-assembly"))]
    pub fn test_storage() -> Arc<PluginStorage> {
        Arc::new(PluginStorage::from_ports(
            Arc::new(MemoryKvRepository::default()),
            Arc::new(MemoryAuthLedger::default()),
        ))
    }

    /// 授权账本句柄（与 KV 仓储同一把库锁；安全模块与宿主命令桥用它构造
    /// [`crate::security::auth_policy::AuthPolicyStore`]）
    ///
    /// 不再暴露 `Arc<Mutex<Database>>`：授权真源只经窄端口读写信道。
    /// 宿主面授权管理命令经本入口取账本，不直接持主库连接。
    pub fn auth_ledger(&self) -> Arc<dyn AuthLedger> {
        self.auth.clone()
    }

    /// 获取插件存储值
    pub async fn get(
        &self,
        plugin_id: &str,
        key: &str,
    ) -> crate::Result<Option<serde_json::Value>> {
        let raw = self
            .repo
            .get_json(plugin_id, key)
            .map_err(crate::AppError::Database)?;
        match raw {
            Some(json_str) => Ok(Some(serde_json::from_str(&json_str)?)),
            None => Ok(None),
        }
    }

    /// 设置插件存储值
    pub async fn set(
        &self,
        plugin_id: &str,
        key: &str,
        value: serde_json::Value,
    ) -> crate::Result<()> {
        // 序列化在核心侧完成：`AppError::Serialization` 的分类不外溢到实现
        let json_str = serde_json::to_string(&value)?;
        self.repo
            .set_json(plugin_id, key, &json_str)
            .map_err(crate::AppError::Database)
    }

    /// 删除插件存储值
    pub async fn delete(&self, plugin_id: &str, key: &str) -> crate::Result<()> {
        self.repo
            .delete(plugin_id, key)
            .map_err(crate::AppError::Database)
    }

    /// 原子读-改-写（实现内同一把锁完成 get → f → set，跨调用窗口串行化同 key 并发修改）
    ///
    /// 现有 `get` / `set` 各自独立加锁，读-改-写跨锁：并发写同一 key 时后提交覆盖
    /// 先提交（lost update）。本原语把整段读写放进一次锁持有，读到的必是最近提交值、
    /// 写出的必落在下一个读者之前——比如审批记录的 approve/revoke
    /// （`security::approval`）两个实例并发时不再互相覆盖。
    ///
    /// `f` 返回写入的 value（始终 upsert）；端口保证**恰好调用一次**、返回 `Err`
    /// 时不写。`f` 内**不得**再调 `get` / `set` / `delete`（会再抢同一把锁 → 自死锁）。
    pub async fn update<F>(&self, plugin_id: &str, key: &str, f: F) -> crate::Result<()>
    where
        F: FnOnce(Option<serde_json::Value>) -> crate::Result<serde_json::Value>,
    {
        // 公开 `FnOnce` → 端口 `FnMut` 的一次性适配。**错误必须原样带回**：
        // 端口只有 `String`，故用侧信道保留调用方 `AppError` 与 `serde_json::Error`
        // 的原对象，分类与文案与迁移前逐字一致（不能把 `Auth` 错报成 `Database`）。
        let mut once = Some(f);
        let mut caller_err: Option<crate::AppError> = None;
        let mut serde_err: Option<serde_json::Error> = None;
        let mut adapter = |previous: Option<String>| -> Result<String, String> {
            let f = once.take().ok_or_else(|| "__double_call__".to_string())?;
            let previous = match previous {
                Some(json_str) => match serde_json::from_str::<serde_json::Value>(&json_str) {
                    Ok(value) => Some(value),
                    Err(e) => {
                        serde_err = Some(e);
                        return Err("__serde__".to_string());
                    }
                },
                None => None,
            };
            let next = match f(previous) {
                Ok(value) => value,
                Err(e) => {
                    caller_err = Some(e);
                    return Err("__caller__".to_string());
                }
            };
            match serde_json::to_string(&next) {
                Ok(json_str) => Ok(json_str),
                Err(e) => {
                    serde_err = Some(e);
                    Err("__serde__".to_string())
                }
            }
        };
        match self.repo.update_json_once(plugin_id, key, &mut adapter) {
            Ok(()) => Ok(()),
            Err(marker) => match marker.as_str() {
                "__caller__" => Err(caller_err.unwrap_or_else(|| {
                    crate::AppError::Internal("kv update: caller error was lost".to_string())
                })),
                "__serde__" => Err(serde_err
                    .map(crate::AppError::Serialization)
                    .unwrap_or_else(|| {
                        crate::AppError::Internal("kv update: serde error was lost".to_string())
                    })),
                "__double_call__" => Err(crate::AppError::Internal(
                    "kv update callback invoked more than once".to_string(),
                )),
                other => Err(crate::AppError::Database(other.to_string())),
            },
        }
    }

    /// 插件是否还有任何存储行（重装前置：判断是否存在可恢复的旧 KV）
    ///
    /// 只读判定，与 [`Self::clear_all`] 同一张表：keep_data 卸载后主库 KV 行仍在，
    /// 重装时由壳层据此提示「是否恢复旧应用数据」。
    pub async fn has_any(&self, plugin_id: &str) -> crate::Result<bool> {
        self.repo
            .has_any(plugin_id)
            .map_err(crate::AppError::Database)
    }

    /// 清空插件所有存储（插件卸载时使用）
    pub async fn clear_all(&self, plugin_id: &str) -> crate::Result<()> {
        self.repo
            .clear_all(plugin_id)
            .map_err(crate::AppError::Database)
    }

    // ==================== System-level: Activation State ====================

    /// 保存插件激活状态映射（plugin_id → is_activated）
    ///
    /// 使用系统级 plugin_id `__system__` 隔离，不与任何插件数据冲突
    pub async fn save_activated_plugins(
        &self,
        activated: &HashMap<String, bool>,
    ) -> crate::Result<()> {
        let value = serde_json::to_value(activated)?;
        self.set(SYSTEM_PLUGIN_ID, ACTIVATION_STATE_KEY, value)
            .await
    }

    /// 加载插件激活状态映射
    ///
    /// 首次启动或数据损坏时返回空 HashMap，**并真正清掉坏行**（R-06）——
    /// 旧实现损坏时返回 Err 且不重整：损坏行每次启动都失败，激活状态从此
    /// 永不恢复（与 approval S-10 同一 fail-visible 反面教材）。复位后下次
    /// 启动从干净状态继续。
    pub async fn load_activated_plugins(&self) -> crate::Result<HashMap<String, bool>> {
        match self.get(SYSTEM_PLUGIN_ID, ACTIVATION_STATE_KEY).await? {
            Some(value) => match serde_json::from_value::<HashMap<String, bool>>(value) {
                Ok(map) => Ok(map),
                Err(e) => {
                    tracing::warn!(error = %e, "Failed to parse activation state, resetting");
                    if let Err(clear_err) =
                        self.delete(SYSTEM_PLUGIN_ID, ACTIVATION_STATE_KEY).await
                    {
                        tracing::warn!(error = %clear_err, "Failed to clear corrupted activation state");
                    }
                    Ok(HashMap::new())
                }
            },
            None => Ok(HashMap::new()),
        }
    }
    // ==================== 旧 JSON 文件存储迁移（移动装配面，fork 迁入，批次 03） ====================
    //
    // 常编译（单形态）：移动宿主 lib.rs 启动迁移仍在消费（旧 JSON 文件存储
    // 存量数据 → 主库）；桌面宿主永不调用。绑定归位（T-05）时随移动宿主收口或退役。

    /// 旧版 JSON 文件存储 → 主库一次性迁移（批次 2b 自宿主 plugin/storage.rs 迁入；
    /// 旧 `app_data_dir/plugins/{plugin_id}.json` 导入 `plugin_storage` 表后删除，
    /// 旧读路径删除 = fail-visible 三形态①）
    ///
    /// - 幂等：逐 key `INSERT OR IGNORE`——DB 已有值优先（文件数据一律先于 DB
    ///   写入，绝不可能更新更新的值），重复执行无副作用；
    /// - 单文件全部成功导入后才删除 `.json`（中途失败不丢数据、不删文件）；
    /// - 只挑 `.json` 后缀（插件私有库 `plugins/<sanitized_id>.db` 不碰）；
    /// - 任一文件解析失败仅记日志跳过（best-effort，与 peer_migration 同款口径）。
    pub fn migrate_file_store_to_db(&self, app_data_dir: &std::path::Path) -> crate::Result<()> {
        let plugins_dir = app_data_dir.join(crate::system::constants::PLUGIN_STORAGE_DIR);
        if !plugins_dir.exists() {
            return Ok(());
        }
        let entries = match std::fs::read_dir(&plugins_dir) {
            Ok(entries) => entries,
            Err(e) => {
                tracing::warn!(dir = %plugins_dir.display(), error = %e, "legacy plugin storage scan skipped");
                return Ok(());
            }
        };
        for entry in entries.filter_map(|e| e.ok()) {
            let path = entry.path();
            let is_json = path
                .extension()
                .map(|ext| ext == std::ffi::OsStr::new("json"))
                .unwrap_or(false);
            if !is_json || !path.is_file() {
                continue;
            }
            let plugin_id = match path.file_stem().and_then(|s| s.to_str()) {
                Some(id) if !id.is_empty() => id.to_string(),
                _ => continue,
            };
            let content = match std::fs::read_to_string(&path) {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!(plugin_id = %plugin_id, error = %e, "legacy storage file read skipped");
                    continue;
                }
            };
            let map: std::collections::HashMap<String, serde_json::Value> =
                match serde_json::from_str(&content) {
                    Ok(m) => m,
                    Err(e) => {
                        tracing::warn!(plugin_id = %plugin_id, error = %e, "legacy storage file parse skipped");
                        continue;
                    }
                };
            if map.is_empty() {
                continue;
            }
            for (key, value) in &map {
                let json_str = serde_json::to_string(value)?;
                // insert-if-absent：DB 已有值优先，重复执行无副作用（端口契约）
                self.repo
                    .insert_json_if_absent(&plugin_id, key, &json_str)
                    .map_err(crate::AppError::Database)?;
            }
            // 全部成功导入后才删除旧文件（旧读路径彻底移除，fail-visible ①）
            if let Err(e) = std::fs::remove_file(&path) {
                tracing::warn!(plugin_id = %plugin_id, error = %e, "legacy storage file removal failed");
            }
            tracing::info!(plugin_id = %plugin_id, count = map.len(), "legacy plugin storage file migrated to db");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn storage() -> Arc<PluginStorage> {
        PluginStorage::test_storage()
    }

    #[tokio::test]
    async fn test_storage_get_set_delete() {
        let storage = storage();

        assert!(storage.get("plugin-1", "key1").await.unwrap().is_none());

        storage
            .set("plugin-1", "key1", serde_json::json!("hello"))
            .await
            .unwrap();
        let val = storage.get("plugin-1", "key1").await.unwrap();
        assert_eq!(val, Some(serde_json::json!("hello")));

        storage
            .set("plugin-1", "key1", serde_json::json!("world"))
            .await
            .unwrap();
        let val = storage.get("plugin-1", "key1").await.unwrap();
        assert_eq!(val, Some(serde_json::json!("world")));

        storage.delete("plugin-1", "key1").await.unwrap();
        assert!(storage.get("plugin-1", "key1").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn test_storage_has_any_tracks_retained_kv() {
        let storage = storage();

        assert!(
            !storage.has_any("plugin-1").await.unwrap(),
            "空表 = 无旧数据"
        );
        storage
            .set("plugin-1", "key1", serde_json::json!("v"))
            .await
            .unwrap();
        assert!(storage.has_any("plugin-1").await.unwrap());
        assert!(
            !storage.has_any("plugin-2").await.unwrap(),
            "判据必须按插件隔离"
        );

        storage.clear_all("plugin-1").await.unwrap();
        assert!(!storage.has_any("plugin-1").await.unwrap());
    }

    #[tokio::test]
    async fn test_storage_isolation() {
        let storage = storage();

        storage
            .set("plugin-a", "key1", serde_json::json!("a"))
            .await
            .unwrap();
        storage
            .set("plugin-b", "key1", serde_json::json!("b"))
            .await
            .unwrap();

        assert_eq!(
            storage.get("plugin-a", "key1").await.unwrap(),
            Some(serde_json::json!("a"))
        );
        assert_eq!(
            storage.get("plugin-b", "key1").await.unwrap(),
            Some(serde_json::json!("b"))
        );

        storage.clear_all("plugin-a").await.unwrap();
        assert!(storage.get("plugin-a", "key1").await.unwrap().is_none());
        assert_eq!(
            storage.get("plugin-b", "key1").await.unwrap(),
            Some(serde_json::json!("b"))
        );
    }
}
