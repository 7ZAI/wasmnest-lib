//! 设置项窄读口
//!
//! `host-config` 的认证域 TTL（`pairing_code_ttl` / `qr_token_ttl`）由核心读取，
//! 真源是主库 `settings` 表。核心不持主库连接：读取经本端口，
//! 连接、表形状与 SQL 留在 `wasmnest-host-sqlite`。
//!
//! ## 为什么只有读
//!
//! 核心当前**只读不写**设置项（写侧在宿主 `host-auth` 的 `auth-setting-set`，
//! 它需要事务语义与键白名单，不属于内核机制）。端口按「最窄真实接口」只留读；
//! 将来出现核心写需求再连同真实调用方一起加，避免先摆一个无人调用的 `set`。

/// 设置项只读口（对象安全；实现随上下文实例，不做进程级单例）
pub trait SettingsStore: Send + Sync {
    /// 读一个设置项；缺行 = `Ok(None)`。
    ///
    /// 错误串是**实现侧原样文案**，核心调用边按既有口径包 `database error:`——
    /// 与迁移前 `Database::get_setting` 的可见文本保持一致。
    fn get_setting(&self, key: &str) -> Result<Option<String>, String>;

    /// 写一个设置项（upsert）
    ///
    /// 消费方：宿主 `host-auth` 的 `auth-setting-set`（键白名单与值校验在宿主域
    /// 函数入口）。核心自身的配置读面仍只读。
    fn set_setting(&self, key: &str, value: &str) -> Result<(), String>;
}

/// 内存设置项（无头 / 测试 / 未装配宿主的默认实现）
///
/// 语义与 SQLite 实现一致：缺键 = `None`。测试可持一份克隆句柄直接写入，
/// 不必为「读一个 TTL」构造数据库。
#[derive(Debug, Default)]
pub struct MemorySettingsStore {
    rows: std::sync::Mutex<std::collections::BTreeMap<String, String>>,
}

impl MemorySettingsStore {
    /// 写入一个设置项（测试 / 无头装配用）
    pub fn set(&self, key: &str, value: &str) {
        self.rows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(key.to_string(), value.to_string());
    }

    /// 读取一个设置项（与 [`SettingsStore::get_setting`] 同语义）
    pub fn get(&self, key: &str) -> Option<String> {
        self.rows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(key)
            .cloned()
    }
}

impl SettingsStore for MemorySettingsStore {
    fn get_setting(&self, key: &str) -> Result<Option<String>, String> {
        Ok(self.get(key))
    }

    fn set_setting(&self, key: &str, value: &str) -> Result<(), String> {
        self.set(key, value);
        Ok(())
    }
}
