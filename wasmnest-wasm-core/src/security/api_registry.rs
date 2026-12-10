//! 插件互调 api 注册表（层 1 门禁）
//!
//! 插件激活时登记 manifest `api` 声明的全限定 api 名（如
//! `com.wasmnest.scheduler.add`），停用时注销。`bus_publish` 对
//! `wasmnest.api.*` 请求 topic 做目标校验：api 名必须命中注册表，
//! 否则拒绝 —— 「注册即声明，未声明不可调」由宿主强制。
//!
//! 注册表同时是「api → 声明属主」的解析入口（[`ApiRegistry::owner_of`]）：
//! 互调回复道据此校验回复 `sender`，与门禁判定读同一张表，
//! 不存在「门禁放行但属主解析不一致」的漂移。**属主解析统一走
//! [`ApiRegistry::gate`]**（单读锁内同时返回存在性与属主），避免
//! contains→owner_of 两次独立加锁间被 register/unregister 插缝。
//!
//! 注册表只存「目标 api 是否存在」（层 1），不校验调用方身份、不做
//! 版本化已定；激活态插件的 api 才在表中，因此「已注册」
//! 等价于「目标插件已激活」。
//!
//! **登记 fail-closed**：api 已被**其它**插件声明时拒绝（[`Self::register`]
//! 返回 Err）——后激活插件不得抢占他人声明的 api 名（抢占后其回复会
//! 被回复道校验当作原属主接受，正是要挡的劫持形态）。

use std::collections::HashMap;
use std::sync::{PoisonError, RwLock};

/// 插件互调 api 注册表：api 全限定名 → 声明它的插件 ID
pub struct ApiRegistry {
    apis: RwLock<HashMap<String, String>>,
}

impl Default for ApiRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl ApiRegistry {
    pub fn new() -> Self {
        Self {
            apis: RwLock::new(HashMap::new()),
        }
    }

    /// 登记插件声明的 api 清单（激活时调用；重复登记幂等）
    ///
    /// **fail-closed**：api 已被**其它**插件声明 → 返回 Err（拒绝登记，骂名
    /// 由激活路径显性升级为激活失败）；同一插件重复登记幂等（激活→停用→再激活
    /// 依赖幂等）。先全量校验后一次性写入——清单中任一 api 冲突即整体拒绝，
    /// 不留「前半已写入、后半失败」的半途状态。
    ///
    /// 同步锁：临界区仅 map 操作（无 await），wasm host 调用栈内
    /// （bus_publish 门禁）与异步激活路径均可用
    pub fn register(&self, plugin_id: &str, apis: &[String]) -> crate::Result<()> {
        let mut map = self.apis.write().unwrap_or_else(recover_poison);
        for api in apis {
            if let Some(existing) = map.get(api) {
                if existing != plugin_id {
                    return Err(crate::AppError::Plugin(format!(
                        "api '{api}' is already declared by plugin '{existing}'"
                    )));
                }
            }
        }
        for api in apis {
            map.insert(api.clone(), plugin_id.to_string());
        }
        Ok(())
    }

    /// 注销插件的全部 api（停用时调用；未登记过则幂等无操作）
    pub fn unregister(&self, plugin_id: &str) {
        let mut map = self.apis.write().unwrap_or_else(recover_poison);
        map.retain(|_, owner| owner != plugin_id);
    }

    /// 目标 api 是否已被某激活插件声明（门禁判定）
    pub fn contains(&self, api: &str) -> bool {
        let map = self.apis.read().unwrap_or_else(recover_poison);
        map.contains_key(api)
    }

    /// 声明该 api 的插件 ID（回复道 sender 校验依据）
    ///
    /// 与 [`Self::contains`] 同表同语义：未登记（未声明 / 已停用注销）→ `None`。
    pub fn owner_of(&self, api: &str) -> Option<String> {
        let map = self.apis.read().unwrap_or_else(recover_poison);
        map.get(api).cloned()
    }

    /// 单读锁内返回「api 是否存在 + 声明属主」——门禁与属主解析不跨锁漂移
    ///
    /// `None` = 未登记（门禁拒绝）或原属主已注销。调用方一次取回判定与属主，
    /// 替代「[`Self::contains`] → [`Self::owner_of`]」两次独立加锁（两次加锁间
    /// register/unregister 可插缝 → 门禁放行但属主解析不一致）。
    pub fn gate(&self, api: &str) -> Option<String> {
        let map = self.apis.read().unwrap_or_else(recover_poison);
        map.get(api).cloned()
    }

    /// 已登记的 api 清单（诊断/测试用）
    pub fn list_apis(&self) -> Vec<String> {
        let map = self.apis.read().unwrap_or_else(recover_poison);
        map.keys().cloned().collect()
    }

    /// 登记项数（诊断/测试用）
    pub fn len(&self) -> usize {
        let map = self.apis.read().unwrap_or_else(recover_poison);
        map.len()
    }

    /// 注册表是否为空（clippy 配对建议）
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// 锁中毒恢复：返回内部值前记录事件（防破坏的注册表被静默当有效用）
///
/// 仅发生在写锁临界区内 panic（register/unregister 的用户数据不变量破坏）；
/// 记录后其余调用至少能观察到一次 warn 日志，而非毫无痕迹地继续。
/// 真正的 poison 场景罕见且无更好的恢复选项（fail-closed 传播 poison 会
/// 让所有后续登记/解析在插件仍激活的情况下全部失败——更糟）。
fn recover_poison<T>(e: PoisonError<T>) -> T {
    tracing::warn!(error = %e, "ApiRegistry lock poisoned, recovering");
    e.into_inner()
}

#[cfg(test)]
#[path = "../tests/security/api_registry/tests.rs"]
mod tests;
