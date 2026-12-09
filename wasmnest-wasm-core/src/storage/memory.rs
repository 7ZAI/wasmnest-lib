//! 内存版 KV / 授权账本（测试与 `test-support` 功能面用）
//!
//! 核心生产源码不再持有 SQLite 驱动：`PluginStorage::test_storage()`、无头测试
//! 夹具与移动宿主的测试消费面都改用这里的实现。语义与 SQLite 实现共用
//! `wasmnest_host_api_core::{kv,auth}` 的端口契约——行为差异由两侧契约测试钉住，
//! 不在本模块复制业务规则（容量 / 来源优先 / deny 优先仍只在核心）。
//!
//! 门控：`cfg(any(test, feature = "test-support", feature = "desktop-assembly"))`。
//!
//! 后两者不是「生产要走内存库」，而是测试基建的编译前提：`test_support` 的
//! 两个消费面（桌面 `common` / 移动 `bare`）都按对应 feature 编译，而它们构造
//! 无头上下文时要用 [`MemoryKvRepository`] / [`MemoryAuthLedger`]。因此默认形态
//! （`desktop-assembly`）里本模块**会**被编进来，但没有生产源码引用它——
//! 真实持久化只经宿主注入的 SQLite 实现。若要收窄成纯测试面，必须同步收窄
//! `test_support` 的 feature 面，不能只改这里。

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;

use wasmnest_host_api_core::auth::{
    AuthLedger, AuthRecordEdit, EditOutcome, LedgerError, LedgerRow,
};
use wasmnest_host_api_core::kv::PluginKvRepository;

// ==================== KV ====================

/// 内存 KV 仓储：`(owner, key) -> JSON 字符串`
#[derive(Default)]
pub struct MemoryKvRepository {
    rows: Mutex<HashMap<(String, String), String>>,
}

impl MemoryKvRepository {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<(String, String), String>> {
        self.rows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl PluginKvRepository for MemoryKvRepository {
    fn get_json(&self, owner: &str, key: &str) -> Result<Option<String>, String> {
        Ok(self
            .lock()
            .get(&(owner.to_string(), key.to_string()))
            .cloned())
    }

    fn set_json(&self, owner: &str, key: &str, json: &str) -> Result<(), String> {
        self.lock()
            .insert((owner.to_string(), key.to_string()), json.to_string());
        Ok(())
    }

    fn delete(&self, owner: &str, key: &str) -> Result<(), String> {
        self.lock().remove(&(owner.to_string(), key.to_string()));
        Ok(())
    }

    fn update_json_once(
        &self,
        owner: &str,
        key: &str,
        f: &mut dyn FnMut(Option<String>) -> Result<String, String>,
    ) -> Result<(), String> {
        // 同一把锁内 read → callback（恰好一次）→ write；回调 Err 不写
        let mut rows = self.lock();
        let previous = rows.get(&(owner.to_string(), key.to_string())).cloned();
        let next = f(previous)?;
        rows.insert((owner.to_string(), key.to_string()), next);
        Ok(())
    }

    fn has_any(&self, owner: &str) -> Result<bool, String> {
        Ok(self.lock().keys().any(|(o, _)| o == owner))
    }

    fn clear_all(&self, owner: &str) -> Result<(), String> {
        self.lock().retain(|(o, _), _| o != owner);
        Ok(())
    }

    fn insert_json_if_absent(&self, owner: &str, key: &str, json: &str) -> Result<(), String> {
        self.lock()
            .entry((owner.to_string(), key.to_string()))
            .or_insert_with(|| json.to_string());
        Ok(())
    }
}

// ==================== 授权账本 ====================

/// 内存授权账本（键 = `(owner, resource, target, effect)`）
#[derive(Default)]
struct MemoryState {
    strategies: BTreeMap<(String, String), String>,
    records: BTreeMap<(String, String, String, String), LedgerRow>,
    next_id: i64,
}

/// 内存授权账本：一次会话持同一把 `Mutex`，与 SQLite 实现的单锁语义同形
#[derive(Default)]
pub struct MemoryAuthLedger {
    state: Mutex<MemoryState>,
}

impl MemoryAuthLedger {
    fn lock(&self) -> std::sync::MutexGuard<'_, MemoryState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl AuthLedger for MemoryAuthLedger {
    fn read_strategy(&self, owner: &str, resource: &str) -> Result<Option<String>, LedgerError> {
        Ok(self
            .lock()
            .strategies
            .get(&(owner.to_string(), resource.to_string()))
            .cloned())
    }

    fn write_strategy(&self, owner: &str, resource: &str, value: &str) -> Result<(), LedgerError> {
        self.lock()
            .strategies
            .insert((owner.to_string(), resource.to_string()), value.to_string());
        Ok(())
    }

    fn records_for_match(
        &self,
        owner: &str,
        resource: &str,
    ) -> Result<Vec<LedgerRow>, LedgerError> {
        let state = self.lock();
        let mut rows: Vec<LedgerRow> = state
            .records
            .iter()
            .filter(|((o, r, _, _), _)| o == owner && r == resource)
            .map(|(_, row)| row.clone())
            .collect();
        // 与 SQL `ORDER BY effect, target` 同序
        rows.sort_by(|a, b| (&a.effect, &a.target).cmp(&(&b.effect, &b.target)));
        Ok(rows)
    }

    fn overview_records(&self, owner: &str) -> Result<Vec<(String, LedgerRow)>, LedgerError> {
        let state = self.lock();
        let mut rows: Vec<(String, LedgerRow)> = state
            .records
            .iter()
            .filter(|((o, _, _, _), _)| o == owner)
            .map(|((_, resource, _, _), row)| (resource.clone(), row.clone()))
            .collect();
        // 与 SQL `ORDER BY resource, created_at, id` 同序
        rows.sort_by(|(ra, a), (rb, b)| (ra, a.created_at, a.id).cmp(&(rb, b.created_at, b.id)));
        Ok(rows)
    }

    fn edit_records(
        &self,
        owner: &str,
        resource: &str,
        target: &str,
        edit: &mut dyn FnMut(&mut dyn AuthRecordEdit) -> Result<EditOutcome, LedgerError>,
    ) -> Result<EditOutcome, LedgerError> {
        let mut state = self.lock();
        let mut session = MemoryEditSession {
            state: &mut state,
            owner: owner.to_string(),
            resource: resource.to_string(),
            target: target.to_string(),
        };
        edit(&mut session)
    }

    fn purge(&self, owner: &str) -> Result<(usize, usize), LedgerError> {
        let mut state = self.lock();
        let before = state.records.len();
        state.records.retain(|(o, _, _, _), _| o != owner);
        let records_removed = before - state.records.len();
        let before = state.strategies.len();
        state.strategies.retain(|(o, _), _| o != owner);
        let strategies_removed = before - state.strategies.len();
        Ok((records_removed, strategies_removed))
    }
}

struct MemoryEditSession<'a> {
    state: &'a mut MemoryState,
    owner: String,
    resource: String,
    target: String,
}

impl MemoryEditSession<'_> {
    fn key(&self, effect: &str) -> (String, String, String, String) {
        (
            self.owner.clone(),
            self.resource.clone(),
            self.target.clone(),
            effect.to_string(),
        )
    }
}

impl AuthRecordEdit for MemoryEditSession<'_> {
    fn read(&mut self, effect: &str) -> Result<Option<LedgerRow>, LedgerError> {
        Ok(self.state.records.get(&self.key(effect)).cloned())
    }

    fn count_all(&mut self) -> Result<usize, LedgerError> {
        Ok(self
            .state
            .records
            .keys()
            .filter(|(o, r, _, _)| o == &self.owner && r == &self.resource)
            .count())
    }

    fn insert(
        &mut self,
        effect: &str,
        ops: &[String],
        prefix_match: bool,
        source: &str,
        created_at: i64,
    ) -> Result<i64, LedgerError> {
        let id = self.state.next_id + 1;
        self.state.next_id = id;
        let row = LedgerRow {
            id,
            target: self.target.clone(),
            effect: effect.to_string(),
            ops: ops.to_vec(),
            prefix_match,
            source: source.to_string(),
            created_at,
        };
        self.state.records.insert(self.key(effect), row);
        Ok(id)
    }

    fn update(&mut self, row: &LedgerRow) -> Result<(), LedgerError> {
        let key = self.key(&row.effect);
        if !self.state.records.contains_key(&key) {
            return Err(LedgerError::Internal(format!(
                "memory ledger: update on missing row {} (effect {})",
                row.id, row.effect
            )));
        }
        self.state.records.insert(key, row.clone());
        Ok(())
    }

    fn delete(&mut self, effect: &str) -> Result<usize, LedgerError> {
        Ok(self
            .state
            .records
            .remove(&self.key(effect))
            .map(|_| 1)
            .unwrap_or(0))
    }
}
