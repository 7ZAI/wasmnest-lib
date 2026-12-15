//! 单元测试面（从 `auth_policy.rs` 内联 `mod tests` 抽出）
//!
//! 模块路径与内联形态等价（`security::auth_policy::tests`），私有项可见性不变。

use super::*;

use std::ops::Deref;
use std::path::Path;

use wasmnest_host_sqlite::{Database, SqliteAuthLedger};

/// 测试夹具：真实 SQLite 账本 + 供 seed 直接落行的库句柄
///
/// 生产代码不再暴露 `AuthPolicyStore.db`；本包装只在测试侧保留句柄，
/// `Deref` 让用例继续像原先一样调用 store 方法。
struct TestStore {
    store: AuthPolicyStore,
    db: Arc<std::sync::Mutex<Database>>,
}

impl Deref for TestStore {
    type Target = AuthPolicyStore;

    fn deref(&self) -> &Self::Target {
        &self.store
    }
}

/// 建库并跑生产初始化（迁移被破坏时本模块用例随之变红）
async fn store() -> TestStore {
    let db = Database::new(Path::new(":memory:")).expect("open in-memory db");
    db.init_schema().expect("init schema");
    let db = Arc::new(std::sync::Mutex::new(db));
    TestStore {
        store: AuthPolicyStore::with_ledger(Arc::new(SqliteAuthLedger::new(db.clone()))),
        db,
    }
}

/// 直接插记录（写入面是 02–06 票的方法，读模型用例只消费已落库的事实）
///
/// 参数多是刻意：读模型用例要能造出**每一列**的形状（含 `prefix_match` / `source`
/// 这类只在特定路径上出现的列），打包成结构体反而会多出一套「默认值由谁定」的判断。
#[allow(clippy::too_many_arguments)]
async fn seed_record(
    store: &TestStore,
    plugin_id: &str,
    resource: &str,
    target: &str,
    effect: &str,
    ops: &str,
    prefix_match: i64,
    source: &str,
    created_at: i64,
) {
    let db = store
        .db
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    db.conn()
        .execute(
            "INSERT INTO plugin_auth_records \
             (plugin_id, resource, target, effect, ops, prefix_match, source, created_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            rusqlite::params![
                plugin_id,
                resource,
                target,
                effect,
                ops,
                prefix_match,
                source,
                created_at
            ],
        )
        .expect("seed auth record");
}

async fn seed_strategy(store: &TestStore, plugin_id: &str, resource: &str, strategy: &str) {
    let db = store
        .db
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    db.conn()
        .execute(
            "INSERT INTO plugin_auth_policies (plugin_id, resource, strategy, updated_at) \
             VALUES (?1, ?2, ?3, 1)",
            rusqlite::params![plugin_id, resource, strategy],
        )
        .expect("seed auth policy");
}

// ==================== 写面（落账 / 撤销 / 移除 deny） ====================

fn ops(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

#[path = "tests/read_model.rs"]
mod read_model;

#[path = "tests/write_face.rs"]
mod write_face;

#[path = "tests/parity.rs"]
mod parity;

#[path = "tests/port_contract.rs"]
mod port_contract;
