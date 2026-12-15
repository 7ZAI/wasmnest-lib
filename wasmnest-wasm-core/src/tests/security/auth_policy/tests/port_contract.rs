//! 授权账本端口契约（真实 SQLite 账本 × 内存替身）
//!
//! 端口定义在 `wasmnest-host-api-core::auth`，策略语义由 `AuthPolicyStore` 决定。
//! 本文件只钉端口层的四条契约：
//!
//! - 编辑会话次数：`revoke` 是「删 allow」+「落 deny」两次独立会话，不合并为
//!   跨步骤事务；
//! - `purge` 的属主范围与返回计数；
//! - 两个读面的稳定排序（判定读面 `(effect, target)`、读模型
//!   `(resource, created_at, id)`），两份实现同序；
//! - grant 不清理同目标 deny 行；来源升级方向（`user` 覆盖自动放行来源）。

use super::*;

use std::sync::atomic::{AtomicUsize, Ordering};

use wasmnest_host_api_core::auth::{AuthRecordEdit, EditOutcome, LedgerError, LedgerRow};
use wasmnest_host_sqlite::SqliteAuthLedger;

use crate::storage::MemoryAuthLedger;

/// 已跑生产初始化的内存主库
fn in_memory_db() -> Arc<std::sync::Mutex<Database>> {
    let db = Database::new(Path::new(":memory:")).expect("open in-memory db");
    db.init_schema().expect("init schema");
    Arc::new(std::sync::Mutex::new(db))
}

/// 计数装饰器：只包一层 `edit_records` 计数，其余原样转发真实账本
struct CountingLedger {
    inner: SqliteAuthLedger,
    sessions: AtomicUsize,
}

impl CountingLedger {
    fn new(db: Arc<std::sync::Mutex<Database>>) -> Self {
        Self {
            inner: SqliteAuthLedger::new(db),
            sessions: AtomicUsize::new(0),
        }
    }
}

impl AuthLedger for CountingLedger {
    fn read_strategy(&self, owner: &str, resource: &str) -> Result<Option<String>, LedgerError> {
        self.inner.read_strategy(owner, resource)
    }
    fn write_strategy(&self, owner: &str, resource: &str, value: &str) -> Result<(), LedgerError> {
        self.inner.write_strategy(owner, resource, value)
    }
    fn records_for_match(
        &self,
        owner: &str,
        resource: &str,
    ) -> Result<Vec<LedgerRow>, LedgerError> {
        self.inner.records_for_match(owner, resource)
    }
    fn overview_records(&self, owner: &str) -> Result<Vec<(String, LedgerRow)>, LedgerError> {
        self.inner.overview_records(owner)
    }
    fn edit_records(
        &self,
        owner: &str,
        resource: &str,
        target: &str,
        edit: &mut dyn FnMut(&mut dyn AuthRecordEdit) -> Result<EditOutcome, LedgerError>,
    ) -> Result<EditOutcome, LedgerError> {
        self.sessions.fetch_add(1, Ordering::SeqCst);
        self.inner.edit_records(owner, resource, target, edit)
    }
    fn purge(&self, owner: &str) -> Result<(usize, usize), LedgerError> {
        self.inner.purge(owner)
    }
}

/// 撤销的会话边界：恰好两次独立编辑会话（删 allow → 落 deny）
#[tokio::test]
async fn revoke_uses_exactly_two_edit_sessions() {
    let ledger = Arc::new(CountingLedger::new(in_memory_db()));
    let store = AuthPolicyStore::with_ledger(ledger.clone());

    store
        .grant(
            "com.test.p",
            AuthResource::Fs,
            "/tmp/a",
            &ops(&["read"]),
            AuthRecordSource::User,
        )
        .await
        .unwrap();
    assert_eq!(ledger.sessions.load(Ordering::SeqCst), 1, "grant 一次会话");

    let removed = store
        .revoke("com.test.p", AuthResource::Fs, "/tmp/a")
        .await
        .unwrap();
    assert_eq!(removed, 1, "撤销删掉那条 allow 记录");
    assert_eq!(
        ledger.sessions.load(Ordering::SeqCst),
        3,
        "revoke 必须是两次独立会话（删 allow + 落 deny），不得合并为跨步骤事务"
    );

    let rows = store
        .records_for_match("com.test.p", AuthResource::Fs)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].effect, AUTH_EFFECT_DENY);
}

/// 卸载清空只作用于目标属主，返回 (记录数, 策略数)
#[tokio::test]
async fn purge_is_owner_scoped_and_returns_counts() {
    let store = store().await;
    seed_record(
        &store,
        "owner-a",
        "fs",
        "/tmp/a",
        AUTH_EFFECT_ALLOW,
        r#"["read"]"#,
        0,
        "user",
        1,
    )
    .await;
    seed_record(
        &store,
        "owner-a",
        "fs",
        "/tmp/b",
        AUTH_EFFECT_ALLOW,
        r#"["read"]"#,
        0,
        "user",
        2,
    )
    .await;
    seed_record(
        &store,
        "owner-b",
        "fs",
        "/tmp/c",
        AUTH_EFFECT_ALLOW,
        r#"["read"]"#,
        0,
        "user",
        3,
    )
    .await;
    seed_strategy(&store, "owner-a", "fs", "always_allow").await;
    seed_strategy(&store, "owner-b", "fs", "always_ask").await;

    assert_eq!(store.purge_plugin("owner-a").await.unwrap(), (2, 1));

    assert!(store
        .records_for_match("owner-a", AuthResource::Fs)
        .await
        .unwrap()
        .is_empty());
    assert_eq!(
        store.strategy("owner-a", AuthResource::Fs).await.unwrap(),
        AuthStrategy::Default,
        "策略行被清空后回落默认档"
    );
    assert_eq!(
        store
            .records_for_match("owner-b", AuthResource::Fs)
            .await
            .unwrap()
            .len(),
        1,
        "他属主记录原样保留"
    );
    assert_eq!(
        store.strategy("owner-b", AuthResource::Fs).await.unwrap(),
        AuthStrategy::AlwaysAsk,
        "他属主策略原样保留"
    );
}

/// 经端口会话直接落一行（显式 `created_at`，用于钉读面排序）
fn insert_row(
    ledger: &dyn AuthLedger,
    owner: &str,
    resource: &str,
    target: &str,
    effect: &str,
    created_at: i64,
) {
    ledger
        .edit_records(owner, resource, target, &mut |session| {
            session.insert(effect, &[], false, "user", created_at)?;
            Ok(EditOutcome::Stored)
        })
        .expect("insert row");
}

/// 两个读面的稳定排序：判定读面 `(effect, target)`、读模型
/// `(resource, created_at, id)`；真实 SQLite 与内存替身同序
#[test]
fn read_models_are_ordered_effect_target_and_resource_created_at_id() {
    let sqlite = SqliteAuthLedger::new(in_memory_db());
    let memory = MemoryAuthLedger::default();
    let ledgers: [&dyn AuthLedger; 2] = [&sqlite, &memory];

    // 故意乱序插入（两份实现走同一序列，行 id 分配顺序一致）
    for ledger in ledgers {
        insert_row(ledger, "owner", "fs", "/tmp/a", AUTH_EFFECT_ALLOW, 30);
        insert_row(ledger, "owner", "fs", "/tmp/a", AUTH_EFFECT_DENY, 10);
        insert_row(ledger, "owner", "fs", "/tmp/b", AUTH_EFFECT_ALLOW, 20);
        insert_row(
            ledger,
            "owner",
            "network",
            "https://n",
            AUTH_EFFECT_ALLOW,
            5,
        );
    }

    let expected_match = vec![
        (AUTH_EFFECT_ALLOW.to_string(), "/tmp/a".to_string()),
        (AUTH_EFFECT_ALLOW.to_string(), "/tmp/b".to_string()),
        (AUTH_EFFECT_DENY.to_string(), "/tmp/a".to_string()),
    ];
    // 行 id 按插入顺序 1..=4：(fs,10,2) → (fs,20,3) → (fs,30,1) → (network,5,4)
    let expected_overview_ids = vec![2i64, 3, 1, 4];

    for ledger in ledgers {
        let rows = ledger.records_for_match("owner", "fs").expect("match rows");
        let got: Vec<(String, String)> = rows
            .iter()
            .map(|row| (row.effect.clone(), row.target.clone()))
            .collect();
        assert_eq!(got, expected_match, "判定读面按 (effect, target) 排序");

        let overview = ledger.overview_records("owner").expect("overview rows");
        let ids: Vec<i64> = overview.iter().map(|(_, row)| row.id).collect();
        assert_eq!(
            ids, expected_overview_ids,
            "读模型按 (resource, created_at, id) 排序"
        );
    }
}

/// grant 不清理同目标 deny 行（deny 优先由判定链保证）；`remove_deny` 只删 deny
#[tokio::test]
async fn grant_keeps_same_target_deny_row() {
    let store = store().await;
    seed_record(
        &store,
        "com.test.p",
        "fs",
        "/tmp/a",
        AUTH_EFFECT_ALLOW,
        r#"["read"]"#,
        0,
        "user",
        1,
    )
    .await;
    seed_record(
        &store,
        "com.test.p",
        "fs",
        "/tmp/a",
        AUTH_EFFECT_DENY,
        "[]",
        0,
        "user_deny",
        2,
    )
    .await;

    store
        .grant(
            "com.test.p",
            AuthResource::Fs,
            "/tmp/a",
            &ops(&["write"]),
            AuthRecordSource::User,
        )
        .await
        .unwrap();

    let overview = store.overview("com.test.p", "P", Vec::new()).await.unwrap();
    let deny = overview
        .records
        .iter()
        .find(|row| row.effect == AUTH_EFFECT_DENY)
        .expect("deny 行必须在 grant 后仍在");
    assert_eq!(deny.source, "user_deny");
    assert!(deny.ops.is_empty(), "deny 行不带操作集");

    assert_eq!(
        store
            .remove_deny("com.test.p", AuthResource::Fs, "/tmp/a")
            .await
            .unwrap(),
        1
    );
    let rows = store
        .records_for_match("com.test.p", AuthResource::Fs)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].effect, AUTH_EFFECT_ALLOW,
        "remove_deny 不得动 allow"
    );
}

/// 来源升级方向：既有自动放行来源被用户确认来源覆盖
#[tokio::test]
async fn grant_upgrades_always_allow_row_to_user_source() {
    let store = store().await;
    seed_record(
        &store,
        "com.test.p",
        "fs",
        "/tmp/a",
        AUTH_EFFECT_ALLOW,
        r#"["read"]"#,
        0,
        AuthRecordSource::AlwaysAllow.as_str(),
        1,
    )
    .await;

    store
        .grant(
            "com.test.p",
            AuthResource::Fs,
            "/tmp/a",
            &ops(&["write"]),
            AuthRecordSource::User,
        )
        .await
        .unwrap();

    let overview = store.overview("com.test.p", "P", Vec::new()).await.unwrap();
    assert_eq!(overview.records.len(), 1);
    assert_eq!(
        overview.records[0].source, "user",
        "用户确认来源必须覆盖自动放行来源"
    );
    assert_eq!(overview.records[0].ops, ops(&["read", "write"]));
}
