//! 单元测试面（从 `auth_policy.rs` 内联 `mod tests` 抽出，issue #18）
//!
//! 模块路径与内联形态等价（`security::auth_policy::tests`），私有项可见性不变。

use super::*;
use std::path::Path;

/// 建库并跑生产初始化（迁移被破坏时本模块用例随之变红）
async fn store() -> AuthPolicyStore {
    let db = Database::new(Path::new(":memory:")).expect("open in-memory db");
    db.init_schema().expect("init schema");
    AuthPolicyStore::new(Arc::new(Mutex::new(db)))
}

/// 直接插记录（写入面是 02–06 票的方法，读模型用例只消费已落库的事实）
///
/// 参数多是刻意：读模型用例要能造出**每一列**的形状（含 `prefix_match` / `source`
/// 这类只在特定路径上出现的列），打包成结构体反而会多出一套「默认值由谁定」的判断。
#[allow(clippy::too_many_arguments)]
async fn seed_record(
    store: &AuthPolicyStore,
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

async fn seed_strategy(store: &AuthPolicyStore, plugin_id: &str, resource: &str, strategy: &str) {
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

/// C1 正例：空库（从未发生过授权）装配读模型不报错，记录为空、策略补齐为默认档
///
/// 设置页总览在「刚装完的应用」上就依赖这条：缺行不是错误，是默认档。
#[tokio::test]
async fn overview_on_empty_db_yields_default_strategies_and_no_records() {
    let store = store().await;
    let overview = store
        .overview("com.wasmnest.agent-hub", "Agent Hub", Vec::new())
        .await
        .expect("empty db overview must not fail");

    assert_eq!(overview.plugin_id, "com.wasmnest.agent-hub");
    assert_eq!(overview.name, "Agent Hub");
    assert!(overview.records.is_empty(), "空库不得凭空给出记录");
    assert_eq!(
        overview
            .strategies
            .iter()
            .map(|s| (s.resource.as_str(), s.strategy.as_str()))
            .collect::<Vec<_>>(),
        vec![("fs", "default"), ("network", "default")],
        "两类资源都要补齐为默认档（缺行 = default，fail-safe）"
    );
}

/// C1 反例：库里的非法档位值不得被当成更宽松的档位
///
/// 变异判据：把 [`AuthStrategy::parse`] 的兜底从 `Default` 改成 `AlwaysAllow`
/// 或 `AlwaysAsk`，本条转红（两者都比默认档更宽松：一个免询问放行、一个跳过记录）。
#[tokio::test]
async fn unknown_strategy_value_falls_back_to_default() {
    let store = store().await;
    seed_strategy(&store, "com.wasmnest.test", "fs", "bypass").await;
    seed_strategy(&store, "com.wasmnest.test", "network", "ALWAYS_ALLOW").await;

    let overview = store
        .overview("com.wasmnest.test", "T", Vec::new())
        .await
        .expect("overview");
    assert_eq!(
        overview
            .strategies
            .iter()
            .map(|s| s.strategy.as_str())
            .collect::<Vec<_>>(),
        vec!["default", "default"],
        "未识别的档位值必须回落默认档（不认识 ≠ 放行）"
    );
}

/// C1 边界：显式写入的档位值原样读出（读模型不吞掉已配置的档位）
#[tokio::test]
async fn explicit_strategies_are_projected_as_stored() {
    let store = store().await;
    seed_strategy(&store, "com.wasmnest.test", "fs", "always_ask").await;
    seed_strategy(&store, "com.wasmnest.test", "network", "always_allow").await;

    let overview = store
        .overview("com.wasmnest.test", "T", Vec::new())
        .await
        .expect("overview");
    assert_eq!(
        overview
            .strategies
            .iter()
            .map(|s| (s.resource.as_str(), s.strategy.as_str()))
            .collect::<Vec<_>>(),
        vec![("fs", "always_ask"), ("network", "always_allow")]
    );
}

/// C2：记录投影保真 —— 字段逐列对应、ops 解析成数组、prefix_match 成布尔、deny 也在模型里
///
/// 变异判据：ops 解析丢弃 / prefix_match 恒 false / deny 被过滤掉，三者各让本条转红。
#[tokio::test]
async fn records_are_projected_faithfully_including_deny() {
    let store = store().await;
    seed_record(
        &store,
        "com.wasmnest.test",
        "fs",
        "/home/u/data",
        "allow",
        "[\"read\",\"write\"]",
        0,
        "user",
        1_700_000_000_000,
    )
    .await;
    seed_record(
        &store,
        "com.wasmnest.test",
        "fs",
        "/home/u/secret",
        "deny",
        "[]",
        0,
        "user_deny",
        1_700_000_001_000,
    )
    .await;
    seed_record(
        &store,
        "com.wasmnest.test",
        "network",
        "https://api.github.com:443",
        "allow",
        "[]",
        1,
        "always_allow",
        1_700_000_002_000,
    )
    .await;

    let overview = store
        .overview("com.wasmnest.test", "T", Vec::new())
        .await
        .expect("overview");
    assert_eq!(overview.records.len(), 3, "allow 与 deny 都必须进读模型");
    assert_eq!(
        overview.records[0],
        AuthRecord {
            id: 1,
            plugin_id: "com.wasmnest.test".to_string(),
            resource: "fs".to_string(),
            target: "/home/u/data".to_string(),
            effect: "allow".to_string(),
            ops: vec!["read".to_string(), "write".to_string()],
            prefix_match: false,
            source: "user".to_string(),
            created_at: 1_700_000_000_000,
        }
    );
    assert_eq!(overview.records[1].effect, "deny");
    assert_eq!(overview.records[1].source, "user_deny");
    assert_eq!(overview.records[2].resource, "network");
    assert!(
        overview.records[2].prefix_match,
        "网络记录的 path 前缀标记必须读出（否则 /v1 前缀收紧在界面上不可见）"
    );
}

/// C2 反例：别人的记录不得出现在本应用的读模型里（属主隔离的最低要求）
#[tokio::test]
async fn overview_excludes_other_plugins_records() {
    let store = store().await;
    seed_record(
        &store,
        "com.wasmnest.mine",
        "fs",
        "/tmp/mine",
        "allow",
        "[]",
        0,
        "user",
        1,
    )
    .await;
    seed_record(
        &store,
        "com.wasmnest.other",
        "fs",
        "/tmp/other",
        "allow",
        "[]",
        0,
        "user",
        1,
    )
    .await;

    let overview = store
        .overview("com.wasmnest.mine", "Mine", Vec::new())
        .await
        .expect("overview");
    assert_eq!(overview.records.len(), 1);
    assert_eq!(overview.records[0].target, "/tmp/mine");
}

/// C2 异常：ops 列是脏 JSON 时报错，不静默降级成空操作集
///
/// 空 ops 在判定里等价于「该子树不含任何操作」= 一条有效拒绝；把解析失败
/// 伪装成空数组，会让脏数据悄悄变成用户的拒绝决定。
#[tokio::test]
async fn corrupt_ops_column_is_reported_not_silently_emptied() {
    let store = store().await;
    seed_record(
        &store,
        "com.wasmnest.test",
        "fs",
        "/tmp/x",
        "allow",
        "not-json",
        0,
        "user",
        1,
    )
    .await;
    assert!(
        store
            .overview("com.wasmnest.test", "T", Vec::new())
            .await
            .is_err(),
        "脏 ops 必须让读模型报错（fail-visible）"
    );
}

// ==================== 写面（落账 / 撤销 / 移除 deny） ====================

fn ops(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

/// 落账去重 + 操作集并集 + 来源不降级
///
/// 变异判据：upsert 退化成「每次 INSERT」（多行）或「覆盖 ops」（丢读授权）、
/// 或用新来源覆盖既有 `user`，本条各有一处转红。
#[tokio::test]
async fn grant_merges_ops_into_one_row_and_keeps_user_source() {
    let store = store().await;
    // 别人的记录不得混进来
    store
        .grant(
            "com.wasmnest.other",
            AuthResource::Fs,
            "/tmp/other",
            &ops(&["read"]),
            AuthRecordSource::User,
        )
        .await
        .unwrap();

    store
        .grant(
            "com.wasmnest.test",
            AuthResource::Fs,
            "/tmp/dir",
            &ops(&["read"]),
            AuthRecordSource::User,
        )
        .await
        .unwrap();
    // 免询问自动放行补上写：操作集并集、来源仍是用户确认（不降级成「未经确认」）
    store
        .grant(
            "com.wasmnest.test",
            AuthResource::Fs,
            "/tmp/dir",
            &ops(&["write"]),
            AuthRecordSource::AlwaysAllow,
        )
        .await
        .unwrap();
    // 重复落同一操作不得堆叠
    store
        .grant(
            "com.wasmnest.test",
            AuthResource::Fs,
            "/tmp/dir",
            &ops(&["read"]),
            AuthRecordSource::User,
        )
        .await
        .unwrap();

    let rows = store
        .records_for_match("com.wasmnest.test", AuthResource::Fs)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1, "每个 (应用, 资源, 目标) 至多一行");
    assert_eq!(rows[0].target, "/tmp/dir");
    assert_eq!(rows[0].ops, ops(&["read", "write"]), "操作集取并集且不重复");
    let overview = store
        .overview("com.wasmnest.test", "T", Vec::new())
        .await
        .unwrap();
    assert_eq!(
        overview.records[0].source, "user",
        "用户确认的溯源不得被自动放行覆盖"
    );
    assert!(
        !overview.records[0].prefix_match,
        "fs 记录不按 path 前缀匹配"
    );
}

/// 容量上限（封顶；第 501 个新目标丢弃 + core-monitor 计数；
/// 既有目标并入与 deny 落账都不受上限影响
///
/// 变异判据：去掉 `stored >= AUTH_RECORDS_CAP` 分支 ⇒ 第 501 条被落账，
/// 本条转红；把新目标判断写成「所有 grant 一律丢弃」⇒ 既有目标并入断言转红。
#[tokio::test]
async fn grant_drops_new_targets_at_cap_and_counts_into_monitor() {
    let store = store().await;
    let monitor = Arc::new(MetricsRegistry::new());
    store.set_monitor(monitor.clone());

    assert_eq!(AUTH_RECORDS_CAP, 500, "封顶值不得漂移");

    for i in 0..AUTH_RECORDS_CAP {
        let outcome = store
            .grant(
                "com.wasmnest.test",
                AuthResource::Fs,
                &format!("/tmp/cap-dir-{i}"),
                &ops(&["read"]),
                AuthRecordSource::AlwaysAllow,
            )
            .await
            .unwrap();
        assert_eq!(outcome, GrantOutcome::Stored, "第 {i} 条在容量内，必须落账");
    }

    // 第 501 个**新**目标 → 丢弃 + 计数（放行判定不受影响，只是不留痕）
    let dropped = store
        .grant(
            "com.wasmnest.test",
            AuthResource::Fs,
            "/tmp/cap-overflow",
            &ops(&["read"]),
            AuthRecordSource::AlwaysAllow,
        )
        .await
        .unwrap();
    assert_eq!(
        dropped,
        GrantOutcome::DroppedByCap,
        "超上限的新目标必须被丢弃"
    );
    assert_eq!(
        store
            .records_for_match("com.wasmnest.test", AuthResource::Fs)
            .await
            .unwrap()
            .len(),
        AUTH_RECORDS_CAP,
        "丢弃后行数不得增长"
    );
    assert_eq!(
        monitor.snapshot()["plugins"]["com.wasmnest.test"]["authz"]["records_dropped"]
            .as_u64()
            .unwrap(),
        1,
        "丢弃必须进 core-monitor 计数"
    );

    // 既有目标并入：不新增行，因此不受上限影响（丢的是「用户已授权过的那条」的增量）
    let merged = store
        .grant(
            "com.wasmnest.test",
            AuthResource::Fs,
            "/tmp/cap-dir-0",
            &ops(&["write"]),
            AuthRecordSource::AlwaysAllow,
        )
        .await
        .unwrap();
    assert_eq!(merged, GrantOutcome::Stored, "既有目标的并入不受上限影响");

    // 上限按 (应用, 资源) 分区：其他应用不受本应用封顶影响
    let other = store
        .grant(
            "com.wasmnest.other",
            AuthResource::Fs,
            "/tmp/cap-other",
            &ops(&["read"]),
            AuthRecordSource::User,
        )
        .await
        .unwrap();
    assert_eq!(other, GrantOutcome::Stored, "封顶不得跨应用生效");

    // deny 不经 grant、不封顶：拒绝记录是安全事实，任何情况下都不允许被丢弃
    store
        .deny(
            "com.wasmnest.test",
            AuthResource::Fs,
            "/tmp/cap-deny",
            AuthRecordSource::UserDeny,
        )
        .await
        .unwrap();
    let rows = store
        .records_for_match("com.wasmnest.test", AuthResource::Fs)
        .await
        .unwrap();
    assert_eq!(rows.len(), AUTH_RECORDS_CAP + 1, "deny 行必须照常落账");
    assert!(rows.iter().any(|r| r.effect == AUTH_EFFECT_DENY));
}

/// 撤销：删 allow + 落 deny；重复撤销幂等；deny 行 ops 为空
#[tokio::test]
async fn revoke_deletes_allow_and_records_deny_idempotently() {
    let store = store().await;
    store
        .grant(
            "com.wasmnest.test",
            AuthResource::Fs,
            "/tmp/dir",
            &ops(&["read"]),
            AuthRecordSource::User,
        )
        .await
        .unwrap();

    assert_eq!(
        store
            .revoke("com.wasmnest.test", AuthResource::Fs, "/tmp/dir")
            .await
            .unwrap(),
        1,
        "撤销应删掉那条 allow 记录"
    );
    let rows = store
        .records_for_match("com.wasmnest.test", AuthResource::Fs)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1, "撤销后只剩 deny 行");
    assert_eq!(rows[0].effect, AUTH_EFFECT_DENY);
    assert_eq!(
        rows[0].ops,
        Vec::<String>::new(),
        "deny 行不带操作集（整目标硬拒绝）"
    );

    // 重复撤销：不堆行、返回 0（界面据此判断无需刷新）
    assert_eq!(
        store
            .revoke("com.wasmnest.test", AuthResource::Fs, "/tmp/dir")
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        store
            .records_for_match("com.wasmnest.test", AuthResource::Fs)
            .await
            .unwrap()
            .len(),
        1
    );
    let overview = store
        .overview("com.wasmnest.test", "T", Vec::new())
        .await
        .unwrap();
    assert_eq!(overview.records[0].source, "user_deny");
}

/// 第一方 home 形态撤销（07 票）：`~/` 前缀展开为 home 绝对路径再落账
///
/// 判定链 `record_signals` 用 `strip_prefix` 匹配**规范绝对路径**——前端拿不到
/// `$HOME`，传 `~/` 前缀；不展开直接落账的话 deny 行永远匹配不上（静默撤销无效）。
/// 落账后从读模型断言的是绝对路径 + `user_deny` 溯源。
#[tokio::test]
async fn revoke_expands_tilde_home_prefix_for_fs() {
    let store = store().await;
    let home = dirs::home_dir().expect("测试环境应有 home_dir");
    store
        .revoke("com.wasmnest.agent-hub", AuthResource::Fs, "~/.agents")
        .await
        .unwrap();

    let rows = store
        .records_for_match("com.wasmnest.agent-hub", AuthResource::Fs)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].effect, AUTH_EFFECT_DENY);
    assert!(
        rows[0].target.starts_with(home.to_string_lossy().as_ref()),
        "deny 目标必须是展开后的绝对路径（判定链才能命中），实际：{}",
        rows[0].target
    );
    assert!(
        rows[0].target.ends_with("/.agents"),
        "`~/` 前缀应拼上清单相对段，实际：{}",
        rows[0].target
    );
}

/// network 资源的 target 是归一化 origin：`~/` 展开只对文件资源生效，网络原样落账
#[tokio::test]
async fn revoke_does_not_expand_tilde_for_network() {
    let store = store().await;
    store
        .revoke(
            "com.wasmnest.test",
            AuthResource::Network,
            "https://api.github.com:443",
        )
        .await
        .unwrap();

    let rows = store
        .records_for_match("com.wasmnest.test", AuthResource::Network)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].target, "https://api.github.com:443");
}

/// 移除 deny 记录 = 只删 deny，不动同目标的 allow（另一种出口）
#[tokio::test]
async fn remove_deny_only_touches_deny_rows() {
    let store = store().await;
    store
        .grant(
            "com.wasmnest.test",
            AuthResource::Fs,
            "/tmp/dir",
            &ops(&["read"]),
            AuthRecordSource::User,
        )
        .await
        .unwrap();
    store
        .deny(
            "com.wasmnest.test",
            AuthResource::Fs,
            "/tmp/dir",
            AuthRecordSource::UserDeny,
        )
        .await
        .unwrap();

    assert_eq!(
        store
            .remove_deny("com.wasmnest.test", AuthResource::Fs, "/tmp/dir")
            .await
            .unwrap(),
        1
    );
    let rows = store
        .records_for_match("com.wasmnest.test", AuthResource::Fs)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1, "allow 行必须留下");
    assert_eq!(rows[0].effect, AUTH_EFFECT_ALLOW);
    assert_eq!(rows[0].ops, ops(&["read"]));

    // 再移除（没有 deny 了）→ 0，不报错
    assert_eq!(
        store
            .remove_deny("com.wasmnest.test", AuthResource::Fs, "/tmp/dir")
            .await
            .unwrap(),
        0
    );
}

/// 录入 deny 幂等：同目标重复落 deny 不堆行
#[tokio::test]
async fn deny_is_idempotent_per_target() {
    let store = store().await;
    for _ in 0..2 {
        store
            .deny(
                "com.wasmnest.test",
                AuthResource::Fs,
                "/tmp/dir",
                AuthRecordSource::UserDeny,
            )
            .await
            .unwrap();
    }
    let rows = store
        .records_for_match("com.wasmnest.test", AuthResource::Fs)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].effect, AUTH_EFFECT_DENY);
}

/// 判定读面按资源分区、不串应用
#[tokio::test]
async fn records_for_match_is_partitioned_by_resource() {
    let store = store().await;
    store
        .grant(
            "com.wasmnest.test",
            AuthResource::Fs,
            "/tmp/dir",
            &ops(&["read"]),
            AuthRecordSource::User,
        )
        .await
        .unwrap();
    store
        .grant(
            "com.wasmnest.test",
            AuthResource::Network,
            "https://api.x.com:443",
            &[],
            AuthRecordSource::User,
        )
        .await
        .unwrap();

    let fs_rows = store
        .records_for_match("com.wasmnest.test", AuthResource::Fs)
        .await
        .unwrap();
    assert_eq!(fs_rows.len(), 1);
    assert_eq!(fs_rows[0].target, "/tmp/dir");
    let net_rows = store
        .records_for_match("com.wasmnest.test", AuthResource::Network)
        .await
        .unwrap();
    assert_eq!(net_rows.len(), 1);
    assert_eq!(net_rows[0].target, "https://api.x.com:443");
}

// ==================== 策略档位写面 ====================

/// 档位 upsert：每个 (应用, 资源) 至多一行，重设只改值不堆行；两类资源互不串台
///
/// 变异判据：upsert 退化成「每次 INSERT」（第二次设置就抛主键冲突 / 堆两行）、
/// 或把 `resource` 写死成 fs（网络档位设置后读回 fs），本条各有一处转红。
#[tokio::test]
async fn set_strategy_upserts_one_row_per_resource_and_survives_reread() {
    let store = store().await;

    store
        .set_strategy(
            "com.wasmnest.test",
            AuthResource::Fs,
            AuthStrategy::AlwaysAsk,
        )
        .await
        .unwrap();
    assert_eq!(
        store
            .strategy("com.wasmnest.test", AuthResource::Fs)
            .await
            .unwrap(),
        AuthStrategy::AlwaysAsk,
        "写入的档位必须原样读回（重启后仍生效 = 只依赖本表）"
    );
    assert_eq!(
        store
            .strategy("com.wasmnest.test", AuthResource::Network)
            .await
            .unwrap(),
        AuthStrategy::Default,
        "另一资源不得被顺带改写（两类资源独立设置）"
    );

    // 重设同资源：改值不堆行
    store
        .set_strategy("com.wasmnest.test", AuthResource::Fs, AuthStrategy::Default)
        .await
        .unwrap();
    let rows: i64 = {
        let db = store
            .db
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        db.conn()
            .query_row(
                "SELECT COUNT(*) FROM plugin_auth_policies WHERE plugin_id = ?1",
                rusqlite::params!["com.wasmnest.test"],
                |row| row.get(0),
            )
            .unwrap()
    };
    assert_eq!(rows, 1, "每 (应用, 资源) 至多一行");
    assert_eq!(
        store
            .strategy("com.wasmnest.test", AuthResource::Fs)
            .await
            .unwrap(),
        AuthStrategy::Default
    );
    // 别人的档位不得被波及
    assert_eq!(
        store
            .strategy("com.wasmnest.other", AuthResource::Fs)
            .await
            .unwrap(),
        AuthStrategy::Default
    );
}

/// 写面不猜档位：未知 wire 值 `parse_wire` 返回 `None`（而读面兜底默认档）
///
/// 两个方向的差是故意的：读面遇脏值要 fail-safe 到默认档，写面遇未知值必须
/// 报错——`always_allow` 手误成别的拼写却静默存成 `default`，用户会以为设置
/// 成功了。变异判据：把 `parse_wire` 的 `_ => None` 改成 `unwrap_or(Default)`，
/// 本条转红。
#[test]
fn unknown_strategy_wire_value_is_rejected_by_write_face() {
    assert_eq!(
        AuthStrategy::parse_wire("always_ask"),
        Some(AuthStrategy::AlwaysAsk)
    );
    assert_eq!(
        AuthStrategy::parse_wire("default"),
        Some(AuthStrategy::Default)
    );
    assert_eq!(
        AuthStrategy::parse_wire("always_allow"),
        Some(AuthStrategy::AlwaysAllow)
    );
    for bad in ["always_allowed", "ALWAYS_ASK", "bypass", "", "default "] {
        assert_eq!(
            AuthStrategy::parse_wire(bad),
            None,
            "写入面不得把未知档位猜成任何一档: {bad}"
        );
        assert_eq!(
            AuthStrategy::parse(bad),
            AuthStrategy::Default,
            "读面同值必须回落默认档（fail-safe）"
        );
    }
}

/// C3：第一方免询问项按归属过滤导出（读模型要能回答「这个应用有哪些免询问特权」）
///
/// 产品清单出厂 lib，机制侧用**测试投影**（中性 plugin_id 字面量）
/// 验证过滤逻辑——数据源形态 = `FsAuthChecker::first_party_trusted_dirs()` 输出。
#[tokio::test]
async fn first_party_dirs_are_exported_per_owner() {
    let store = store().await;

    let projection = vec![
        crate::security::fs_auth::FirstPartyDirEntry {
            plugin_id: "test.agent-hub",
            kind: "home",
            value: ".agents",
        },
        crate::security::fs_auth::FirstPartyDirEntry {
            plugin_id: "test.agent-hub",
            kind: "home",
            value: ".claude/skills",
        },
        crate::security::fs_auth::FirstPartyDirEntry {
            plugin_id: "test.agent-hub",
            kind: "home",
            value: ".pi/agent/skills",
        },
        crate::security::fs_auth::FirstPartyDirEntry {
            plugin_id: "test.agent-hub",
            kind: "home",
            value: ".wasmnest/agent-hub/runs",
        },
        crate::security::fs_auth::FirstPartyDirEntry {
            plugin_id: "test.bedcode",
            kind: "project-segment",
            value: ".claude",
        },
        crate::security::fs_auth::FirstPartyDirEntry {
            plugin_id: "test.bedcode",
            kind: "project-segment",
            value: ".codex",
        },
        crate::security::fs_auth::FirstPartyDirEntry {
            plugin_id: "test.bedcode",
            kind: "project-segment",
            value: ".pi",
        },
        crate::security::fs_auth::FirstPartyDirEntry {
            plugin_id: "test.bedcode",
            kind: "project-segment",
            value: ".opencode",
        },
    ];

    let agent_hub = store
        .overview("test.agent-hub", "Agent Hub", projection.clone())
        .await
        .unwrap();
    assert_eq!(
        agent_hub
            .first_party_dirs
            .iter()
            .map(|d| (d.kind, d.value))
            .collect::<Vec<_>>(),
        vec![
            ("home", ".agents"),
            ("home", ".claude/skills"),
            ("home", ".pi/agent/skills"),
            ("home", ".wasmnest/agent-hub/runs"),
        ],
        "agent-hub 的内置免询问项是家目录前缀形态"
    );

    let session = store
        .overview("test.bedcode", "Terminal Session", projection)
        .await
        .unwrap();
    assert_eq!(
        session
            .first_party_dirs
            .iter()
            .map(|d| (d.kind, d.value))
            .collect::<Vec<_>>(),
        vec![
            ("project-segment", ".claude"),
            ("project-segment", ".codex"),
            ("project-segment", ".pi"),
            ("project-segment", ".opencode"),
        ],
        "bedcode 的是项目目录段形态"
    );

    let third_party = store
        .overview("com.wasmnest.test", "T", Vec::new())
        .await
        .unwrap();
    assert!(
        third_party.first_party_dirs.is_empty(),
        "不在第一方清单里的应用不得凭空获得免询问项"
    );
}
