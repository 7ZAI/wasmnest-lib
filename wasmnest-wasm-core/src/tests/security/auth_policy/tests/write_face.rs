//! auth_policy 单元测试 —— write_face 分组（共享夹具与导入见父模块 `tests.rs`）。

use super::*;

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
