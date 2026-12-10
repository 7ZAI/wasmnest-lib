//! auth_policy 单元测试 —— read_model 分组（共享夹具与导入见父模块 `tests.rs`）。

use super::*;

/// 正例：空库（从未发生过授权）装配读模型不报错，记录为空、策略补齐为默认档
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

/// 反例：库里的非法档位值不得被当成更宽松的档位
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

/// 边界：显式写入的档位值原样读出（读模型不吞掉已配置的档位）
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

/// 记录投影保真 —— 字段逐列对应、ops 解析成数组、prefix_match 成布尔、deny 也在模型里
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

/// 反例：别人的记录不得出现在本应用的读模型里（属主隔离的最低要求）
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

/// 异常：ops 列是脏 JSON 时报错，不静默降级成空操作集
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

/// 第一方免询问项按归属过滤导出（读模型要能回答「这个应用有哪些免询问特权」）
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
