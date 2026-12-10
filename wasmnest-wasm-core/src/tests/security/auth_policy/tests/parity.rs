//! auth_policy 单元测试 —— parity 分组（共享夹具与导入见父模块 `tests.rs`）。

use super::*;

// ==================== 内存账本与真实 SQLite 同一行为契约 ====================

/// 同一策略序列在真实 SQLite 与内存账本上产出相同可观察结果
#[tokio::test]
async fn memory_ledger_matches_sqlite_on_same_policy_sequence() {
    let sqlite = store().await;
    // 直接使用生产内存账本（`crate::storage::MemoryAuthLedger`）：被测对象就是
    // 宿主测试面实际使用的实现，不再另持一份测试专用账本副本。
    let memory =
        AuthPolicyStore::with_ledger(Arc::new(crate::storage::MemoryAuthLedger::default()));

    let mut traces = Vec::new();
    for store in [&sqlite.store, &memory] {
        let mut trace = Vec::new();
        trace.push(format!(
            "{:?}",
            store
                .grant(
                    "com.test.p",
                    AuthResource::Fs,
                    "/data/a",
                    &["read".to_string()],
                    AuthRecordSource::User
                )
                .await
                .unwrap()
        ));
        // 同目标二次授权：ops 取并集、仍是一条记录
        trace.push(format!(
            "{:?}",
            store
                .grant(
                    "com.test.p",
                    AuthResource::Fs,
                    "/data/a",
                    &["read".to_string(), "write".to_string()],
                    AuthRecordSource::Legacy
                )
                .await
                .unwrap()
        ));
        let records = store
            .records_for_match("com.test.p", AuthResource::Fs)
            .await
            .unwrap();
        trace.push(format!(
            "{:?}",
            records
                .iter()
                .map(|r| (r.target.clone(), r.effect.clone(), r.ops.clone()))
                .collect::<Vec<_>>()
        ));
        // revoke：删 allow + 落 deny（两步）
        trace.push(format!(
            "{:?}",
            store
                .revoke("com.test.p", AuthResource::Fs, "/data/a")
                .await
                .unwrap()
        ));
        let records = store
            .records_for_match("com.test.p", AuthResource::Fs)
            .await
            .unwrap();
        trace.push(format!(
            "{:?}",
            records
                .iter()
                .map(|r| (r.effect.clone(), r.ops.clone()))
                .collect::<Vec<_>>()
        ));
        // 策略缺行回落 default + 写后读
        trace.push(format!(
            "{:?}",
            store
                .strategy("com.test.p", AuthResource::Fs)
                .await
                .unwrap()
        ));
        store
            .set_strategy("com.test.p", AuthResource::Fs, AuthStrategy::AlwaysAllow)
            .await
            .unwrap();
        trace.push(format!(
            "{:?}",
            store
                .strategy("com.test.p", AuthResource::Fs)
                .await
                .unwrap()
        ));
        trace.push(format!(
            "{:?}",
            store.purge_plugin("com.test.p").await.unwrap()
        ));
        trace.push(format!(
            "{:?}",
            store
                .overview("com.test.p", "P", Vec::new())
                .await
                .map(|o| (o.strategies.len(), o.records.len()))
                .unwrap()
        ));
        traces.push(trace);
    }

    assert_eq!(
        traces[0], traces[1],
        "内存账本与真实 SQLite 的行为契约不一致：\nSQLite: {:#?}\nMemory: {:#?}",
        traces[0], traces[1]
    );
}

// 端口层契约（编辑会话次数 / purge 范围 / 读面排序 / deny 保留 / 来源升级）
