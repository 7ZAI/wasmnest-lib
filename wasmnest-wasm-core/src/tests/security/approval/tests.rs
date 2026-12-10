//! 单元测试面（从 `security/approval.rs` 内联 `mod tests` 抽出）
//!
//! 模块路径与内联形态等价（`security::approval::tests`），私有项可见性不变。
use super::*;
use std::sync::Arc;

async fn test_store() -> PluginApprovalStore {
    PluginApprovalStore::new(PluginStorage::test_storage())
}

fn write_plugin_dir(dir: &Path, files: &[(&str, &str)]) {
    std::fs::create_dir_all(dir).unwrap();
    for (name, content) in files {
        let p = dir.join(name);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(p, content).unwrap();
    }
}

#[tokio::test]
async fn test_approve_roundtrip_and_revoke() {
    let store = test_store().await;
    assert!(store.get("com.test.p").await.unwrap().is_none());

    store
        .approve("com.test.p", &["fs:read".to_string()], "abc123", "1.0.0")
        .await
        .unwrap();
    let approval = store.get("com.test.p").await.unwrap().expect("approved");
    assert_eq!(approval.approved_permissions, vec!["fs:read"]);
    assert_eq!(approval.content_hash, "abc123");
    assert_eq!(approval.version, "1.0.0");

    store.revoke("com.test.p").await.unwrap();
    assert!(store.get("com.test.p").await.unwrap().is_none());
}

/// 哈希算法迁移只替换摘要，不改变权限集 / 版本 / 批准时间
#[tokio::test]
async fn test_migrate_hash_preserves_approval_metadata() {
    let store = test_store().await;
    store
        .approve("com.test.p", &["fs:read".to_string()], "legacy", "1.0.0")
        .await
        .unwrap();
    let before = store.get("com.test.p").await.unwrap().expect("approved");

    assert!(
        store.migrate_hash("com.test.p", "canonical").await.unwrap(),
        "既有记录必须被更新"
    );
    let after = store.get("com.test.p").await.unwrap().expect("approved");
    assert_eq!(after.content_hash, "canonical");
    assert_eq!(after.approved_permissions, before.approved_permissions);
    assert_eq!(after.version, before.version);
    assert_eq!(
        after.approved_at, before.approved_at,
        "迁移不得刷新批准时间"
    );

    assert!(
        !store
            .migrate_hash("com.test.missing", "canonical")
            .await
            .unwrap(),
        "无记录返回 false（无需迁移）"
    );
}

#[test]
fn test_compute_dir_hash_stable_and_sensitive() {
    let tmp = tempfile::TempDir::new().unwrap();
    let dir = tmp.path().join("p");
    write_plugin_dir(
        &dir,
        &[
            ("plugin.json", r#"{"id":"com.test.p"}"#),
            ("dist/main.js", "console.log(1)"),
            ("icon.png", "PNG-DATA"),
        ],
    );

    let h1 = compute_dir_hash(&dir).unwrap();
    let h2 = compute_dir_hash(&dir).unwrap();
    assert_eq!(h1, h2, "同内容哈希必须稳定");

    // 修改任意文件 → 哈希变化（钉扎生效）
    std::fs::write(dir.join("dist/main.js"), "console.log(2)").unwrap();
    let h3 = compute_dir_hash(&dir).unwrap();
    assert_ne!(h1, h3, "文件替换后哈希必须变化");

    // 新增文件 → 哈希变化
    std::fs::write(dir.join("extra.bin"), "x").unwrap();
    let h4 = compute_dir_hash(&dir).unwrap();
    assert_ne!(h3, h4, "新增文件后哈希必须变化");
}

fn approval_with(perms: &[&str]) -> PluginApproval {
    PluginApproval {
        approved_permissions: perms.iter().map(|p| p.to_string()).collect(),
        content_hash: "h".to_string(),
        version: "1.0.0".to_string(),
        approved_at: "now".to_string(),
    }
}

#[test]
fn test_effective_permissions_gating() {
    let requested = vec![
        "fs:read".to_string(),
        "process:run".to_string(),
        "storage".to_string(),
    ];

    // 未批准：一位都不生效（反例：旧形态恒授 storage）
    let eff = effective_permissions(&requested, None, false);
    assert!(
        eff.is_empty(),
        "无批准记录时生效权限必须为空集，实际: {:?}",
        eff
    );

    // 批准子集：批准 ∩ 请求（正例 + 两条反例）
    let eff = effective_permissions(&requested, Some(&approval_with(&["fs:read"])), false);
    assert!(eff.contains("fs:read"), "批准的位且在请求内 → 生效");
    assert!(
        !eff.contains("process:run"),
        "未批准的 process:run 不得授予"
    );
    assert!(!eff.contains("storage"), "storage 不再有恒授予特例");

    // 批准了请求里没有的权限：不生效（交集语义）
    let eff = effective_permissions(&requested, Some(&approval_with(&["fs:write"])), false);
    assert!(
        eff.is_empty(),
        "批准集与请求集无交集 → 空集，实际: {:?}",
        eff
    );

    // 内置可信：全量（含 storage，因为请求里有）
    let eff = effective_permissions(&requested, None, true);
    assert_eq!(eff.len(), 3);
    assert!(eff.contains("process:run"));
    assert!(eff.contains("storage"));
}

/// `known_permissions`：保留词汇内位、丢弃词汇外位、去重且保持声明顺序
#[test]
fn test_known_permissions_filters_and_dedupes() {
    let requested = vec![
        "process:run".to_string(),
        "not:a:real:permission".to_string(),
        "process:run".to_string(),
        "".to_string(),
    ];
    assert_eq!(
        known_permissions(&requested),
        vec!["process:run".to_string()],
        "词汇内位按声明顺序保留（去重），装饰词汇被丢弃"
    );
    assert!(known_permissions(&[]).is_empty());
}

/// 运行时数据文件（私有库及其 SQLite 边车文件）不参与哈希：
/// 否则「批准 → 启用（建库）→ 再启用」会被误判为内容被替换
#[test]
fn test_compute_dir_hash_ignores_runtime_data_files() {
    let tmp = tempfile::TempDir::new().unwrap();
    let dir = tmp.path().join("p");
    write_plugin_dir(&dir, &[("plugin.json", r#"{"id":"com.test.p"}"#)]);
    let before = compute_dir_hash(&dir).unwrap();

    // 私有库被创建（首次启用）→ 哈希不变
    std::fs::write(dir.join("plugin.db"), b"SQLite format 3").unwrap();
    assert_eq!(
        compute_dir_hash(&dir).unwrap(),
        before,
        "新建 plugin.db 不得改变哈希"
    );

    // WAL / SHM 边车文件增长 → 哈希不变
    std::fs::write(dir.join("plugin.db-wal"), vec![0u8; 32]).unwrap();
    std::fs::write(dir.join("plugin.db-shm"), vec![1u8; 32]).unwrap();
    assert_eq!(
        compute_dir_hash(&dir).unwrap(),
        before,
        "SQLite 边车文件不得改变哈希"
    );

    // 代码面仍受钉扎保护（反例：同目录下的其它新文件会改哈希）
    std::fs::write(dir.join("evil.js"), "// injected").unwrap();
    assert_ne!(
        compute_dir_hash(&dir).unwrap(),
        before,
        "非排除文件名仍必须改变哈希"
    );
}

#[test]
fn test_verify_approval_status() {
    let tmp = tempfile::TempDir::new().unwrap();
    let dir = tmp.path().join("p");
    write_plugin_dir(&dir, &[("plugin.json", r#"{"id":"com.test.p"}"#)]);

    // 无审批 → Pending
    let (status, hash) = verify_approval(None, &dir).unwrap();
    assert_eq!(status, ApprovalStatus::Pending);
    assert!(!hash.is_empty());

    // 审批哈希一致 → Approved
    let approval = PluginApproval {
        approved_permissions: vec!["storage".to_string()],
        content_hash: hash.clone(),
        version: "1.0.0".to_string(),
        approved_at: "now".to_string(),
    };
    let (status, _) = verify_approval(Some(&approval), &dir).unwrap();
    assert_eq!(status, ApprovalStatus::Approved);

    // 空权限集 → Pending（零权限审批不得当作有效授权）
    let empty = PluginApproval {
        approved_permissions: vec![],
        content_hash: hash.clone(),
        version: "1.0.0".to_string(),
        approved_at: "now".to_string(),
    };
    let (status, _) = verify_approval(Some(&empty), &dir).unwrap();
    assert_eq!(status, ApprovalStatus::Pending, "空权限集必须判 Pending");

    // 文件被替换 → HashMismatch
    std::fs::write(
        dir.join("plugin.json"),
        r#"{"id":"com.test.p","name":"evil"}"#,
    )
    .unwrap();
    let (status, _) = verify_approval(Some(&approval), &dir).unwrap();
    assert_eq!(status, ApprovalStatus::HashMismatch);
}

// 插件目录含符号链接 → 哈希计算拒绝（fail-closed；lstat 不跟随）
#[test]
fn compute_dir_hash_rejects_symlinks() {
    let tmp = tempfile::TempDir::new().unwrap();
    let outside = tmp.path().join("outside.txt");
    std::fs::write(&outside, "secret").unwrap();
    let dir = tmp.path().join("p");
    write_plugin_dir(&dir, &[("plugin.json", r#"{"id":"com.test.p"}"#)]);
    // 目录内链接指向插件根外文件
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside, dir.join("leak.txt")).unwrap();
    #[cfg(windows)]
    {
        // 文件链接需要管理员权限，退化为目录链接（同样触发拒绝）
        std::os::windows::fs::symlink_dir(&outside.parent().unwrap(), dir.join("leak")).unwrap();
    }

    let err = compute_dir_hash(&dir).expect_err("含 symlink 的目录必须被拒绝");
    assert!(
        format!("{err}").contains("symlink"),
        "错误须点名 symlink 原因: {err}"
    );
}

// 排除规则只豁免**根级**私有库——嵌套同名 `assets/plugin.db` 参与哈希
#[test]
fn compute_dir_hash_excludes_only_root_level_runtime_db() {
    let tmp = tempfile::TempDir::new().unwrap();
    let dir = tmp.path().join("p");
    write_plugin_dir(&dir, &[("plugin.json", r#"{"id":"com.test.p"}"#)]);
    let before = compute_dir_hash(&dir).unwrap();

    // 根级 plugin.db 及其边车：豁免
    std::fs::write(dir.join("plugin.db"), b"sqlite").unwrap();
    std::fs::write(dir.join("plugin.db-wal"), b"wal").unwrap();
    assert_eq!(
        compute_dir_hash(&dir).unwrap(),
        before,
        "根级库与边车必须豁免"
    );

    // 嵌套同名文件：必须改变哈希（过宽匹配会漏掉它）
    std::fs::create_dir_all(dir.join("assets")).unwrap();
    std::fs::write(dir.join("assets").join("plugin.db"), b"nested sqlite").unwrap();
    assert_ne!(
        compute_dir_hash(&dir).unwrap(),
        before,
        "嵌套 plugin.db 必须参与哈希"
    );
}

// 损坏的审批存储必须自愈——读路径删坏行回落空 map，写路径以空 map
/// 为基线继续（旧形态：损坏后 approve/revoke 永败直到手工清 key）
#[tokio::test]
async fn corrupted_approvals_are_reset_not_fatal() {
    let store = test_store().await;
    // 写入一个不是对象形态的坏值（如纯字符串）
    store
        .storage
        .set(
            SYSTEM_PLUGIN_ID,
            APPROVAL_STORAGE_KEY,
            serde_json::json!("corrupted"),
        )
        .await
        .unwrap();

    // 读路径：损坏 → 回落空 map，且坏行被真正清掉
    assert!(
        store.load_all().await.unwrap().is_empty(),
        "损坏数据必须回落空 map"
    );
    assert!(
        store.load_all().await.unwrap().is_empty(),
        "坏行必须真正清掉（否则后续还是失败）"
    );

    // 写路径：损坏 → 以空 map 为基线 approve，不永败
    store
        .approve("com.test.p", &["fs:read".to_string()], "h", "1.0.0")
        .await
        .unwrap();
    let approval = store
        .get("com.test.p")
        .await
        .unwrap()
        .expect("approve 后必须可读");
    assert_eq!(approval.approved_permissions, vec!["fs:read"]);
}

// 并发 approve/revoke 经 `PluginStorage::update` 原子化——交错执行
/// 不丢任何一方的写入（旧形态 load→save 两次独立操作在并发交错下互相覆盖）
#[tokio::test]
async fn concurrent_approve_revoke_do_not_lose_updates() {
    let store = PluginApprovalStore::new(PluginStorage::test_storage());
    // 两个实例共享同一 storage（生产形态：boot / install / activation 各处
    // 各自 new PluginApprovalStore，共享同一 Arc<PluginStorage>）
    let s1 = PluginApprovalStore::new(store.storage.clone());
    let s2 = PluginApprovalStore::new(store.storage.clone());

    // 并发双 approve：都成功且都可见
    let perms_a = vec!["fs:read".to_string()];
    let perms_b = vec!["fs:read".to_string()];
    let (r1, r2) = tokio::join!(
        s1.approve("com.a", &perms_a, "h1", "1.0.0"),
        s2.approve("com.b", &perms_b, "h2", "1.0.0"),
    );
    r1.unwrap();
    r2.unwrap();
    let map = store.load_all().await.unwrap();
    assert!(
        map.contains_key("com.a") && map.contains_key("com.b"),
        "并发双写不得丢一方"
    );

    // 并发 approve C + revoke A：两者都落盘（旧形态 revoke 的 load 可覆盖 approve）
    let perms_c = vec!["storage".to_string()];
    let (r1, r2) = tokio::join!(
        s1.approve("com.c", &perms_c, "h3", "1.0.0"),
        s2.revoke("com.a"),
    );
    r1.unwrap();
    r2.unwrap();
    let map = store.load_all().await.unwrap();
    assert!(
        map.contains_key("com.c"),
        "approve 结果不得被并发 revoke 覆盖"
    );
    assert!(!map.contains_key("com.a"), "revoke 结果必须生效");
}

// ==================== 真并发 + 一次性 + 失败分类 ====================
//
// 上面那条用例用 `tokio::join!` 驱动两个 `update`：两个 future 内部都没有
// `.await` 让出点，同一任务上实际是**串行**执行——它能证明语义正确，但压不到
// 「两个线程同时抢同一把库锁」这条真并发路径。下面用独立线程 + 独立 runtime
// 构造真实竞争。

/// 共享一份 `PluginStorage`（两个 store 实例必须盯同一个句柄才谈得上并发）
fn shared_storage() -> Arc<PluginStorage> {
    PluginStorage::test_storage()
}

/// 真线程并发 approve：两方各自写入的条目一条都不能丢
#[test]
fn concurrent_approve_from_two_threads_keeps_every_entry() {
    const PER_THREAD: usize = 20;
    let storage = shared_storage();

    let handles: Vec<_> = ["a", "b"]
        .into_iter()
        .map(|prefix| {
            let storage = storage.clone();
            std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .build()
                    .unwrap();
                let store = PluginApprovalStore::new(storage);
                rt.block_on(async {
                    for i in 0..PER_THREAD {
                        store
                            .approve(
                                &format!("com.test.{prefix}{i}"),
                                &["fs:read".to_string()],
                                "h",
                                "1.0.0",
                            )
                            .await
                            .unwrap();
                    }
                });
            })
        })
        .collect();
    for handle in handles {
        handle.join().expect("approve thread panicked");
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let map = rt
        .block_on(PluginApprovalStore::new(storage).load_all())
        .unwrap();
    assert_eq!(
        map.len(),
        PER_THREAD * 2,
        "并发 approve 丢更新（期望 {} 条，实际 {}）",
        PER_THREAD * 2,
        map.len()
    );
}

/// 真线程并发「revoke 扫荡」+「反复 approve」：撤销不得吞掉并发批准，
/// 批准也不得复活已撤销的旧条目
#[test]
fn concurrent_revoke_sweep_and_approve_do_not_drop_each_other() {
    const OLD: usize = 20;
    let storage = shared_storage();
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let seed = PluginApprovalStore::new(storage.clone());
    rt.block_on(async {
        for i in 0..OLD {
            seed.approve(
                &format!("com.test.old{i}"),
                &["fs:read".to_string()],
                "h",
                "1.0.0",
            )
            .await
            .unwrap();
        }
    });

    let revoker = {
        let storage = storage.clone();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap();
            let store = PluginApprovalStore::new(storage);
            rt.block_on(async {
                for i in 0..OLD {
                    store.revoke(&format!("com.test.old{i}")).await.unwrap();
                }
            });
        })
    };
    let approver = {
        let storage = storage.clone();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap();
            let store = PluginApprovalStore::new(storage);
            rt.block_on(async {
                for _ in 0..OLD {
                    store
                        .approve("com.test.new", &["fs:read".to_string()], "h", "1.0.0")
                        .await
                        .unwrap();
                }
            });
        })
    };
    revoker.join().expect("revoke thread panicked");
    approver.join().expect("approve thread panicked");

    let map = rt
        .block_on(PluginApprovalStore::new(storage).load_all())
        .unwrap();
    assert_eq!(
            map.keys().cloned().collect::<Vec<_>>(),
            vec!["com.test.new".to_string()],
            "撤销扫荡与并发批准互相覆盖（revoke 丢失 = 过期授予存活；approve 丢失 = 批准消失）：{map:?}"
        );
}

/// 回调失败：状态原样不动，错误分类仍是调用方给的 `Plugin`（不被压成 `Database`）
#[tokio::test]
async fn approve_callback_failure_skips_write_and_keeps_error_class() {
    let storage = shared_storage();
    // 写入一个「不是审批 map」的坏值：`parse_approvals` 反序列化即失败
    let corrupted = serde_json::json!({ "com.test.p": "not-an-approval" });
    storage
        .set(SYSTEM_PLUGIN_ID, APPROVAL_STORAGE_KEY, corrupted.clone())
        .await
        .unwrap();

    let err = PluginApprovalStore::new(storage.clone())
        .approve("com.test.p", &["fs:read".to_string()], "h", "1.0.0")
        .await
        .expect_err("损坏 map 必须失败");
    assert!(
        matches!(err, AppError::Plugin(_)),
        "错误分类必须保持调用方的 Plugin（压成 Database 会改信封语义）：{err:?}"
    );

    let after = storage
        .get(SYSTEM_PLUGIN_ID, APPROVAL_STORAGE_KEY)
        .await
        .unwrap();
    assert_eq!(after, Some(corrupted), "回调失败不得落半状态");
}

/// 公开 `FnOnce` 经 `dyn` 仓储只调用一次（重试会重复副作用）
#[tokio::test]
async fn update_callback_runs_exactly_once() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let storage = shared_storage();
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = calls.clone();
    storage
        .update(SYSTEM_PLUGIN_ID, "counter", move |previous| {
            counter.fetch_add(1, Ordering::SeqCst);
            assert!(previous.is_none(), "首次更新应读到 None");
            Ok(serde_json::json!(1))
        })
        .await
        .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1, "更新回调必须恰好执行一次");
}
