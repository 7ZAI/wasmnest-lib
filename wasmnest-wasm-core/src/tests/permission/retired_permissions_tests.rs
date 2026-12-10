use super::*;

#[test]
fn retired_permissions_rejected_at_load() {
    // 清单声明退役权限位必须装载期报错，
    // 而不是「不在白名单 → grant 静默丢弃 → 功能凭空消失」
    for (perm, _) in RETIRED_PERMISSIONS {
        let err =
            check_retired_permissions("p", &[perm.to_string()]).expect_err("退役权限位应被判退");
        assert!(err.contains(perm), "报错应指名权限位: {err}");
        assert!(err.contains("registerSurface"), "报错应给出迁移出路: {err}");
    }
}

#[test]
fn retired_permissions_allow_clean_manifest() {
    // 反例面：只用存活权限位的清单不得被误伤
    assert!(check_retired_permissions(
        "p",
        &[
            "session:read".to_string(),
            "ui:route".to_string(),
            "storage".to_string()
        ]
    )
    .is_ok());
}

#[test]
fn retired_table_is_mobile_scoped() {
    // 本表是移动壳退役表：toolbox / input 在桌面仍是活词汇（桌面 VALID 含它们），
    // 断言本表成员「桌面侧仍合法」防止有人把本表误当双端退役表接进桌面 loader
    assert!(VALID_PERMISSIONS.contains(&"ui:toolbox"));
    assert!(VALID_PERMISSIONS.contains(&"ui:input"));
    // navtab 是移动专属位（桌面词汇从来没有过）
    assert!(!VALID_PERMISSIONS.contains(&"ui:navtab"));
}

#[test]
fn notify_vocabulary_registered() {
    // notify 位进双端真源；门禁落点 = 移动宿主
    // notify.rs（跨端词汇锁扫描面已扩移动宿主源码）
    assert!(VALID_PERMISSIONS.contains(&PERMISSION_NOTIFY));
}

#[test]
fn worker_vocabulary_registered() {
    // worker 机制契约面：worker:run 进双端真源，
    // submit / cancel 同门；门禁落点 = `manager/runtime/core_binding.rs`
    // 的 host-worker Host impl 首行（API 映射登记审计名 worker.submit/cancel）
    assert!(VALID_PERMISSIONS.contains(&PERMISSION_WORKER_RUN));
    let entry = PERMISSION_API_MAP
        .iter()
        .find(|(perm, _)| *perm == PERMISSION_WORKER_RUN)
        .expect("worker:run 应在 API 映射表内");
    assert_eq!(entry.1, &["worker.submit", "worker.cancel"][..]);
}

/// 内网穿透：服务端 / 客户端两位分域进双端真源；
/// `status` / `configure` 是共用面，不把任一位扩成「全通道」。
#[test]
fn tunnel_vocabulary_registered() {
    assert!(VALID_PERMISSIONS.contains(&PERMISSION_TUNNEL_SERVE));
    assert!(VALID_PERMISSIONS.contains(&PERMISSION_TUNNEL_CONNECT));
    assert!(VALID_PERMISSIONS.contains(&PERMISSION_TUNNEL_PROBE));

    let serve = PERMISSION_API_MAP
        .iter()
        .find(|(perm, _)| *perm == PERMISSION_TUNNEL_SERVE)
        .expect("tunnel:serve 应在 API 映射表内");
    assert_eq!(
        serve.1,
        &[
            "tunnel.expose",
            "tunnel.unexpose",
            "tunnel.issuePairingTicket"
        ][..]
    );
    let connect = PERMISSION_API_MAP
        .iter()
        .find(|(perm, _)| *perm == PERMISSION_TUNNEL_CONNECT)
        .expect("tunnel:connect 应在 API 映射表内");
    assert_eq!(connect.1, &["tunnel.connect", "tunnel.close"][..]);

    // 探测是独立第三位，只登记只读原语
    let probe = PERMISSION_API_MAP
        .iter()
        .find(|(perm, _)| *perm == PERMISSION_TUNNEL_PROBE)
        .expect("tunnel:probe 应在 API 映射表内");
    assert_eq!(probe.1, &["tunnel.probeRelay"][..]);

    // 分域判据：只声明客户端位不获得 expose / issue 面
    let pm = PermissionManager::new();
    pm.grant_permissions(
        "com.wasmnest.client-only",
        &[PERMISSION_TUNNEL_CONNECT.to_string()],
    );
    assert!(pm.check_api("com.wasmnest.client-only", "tunnel.connect"));
    assert!(!pm.check_api("com.wasmnest.client-only", "tunnel.expose"));
    assert!(!pm.check("com.wasmnest.client-only", PERMISSION_TUNNEL_SERVE));
}

#[test]
fn clipboard_vocabulary_registered() {
    // 剪贴板域：clipboard:read / clipboard:write 分域进双端真源，
    // 门禁落点 = 各端 `src/plugin/clipboard.rs` 的 Host impl 首行。
    // 读 / 写分域授权：「只需粘贴」的插件不获得复制面（API 映射登记审计名）
    assert!(VALID_PERMISSIONS.contains(&PERMISSION_CLIPBOARD_READ));
    assert!(VALID_PERMISSIONS.contains(&PERMISSION_CLIPBOARD_WRITE));
    let read_entry = PERMISSION_API_MAP
        .iter()
        .find(|(perm, _)| *perm == PERMISSION_CLIPBOARD_READ)
        .expect("clipboard:read 应在 API 映射表内");
    assert_eq!(read_entry.1, &["clipboard.readText"][..]);
    let write_entry = PERMISSION_API_MAP
        .iter()
        .find(|(perm, _)| *perm == PERMISSION_CLIPBOARD_WRITE)
        .expect("clipboard:write 应在 API 映射表内");
    assert_eq!(write_entry.1, &["clipboard.writeText"][..]);
}
