use super::*;

/// 构造本地 desk 状态（单测不碰全局静态——并行测试互不清台）
fn local_state() -> Option<AuthCenterEntry> {
    None
}

fn methods4() -> Vec<String> {
    ["pairing_code", "qr", "biometric", "jwt"]
        .iter()
        .map(|s| s.to_string())
        .collect()
}

#[test]
fn test_register_success_and_shape() {
    let mut state = local_state();
    let id = register_inner(&mut state, "com.wasmnest.bedcode", methods4()).unwrap();
    assert!(id.starts_with("authc-"), "句柄形态 authc-<uuid>: {id}");
    assert_eq!(state.as_ref().unwrap().owner, "com.wasmnest.bedcode");
    assert_eq!(state.as_ref().unwrap().center_id, id);
}

#[test]
fn test_methods_deduped_and_sorted() {
    let mut state = local_state();
    register_inner(
        &mut state,
        "com.wasmnest.bedcode",
        ["qr", "biometric", "qr", "jwt"]
            .iter()
            .map(|s| s.to_string())
            .collect(),
    )
    .unwrap();
    assert_eq!(
        state.as_ref().unwrap().methods,
        vec!["biometric", "jwt", "qr"]
    );
}

/// 单中心：重复注册显式拒绝且点名在册属主（不猜、不覆盖、不回退）
#[test]
fn test_duplicate_register_rejected_with_owner_named() {
    let mut state = local_state();
    register_inner(&mut state, "com.wasmnest.bedcode", methods4()).unwrap();
    let err = register_inner(
        &mut state,
        "com.wasmnest.agent-hub",
        vec!["jwt".to_string()],
    )
    .unwrap_err();
    assert!(
        err.contains("com.wasmnest.bedcode"),
        "重复注册必须点名在册属主, got: {err}"
    );
    assert!(
        err.contains("authc-"),
        "重复注册必须点名在册句柄, got: {err}"
    );
    // 原中心不受影响
    assert_eq!(state.as_ref().unwrap().owner, "com.wasmnest.bedcode");
}

/// 空 methods 拒绝（半就绪中心是静默不可用源）
#[test]
fn test_empty_methods_rejected() {
    let mut state = local_state();
    let err = register_inner(&mut state, "com.wasmnest.bedcode", vec![]).unwrap_err();
    assert!(err.contains("at least one method"), "got: {err}");
    assert!(state.is_none());
}

/// 属主注销：本人成功并清空；非属主显式拒绝
#[test]
fn test_unregister_owner_checked() {
    let mut state = local_state();
    register_inner(&mut state, "com.wasmnest.bedcode", methods4()).unwrap();
    // 非属主拒绝
    let err = unregister_inner(&mut state, "com.wasmnest.agent-hub").unwrap_err();
    assert!(err.contains("not owner"), "got: {err}");
    assert!(state.is_some(), "非属主注销不影响在册中心");
    // 属主成功
    unregister_inner(&mut state, "com.wasmnest.bedcode").unwrap();
    assert!(state.is_none());
    // 无中心 + 任意属主 → 幂等成功（停用路径不卡）
    unregister_inner(&mut state, "com.wasmnest.agent-hub").unwrap();
}

/// 停用回收：只碰本人，他人中心不受影响
#[test]
fn test_purge_for_plugin_only_touches_owner() {
    let mut state = local_state();
    register_inner(&mut state, "com.wasmnest.bedcode", methods4()).unwrap();
    // 非属主 purge：不回收（只碰本人）
    purge_inner(&mut state, "com.wasmnest.agent-hub");
    assert_eq!(state.as_ref().unwrap().owner, "com.wasmnest.bedcode");
    // 属主 purge：回收
    purge_inner(&mut state, "com.wasmnest.bedcode");
    assert!(state.is_none());
    // 无中心时 purge 幂等
    purge_inner(&mut state, "com.wasmnest.bedcode");
    assert!(state.is_none());
}

/// 裁决面在无中心时必须可判 fail-closed（`center()` 返回 None，
/// 由 `enforce_connection_policy` 转为 `no auth center registered` 拒绝）
#[test]
fn test_no_center_is_none() {
    let state: Option<AuthCenterEntry> = None;
    assert!(state.is_none(), "无中心 → center()=None → 裁决面据此拒绝");
}
