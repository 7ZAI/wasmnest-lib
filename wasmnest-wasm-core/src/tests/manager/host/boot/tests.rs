use super::l2_auth_center_unready;
use crate::manifest::PluginKind;

/// 正例：L2 整层激活完但注册表空 → 未就位（fail-closed 全拒，必须点名）
#[test]
fn l2_activation_without_registered_center_is_flagged() {
    assert!(l2_auth_center_unready(PluginKind::InternalBusiness, None));
}

/// 反例（回归 2026-10-26）：中心已在册即就位——非属主的同级 L2 插件
/// （monitor）不得再被误判为「认证中心未就位」刷全拒错误。
#[test]
fn non_owner_l2_is_not_flagged_when_center_is_registered() {
    assert!(!l2_auth_center_unready(
        PluginKind::InternalBusiness,
        Some("com.wasmnest.auth-center")
    ));
    // 中心属主为自身的边界同样不得误报
    assert!(!l2_auth_center_unready(
        PluginKind::InternalBusiness,
        Some("com.wasmnest.bedcode")
    ));
}

/// 反例：L1 / L3 永不参与该判据——L1 无认证中心语义，L3 未注册是正常态
#[test]
fn non_l2_kinds_are_never_flagged() {
    for kind in [PluginKind::BasicService, PluginKind::BusinessApp] {
        assert!(
            !l2_auth_center_unready(kind, None),
            "{} 不得被判为认证中心未就位",
            kind.label()
        );
        assert!(!l2_auth_center_unready(
            kind,
            Some("com.wasmnest.auth-center")
        ));
    }
}
