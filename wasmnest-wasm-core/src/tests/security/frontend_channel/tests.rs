//! 单元测试面（从 `security/frontend_channel.rs` 内联 `mod tests` 抽出）
//!
//! 模块路径与内联形态等价（`security::frontend_channel::tests`），私有项可见性不变。
use super::*;

/// 两个 webview：主窗口与一个终端窗口
const MAIN: &str = "main";
const TERMINAL: &str = "terminal-0a928b03";

#[test]
fn loader_session_issued_only_once_and_verifiable() {
    let registry = FrontendChannelRegistry::new();
    let session = registry.issue_loader_session(MAIN).expect("first issue ok");

    assert!(registry.verify_loader_session(MAIN, &session));
    assert!(!registry.verify_loader_session(MAIN, "forged"));

    // 同一 webview 的第二个调用者拿不到密钥（插件前端事后自取的防线）
    let second = registry.issue_loader_session(MAIN);
    assert!(second.is_err(), "重复取用必须拒绝，实际: {second:?}");
    assert!(
        registry.verify_loader_session(MAIN, &session),
        "拒绝重复取用不得使既有密钥失效"
    );
}

#[test]
fn token_requires_loader_session_and_resolves_to_plugin() {
    let registry = FrontendChannelRegistry::new();
    let session = registry.issue_loader_session(MAIN).unwrap();

    // 反例：伪造 / 空 loader 密钥一律拒绝
    assert!(registry.issue_token(MAIN, "forged", "com.test.a").is_err());
    assert!(registry.issue_token(MAIN, "", "com.test.a").is_err());

    let token = registry
        .issue_token(MAIN, &session, "com.test.a")
        .expect("issue ok");
    assert_eq!(
        registry.resolve(MAIN, &token),
        Some(ChannelIdentity::Plugin("com.test.a".into()))
    );
    assert_eq!(
        registry.resolve(MAIN, &session),
        Some(ChannelIdentity::Host)
    );
    assert_eq!(registry.resolve(MAIN, "forged"), None);
    assert_eq!(registry.resolve(MAIN, ""), None);
}

#[test]
fn reissue_revokes_previous_token_and_deactivate_revokes_current() {
    let registry = FrontendChannelRegistry::new();
    let session = registry.issue_loader_session(MAIN).unwrap();

    let first = registry.issue_token(MAIN, &session, "com.test.a").unwrap();
    let second = registry.issue_token(MAIN, &session, "com.test.a").unwrap();
    assert_ne!(first, second, "重新签发必须换新令牌");
    assert_eq!(registry.resolve(MAIN, &first), None, "旧令牌必须失效");
    assert_eq!(
        registry.resolve(MAIN, &second),
        Some(ChannelIdentity::Plugin("com.test.a".into()))
    );

    registry.revoke_plugin("com.test.a");
    assert_eq!(registry.resolve(MAIN, &second), None, "停用后令牌必须失效");
    // 只回收目标插件：宿主密钥与其它插件不受影响
    assert_eq!(
        registry.resolve(MAIN, &session),
        Some(ChannelIdentity::Host)
    );
    let other = registry.issue_token(MAIN, &session, "com.test.b").unwrap();
    registry.revoke_plugin("com.test.a");
    assert_eq!(
        registry.resolve(MAIN, &other),
        Some(ChannelIdentity::Plugin("com.test.b".into()))
    );
}

#[test]
fn reset_only_invalidates_the_loaded_webview_domain() {
    let registry = FrontendChannelRegistry::new();
    let session = registry.issue_loader_session(MAIN).unwrap();
    let token = registry.issue_token(MAIN, &session, "com.test.a").unwrap();

    let revoked = registry.reset(MAIN);
    assert_eq!(revoked, 1, "重置必须报告回收的令牌数");
    assert!(
        !registry.verify_loader_session(MAIN, &session),
        "页面加载后旧 loader 密钥失效"
    );
    assert_eq!(
        registry.resolve(MAIN, &token),
        None,
        "页面加载后插件令牌失效"
    );
    // 新页面加载可重新签发（dev 刷新路径）
    let fresh = registry
        .issue_loader_session(MAIN)
        .expect("reissue after reset");
    assert_ne!(fresh, session);
}

/// 多窗口互踩回归锁（2026-09-26）：终端窗口的页面加载**不得**回收主窗口的凭证
///
/// 复现路径：主窗口已 bootstrap（loader 密钥 + 各插件令牌）→ 用户启动会话打开终端窗口
/// → 终端窗口页面加载触发 `on_page_load`。修复前这是全局 reset，主窗口随后所有插件面
/// 命令被拒（`缺少有效通道凭证`）；修复后 reset 只作用于终端窗口自己的域。
#[test]
fn page_load_in_one_webview_keeps_other_webviews_credentials() {
    let registry = FrontendChannelRegistry::new();
    // 主窗口：宿主密钥 + 四个插件令牌（实况的插件数量）
    let main_session = registry.issue_loader_session(MAIN).unwrap();
    let main_tokens: Vec<String> = ["a", "b", "c", "d"]
        .iter()
        .map(|p| {
            registry
                .issue_token(MAIN, &main_session, &format!("com.test.{p}"))
                .unwrap()
        })
        .collect();

    // 终端窗口加载：reset 只清 TERMINAL 域（该域此前为空 → 回收 0）
    assert_eq!(
        registry.reset(TERMINAL),
        0,
        "reset 不得越域回收其它窗口的令牌"
    );
    // 终端窗口 bootstrap 签发自己的密钥与令牌
    let terminal_session = registry.issue_loader_session(TERMINAL).unwrap();
    let terminal_token = registry
        .issue_token(TERMINAL, &terminal_session, "com.test.a")
        .unwrap();
    assert_ne!(terminal_session, main_session, "两窗口密钥必须相互独立");
    assert_ne!(
        terminal_token, main_tokens[0],
        "两窗口的同插件令牌必须相互独立"
    );

    // 主窗口凭证全部仍然有效（修复前这里全数失效 → 本次 bug）
    assert!(registry.verify_loader_session(MAIN, &main_session));
    assert_eq!(
        registry.resolve(MAIN, &main_session),
        Some(ChannelIdentity::Host)
    );
    for token in &main_tokens {
        assert!(
            registry.resolve(MAIN, token).is_some(),
            "主窗口插件令牌不得因其它窗口加载而失效"
        );
    }
    assert!(registry
        .authorize(MAIN, "com.test.a", &main_tokens[0])
        .is_ok());

    // 反向：主窗口刷新（reset MAIN）后终端窗口凭证不受影响
    registry.reset(MAIN);
    assert_eq!(
        registry.resolve(TERMINAL, &terminal_token),
        Some(ChannelIdentity::Plugin("com.test.a".into())),
        "主窗口刷新不得回收终端窗口凭证"
    );
    assert!(registry.verify_loader_session(TERMINAL, &terminal_session));
}

/// 跨窗口隔离：一个窗口的凭证在另一个窗口的域里不可解析（fail-closed）
#[test]
fn credentials_do_not_cross_webview_domains() {
    let registry = FrontendChannelRegistry::new();
    let main_session = registry.issue_loader_session(MAIN).unwrap();
    let main_token = registry
        .issue_token(MAIN, &main_session, "com.test.a")
        .unwrap();
    let terminal_session = registry.issue_loader_session(TERMINAL).unwrap();

    // 主窗口的令牌拿到终端窗口用 → 不可解析、不可授权
    assert_eq!(registry.resolve(TERMINAL, &main_token), None);
    assert!(registry
        .authorize(TERMINAL, "com.test.a", &main_token)
        .is_err());
    // 主窗口的 loader 密钥拿到终端窗口同样无效（也不能替终端窗口签令牌）
    assert_eq!(registry.resolve(TERMINAL, &main_session), None);
    assert!(registry
        .issue_token(TERMINAL, &main_session, "com.test.a")
        .is_err());
    // 各自域内正常
    assert!(registry.authorize(MAIN, "com.test.a", &main_token).is_ok());
    assert!(registry
        .issue_token(TERMINAL, &terminal_session, "com.test.a")
        .is_ok());
    // 跨插件目标仍按域内身份裁决（终端窗口令牌不得冒充主窗口插件身份）
    assert!(registry
        .authorize(TERMINAL, "com.test.b", &main_token)
        .is_err());
}

/// 同 label 窗口重建（终端窗口关闭后再开同一会话）：旧域被新页面加载重置，可重新签发
#[test]
fn recreated_window_with_same_label_gets_fresh_session() {
    let registry = FrontendChannelRegistry::new();
    let first_session = registry.issue_loader_session(TERMINAL).unwrap();
    let first_token = registry
        .issue_token(TERMINAL, &first_session, "com.test.a")
        .unwrap();

    // 窗口销毁重建 → 再次页面加载：域内旧凭证先被重置
    assert_eq!(registry.reset(TERMINAL), 1);
    assert_eq!(
        registry.resolve(TERMINAL, &first_token),
        None,
        "旧窗口令牌必须失效"
    );
    assert!(
        registry.issue_loader_session(TERMINAL).is_ok(),
        "重建窗口必须能重新取得密钥"
    );
}

/// 宿主面凭证可操作任意目标；插件令牌只能操作自己
#[test]
fn authorize_scopes_plugin_token_to_its_own_target() {
    let registry = FrontendChannelRegistry::new();
    let session = registry.issue_loader_session(MAIN).unwrap();
    let alice = registry
        .issue_token(MAIN, &session, "com.test.alice")
        .unwrap();

    // 宿主面：任意目标放行（宿主配置页读写插件存储、宿主 pluginInvoke 的职权）
    assert!(registry.authorize(MAIN, "com.test.alice", &session).is_ok());
    assert!(registry.authorize(MAIN, "com.test.bob", &session).is_ok());

    // 插件面正例：自己的目标
    assert!(registry.authorize(MAIN, "com.test.alice", &alice).is_ok());

    // 反例：以他人身份行事 —— 必须拒绝且错误信息点明两侧身份
    let err = registry
        .authorize(MAIN, "com.test.bob", &alice)
        .expect_err("跨插件调用必须被拒绝");
    assert!(
        err.to_string().contains("com.test.alice") && err.to_string().contains("com.test.bob"),
        "错误信息必须点名调用者与目标，实际: {err}"
    );
}

/// 凭证缺失 / 伪造 / 已回收一律拒绝（fail-closed）
#[test]
fn authorize_rejects_missing_forged_and_revoked_credentials() {
    let registry = FrontendChannelRegistry::new();
    let session = registry.issue_loader_session(MAIN).unwrap();
    let token = registry
        .issue_token(MAIN, &session, "com.test.alice")
        .unwrap();

    for credential in ["", "forged", "deadbeef"] {
        let err = registry
            .authorize(MAIN, "com.test.alice", credential)
            .expect_err("无有效凭证必须拒绝");
        assert!(
            err.to_string()
                .contains("Missing or invalid channel credential"),
            "实际: {err}"
        );
    }

    registry.revoke_plugin("com.test.alice");
    assert!(
        registry.authorize(MAIN, "com.test.alice", &token).is_err(),
        "停用回收后的令牌不得再放行"
    );
    // 页面加载（前端重启）后同样失效，但宿主面在重置前仍有效
    assert!(registry.authorize(MAIN, "com.test.alice", &session).is_ok());
    registry.reset(MAIN);
    assert!(registry
        .authorize(MAIN, "com.test.alice", &session)
        .is_err());
}

/// 宿主面命令的身份门（方案 A）：宿主 loader 会话放行
#[test]
fn require_host_identity_accepts_host_loader_session() {
    let registry = FrontendChannelRegistry::new();
    let session = registry.issue_loader_session(MAIN).unwrap();

    registry
        .require_host_identity(MAIN, &session, "plugin_activate")
        .expect("宿主面凭证必须放行宿主面命令");
}

/// 宿主面命令门：缺失 / 伪造凭证一律拒绝，错误信息点名缺口（fail-visible）
#[test]
fn require_host_identity_rejects_missing_and_forged_credentials() {
    let registry = FrontendChannelRegistry::new();

    for credential in ["", "forged"] {
        let err = registry
            .require_host_identity(MAIN, credential, "plugin_activate")
            .expect_err("无宿主面凭证必须拒绝");
        assert!(
            err.to_string()
                .contains("requires the host frontend credential"),
            "错误信息必须点名宿主面凭证缺口，实际: {err}"
        );
    }
}

/// 宿主面命令门与 `authorize` 的关键差别：插件面令牌即使目标是自己也一律拒绝
#[test]
fn require_host_identity_rejects_plugin_token_even_for_self() {
    let registry = FrontendChannelRegistry::new();
    let session = registry.issue_loader_session(MAIN).unwrap();
    let alice = registry
        .issue_token(MAIN, &session, "com.test.alice")
        .unwrap();

    // 对照：authorize 对「自己的目标」放行
    assert!(registry.authorize(MAIN, "com.test.alice", &alice).is_ok());
    // 宿主面门：同一令牌一律拒绝——激活 / 停用 / 审批是宿主职权
    let err = registry
        .require_host_identity(MAIN, &alice, "plugin_activate")
        .expect_err("插件面令牌不得通过宿主面门");
    assert!(
        err.to_string()
            .contains("requires the host frontend credential"),
        "实际: {err}"
    );
}

/// 宿主面命令门同样受 webview 域隔离约束：跨窗口的宿主凭证不可用（fail-closed）
#[test]
fn require_host_identity_rejects_cross_webview_host_credential() {
    let registry = FrontendChannelRegistry::new();
    let main_session = registry.issue_loader_session(MAIN).unwrap();

    let err = registry
        .require_host_identity(TERMINAL, &main_session, "plugin_activate")
        .expect_err("其它窗口的宿主凭证不得通过本窗口的宿主面门");
    assert!(
        err.to_string()
            .contains("requires the host frontend credential"),
        "实际: {err}"
    );
}

/// 停用插件回收其**所有窗口**的令牌，其它插件与宿主密钥不受影响
#[test]
fn revoke_plugin_covers_every_webview_domain() {
    let registry = FrontendChannelRegistry::new();
    let main_session = registry.issue_loader_session(MAIN).unwrap();
    let terminal_session = registry.issue_loader_session(TERMINAL).unwrap();
    let main_token = registry
        .issue_token(MAIN, &main_session, "com.test.a")
        .unwrap();
    let terminal_token = registry
        .issue_token(TERMINAL, &terminal_session, "com.test.a")
        .unwrap();
    let other = registry
        .issue_token(MAIN, &main_session, "com.test.b")
        .unwrap();

    registry.revoke_plugin("com.test.a");

    assert_eq!(
        registry.resolve(MAIN, &main_token),
        None,
        "主窗口令牌必须回收"
    );
    assert_eq!(
        registry.resolve(TERMINAL, &terminal_token),
        None,
        "终端窗口令牌必须回收"
    );
    assert_eq!(
        registry.resolve(MAIN, &other),
        Some(ChannelIdentity::Plugin("com.test.b".into())),
        "其它插件令牌不受影响"
    );
    assert_eq!(
        registry.resolve(MAIN, &main_session),
        Some(ChannelIdentity::Host)
    );
    assert_eq!(
        registry.resolve(TERMINAL, &terminal_session),
        Some(ChannelIdentity::Host),
        "其它窗口的宿主密钥不受影响"
    );
}

#[test]
fn credentials_are_unique_and_high_entropy() {
    let registry = FrontendChannelRegistry::new();
    let session = registry.issue_loader_session(MAIN).unwrap();
    assert_eq!(
        session.len(),
        CREDENTIAL_BYTES * 2,
        "32 字节 → 64 位十六进制"
    );

    let a = registry.issue_token(MAIN, &session, "com.test.a").unwrap();
    let b = registry.issue_token(MAIN, &session, "com.test.b").unwrap();
    assert_ne!(a, b);
    assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
}
