use super::validate_external_url;

/// 正例：http / https 放行（含大写 scheme，RFC 3986 scheme 大小写无关）
#[test]
fn allows_http_and_https() {
    for url in [
        "https://github.com/7ZAI/BedCode",
        "http://example.com",
        "HTTPS://EXAMPLE.COM/Path",
        "HtTp://localhost:1420/x?y=1#z",
    ] {
        assert_eq!(
            validate_external_url(url).ok(),
            Some(url),
            "http/https 必须放行：{url}"
        );
    }
}

/// 反例：白名单外的 scheme 一律拒绝——这些正是「打开链接」变成越权读取 / 执行的入口
#[test]
fn rejects_non_allowlisted_schemes() {
    for url in [
        "file:///etc/passwd",
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "ftp://example.com/x",
        "smb://share/x",
        "tauri://localhost",
        "vscode://file/x",
        "intent://scan#Intent;scheme=zxing;end",
        "mailto:a@b.com",
        "tel:+100",
    ] {
        let err = validate_external_url(url)
            .expect_err("白名单外 scheme 必须拒绝")
            .to_string();
        assert!(
            err.contains("open_external_url"),
            "错误必须带操作上下文，got: {err}"
        );
    }
}

/// 边界：非法 scheme 词法（缺首字符 / 非法字符 / 缺冒号 / 冒号后空 / 空串）全拒绝
#[test]
fn rejects_malformed_urls() {
    for url in [
        "",
        "example.com",
        "//example.com",
        "/local/path",
        "1http://example.com", // scheme 不能以数字开头
        "ht tp://example.com", // scheme 内含空格
        "ht+tp://example.com", // '+' 合法于 scheme，但不在白名单
        "http:",               // 冒号后为空
        "://example.com",      // scheme 为空
    ] {
        assert!(
            validate_external_url(url).is_err(),
            "非法 URL 必须拒绝：{url:?}"
        );
    }
}

/// 反例：控制字符走私（含换行的 scheme 拼接攻击）必须拒绝
#[test]
fn rejects_control_character_smuggling() {
    for url in [
        "https://example.com\nX-Injected: 1",
        "java\0script:alert(1)",
        "https://example.com\rmalicious",
    ] {
        assert!(
            validate_external_url(url).is_err(),
            "含控制字符的 URL 必须拒绝：{url:?}"
        );
    }
}

/// 合法字符的 scheme 词法边界（首字符字母、其余可含数字与 + - .）确实走到白名单判定
/// 而不是被词法检查误放行
#[test]
fn scheme_lexical_boundary_reaches_allowlist_check() {
    // 词法合法但不在白名单 → 报的是白名单错误（证明没被词法分支提前放过）
    let err = validate_external_url("a+1-b.c://x")
        .expect_err("应被白名单拒绝")
        .to_string();
    assert!(
        err.contains("allowlist"),
        "合法词法的未知 scheme 应命中白名单分支，got: {err}"
    );
}
