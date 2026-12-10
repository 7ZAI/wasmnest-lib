//! 外部 URL 打开闸门（引擎级纯函数）
//!
//! 本模块只保留**无平台依赖**的 scheme 白名单判定：宿主外壳命令与移动宿主共用
//! 同一份判据，防止「打开链接」退化成 `file://` 读取、`javascript:` 执行或任意
//! 外部协议跳板。
//!
//! 平台定位（在系统文件管理器中打开目录并选中目标）依赖 Windows Shell COM /
//! macOS `open -R` / Linux `xdg-open`，属端专属能力，由桌面宿主实现；内核不再
//! 持有定位代码，也不因默认装配面带平台系统库。

/// 允许交系统浏览器打开的 URL scheme 白名单（fail-closed：不在表内一律拒绝）
///
/// 只放 http/https：`file://` 会变成任意本地文件读取入口，`javascript:` / `data:`
/// 会变成脚本执行入口，`smb://` / `ftp://` 等会把「打开链接」变成任意外部协议跳板。
const EXTERNAL_URL_ALLOWED_SCHEMES: [&str; 2] = ["http", "https"];

/// 校验待打开的外部 URL，只放行 http/https
///
/// 存在的理由：宿主外壳命令 `open_external_url` 是前端**唯一**合法的「打开外部链接」
/// 通路（`shell:allow-open` 权限已随前端零资源访问红线撤除，见
/// `capabilities/default.json` 与 `tests/capabilities_lock.rs` 的防回接锁），因此闸门必须
/// 落在宿主侧且**默认拒绝**。
///
/// 拒绝：空串 / 无 `:` / scheme 非法字符（非 `ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`）
/// / scheme 不在白名单 / 冒号后为空 / 含 ASCII 控制字符（防走私）。
pub fn validate_external_url(url: &str) -> crate::Result<&str> {
    let err = |reason: &str| {
        crate::AppError::InvalidInput(format!("open_external_url: {reason}: {url:?}"))
    };

    if url.is_empty() {
        return Err(err("empty url"));
    }
    if url.chars().any(|c| c.is_control()) {
        return Err(err("url contains control characters"));
    }

    let Some((scheme, rest)) = url.split_once(':') else {
        return Err(err("missing scheme separator ':'"));
    };
    if rest.is_empty() {
        return Err(err("nothing after scheme separator"));
    }

    let mut chars = scheme.chars();
    let starts_with_alpha = chars.next().is_some_and(|c| c.is_ascii_alphabetic());
    let rest_is_legal = chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
    if !starts_with_alpha || !rest_is_legal {
        return Err(err("scheme is not a legal RFC 3986 scheme token"));
    }

    if !EXTERNAL_URL_ALLOWED_SCHEMES.contains(&scheme.to_ascii_lowercase().as_str()) {
        return Err(err("scheme not in allowlist (only http/https)"));
    }

    Ok(url)
}

// ==================== Tests ====================

#[cfg(test)]
#[path = "../tests/system/opener/external_url_tests.rs"]
mod external_url_tests;
