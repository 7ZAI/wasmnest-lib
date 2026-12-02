//! URL 脱敏纯函数用例（能力仓侧第二道防线）

use crate::plugin_binding::redact::{redact_url, redact_urls_in_text};

#[test]
fn redacts_query_values_for_signed_urls() {
    let url = "wss://iat-api.xfyun.cn/v2/iat?host=iat-api.xfyun.cn&date=Wed&authorization=api_key";
    let redacted = redact_url(url);
    assert!(redacted.contains("wss://iat-api.xfyun.cn/v2/iat?"));
    assert!(redacted.contains("host=********"));
    assert!(redacted.contains("date=********"));
    assert!(redacted.contains("authorization=********"));
    assert!(!redacted.contains("api_key"));
}

#[test]
fn redacts_embedded_urls_and_leaves_plain_text() {
    let text = "connect failed (wss://host/path?authorization=secret)";
    let redacted = redact_urls_in_text(text);
    assert!(!redacted.contains("secret"));
    assert!(redacted.contains("wss://host/path?authorization=********"));
    assert_eq!(redact_urls_in_text("plain text"), "plain text");
}

#[test]
fn invalid_urls_use_placeholder() {
    assert_eq!(redact_url("example.com/path"), "<redacted-url>");
    assert_eq!(redact_url("wss://user:pass@/path"), "<redacted-url>");
}
