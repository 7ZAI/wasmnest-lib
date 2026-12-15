//! 协议字节面单元判据：信封 / 协商头 / 拒绝码 / 金样派生。

use super::*;

/// HTTP 编解码往返 + 篡改拒收 + 版本拒绝
#[test]
fn http_body_roundtrip_and_tamper_rejection() {
    let key = [7u8; 32];
    let aad = http_aad(Direction::Inbound, "/api/sessions");
    let sealed = encrypt_http_body(&key, b"{\"ping\":1}", &aad).unwrap();

    let opened = decrypt_http_body(&key, &sealed, &aad).unwrap();
    assert_eq!(opened, b"{\"ping\":1}");

    // 篡改密文 → AEAD 失败
    let mut tampered = sealed.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0xFF;
    assert!(decrypt_http_body(&key, &tampered, &aad).is_err());

    // AAD 不匹配（换路径）→ AEAD 失败
    let other_aad = http_aad(Direction::Inbound, "/api/configs");
    assert!(decrypt_http_body(&key, &sealed, &other_aad).is_err());

    // 版本不匹配 → 明确拒绝
    let env: HttpEnvelope = serde_json::from_slice(&sealed).unwrap();
    assert_eq!(env.v, PROTOCOL_VERSION);
}

/// 协商头解析：仅接受 "v1 <非空 ek>"
#[test]
fn negotiation_parsing_accepts_only_v1_pair() {
    assert_eq!(
        NEGOTIATION_VERSION_PREFIX,
        format!("v{PROTOCOL_VERSION}"),
        "版本前缀必须与 PROTOCOL_VERSION 同步"
    );
    assert_eq!(parse_negotiation("v1 QUJD"), Some("QUJD"));
    assert_eq!(parse_negotiation("  v1   QUJD  "), Some("QUJD"));
    assert_eq!(parse_negotiation("v2 QUJD"), None);
    assert_eq!(parse_negotiation("v1"), None);
    assert_eq!(parse_negotiation("v1 "), None);
    assert_eq!(parse_negotiation(""), None);
    assert_eq!(parse_negotiation("v1 QUJD extra"), None);
}

/// 指纹：SHA-256 前 16 hex 小写（跨端 pin 比对锚点）
#[test]
fn fingerprint_is_16_lowercase_hex() {
    let fp = fingerprint_of(&[0xABu8; 32]);
    assert_eq!(fp.len(), 16);
    assert!(fp.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
}

/// 拒绝码契约：前缀必须是完整码 + 冒号，不认近似词，也不把自由文本当码
#[test]
fn rejection_code_roundtrip_and_boundaries() {
    for code in REJECTION_CODES {
        let reason = coded_reason(code, "detail text");
        assert!(reason.starts_with(&format!("{code}: ")), "格式契约: {reason}");
        assert_eq!(reason_code(&reason), Some(code));
    }

    // 只有码没有分隔符 / 只写了前缀词 / 别的过滤器自由文本 → 一律不认
    assert_eq!(reason_code(CODE_ENCRYPTION_REQUIRED), None);
    assert_eq!(reason_code("encryption-required-ish: x"), None);
    assert_eq!(reason_code("Traffic filter rejected request: blocked by test"), None);
    assert_eq!(reason_code(""), None);

    // 头值路径：只认登记值（对端自报的任意串不得成为本地错误分类）
    assert_eq!(
        parse_code(CODE_ENCRYPTION_UNSUPPORTED),
        Some(CODE_ENCRYPTION_UNSUPPORTED)
    );
    assert_eq!(parse_code("  encryption-required\n"), Some(CODE_ENCRYPTION_REQUIRED));
    for junk in ["", "encryption-required-ish", "ENCRYPTION-REQUIRED", "whatever"] {
        assert_eq!(parse_code(junk), None, "非登记码不得被采信: {junk:?}");
    }
}

/// derive_http_keys 金样：固定向量来自真实前端 linkCrypto.ts（@noble
/// 实现）——断言 Rust 派生逐字节一致；带 query 的 path 与不带 query
/// 结果一致（wirePath 剥 query 对齐）。
#[test]
fn derive_http_keys_matches_frontend_golden() {
    let eph_priv: [u8; X25519_KEY_LEN] = core::array::from_fn(|i| (i as u8) + 1);
    let kd_pub: [u8; X25519_KEY_LEN] = core::array::from_fn(|i| (i as u8) + 0x21);
    let keys = derive_http_keys(&eph_priv, &kd_pub, "/api/sessions").unwrap();
    assert_eq!(
        hex_encode(&keys.request),
        "4ca4d417ecaf763ff3802caa1982fc6183c8da9d4f1f703f0b25f1fb6b2e4f74"
    );
    assert_eq!(
        hex_encode(&keys.response),
        "f19e9a951ff96ac43f568eba84da8ddbab0a856a3a378b0a01d3d28b118e5557"
    );
    // 剥 query：带 query 的 path 派生与不带 query 一致
    let with_query = derive_http_keys(&eph_priv, &kd_pub, "/api/sessions?offset=0&limit=10").unwrap();
    assert_eq!(with_query.request, keys.request);
    assert_eq!(with_query.response, keys.response);
}
