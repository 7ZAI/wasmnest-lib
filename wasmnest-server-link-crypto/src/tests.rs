//! 单元判据：应用策略 / 身份 / 会话 / 过滤器 / 启动装配。

use crate::*;
use base64::Engine;
use std::sync::Mutex;

use wasmnest_base::filter::Direction;

/// 触碰全局应用策略表的测试必须持此锁串行执行：
/// cargo test 同模块用例默认多线程并行，否则策略互踩产生偶发红
static POLICY_LOCK: Mutex<()> = Mutex::new(());

/// 在「指定应用使用某策略」的隔离状态下执行断言，结束后移除该应用策略
fn with_app_policy<T>(owner: &str, policy: EncryptionPolicy, f: impl FnOnce() -> T) -> T {
    let _guard = POLICY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    set_app_policy(owner, policy).expect("测试策略写入失败");
    let out = f();
    remove_app_policy(owner);
    out
}

/// 无属主身份的上下文（宿主自有面 / 未注册路径：没有应用策略 = 明文）
fn mk_ctx<'a>(channel: TrafficChannel, peer: &'a str, route: &'a str) -> FilterContext<'a> {
    FilterContext {
        channel,
        direction: Direction::Inbound,
        peer,
        route,
        owner: "",
        endpoint: "",
        negotiation: "",
        data: b"payload".to_vec(),
        outbound_headers: Vec::new(),
        face: RequestFace::default(),
    }
}

/// 带属主身份的上下文（策略按应用策略裁决；endpoint 只用于日志/错误定位）
fn mk_endpoint_ctx<'a>(
    channel: TrafficChannel,
    peer: &'a str,
    route: &'a str,
    owner: &'a str,
    endpoint: &'a str,
) -> FilterContext<'a> {
    FilterContext {
        owner,
        endpoint,
        ..mk_ctx(channel, peer, route)
    }
}

// ---------- 配置域 ----------

// ---------- 应用策略域 ----------

#[test]
fn unregistered_app_defaults_to_off() {
    let _guard = POLICY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    remove_app_policy("test-default");
    assert_eq!(app_policy("test-default"), EncryptionPolicy::Off);
    assert_eq!(app_policy(""), EncryptionPolicy::Off, "宿主自有面没有应用策略");
}

#[test]
fn app_policy_set_remove_and_snapshot() {
    let _guard = POLICY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let owner = "test-app-policy";
    set_app_policy(owner, EncryptionPolicy::Preferred).unwrap();
    assert_eq!(app_policy(owner), EncryptionPolicy::Preferred);

    let record = app_policies()
        .into_iter()
        .find(|r| r.owner == owner)
        .expect("已登记策略应出现在审计快照中");
    assert_eq!(record.policy, EncryptionPolicy::Preferred);
    // wire 形状是前端接口镜像真源：字段名必须 camelCase
    let json = serde_json::to_value(&record).unwrap();
    assert!(json.get("owner").is_some() && json.get("policy").is_some(), "{json}");

    assert!(remove_app_policy(owner));
    assert_eq!(app_policy(owner), EncryptionPolicy::Off);
    assert!(!remove_app_policy(owner), "未知键回收幂等");
}

#[test]
fn policy_validation_rejects_empty_owner_and_required_without_identity() {
    assert!(validate_app_policy("  ", EncryptionPolicy::Off, true).is_err());
    let err = validate_app_policy("com.example.app", EncryptionPolicy::Required, false)
        .expect_err("无身份时 required 必须失败");
    assert!(err.contains("identity") && err.contains("com.example.app"), "{err}");
    // 无身份：preferred / off 不受阻（它们不要求本端必须能加密）
    assert!(validate_app_policy("p", EncryptionPolicy::Preferred, false).is_ok());
    assert!(validate_app_policy("p", EncryptionPolicy::Required, true).is_ok());
}

#[test]
fn app_policies_db_roundtrip_and_corrupt_fallback() {
    let _guard = POLICY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tempfile::tempdir().unwrap();
    let conn = rusqlite::Connection::open(dir.path().join("test.db")).unwrap();
    conn.execute_batch("CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT, updated_at TEXT);")
        .unwrap();

    remove_app_policy("db-test-a");
    remove_app_policy("db-test-b");
    // 键不存在 → 不加载任何策略
    assert_eq!(load_app_policies_from_db(&conn), 0);

    set_app_policy("db-test-a", EncryptionPolicy::Preferred).unwrap();
    set_app_policy("db-test-b", EncryptionPolicy::Off).unwrap();
    let snapshot = app_policy_snapshot();
    persist_app_policies_to_db(&conn, &snapshot).unwrap();
    remove_app_policy("db-test-a");
    remove_app_policy("db-test-b");
    assert_eq!(load_app_policies_from_db(&conn), 2);
    assert_eq!(app_policy("db-test-a"), EncryptionPolicy::Preferred);
    assert_eq!(app_policy("db-test-b"), EncryptionPolicy::Off);

    // 损坏 JSON → 不加载、不 panic
    conn.execute(
        "INSERT OR REPLACE INTO settings (key, value, updated_at) VALUES (?1, ?2, ?3)",
        rusqlite::params![APP_POLICY_SETTING_KEY, "{not-json", "now"],
    )
    .unwrap();
    assert_eq!(load_app_policies_from_db(&conn), 0);

    // 未知策略值只跳过该条，其余照常（绝不静默当成明文）
    conn.execute(
        "INSERT OR REPLACE INTO settings (key, value, updated_at) VALUES (?1, ?2, ?3)",
        rusqlite::params![
            APP_POLICY_SETTING_KEY,
            r#"{"db-test-a":"preferred","db-test-b":"enabled"}"#,
            "now"
        ],
    )
    .unwrap();
    assert_eq!(load_app_policies_from_db(&conn), 1);
    assert_eq!(app_policy("db-test-a"), EncryptionPolicy::Preferred, "有效条目照常加载");
    assert_eq!(
        app_policy("db-test-b"),
        EncryptionPolicy::Off,
        "非法条目不得被当成明文以外的值"
    );

    remove_app_policy("db-test-a");
    remove_app_policy("db-test-b");
}

// ---------- 身份密钥 ----------

#[test]
fn identity_load_or_create_is_idempotent_and_stable() {
    let dir = tempfile::tempdir().unwrap();

    let first = LinkIdentity::load_or_create(dir.path()).unwrap();
    let fp1 = first.fingerprint().to_string();
    assert_eq!(fp1.len(), 16, "指纹 = SHA-256 前 16 hex");
    assert!(fp1.chars().all(|c| c.is_ascii_hexdigit()));
    // base64 公钥可解码为 32 字节
    let raw = base64::engine::general_purpose::STANDARD
        .decode(first.public_b64())
        .unwrap();
    assert_eq!(raw.len(), 32);

    // 重启模拟：重新加载指纹不变
    let second = LinkIdentity::load_or_create(dir.path()).unwrap();
    assert_eq!(second.fingerprint(), fp1);

    // 私钥文件限属主可读（与 peer-net 身份文件同模式）
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.path().join(IDENTITY_FILE))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "私钥文件必须 0600，实际 {mode:o}");
    }
    // 原子发布的 tmp 必须清理干净
    let leftovers: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .filter(|name| name.to_string_lossy().ends_with(".tmp"))
        .collect();
    assert!(leftovers.is_empty(), "遗留 tmp: {leftovers:?}");
}

/// 并发首启只产生一份身份：所有线程拿到同一指纹（不覆盖既有文件）
#[test]
fn identity_concurrent_first_start_converges() {
    let dir = tempfile::tempdir().unwrap();
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let path = dir.path().to_path_buf();
        let barrier = barrier.clone();
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            LinkIdentity::load_or_create(&path).unwrap().fingerprint().to_string()
        }));
    }
    let fps: Vec<String> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert!(fps.windows(2).all(|p| p[0] == p[1]), "并发首启出现了不同密钥: {fps:?}");
    assert_eq!(LinkIdentity::load_or_create(dir.path()).unwrap().fingerprint(), fps[0]);
}

#[test]
fn identity_corrupt_file_refuses_regeneration() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(IDENTITY_FILE), "{corrupt").unwrap();

    let err = LinkIdentity::load_or_create(dir.path()).unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("corrupt") || msg.contains("refusing"),
        "应明确拒绝重建而非静默换钥: {msg}"
    );
}

#[test]
fn init_identity_is_idempotent_in_process() {
    let dir = tempfile::tempdir().unwrap();
    let fp = init_identity(dir.path()).unwrap().to_string();
    // 同进程二次调用返回既有指纹（不因传入不同目录而换钥）
    let again = init_identity(tempfile::tempdir().unwrap().path()).unwrap();
    assert_eq!(again, fp);
}

// ---------- HKDF 派生 ----------

#[test]
fn http_keys_deterministic_and_direction_isolated() {
    let ikm = [7u8; 32];
    let a = derive_http_traffic_keys(&ikm, "/api/sessions").unwrap();
    let b = derive_http_traffic_keys(&ikm, "/api/sessions").unwrap();
    assert_eq!(a, b, "同输入必须确定（两端各自派生要一致）");
    assert_ne!(a.request, a.response, "方向 info 隔离");

    // salt 参与派生：不同路径不同密钥（防信封跨端点搬运）
    let other = derive_http_traffic_keys(&ikm, "/api/file-tree").unwrap();
    assert_ne!(a.request, other.request);
    assert_ne!(a.response, other.response);
}

/// HTTP 双方向密钥金样向量（变异守卫）
///
/// 固定 IKM `[7u8; 32]` + path `/api/sessions` 锁死派生输出字节：
/// 任何 HKDF info 常量 / salt / 参数改动（如交换 HTTP_INFO_REQUEST ↔
/// HTTP_INFO_RESPONSE）都会改变派生结果。roundtrip 自洽性无法捕获
/// 「方向语义反转」变异（request≠response 仍成立），金样是唯一守卫。
/// 移动端 TS 复刻（linkCrypto.ts）必须逐字节一致——协议兼容锚点。
#[test]
fn http_keys_gold_vector_locked() {
    let ikm = [7u8; 32];
    let keys = derive_http_traffic_keys(&ikm, "/api/sessions").unwrap();
    // 锁死精确字节（协议兼容锚点）
    assert_eq!(
        hex::encode(keys.request),
        "74e1f1abf39df6a1c213ac2b7894264742e7d5d2b9784abb650903807a1b56b2"
    );
    assert_eq!(
        hex::encode(keys.response),
        "1558166c6fcad0bfe92708ae62fbc5a702be7d5e582a2c3d442fdeaa32b83012"
    );
}

/// WS 方向密钥金样向量：锁死 c2s/s2c HKDF 派生输出
///
/// 固定 ikm `[9u8; 64]` + salt，方向 info 常量被交换（变异）时断言失败。
/// 移动端 TS 复刻必须逐字节一致——协议兼容锚点。
#[test]
fn ws_session_ciphers_gold_vector_locked() {
    use wasmnest_crypto_engine::kdf::hkdf_sha256;
    let ikm = [9u8; 64];
    let salt = b"wasmnest-ws-gold-vector".to_vec();
    let c2s = hkdf_sha256(Some(&salt), &ikm, WS_INFO_CLIENT_TO_SERVER, 36).unwrap();
    let s2c = hkdf_sha256(Some(&salt), &ikm, WS_INFO_SERVER_TO_CLIENT, 36).unwrap();
    // 锁死精确字节；c2s ≠ s2c（方向隔离）
    assert_eq!(
        hex::encode(&c2s[..]),
        "464d675c3b83780a77e03a4cc5ed773d396dd99abceb4d92c09b27ca47be86390138c9f1"
    );
    assert_eq!(
        hex::encode(&s2c[..]),
        "5af555217656841d5bf4191cba84710f1b405fd5776cf12a145d7347bf1aee3dddd47c32"
    );
}

// ---------- 链路加密套件解析 ----------

/// 默认套件三算法名都在引擎注册表白名单内（套件与引擎词汇不漂移）
#[test]
fn default_link_suite_algorithms_registered() {
    assert_suite_algorithms_registered(&DEFAULT_LINK_SUITE);
}

/// 缺省（老客户端不携带 suite）→ 默认套件；显式传默认名 → 默认套件
#[test]
fn resolve_link_suite_default_when_absent_or_default_name() {
    // 老客户端不携带 / 空串 → 默认套件（不断流）
    assert_eq!(resolve_link_suite(None).unwrap().name, DEFAULT_LINK_SUITE.name);
    assert_eq!(resolve_link_suite(Some("")).unwrap().name, DEFAULT_LINK_SUITE.name);
    // 新客户端携带默认套件名 → 接受
    assert_eq!(
        resolve_link_suite(Some(DEFAULT_LINK_SUITE.name)).unwrap().name,
        DEFAULT_LINK_SUITE.name
    );
}

/// 未知套件名 → 显式拒绝（fail-visible，不静默降级到默认）
#[test]
fn resolve_link_suite_unknown_rejected() {
    match resolve_link_suite(Some("aes-128-gcm+rsa")) {
        Ok(s) => panic!("未知套件必须拒绝，实际选择: {}", s.name),
        Err(e) => {
            assert!(
                matches!(e, AppError::InvalidInput(_)),
                "未知套件必须 fail-visible，实际: {e}"
            );
            assert!(e.to_string().contains("aes-128-gcm+rsa"), "错误应含套件名: {e}");
        }
    }
}

// ---------- WS 会话加密 ----------

/// 移动端 TS 侧的派生复刻：相同字节序列必须得到相同密钥（跨端兼容锚点）
#[test]
fn ws_handshake_interop_with_client_replication() {
    init_identity(tempfile::tempdir().unwrap().path()).unwrap();
    use wasmnest_crypto_engine::x25519::{x25519_diffie_hellman, x25519_generate};

    let client_eph = x25519_generate();
    let m_ek_b64 = b64_encode(client_eph.public());
    let handshake = derive_ws_session_ciphers(&m_ek_b64).unwrap();

    // 客户端复算：eph-eph ‖ eph-Kd，transcript salt 相同
    let (_, kd_pub_b64) = identity_parts().unwrap();
    let kd_pub: [u8; 32] = b64_decode(&kd_pub_b64).unwrap().try_into().unwrap();
    let s_pub: [u8; 32] = b64_decode(&handshake.server_ek_b64).unwrap().try_into().unwrap();
    let eph_eph = x25519_diffie_hellman(&client_eph, &s_pub).unwrap();
    let auth = x25519_diffie_hellman(&client_eph, &kd_pub).unwrap();
    let mut ikm = [0u8; 64];
    ikm[..32].copy_from_slice(eph_eph.as_bytes());
    ikm[32..].copy_from_slice(auth.as_bytes());
    let salt = [
        WS_TRANSCRIPT_PREFIX,
        m_ek_b64.as_bytes(),
        handshake.server_ek_b64.as_bytes(),
    ]
    .concat();
    let c2s = wasmnest_crypto_engine::kdf::hkdf_sha256(Some(&salt), &ikm, WS_INFO_CLIENT_TO_SERVER, 36).unwrap();
    let s2c = wasmnest_crypto_engine::kdf::hkdf_sha256(Some(&salt), &ikm, WS_INFO_SERVER_TO_CLIENT, 36).unwrap();

    assert_eq!(&c2s[..32], &handshake.ciphers.client_to_server.key);
    assert_eq!(&c2s[32..], &handshake.ciphers.client_to_server.nonce_prefix);
    assert_eq!(&s2c[..32], &handshake.ciphers.server_to_client.key);
    assert_eq!(&s2c[32..], &handshake.ciphers.server_to_client.nonce_prefix);
}

#[test]
fn ws_frame_codec_roundtrip_and_seq_discipline() {
    init_identity(tempfile::tempdir().unwrap().path()).unwrap();
    let client_eph = wasmnest_crypto_engine::x25519::x25519_generate();
    let handshake = derive_ws_session_ciphers(&b64_encode(client_eph.public())).unwrap();

    // 注册前克隆客户端视角的两把方向密钥（容器含私有序号不可整体克隆）
    let c2s_cipher = handshake.ciphers.client_to_server.clone();
    let s2c_cipher = handshake.ciphers.server_to_client.clone();
    ws_register_ciphers("t:1", handshake.ciphers);
    assert!(ws_has_ciphers("t:1"));

    // 客户端侧封帧助手：与移动端 TS 公式一致（c2s 密钥 + Inbound AAD）。
    // 单机测试必须双端模拟：服务端入站解密只认 c2s，拿 s2c 加密的
    // 出站帧回灌必然 AEAD 失败（方向隔离本就是协议设计）。
    let seal_client_text = |seq: u64, channel: &str, text: &str| -> Vec<u8> {
        let sealed = encrypt_ws_payload(
            &c2s_cipher,
            seq,
            text.as_bytes(),
            &ws_aad_for_filter(channel, Direction::Inbound, ORIGIN_TEXT),
        )
        .unwrap();
        serde_json::to_vec(&WsTextEnvelope {
            v: WS_FRAME_VERSION,
            seq,
            n: b64_encode(&sealed.nonce),
            ct: b64_encode(&sealed.ciphertext),
        })
        .unwrap()
    };

    // 文本往返（客户端 → 服务端）
    let control = r#"{"type":"subscribe"}"#;
    let sealed = seal_client_text(0, "ws-terminal", control);
    assert_eq!(ws_decrypt_inbound_text("t:1", "ws-terminal", &sealed).unwrap(), control);

    // 重放上一帧 → seq mismatch 拒绝
    assert!(ws_decrypt_inbound_text("t:1", "ws-terminal", &sealed).is_err());

    // 篡改密文 → 解密失败（合法新序号帧上翻转 ct 末字节）
    let mut tampered: WsTextEnvelope = serde_json::from_slice(&seal_client_text(1, "ws-event", "x")).unwrap();
    let mut ct = b64_decode(&tampered.ct).unwrap();
    let last = ct.len() - 1;
    ct[last] ^= 0xFF;
    tampered.ct = b64_encode(&ct);
    let tampered = serde_json::to_vec(&tampered).unwrap();
    assert!(ws_decrypt_inbound_text("t:1", "ws-event", &tampered).is_err());

    // 二进制往返（客户端 → 服务端；TBv2 输出帧模拟。篡改帧解密失败不推进
    // 接收序号，故此处仍用 seq 1）
    let frame = vec![0xABu8; 37];
    let bin_seq = 1u64;
    let nonce = ws_nonce(&c2s_cipher.nonce_prefix, bin_seq);
    let ciphertext = wasmnest_crypto_engine::aes_gcm::encrypt(
        &c2s_cipher.key,
        &nonce,
        &frame,
        Some(&ws_aad_for_filter("ws-terminal", Direction::Inbound, ORIGIN_BINARY)),
    )
    .unwrap();
    let mut enc = Vec::with_capacity(WS_BINARY_HEADER_LEN + ciphertext.len());
    enc.push(WS_FRAME_VERSION);
    enc.extend_from_slice(&bin_seq.to_be_bytes());
    enc.extend_from_slice(&ciphertext);
    assert_eq!(enc[0], 1, "帧头版本字节");
    assert_eq!(ws_decrypt_inbound_binary("t:1", "ws-terminal", &enc).unwrap(), frame);

    // 服务端出站帧可被持有 s2c 密钥的客户端解开（跨端兼容锚点）
    let outbound = ws_encrypt_outbound_binary("t:1", "ws-terminal", &frame).unwrap();
    let out_seq = u64::from_be_bytes(outbound[1..9].try_into().unwrap());
    let out_plain = wasmnest_crypto_engine::aes_gcm::decrypt(
        &s2c_cipher.key,
        &ws_nonce(&s2c_cipher.nonce_prefix, out_seq),
        &outbound[WS_BINARY_HEADER_LEN..],
        Some(&ws_aad_for_filter("ws-terminal", Direction::Outbound, ORIGIN_BINARY)),
    )
    .unwrap();
    assert_eq!(out_plain, frame);

    ws_remove_ciphers("t:1");
    assert!(!ws_has_ciphers("t:1"), "断连清理后应无密码");
}

/// 应用策略降到 off 后，已协商的 WS 连接仍必须继续加解密
///
/// 回归：过滤器曾按「policy == Off ⇒ 直接放行」短路，应用关闭链路加密后，
/// 存量加密连接的下行密文会被原样投给插件、上行明文会被回给期待密文的客户端。
#[test]
fn encrypted_ws_connection_keeps_crypto_after_policy_off() {
    let _guard = POLICY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    init_identity(tempfile::tempdir().unwrap().path()).unwrap();
    let owner = "com.example.ws-downgrade";
    let peer = "192.168.1.90:9001";
    remove_app_policy(owner);
    ws_remove_ciphers(peer);

    let client_eph = wasmnest_crypto_engine::x25519::x25519_generate();
    let handshake = derive_ws_session_ciphers(&b64_encode(client_eph.public())).unwrap();
    let c2s = handshake.ciphers.client_to_server.clone();
    let s2c = handshake.ciphers.server_to_client.clone();
    ws_register_ciphers(peer, handshake.ciphers);

    // 客户端视角封一帧（c2s，seq 0）
    let sealed = encrypt_ws_payload(
        &c2s,
        0,
        b"hello",
        &ws_aad_for_filter("ws-plugin", Direction::Inbound, ORIGIN_TEXT),
    )
    .unwrap();
    let envelope = serde_json::to_vec(&WsTextEnvelope {
        v: WS_FRAME_VERSION,
        seq: 0,
        n: b64_encode(&sealed.nonce),
        ct: b64_encode(&sealed.ciphertext),
    })
    .unwrap();

    let mut inbound = mk_endpoint_ctx(TrafficChannel::WsPlugin, peer, "text", owner, "wse-1");
    inbound.data = envelope;
    assert_eq!(LinkEncryptionFilter.on_inbound(&mut inbound), Verdict::Continue);
    assert_eq!(inbound.data, b"hello", "策略 off 不得把存量密文直通给插件");

    let mut outbound = mk_endpoint_ctx(TrafficChannel::WsPlugin, peer, "text", owner, "wse-1");
    outbound.direction = Direction::Outbound;
    outbound.data = b"pong".to_vec();
    assert_eq!(LinkEncryptionFilter.on_outbound(&mut outbound), Verdict::Continue);
    assert_ne!(outbound.data, b"pong", "存量加密连接的出站帧仍须加密");
    let out_env: WsTextEnvelope = serde_json::from_slice(&outbound.data).unwrap();
    let opened = wasmnest_crypto_engine::aes_gcm::decrypt(
        &s2c.key,
        &ws_nonce(&s2c.nonce_prefix, out_env.seq),
        &b64_decode(&out_env.ct).unwrap(),
        Some(&ws_aad_for_filter("ws-plugin", Direction::Outbound, ORIGIN_TEXT)),
    )
    .unwrap();
    assert_eq!(opened, b"pong");

    ws_remove_ciphers(peer);
}

// ---------- 过滤器豁免与开关判定 ----------

/// WS AAD 通道字面量只有一份真源（桌面过滤器 ↔ 移动客户端共享常量）
#[test]
fn ws_plugin_channel_literal_matches_filter_channel() {
    assert_eq!(TrafficChannel::WsPlugin.as_str(), WS_PLUGIN_CHANNEL);
}

#[test]
fn loopback_peer_always_exempt() {
    let mut ctx = mk_ctx(TrafficChannel::Http, "127.0.0.1:5000", "/api/plugin/foo");
    assert!(!LinkEncryptionFilter::should_process(&ctx));
    assert_eq!(LinkEncryptionFilter.on_inbound(&mut ctx), Verdict::Continue);
    assert_eq!(ctx.data, b"payload", "豁免流量不得改写");
}

#[test]
fn loopback_peers_exempt_ipv4_and_ipv6() {
    for peer in ["127.0.0.1:51000", "[::1]:51000"] {
        let ctx = mk_ctx(TrafficChannel::Http, peer, "/api/sessions");
        assert!(!LinkEncryptionFilter::should_process(&ctx), "环回 {peer} 应豁免");
        assert!(is_loopback_peer(peer), "WS 升级门禁与过滤器必须同口径");
    }
    assert!(!is_loopback_peer("192.168.1.42:51000"));
    assert!(!is_loopback_peer("unknown"), "无法解析一律按远端（fail-safe）");
}

/// 插件端点通道按应用策略裁决：未登记 = 明文，登记后进入加解密
#[test]
fn ws_plugin_channel_follows_app_policy() {
    let ctx = mk_endpoint_ctx(
        TrafficChannel::WsPlugin,
        "192.168.1.42:5001",
        "text",
        "com.example.plugin",
        "wse-any",
    );
    assert!(!LinkEncryptionFilter::should_process(&ctx), "未设置策略的应用默认明文");
    with_app_policy("com.example.plugin", EncryptionPolicy::Preferred, || {
        assert!(LinkEncryptionFilter::should_process(&ctx));
    });
}

#[test]
fn unparseable_peer_treated_as_remote_fail_safe() {
    with_app_policy("com.example.peer", EncryptionPolicy::Preferred, || {
        let ctx = mk_endpoint_ctx(
            TrafficChannel::Http,
            "unknown",
            "/api/sessions",
            "com.example.peer",
            "http-1",
        );
        assert!(LinkEncryptionFilter::should_process(&ctx));
    });
}

#[test]
fn ws_frame_no_ciphers_fallback_branch() {
    let dir = tempfile::tempdir().unwrap();
    init_identity(dir.path()).unwrap();
    let _guard = POLICY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let owner = "com.example.fallback";
    let peer = "192.168.1.60:5555";
    ws_remove_ciphers(peer);

    // preferred：无密码连接 → 明文放行且不改写
    set_app_policy(owner, EncryptionPolicy::Preferred).unwrap();
    let mut ctx = mk_endpoint_ctx(TrafficChannel::WsPlugin, peer, "text", owner, "wse-fallback");
    assert!(LinkEncryptionFilter::should_process(&ctx));
    assert_eq!(LinkEncryptionFilter.on_inbound(&mut ctx), Verdict::Continue);
    assert_eq!(ctx.data, b"payload", "明文 fallback 不得改写载荷");
    let mut ctx2 = mk_endpoint_ctx(TrafficChannel::WsPlugin, peer, "text", owner, "wse-fallback");
    assert_eq!(LinkEncryptionFilter.on_outbound(&mut ctx2), Verdict::Continue);

    // required：无密码连接 → 双向 fail-closed
    set_app_policy(owner, EncryptionPolicy::Required).unwrap();
    let mut ctx3 = mk_endpoint_ctx(TrafficChannel::WsPlugin, peer, "binary", owner, "wse-fallback");
    match LinkEncryptionFilter.on_inbound(&mut ctx3) {
        Verdict::Reject(msg) => assert!(
            msg.contains("required") && msg.contains("no negotiated session cipher"),
            "拒绝消息应点名策略与缺口: {msg}"
        ),
        other => panic!("期望 Reject，实际: {other:?}"),
    }
    let mut ctx4 = mk_endpoint_ctx(TrafficChannel::WsPlugin, peer, "text", owner, "wse-fallback");
    assert!(matches!(
        LinkEncryptionFilter.on_outbound(&mut ctx4),
        Verdict::Reject(_)
    ));

    remove_app_policy(owner);
}

#[test]
fn auth_and_health_routes_whitelisted_for_http_only() {
    with_app_policy("com.example.whitelist", EncryptionPolicy::Preferred, || {
        for route in ["/api/auth/pairing", "/api/auth/qr-connect", "/health", "/api/health"] {
            let ctx = mk_endpoint_ctx(
                TrafficChannel::Http,
                "192.168.1.50:4444",
                route,
                "com.example.whitelist",
                "http-1",
            );
            assert!(!LinkEncryptionFilter::should_process(&ctx), "白名单路由 {route} 应豁免");
        }
        // 白名单只对 HTTP 生效；WS 帧类别叫 "text"/"binary"，天然不命中前缀
        let ws_ctx = mk_endpoint_ctx(
            TrafficChannel::WsPlugin,
            "192.168.1.50:4444",
            "text",
            "com.example.whitelist",
            "wse-1",
        );
        assert!(LinkEncryptionFilter::should_process(&ws_ctx));
    });
}

#[test]
fn remote_non_whitelisted_processed_when_app_encrypts() {
    with_app_policy("com.example.remote", EncryptionPolicy::Preferred, || {
        let mut http = mk_endpoint_ctx(
            TrafficChannel::Http,
            "192.168.1.50:4444",
            "/api/sessions",
            "com.example.remote",
            "http-1",
        );
        assert!(LinkEncryptionFilter::should_process(&http));
        assert_eq!(LinkEncryptionFilter.on_inbound(&mut http), Verdict::Continue);
        assert_eq!(http.data, b"payload");

        let ws = mk_endpoint_ctx(
            TrafficChannel::WsPlugin,
            "192.168.1.50:4444",
            "text",
            "com.example.remote",
            "wse-1",
        );
        assert!(LinkEncryptionFilter::should_process(&ws));
    });
}

#[test]
fn unconfigured_app_serves_plaintext() {
    let owner = "com.example.unconfigured";
    remove_app_policy(owner);
    let ctx = mk_endpoint_ctx(
        TrafficChannel::Http,
        "192.168.1.50:4444",
        "/api/sessions",
        owner,
        "http-1",
    );
    assert!(!LinkEncryptionFilter::should_process(&ctx));
    // 宿主自有面（无属主）同样没有应用策略 → 明文
    let host_ctx = mk_ctx(TrafficChannel::Http, "192.168.1.50:4444", "/api/sessions");
    assert!(!LinkEncryptionFilter::should_process(&host_ctx));
}

#[test]
fn registration_into_fresh_chain_is_named_and_idempotent_per_instance() {
    // 持锁：防止并行执行的其他用例（sync_registration / update_config 系列）
    // 在同一时刻改动全局链，把本用例的「独立实例不妨碍全局」断言搅黄；
    // 全局链基线读两次做差分断言（而非「不得包含本过滤器」）——并行套件里
    // 兄弟用例可能已把过滤器注册进全局链，绝对断言会误红（flaky：单跑绿、
    // 全量并发红，2026-09-27 全量回归实测）
    let _guard = POLICY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let global_names_before = TrafficFilterChain::global().list_names();
    let chain = TrafficFilterChain::new();
    register_into(&chain);
    assert_eq!(chain.list_names(), vec![FILTER_NAME.to_string()]);
    // 独立实例互不干扰：注册入新链不得改动全局链（含此前的并行注册态）
    let global_names_after = TrafficFilterChain::global().list_names();
    assert_eq!(
        global_names_after, global_names_before,
        "register_into 只作用于自建链，不得触碰全局链"
    );
}

#[test]
fn sync_registration_is_idempotent() {
    // 同名节点重复注册会让链上出现重复项；sync 防护保证幂等
    let _guard = POLICY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let owner = "com.example.sync";
    set_app_policy(owner, EncryptionPolicy::Preferred).unwrap();
    let global = TrafficFilterChain::global();
    let before = global.list_names().len();
    sync_registration();
    sync_registration();
    sync_registration();
    let after = global.list_names().len();
    assert!(
        after <= before + 1,
        "重复 sync_registration 不得累积重复节点: {before} -> {after}"
    );
    remove_app_policy(owner);
}

#[test]
fn identity_corrupt_file_refuses_regeneration_and_keeps_file_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(IDENTITY_FILE), "{corrupt").unwrap();

    let err = LinkIdentity::load_or_create(dir.path()).unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("corrupt") || msg.contains("refusing"),
        "应明确拒绝重建而非静默换钥: {msg}"
    );
    // 拒绝重建后文件内容必须保持原样（未被覆盖为新身份）
    let now = std::fs::read_to_string(dir.path().join(IDENTITY_FILE)).unwrap();
    assert_eq!(now, "{corrupt", "拒绝路径不得改写损坏的身份文件");
}

// ---------- HTTP 协议层 ----------

#[test]
fn negotiation_parsing_accepts_only_v1_pair() {
    assert_eq!(parse_negotiation("v1 QUJD"), Some("QUJD"));
    assert_eq!(parse_negotiation("  v1   QUJD  "), Some("QUJD"), "容忍多余空白");
    assert_eq!(parse_negotiation("v2 QUJD"), None, "未知版本视作未协商");
    assert_eq!(parse_negotiation("v1"), None);
    assert_eq!(parse_negotiation("v1 A B"), None, "多段非法");
    assert_eq!(parse_negotiation("v1 "), None, "空公钥拒绝");
    assert_eq!(parse_negotiation(""), None);
}

#[test]
fn http_codec_roundtrip_and_tamper_rejection() {
    let key = [5u8; 32];
    let aad = http_aad_for_filter(Direction::Inbound, "/api/sessions");
    let plain = br#"{"ok":true,"n":42}"#.to_vec();

    let sealed = encrypt_http_body(&key, &plain, &aad).unwrap();
    assert_eq!(decrypt_http_body(&key, &sealed, &aad).unwrap(), plain);

    // 篡改密文任一字节 → GCM 校验失败
    let mut tampered = sealed.clone();
    let last = sealed.len() - 2; // 收尾引号前的 base64 字符必属 ct 字段
    tampered[last] = if tampered[last] == b'A' { b'B' } else { b'A' };
    assert!(decrypt_http_body(&key, &tampered, &aad).is_err());

    // AAD 不匹配（换路径）→ 拒绝：防信封跨端点搬运
    assert!(decrypt_http_body(&key, &sealed, &http_aad_for_filter(Direction::Inbound, "/other")).is_err());
    // 方向互换 → 拒绝
    assert!(decrypt_http_body(
        &key,
        &sealed,
        &http_aad_for_filter(Direction::Outbound, "/api/sessions")
    )
    .is_err());

    // 版本不符 / nonce 长度不符
    let bad_version = br#"{"v":9,"n":"QUJD","ct":"QUJD"}"#;
    assert!(decrypt_http_body(&key, bad_version, &aad).is_err());
    let bad_nonce = br#"{"v":1,"n":"AAAA","ct":"AAAA"}"#;
    assert!(decrypt_http_body(&key, bad_nonce, &aad).is_err());
    // 非信封 JSON
    assert!(decrypt_http_body(&key, b"plain text", &aad).is_err());
}

#[test]
fn request_key_cache_is_take_once_and_ttl_bounded() {
    let keys = HttpTrafficKeys {
        request: [1u8; 32],
        response: [2u8; 32],
    };
    store_http_keys("peer-a", "EK==", keys.clone());
    // 命中即取走
    assert_eq!(take_http_keys("peer-a", "EK=="), Some(keys.clone()));
    // 二次 miss（一次性）
    assert_eq!(take_http_keys("peer-a", "EK=="), None);

    // TTL 判定纯函数
    let now = Instant::now();
    let fresh = CachedHttpKeys {
        keys: keys.clone(),
        inserted_at: now,
    };
    let stale = CachedHttpKeys {
        keys,
        inserted_at: now - REQUEST_KEY_TTL,
    };
    assert!(!entry_expired(&fresh, now));
    assert!(entry_expired(&stale, now));
}

#[test]
fn request_key_cache_capacity_eviction_guard() {
    // 容量护栏：超 HTTP_KEY_CACHE_MAX 时逐出最早项，map 保持有界
    let keys = HttpTrafficKeys {
        request: [1u8; 32],
        response: [2u8; 32],
    };
    // 逐个写入超过上限的条目（peer 唯一、ek 唯一 → 全命中不同 key）
    for i in 0..(HTTP_KEY_CACHE_MAX + 8) {
        store_http_keys("cap-peer", &format!("EK{i:04}"), keys.clone());
    }
    let size = HTTP_KEY_CACHE.lock().unwrap().len();
    assert!(
        size <= HTTP_KEY_CACHE_MAX,
        "容量护栏失效: {size} > {HTTP_KEY_CACHE_MAX}"
    );
    // 最早写入的条目应已被逐出，最新条目可命中
    assert_eq!(take_http_keys("cap-peer", "EK0000"), None, "最早项应被逐出");
    let last = format!("EK{:04}", HTTP_KEY_CACHE_MAX + 7);
    assert!(take_http_keys("cap-peer", &last).is_some(), "最新条目应可命中");
    // 只清理本测试写入的 key（全表 clear 会污染并行测试）
    {
        let mut map = HTTP_KEY_CACHE.lock().unwrap();
        for i in 0..(HTTP_KEY_CACHE_MAX + 8) {
            map.remove(&cache_key("cap-peer", &format!("EK{i:04}")));
        }
    }
}

#[test]
fn request_key_cache_ttl_sweep_on_store() {
    // store 时顺带清扫过期项（插入时 retain）：先塞一条过期条目，再 store 新条目，
    // 过期条目应被清掉而非占据容量
    let keys = HttpTrafficKeys {
        request: [3u8; 32],
        response: [4u8; 32],
    };
    {
        let mut map = HTTP_KEY_CACHE.lock().unwrap();
        // 只移除本测试可能残留的 key，不动其它测试条目
        map.remove(&cache_key("sweep-peer", "STALE=="));
        map.remove(&cache_key("sweep-peer", "FRESH=="));
        // 手工塞一条已过期条目（inserted_at 回溯超过 TTL）
        map.insert(
            cache_key("sweep-peer", "STALE=="),
            CachedHttpKeys {
                keys: keys.clone(),
                inserted_at: Instant::now() - REQUEST_KEY_TTL - Duration::from_secs(1),
            },
        );
    }
    // store 新条目触发清扫
    store_http_keys("sweep-peer", "FRESH==", keys);
    {
        let mut map = HTTP_KEY_CACHE.lock().unwrap();
        assert!(
            !map.contains_key(&cache_key("sweep-peer", "STALE==")),
            "过期条目应在 store 时被清扫"
        );
        assert!(map.contains_key(&cache_key("sweep-peer", "FRESH==")), "新条目应保留");
        // 只清理本测试写入的 key（全表 clear 会污染并行测试）
        map.remove(&cache_key("sweep-peer", "STALE=="));
        map.remove(&cache_key("sweep-peer", "FRESH=="));
    }
}

#[test]
fn http_full_request_response_cycle_through_filter() {
    let dir = tempfile::tempdir().unwrap();
    init_identity(dir.path()).unwrap();
    let owner = "com.example.cycle";

    with_app_policy(owner, EncryptionPolicy::Preferred, || {
        use wasmnest_crypto_engine::x25519::{x25519_diffie_hellman, x25519_generate};

        // 客户端侧模拟：临时密钥对 + 对 Kd 公钥 ECDH 派生两方向密钥
        let client_eph = x25519_generate();
        let (_, kd_pub_b64) = identity_parts().unwrap();
        let kd_pub: [u8; 32] = b64_decode(&kd_pub_b64).unwrap().try_into().unwrap();
        let shared = x25519_diffie_hellman(&client_eph, &kd_pub).unwrap();
        let keys = derive_http_traffic_keys(shared.as_bytes(), "/api/sessions").unwrap();
        let negotiation = format!("v1 {}", b64_encode(client_eph.public()));

        // ---- 入站：加密请求体 → 过滤器解密为明文 ----
        let req_plain = br#"{"q":"list sessions"}"#.to_vec();
        let req_sealed = encrypt_http_body(
            &keys.request,
            &req_plain,
            &http_aad_for_filter(Direction::Inbound, "/api/sessions"),
        )
        .unwrap();
        let mut inbound = mk_endpoint_ctx(
            TrafficChannel::Http,
            "192.168.1.9:55001",
            "/api/sessions",
            owner,
            "http-1",
        );
        inbound.negotiation = &negotiation;
        inbound.data = req_sealed;
        assert_eq!(LinkEncryptionFilter.on_inbound(&mut inbound), Verdict::Continue);
        assert_eq!(inbound.data, req_plain, "handler 应收到明文");

        // ---- 出站：明文响应 → 过滤器加密 → 客户端用 k_resp 解回 ----
        let resp_plain = br#"{"code":0,"data":[1,2]}"#.to_vec();
        let mut outbound = mk_endpoint_ctx(
            TrafficChannel::Http,
            "192.168.1.9:55001",
            "/api/sessions",
            owner,
            "http-1",
        );
        outbound.direction = Direction::Outbound;
        outbound.negotiation = &negotiation;
        outbound.data = resp_plain.clone();
        assert_eq!(LinkEncryptionFilter.on_outbound(&mut outbound), Verdict::Continue);
        assert_ne!(outbound.data, resp_plain, "响应应已加密");
        // 加密响应必须回协商头标记：客户端据 `X-WasmNest-Crypto: v1`
        // 识别并解密，缺失/值不符会导致客户端误判明文降级（值必须是 "v1"）
        assert_eq!(
            outbound.outbound_headers,
            vec![(NEGOTIATION_HEADER.to_string(), format!("v{PROTOCOL_VERSION}"))],
            "加密响应应注入 X-WasmNest-Crypto: v1 标记头"
        );
        let decrypted = decrypt_http_body(
            &keys.response,
            &outbound.data,
            &http_aad_for_filter(Direction::Outbound, "/api/sessions"),
        )
        .unwrap();
        assert_eq!(decrypted, resp_plain);

        // ---- 缓存一次性：第二个同 peer/ek 响应无密钥可取 → 明文直通 ----
        let mut second = mk_endpoint_ctx(
            TrafficChannel::Http,
            "192.168.1.9:55001",
            "/api/sessions",
            owner,
            "http-1",
        );
        second.direction = Direction::Outbound;
        second.negotiation = &negotiation;
        second.data = b"late".to_vec();
        assert_eq!(LinkEncryptionFilter.on_outbound(&mut second), Verdict::Continue);
        assert_eq!(second.data, b"late");
    });
}

/// `off` = 不要求加密，不是禁止加密：客户端自愿加密时过滤器仍解密/回密
///
/// 移动端只有一个全局链路加密开关，无法预知每个应用在对端宿主的策略；若
/// `off` 拒绝加密请求，开着全局开关的用户会打不开任何 `off` 应用的 HTTP。
/// 这里锁定「自愿加密被接受且成对回密」，同时保留「过滤器不在链上 → 中间件
/// fail-visible 400」那条真正的危险路径。
#[test]
fn http_off_accepts_client_initiated_encryption() {
    let dir = tempfile::tempdir().unwrap();
    init_identity(dir.path()).unwrap();
    let owner = "com.example.off-voluntary";

    with_app_policy(owner, EncryptionPolicy::Off, || {
        use wasmnest_crypto_engine::x25519::{x25519_diffie_hellman, x25519_generate};

        let client_eph = x25519_generate();
        let (_, kd_pub_b64) = identity_parts().unwrap();
        let kd_pub: [u8; 32] = b64_decode(&kd_pub_b64).unwrap().try_into().unwrap();
        let shared = x25519_diffie_hellman(&client_eph, &kd_pub).unwrap();
        let keys = derive_http_traffic_keys(shared.as_bytes(), "/api/sessions").unwrap();
        let negotiation = format!("v1 {}", b64_encode(client_eph.public()));

        let plain = br#"{"q":"off-app"}"#.to_vec();
        let sealed = encrypt_http_body(
            &keys.request,
            &plain,
            &http_aad_for_filter(Direction::Inbound, "/api/sessions"),
        )
        .unwrap();
        let mut inbound = mk_endpoint_ctx(
            TrafficChannel::Http,
            "192.168.1.77:55002",
            "/api/sessions",
            owner,
            "http-1",
        );
        inbound.negotiation = &negotiation;
        inbound.data = sealed;
        assert_eq!(LinkEncryptionFilter.on_inbound(&mut inbound), Verdict::Continue);
        assert_eq!(inbound.data, plain, "off 应用的加密请求仍应解出明文");

        let mut outbound = mk_endpoint_ctx(
            TrafficChannel::Http,
            "192.168.1.77:55002",
            "/api/sessions",
            owner,
            "http-1",
        );
        outbound.direction = Direction::Outbound;
        outbound.negotiation = &negotiation;
        outbound.data = br#"{"code":0}"#.to_vec();
        assert_eq!(LinkEncryptionFilter.on_outbound(&mut outbound), Verdict::Continue);
        assert_eq!(
            outbound.outbound_headers,
            vec![(NEGOTIATION_HEADER.to_string(), format!("v{PROTOCOL_VERSION}"))],
            "自愿加密的请求必须成对回密（否则客户端判降级）"
        );
        let decrypted = decrypt_http_body(
            &keys.response,
            &outbound.data,
            &http_aad_for_filter(Direction::Outbound, "/api/sessions"),
        )
        .unwrap();
        assert_eq!(decrypted, br#"{"code":0}"#);
    });
}

#[test]
fn http_fail_closed_paths() {
    let dir = tempfile::tempdir().unwrap();
    init_identity(dir.path()).unwrap();

    let _guard = POLICY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let owner = "com.example.failclosed";
    set_app_policy(owner, EncryptionPolicy::Required).unwrap();

    // ① required：未协商请求直接拒绝
    let mut no_neg = mk_endpoint_ctx(
        TrafficChannel::Http,
        "192.168.1.9:55002",
        "/api/sessions",
        owner,
        "http-req",
    );
    assert!(matches!(
        LinkEncryptionFilter.on_inbound(&mut no_neg),
        Verdict::Reject(msg) if msg.contains("required")
    ));

    // ② 已协商但载荷损坏 → Reject 且原因含 decrypt failed
    let client_eph = wasmnest_crypto_engine::x25519::x25519_generate();
    let negotiation = format!("v1 {}", b64_encode(client_eph.public()));
    let mut garbage = mk_endpoint_ctx(
        TrafficChannel::Http,
        "192.168.1.9:55003",
        "/api/sessions",
        owner,
        "http-req",
    );
    garbage.negotiation = &negotiation;
    garbage.data = b"definitely-not-an-envelope".to_vec();
    assert!(matches!(
        LinkEncryptionFilter.on_inbound(&mut garbage),
        Verdict::Reject(msg) if msg.contains("decrypt failed")
    ));

    // ③ 非法公钥（非 base64/长度错）→ Reject
    let mut bad_key = mk_endpoint_ctx(
        TrafficChannel::Http,
        "192.168.1.9:55004",
        "/api/sessions",
        owner,
        "http-req",
    );
    bad_key.negotiation = "v1 !!!not-base64!!!";
    bad_key.data = vec![0u8; 16];
    assert!(matches!(
        LinkEncryptionFilter.on_inbound(&mut bad_key),
        Verdict::Reject(_)
    ));

    remove_app_policy(owner);
}

/// GET/HEAD 无请求体协商：空 body + 协商头 → 直接通过并缓存响应密钥，
/// 出站时响应以 k_resp 加密并回标记头（修复：移动端 GET 请求此前无 body
/// 可加密但协商必须成立，否则响应密钥缓存缺失、响应加密失效）
#[test]
fn http_get_with_empty_body_negotiates_and_encrypts_response() {
    let dir = tempfile::tempdir().unwrap();
    init_identity(dir.path()).unwrap();
    let owner = "com.example.get";

    with_app_policy(owner, EncryptionPolicy::Preferred, || {
        use wasmnest_crypto_engine::x25519::{x25519_diffie_hellman, x25519_generate};

        let client_eph = x25519_generate();
        let (_, kd_pub_b64) = identity_parts().unwrap();
        let kd_pub: [u8; 32] = b64_decode(&kd_pub_b64).unwrap().try_into().unwrap();
        let shared = x25519_diffie_hellman(&client_eph, &kd_pub).unwrap();
        let keys = derive_http_traffic_keys(shared.as_bytes(), "/api/sessions").unwrap();
        let negotiation = format!("v1 {}", b64_encode(client_eph.public()));

        // 入站：空 body（GET）→ 通过，不解信封（无载荷可解）
        let mut inbound = mk_endpoint_ctx(
            TrafficChannel::Http,
            "192.168.1.9:55005",
            "/api/sessions",
            owner,
            "http-1",
        );
        inbound.negotiation = &negotiation;
        inbound.data = Vec::new();
        assert_eq!(LinkEncryptionFilter.on_inbound(&mut inbound), Verdict::Continue);
        assert!(inbound.data.is_empty(), "空 body 应原样透传");

        // 出站：响应加密 + 标记头（客户端据头解密）
        let resp_plain = br#"{"code":0,"data":[]}"#.to_vec();
        let mut outbound = mk_endpoint_ctx(
            TrafficChannel::Http,
            "192.168.1.9:55005",
            "/api/sessions",
            owner,
            "http-1",
        );
        outbound.direction = Direction::Outbound;
        outbound.negotiation = &negotiation;
        outbound.data = resp_plain.clone();
        assert_eq!(LinkEncryptionFilter.on_outbound(&mut outbound), Verdict::Continue);
        assert_ne!(outbound.data, resp_plain, "GET 响应应加密");
        assert_eq!(
            outbound.outbound_headers,
            vec![(NEGOTIATION_HEADER.to_string(), format!("v{PROTOCOL_VERSION}"))]
        );
        let decrypted = decrypt_http_body(
            &keys.response,
            &outbound.data,
            &http_aad_for_filter(Direction::Outbound, "/api/sessions"),
        )
        .unwrap();
        assert_eq!(decrypted, resp_plain);
    });
}

// ---------- 加密策略域（宿主下限 + 按应用/端点声明） ----------

/// 策略词表：wire 只认小写字面量，大小写 / 拼写错一律失败（不得静默当明文）
#[test]
fn encryption_policy_parsing_is_strict_and_ordered() {
    assert_eq!(
        serde_json::to_string(&EncryptionPolicy::Required).unwrap(),
        "\"required\""
    );
    assert_eq!(
        serde_json::from_str::<EncryptionPolicy>("\"off\"").unwrap(),
        EncryptionPolicy::Off
    );
    assert!(
        serde_json::from_str::<EncryptionPolicy>("\"REQUIRED\"").is_err(),
        "大小写拼错不得静默通过"
    );
    assert!(serde_json::from_str::<EncryptionPolicy>("\"enabled\"").is_err());

    let err = EncryptionPolicy::parse("plain").unwrap_err().to_string();
    assert!(
        err.contains("plain") && err.contains("required") && err.contains("preferred") && err.contains("off"),
        "错误应点名非法取值与合法取值: {err}"
    );
    assert_eq!(
        EncryptionPolicy::parse(" required ").unwrap(),
        EncryptionPolicy::Required
    );
    // 严格度序：off < preferred < required（日志/展示排序基础）
    assert!(EncryptionPolicy::Off < EncryptionPolicy::Preferred);
    assert!(EncryptionPolicy::Preferred < EncryptionPolicy::Required);
    assert!(!EncryptionPolicy::Required.allows_plaintext());
    assert!(EncryptionPolicy::Preferred.allows_plaintext());
    assert!(EncryptionPolicy::Off.allows_plaintext());
}

/// 应用策略表：登记 / 审计快照 / 回收（全局表，本用例自清）
#[test]
fn app_policy_table_roundtrip_and_purge() {
    let _guard = POLICY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tempfile::tempdir().unwrap();
    init_identity(dir.path()).unwrap();

    remove_app_policy("policy-test");
    remove_app_policy("policy-other");
    set_app_policy("policy-test", EncryptionPolicy::Required).expect("required 允许（身份已就绪）");
    assert_eq!(app_policy("policy-test"), EncryptionPolicy::Required);
    set_app_policy("policy-other", EncryptionPolicy::Preferred).unwrap();
    assert_eq!(app_policy("policy-other"), EncryptionPolicy::Preferred);

    // 审计快照：排序稳定、wire camelCase、每条带 owner/policy
    let records = app_policies();
    let record = records
        .iter()
        .find(|r| r.owner == "policy-test")
        .expect("策略快照缺 policy-test");
    assert_eq!(record.policy, EncryptionPolicy::Required);
    let json = serde_json::to_value(record).expect("策略快照必须可序列化");
    for key in ["owner", "policy"] {
        assert!(json.get(key).is_some(), "策略 wire 缺字段 {key}: {json}");
    }
    assert!(
        records.windows(2).all(|w| w[0].owner <= w[1].owner),
        "快照须按属主稳定排序"
    );

    // 回收只命中本人
    assert!(remove_app_policy("policy-test"));
    assert_eq!(app_policy("policy-test"), EncryptionPolicy::Off);
    assert_eq!(app_policy("policy-other"), EncryptionPolicy::Preferred);
    remove_app_policy("policy-other");
}

/// A/B 共存：同一宿主上 A 应用 required 拒绝明文、B 应用未设置（off）保持明文
#[test]
fn app_required_and_plaintext_traffic_coexist() {
    let _guard = POLICY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tempfile::tempdir().unwrap();
    init_identity(dir.path()).unwrap();
    let owner_a = "com.example.a";
    let owner_b = "com.example.b";
    set_app_policy(owner_a, EncryptionPolicy::Required).expect("required 策略");
    remove_app_policy(owner_b);

    // A：未协商 → 拒绝，文案点名端点 / 属主 / 策略 / 协商头
    let mut a = mk_endpoint_ctx(
        TrafficChannel::Http,
        "192.168.1.9:6001",
        "/api/plugin/com.example.a/secret",
        owner_a,
        "http-req",
    );
    match LinkEncryptionFilter.on_inbound(&mut a) {
        Verdict::Reject(msg) => assert!(
            msg.contains("http-req")
                && msg.contains(owner_a)
                && msg.contains("required")
                && msg.contains(NEGOTIATION_HEADER),
            "拒绝文案须点名端点/属主/策略/协商头: {msg}"
        ),
        other => panic!("required 应用未协商时必须拒绝，实际: {other:?}"),
    }

    // B：off 端点接受明文；客户端自愿加密时照常解密（off = 不要求，不是禁止）
    let mut b = mk_endpoint_ctx(
        TrafficChannel::Http,
        "192.168.1.9:6002",
        "/api/plugin/com.example.b/status",
        owner_b,
        "http-plain",
    );
    assert_eq!(LinkEncryptionFilter.on_inbound(&mut b), Verdict::Continue);
    assert_eq!(b.data, b"payload", "off 端点明文字节不得改写");

    use wasmnest_crypto_engine::x25519::{x25519_diffie_hellman, x25519_generate};
    let client_eph = x25519_generate();
    let (_, kd_pub_b64) = identity_parts().unwrap();
    let kd_pub: [u8; 32] = b64_decode(&kd_pub_b64).unwrap().try_into().unwrap();
    let shared = x25519_diffie_hellman(&client_eph, &kd_pub).unwrap();
    let route = "/api/plugin/com.example.b/status";
    let keys = derive_http_traffic_keys(shared.as_bytes(), route).unwrap();
    let negotiation = format!("v1 {}", b64_encode(client_eph.public()));
    let voluntary = b"off-voluntary".to_vec();
    b.negotiation = &negotiation;
    b.data = encrypt_http_body(
        &keys.request,
        &voluntary,
        &http_aad_for_filter(Direction::Inbound, route),
    )
    .unwrap();
    assert_eq!(LinkEncryptionFilter.on_inbound(&mut b), Verdict::Continue);
    assert_eq!(b.data, voluntary, "off 应用的加密请求仍应解出明文");

    // 出站：上行已缓存响应密钥 → 成对回密（不回密会让客户端判降级）
    let mut b_out = mk_endpoint_ctx(TrafficChannel::Http, "192.168.1.9:6002", route, owner_b, "http-plain");
    b_out.direction = Direction::Outbound;
    b_out.negotiation = &negotiation;
    b_out.data = b"payload".to_vec();
    assert_eq!(LinkEncryptionFilter.on_outbound(&mut b_out), Verdict::Continue);
    assert_eq!(
        b_out.outbound_headers,
        vec![(NEGOTIATION_HEADER.to_string(), format!("v{PROTOCOL_VERSION}"))],
        "自愿加密必须成对回密"
    );
    let decrypted = decrypt_http_body(
        &keys.response,
        &b_out.data,
        &http_aad_for_filter(Direction::Outbound, route),
    )
    .unwrap();
    assert_eq!(decrypted, b"payload");

    remove_app_policy(owner_a);
    remove_app_policy(owner_b);
}

/// WS 应用 required + 未协商连接 → Reject（fail-visible，不降级成明文）
#[test]
fn ws_required_endpoint_rejects_unpaired_connection() {
    let _guard = POLICY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tempfile::tempdir().unwrap();
    init_identity(dir.path()).unwrap();
    let owner = "com.example.ws";
    let peer = "192.168.1.70:7001";
    ws_remove_ciphers(peer);

    set_app_policy(owner, EncryptionPolicy::Required).expect("required 策略");
    let mut inbound = mk_endpoint_ctx(TrafficChannel::WsPlugin, peer, "text", owner, "wse-req");
    match LinkEncryptionFilter.on_inbound(&mut inbound) {
        Verdict::Reject(msg) => assert!(
            msg.contains("wse-req") && msg.contains("required") && msg.contains("no negotiated session cipher"),
            "拒绝文案须点名端点/策略/缺口: {msg}"
        ),
        other => panic!("required 端点无会话密码时必须拒绝，实际: {other:?}"),
    }
    let mut outbound = mk_endpoint_ctx(TrafficChannel::WsPlugin, peer, "binary", owner, "wse-req");
    outbound.direction = Direction::Outbound;
    assert!(matches!(
        LinkEncryptionFilter.on_outbound(&mut outbound),
        Verdict::Reject(_)
    ));

    // 同一应用改为 preferred：无密码连接仍然放行（机会主义）
    set_app_policy(owner, EncryptionPolicy::Preferred).unwrap();
    let mut opt = mk_endpoint_ctx(TrafficChannel::WsPlugin, peer, "text", owner, "wse-req");
    assert_eq!(LinkEncryptionFilter.on_inbound(&mut opt), Verdict::Continue);
    assert_eq!(opt.data, b"payload");

    remove_app_policy(owner);
}

/// 明文放行审计：同一端点只记首次（其余去重），无身份不记
#[test]
fn plaintext_audit_records_first_connection_per_endpoint() {
    assert!(
        note_plaintext_connection("com.example.audit-first", "http-first"),
        "首次明文放行应留痕"
    );
    assert!(
        !note_plaintext_connection("com.example.audit-first", "http-first"),
        "同一端点重复放行应去重（否则逐请求刷日志）"
    );
    assert!(
        note_plaintext_connection("com.example.audit-first", "wse-second"),
        "同一应用的另一端点独立计数"
    );
    assert!(
        !note_plaintext_connection("", "http-first"),
        "无属主身份（宿主自有面）不记端点审计"
    );
    assert!(
        !note_plaintext_connection("com.example.audit-first", ""),
        "无端点身份不记端点审计"
    );
    reset_plaintext_audit();
}

/// 能力查询：按应用策略已支持、身份如实上报
#[test]
fn capabilities_report_supported_policy_surface() {
    let caps = capabilities();
    assert!(caps.app_scoped_policy, "本版本支持按应用设置策略");
    assert_eq!(caps.policies, vec!["required", "preferred", "off"]);
    assert!(caps.key_models.contains(&"paired-http-path-bound"));
    assert!(caps.ws_session, "WS 升级期链路加密已接线，能力查询必须如实上报");
    // 身份可用时指纹随能力一起下发（应用声明 required 前用于确认）
    if let Some(fp) = identity_fingerprint() {
        assert_eq!(caps.identity_fingerprint.as_deref(), Some(fp));
    }
    // wire 形状（serde camelCase）是前端接口镜像真源：多单词字段必须驼峰，
    // 否则前端读 undefined 会误判「宿主不支持按应用策略」
    let json = serde_json::to_value(&caps).expect("能力查询必须可序列化");
    for key in [
        "appScopedPolicy",
        "policies",
        "identityFingerprint",
        "keyModels",
        "wsSession",
    ] {
        assert!(json.get(key).is_some(), "能力查询 wire 缺字段 {key}: {json}");
    }
}

// ---------- 错误边界映射（P0：crypto-engine / link-crypto 错误归域后） ----------

/// 输入非法类 `CryptoError` 落 `AppError::InvalidInput`，文案逐字保留
/// （`Display` = 变体前缀 + detail 原文；改造前 detail 直接就是 `InvalidInput` 载荷）
#[test]
fn crypto_error_maps_to_app_error_by_variant_semantics() {
    let invalid_input_cases = [
        wasmnest_crypto_engine::CryptoError::invalid_key_length("aes-256-gcm: 密钥长度必须为 32 字节，收到 5"),
        wasmnest_crypto_engine::CryptoError::invalid_nonce_length("aes-256-gcm: nonce 长度必须为 12 字节，收到 3"),
        wasmnest_crypto_engine::CryptoError::unsupported_algorithm("未知 AEAD 算法: 'toy'（不在白名单）"),
        wasmnest_crypto_engine::CryptoError::invalid_input("base64 解码失败: invalid symbol"),
    ];
    for err in invalid_input_cases {
        let detail = err.detail().to_string();
        let mapped = crypto_to_app_error(err);
        assert!(
            matches!(mapped, AppError::InvalidInput(_)),
            "输入非法类必须映射到 InvalidInput: {mapped}"
        );
        // 逐字：变体前缀 + 原文 detail（与改造前 AppError::InvalidInput 的 Display 一致）
        assert_eq!(mapped.to_string(), format!("Invalid input: {detail}"));
    }

    let detail = "AES-256-GCM 解密失败: aead::Error";
    let mapped = crypto_to_app_error(wasmnest_crypto_engine::CryptoError::operation_failed(detail));
    assert!(
        matches!(mapped, AppError::Internal(_)),
        "算法执行失败必须映射到 Internal"
    );
    assert_eq!(mapped.to_string(), format!("Internal error: {detail}"));
}

/// `LinkCryptoError` 落 `AppError::Internal`，文案逐字保留
#[test]
fn link_crypto_error_maps_to_app_error_internal_verbatim() {
    // 用协议核心真实错误路径构造（非法 base64 是最稳定的输入侧失败）
    let err = b64_decode("!!!not-base64!!!").expect_err("非法 base64 必须失败");
    let detail = err.to_string();
    let mapped = link_crypto_to_app_error(err);
    assert!(matches!(mapped, AppError::Internal(_)));
    assert_eq!(mapped.to_string(), format!("Internal error: {detail}"));
}

/// rusqlite 错误 → `AppError::Database(String)`：信封语义不变（仍落 host.internal 兜底码）
#[test]
fn db_error_maps_to_string_variant_without_envelope_change() {
    let mapped = db_error(rusqlite::Error::InvalidQuery);
    match &mapped {
        AppError::Database(msg) => assert!(!msg.is_empty(), "Database 必须携带非空文案"),
        other => panic!("rusqlite 错误必须落 Database: {other}"),
    }
    let envelope = serde_json::to_value(&mapped).expect("AppError 必须可序列化");
    assert_eq!(envelope["code"], serde_json::json!("host.internal"));
}

// ---------- 面标记（peer 面加密裁决） ----------

/// 不变量 15（桌面侧测试锁）：peer 面 loopback 流量不得被环回豁免
#[test]
fn peer_face_loopback_is_never_exempt() {
    let mut ctx = mk_ctx(TrafficChannel::Http, "127.0.0.1:54321", "/api/sessions");
    ctx.face = RequestFace::peer_face(Some("node-1".to_string()), false);
    assert!(
        LinkEncryptionFilter::policy_of(&ctx).is_some(),
        "peer 面即使源地址为 loopback 也必须进入加密裁决"
    );
}

/// 测试锁：旧客户端（不发起协商）在 `required` 下被显性判为
/// `encryption-unsupported`，且**没有明文回退**。
///
/// 判据三层同时断言：① 拒绝码是 `encryption-unsupported`（不是笼统的
/// `encryption-required`，也不是无码自由文本）；② 文案点名升级 / 配对出路；
/// ③ 请求体没有被替换成「放行」——`Reject` 而不是 `Continue`。
#[test]
fn required_without_any_negotiation_is_encryption_unsupported() {
    let _guard = POLICY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let owner = "com.example.legacy-client";
    set_app_policy(owner, EncryptionPolicy::Required).unwrap();

    // ① 普通面（LAN 旧客户端直连）：无协商头
    let mut lan = mk_endpoint_ctx(
        TrafficChannel::Http,
        "192.168.1.40:55002",
        "/api/sessions",
        owner,
        "http-req",
    );
    let lan_verdict = LinkEncryptionFilter.on_inbound(&mut lan);
    assert_eq!(
        reason_code(match &lan_verdict {
            Verdict::Reject(reason) => reason,
            other => panic!("required + 无协商必须拒绝，实际 {other:?}"),
        }),
        Some(CODE_ENCRYPTION_UNSUPPORTED),
        "无协商头 = 对端不具备协商能力，拒绝码必须是 encryption-unsupported"
    );

    // ② peer 面（隧道入口的旧客户端）：同样无协商头，同样不得豁免
    let mut peer = mk_endpoint_ctx(
        TrafficChannel::Http,
        "127.0.0.1:54322",
        "/api/sessions",
        owner,
        "http-req",
    );
    peer.face = RequestFace::peer_face(Some("node-legacy".to_string()), false);
    let peer_verdict = LinkEncryptionFilter.on_inbound(&mut peer);
    let peer_reason = match &peer_verdict {
        Verdict::Reject(reason) => reason,
        other => panic!("peer 面 required + 无协商必须拒绝，实际 {other:?}"),
    };
    assert_eq!(reason_code(peer_reason), Some(CODE_ENCRYPTION_UNSUPPORTED));
    // 文案给出路：升级对端 / 先配对（宿主不知道是哪一种，不假装知道）
    let text = peer_reason.to_ascii_lowercase();
    assert!(text.contains("upgrade the peer"), "必须给升级提示: {peer_reason}");
    assert!(text.contains("pair it first"), "未配对客户端也要有出路: {peer_reason}");
    assert!(
        text.contains("plaintext is not accepted"),
        "不得让用户以为可降级: {peer_reason}"
    );
    assert_eq!(peer.data, b"payload".to_vec(), "拒绝路径不得把载荷当明文放行");

    remove_app_policy(owner);
}

/// 测试锁（对照）：**发起过**协商但链路建不起来 → `encryption-required`
///
/// 两类必须分开：旧客户端（无协商）给升级提示，坏协商给「检查链路身份 / 重新
/// 配对」——否则用户会被告知去升级一个已经升级过的对端。
#[test]
fn required_with_broken_negotiation_is_encryption_required() {
    use wasmnest_crypto_engine::x25519::x25519_generate;

    let dir = tempfile::tempdir().unwrap();
    init_identity(dir.path()).unwrap();

    let _guard = POLICY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let owner = "com.example.broken-negotiation";
    set_app_policy(owner, EncryptionPolicy::Required).unwrap();

    // 协商头合法、密钥正常，但信封载荷损坏（对端僵实现 / 中间件改写）
    let client_eph = x25519_generate();
    let negotiation = format!("v1 {}", b64_encode(client_eph.public()));
    let mut ctx = mk_endpoint_ctx(
        TrafficChannel::Http,
        "192.168.1.41:55003",
        "/api/sessions",
        owner,
        "http-req",
    );
    ctx.negotiation = &negotiation;
    ctx.data = b"definitely-not-an-envelope".to_vec();
    let verdict = LinkEncryptionFilter.on_inbound(&mut ctx);
    match verdict {
        Verdict::Reject(reason) => assert_eq!(
            reason_code(&reason),
            Some(CODE_ENCRYPTION_REQUIRED),
            "协商已发起但解密失败应归 encryption-required: {reason}"
        ),
        other => panic!("坏协商必须拒绝，实际 {other:?}"),
    }

    remove_app_policy(owner);
}

/// 不变量 15：peer 面仅保留配对引导白名单，路径穿越不得骗豁免
#[test]
fn peer_face_exempts_pairing_endpoint_only() {
    let face = RequestFace::peer_face(None, true);
    let mut pairing = mk_ctx(TrafficChannel::Http, "127.0.0.1:54321", "/api/auth/pairing");
    pairing.face = face.clone();
    assert!(LinkEncryptionFilter::policy_of(&pairing).is_none());

    for route in ["/api/auth/../plugin/bedcode/task-status", "/api/sessions"] {
        let mut ctx = mk_ctx(TrafficChannel::Http, "127.0.0.1:54321", route);
        ctx.face = face.clone();
        assert!(
            LinkEncryptionFilter::policy_of(&ctx).is_some(),
            "peer 面路径 {route} 不得豁免"
        );
    }
}

/// 回归保护：普通面的 loopback 本地豁免不受面标记改动影响
#[test]
fn ordinary_face_loopback_remains_exempt() {
    let ctx = mk_ctx(TrafficChannel::Http, "127.0.0.1:54321", "/api/sessions");
    assert!(LinkEncryptionFilter::policy_of(&ctx).is_none());
}
