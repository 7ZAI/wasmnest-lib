//! connect 语义边界（失败零事件、wss 方案、连接数上限）

use super::scaffold::*;
use super::*;

#[tokio::test]
async fn connect_rejects_non_ws_scheme_and_bad_config() {
    let plugin = test_plugin("scheme");
    let ports: Arc<dyn WsPorts> = FakePorts::with(&[(&plugin, PERMISSION_WS_CLIENT)]);

    // 空 url / 非法 JSON / 非法 header 名：都在握手前失败
    assert!(ws_connect(&ports, &plugin, r#"{"url":"  "}"#).is_err());
    assert!(ws_connect(&ports, &plugin, "not json").is_err());
    assert!(ws_connect(
        &ports,
        &plugin,
        r#"{"url":"ws://127.0.0.1:1/","headers":{"bad header":"x"}}"#
    )
    .is_err());

    // 失败路径不产生连接（表内无本人条目）→ 也无任何事件副作用
    let table = CLIENTS.lock().unwrap();
    assert!(!table.values().any(|e| e.owner == plugin));
}

#[cfg(not(feature = "client-wss"))]
#[tokio::test]
async fn connect_rejects_wss_without_client_wss_feature() {
    let plugin = test_plugin("scheme-reject");
    let ports: Arc<dyn WsPorts> = FakePorts::with(&[(&plugin, PERMISSION_WS_CLIENT)]);
    let err = ws_connect(
        &ports,
        &plugin,
        r#"{"url":"wss://example.com/socket?authorization=secret"}"#,
    )
    .expect_err("wss rejected without feature");
    assert!(err.contains("client-wss"), "拒绝文案应点名缺失 feature：{err}");
    assert!(
        err.contains("expected ws:// or wss://"),
        "拒绝文案应给出允许方案：{err}"
    );
    assert!(!err.contains("secret"), "拒绝文案不得回显 query 值：{err}");
    let table = CLIENTS.lock().unwrap();
    assert!(!table.values().any(|e| e.owner == plugin));
}

#[cfg(feature = "client-wss")]
#[tokio::test]
async fn connect_accepts_wss_scheme_when_client_wss_enabled() {
    let plugin = test_plugin("scheme-accept");
    let ports: Arc<dyn WsPorts> = FakePorts::with(&[(&plugin, PERMISSION_WS_CLIENT)]);
    let err = ws_connect(&ports, &plugin, r#"{"url":"wss://127.0.0.1:1/socket"}"#).expect_err("no server listening");
    assert!(
        !err.contains("scheme not supported"),
        "开启 feature 后 wss 应进入握手，而不是被 scheme 拒绝：{err}"
    );
    assert!(err.contains("handshake"), "失败应发生在握手阶段：{err}");
    let table = CLIENTS.lock().unwrap();
    assert!(!table.values().any(|e| e.owner == plugin));
}

#[tokio::test(flavor = "multi_thread")]
async fn connect_uses_original_url_but_redacts_stored_and_published_urls() {
    use futures_util::StreamExt;
    use tokio::net::TcpListener;
    use tokio_tungstenite::accept_hdr_async;
    use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind local ws server");
    let address = listener.local_addr().expect("local address");
    let (request_tx, request_rx) = tokio::sync::oneshot::channel::<String>();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept ws client");
        let request_tx = request_tx;
        let mut websocket = accept_hdr_async(stream, |request: &Request, response: Response| {
            let _ = request_tx.send(request.uri().to_string());
            Ok::<_, ErrorResponse>(response)
        })
        .await
        .expect("ws handshake");
        let _ = websocket.next().await;
    });

    let plugin = test_plugin("redaction-success");
    let fake_ports = FakePorts::with(&[(&plugin, PERMISSION_WS_CLIENT)]);
    let ports: Arc<dyn WsPorts> = fake_ports.clone();
    let url = format!("ws://alice:password@{address}/socket?token=topsecret&mode=test");
    let handle = ws_connect(&ports, &plugin, &serde_json::json!({ "url": url }).to_string())
        .expect("successful local ws connection");
    let request_uri = request_rx.await.expect("server observed request");
    assert!(
        request_uri.contains("topsecret"),
        "握手必须使用原始 query：{request_uri}"
    );

    let audit_url = CLIENTS
        .lock()
        .expect("clients lock")
        .get(&handle)
        .expect("stored client")
        .url
        .clone();
    let open = fake_ports
        .published()
        .into_iter()
        .find(|(topic, _)| topic == &owned_topic(&plugin, WS_OPEN))
        .expect("ws:open event");
    let event_url = open.1["url"].as_str().expect("event url");
    for visible_url in [&audit_url, event_url] {
        assert!(visible_url.contains("token=********"), "凭据值必须脱敏：{visible_url}");
        for secret in ["alice", "password", "topsecret"] {
            assert!(
                !visible_url.contains(secret),
                "可见 URL 不得泄漏 {secret}：{visible_url}"
            );
        }
    }

    drop_client(&handle);
    server.await.expect("local ws server shutdown");
}

#[tokio::test]
async fn connect_enforces_per_plugin_limit() {
    let plugin = test_plugin("limit");
    let ports: Arc<dyn WsPorts> = FakePorts::with(&[(&plugin, PERMISSION_WS_CLIENT)]);
    // 预置到上限
    for i in 0..PLUGIN_WS_MAX_CONNS_PER_PLUGIN {
        fake_client(&ports, &plugin, &format!("wsc-{plugin}-{i}"), "ws://127.0.0.1:1/");
    }
    let err = ws_connect(&ports, &plugin, r#"{"url":"ws://127.0.0.1:1/"}"#).expect_err("limit");
    assert!(err.contains("connection limit reached"), "got: {err}");
    for i in 0..PLUGIN_WS_MAX_CONNS_PER_PLUGIN {
        drop_client(&format!("wsc-{plugin}-{i}"));
    }
}
