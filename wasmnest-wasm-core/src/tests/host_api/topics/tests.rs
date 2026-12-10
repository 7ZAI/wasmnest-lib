use super::*;
use wasmnest_host_api_core::bus::topic_owner;

#[test]
fn pty_topic_is_owner_private() {
    assert_eq!(pty_event_topic(PTY_EXIT, "com.x"), "com.x::pty:exit");
    assert_eq!(
        topic_owner(&pty_event_topic(PTY_OUTPUT, "com.x")),
        Some("com.x")
    );
}

#[test]
fn ws_topic_is_owner_private() {
    assert_eq!(
        ws_event_topic(WS_CLIENT_CONNECT, "com.y"),
        "com.y::ws:client-connect"
    );
    assert_eq!(
        topic_owner(&ws_event_topic(WS_CLOSE, "com.y")),
        Some("com.y")
    );
}
