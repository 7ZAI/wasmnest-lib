//! 单元测试面（从 `storage.rs` 内联 `mod tests` 抽出）
//!
//! 模块路径与内联形态等价（`storage::tests`），私有项可见性不变。
use super::*;

fn storage() -> Arc<PluginStorage> {
    PluginStorage::test_storage()
}

#[tokio::test]
async fn test_storage_get_set_delete() {
    let storage = storage();

    assert!(storage.get("plugin-1", "key1").await.unwrap().is_none());

    storage
        .set("plugin-1", "key1", serde_json::json!("hello"))
        .await
        .unwrap();
    let val = storage.get("plugin-1", "key1").await.unwrap();
    assert_eq!(val, Some(serde_json::json!("hello")));

    storage
        .set("plugin-1", "key1", serde_json::json!("world"))
        .await
        .unwrap();
    let val = storage.get("plugin-1", "key1").await.unwrap();
    assert_eq!(val, Some(serde_json::json!("world")));

    storage.delete("plugin-1", "key1").await.unwrap();
    assert!(storage.get("plugin-1", "key1").await.unwrap().is_none());
}

#[tokio::test]
async fn test_storage_has_any_tracks_retained_kv() {
    let storage = storage();

    assert!(
        !storage.has_any("plugin-1").await.unwrap(),
        "空表 = 无旧数据"
    );
    storage
        .set("plugin-1", "key1", serde_json::json!("v"))
        .await
        .unwrap();
    assert!(storage.has_any("plugin-1").await.unwrap());
    assert!(
        !storage.has_any("plugin-2").await.unwrap(),
        "判据必须按插件隔离"
    );

    storage.clear_all("plugin-1").await.unwrap();
    assert!(!storage.has_any("plugin-1").await.unwrap());
}

#[tokio::test]
async fn test_storage_isolation() {
    let storage = storage();

    storage
        .set("plugin-a", "key1", serde_json::json!("a"))
        .await
        .unwrap();
    storage
        .set("plugin-b", "key1", serde_json::json!("b"))
        .await
        .unwrap();

    assert_eq!(
        storage.get("plugin-a", "key1").await.unwrap(),
        Some(serde_json::json!("a"))
    );
    assert_eq!(
        storage.get("plugin-b", "key1").await.unwrap(),
        Some(serde_json::json!("b"))
    );

    storage.clear_all("plugin-a").await.unwrap();
    assert!(storage.get("plugin-a", "key1").await.unwrap().is_none());
    assert_eq!(
        storage.get("plugin-b", "key1").await.unwrap(),
        Some(serde_json::json!("b"))
    );
}

#[path = "tests/kv_port_contract.rs"]
mod kv_port_contract;
