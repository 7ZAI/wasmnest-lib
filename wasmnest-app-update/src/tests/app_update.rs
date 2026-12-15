//! 单元测试面（随 `app_update.rs` 一起自 `wasmnest-wasm-core` 下沉到本 crate）
//!
//! 模块路径 `crate::tests`，私有项可见性不变。
use super::*;
use serde_json::json;

fn source() -> AppUpdateSource {
    resolve_update_source(
        Some(&PluginUpdateDecl {
            provider: UpdateProvider::GithubRelease,
            repo: None,
            tag_prefix: None,
            slug: None,
        }),
        "com.wasmnest.file-transfer",
    )
    .unwrap()
    .unwrap()
}

#[test]
fn default_source_resolves_to_official_repo_and_slug() {
    let s = source();
    assert_eq!(s.repo, DEFAULT_UPDATE_REPO);
    assert_eq!(s.slug, "file-transfer");
    assert_eq!(s.tag_prefix, "file-transfer-");
    assert_eq!(
        s.zip_asset_name("desktop", "0.0.2"),
        "file-transfer-desktop-v0.0.2.zip"
    );
    assert_eq!(
        s.metadata_asset_name("mobile", "0.0.2"),
        "file-transfer-mobile-v0.0.2.json"
    );
}

#[test]
fn custom_source_is_self_certified() {
    let s = resolve_update_source(
        Some(&PluginUpdateDecl {
            provider: UpdateProvider::GithubRelease,
            repo: Some("acme/widgets".to_string()),
            tag_prefix: Some("widgets-release-".to_string()),
            slug: Some("widgets".to_string()),
        }),
        "com.acme.widgets",
    )
    .unwrap()
    .unwrap();
    assert_eq!(s.repo, "acme/widgets");
    assert_eq!(s.tag_prefix, "widgets-release-");
    assert_eq!(s.slug, "widgets");
    assert_eq!(
        parse_release_tag("widgets-release-v1.2.3", &s),
        Some(semver::Version::new(1, 2, 3))
    );
}

#[test]
fn update_source_rejects_unsafe_shapes() {
    let base = PluginUpdateDecl {
        provider: UpdateProvider::GithubRelease,
        repo: None,
        tag_prefix: None,
        slug: None,
    };
    for decl in [
        PluginUpdateDecl {
            repo: Some("https://evil.example/x".to_string()),
            ..base.clone()
        },
        PluginUpdateDecl {
            repo: Some("owner/../name".to_string()),
            ..base.clone()
        },
        PluginUpdateDecl {
            slug: Some("../evil".to_string()),
            ..base.clone()
        },
        PluginUpdateDecl {
            tag_prefix: Some("x/../".to_string()),
            ..base.clone()
        },
    ] {
        assert!(
            resolve_update_source(Some(&decl), "com.wasmnest.x").is_err(),
            "decl must be rejected: {decl:?}"
        );
    }
    // 无声明 = 不参与更新（不是错误）
    assert!(resolve_update_source(None, "com.wasmnest.x")
        .unwrap()
        .is_none());
}

#[test]
fn parse_release_tag_is_strict() {
    let s = source();
    assert_eq!(
        parse_release_tag("file-transfer-v0.0.2", &s),
        Some(semver::Version::new(0, 0, 2))
    );
    assert_eq!(parse_release_tag("bedcode-v0.0.2", &s), None);
    assert_eq!(parse_release_tag("file-transfer-v1", &s), None);
    assert_eq!(parse_release_tag("file-transfer-0.0.2", &s), None);
    assert!(parse_release_tag("file-transfer-v0.0.2-rc.1", &s).is_some());
}

fn release(tag: &str, draft: bool, prerelease: bool, assets: &[(&str, u64)]) -> Value {
    json!({
        "tag_name": tag,
        "draft": draft,
        "prerelease": prerelease,
        "assets": assets.iter().map(|(n, s)| json!({
            "name": n, "browser_download_url": format!("https://example.com/{n}"), "size": s
        })).collect::<Vec<_>>(),
    })
}

#[test]
fn pick_latest_release_takes_highest_version_and_skips_drafts() {
    let releases = json!([
        release("file-transfer-v0.0.1", false, false, &[]),
        release("bedcode-v9.9.9", false, false, &[]),
        release("file-transfer-v0.0.9", true, false, &[]),
        release("file-transfer-v0.0.8", false, true, &[]),
        release(
            "file-transfer-v0.0.3",
            false,
            false,
            &[("file-transfer-desktop-v0.0.3.zip", 123)]
        ),
        release("apps-v1.0.0", false, false, &[]),
    ]);
    let picked = pick_latest_release(&releases, &source()).unwrap();
    assert_eq!(picked.tag, "file-transfer-v0.0.3");
    assert_eq!(picked.version, semver::Version::new(0, 0, 3));
    assert_eq!(picked.assets.len(), 1);
    assert_eq!(picked.assets[0].name, "file-transfer-desktop-v0.0.3.zip");
}

#[test]
fn pick_latest_release_names_slug_when_nothing_matches() {
    let releases = json!([release("bedcode-v0.0.1", false, false, &[])]);
    let err = pick_latest_release(&releases, &source()).unwrap_err();
    assert!(err.to_string().contains("file-transfer"), "实际: {err}");
}

fn metadata(plugin_id: &str, version: &str, end: &str, compat: Value) -> Value {
    let slug = "file-transfer";
    json!({
        "schema": 1,
        "app": slug,
        "end": end,
        "plugin": { "id": plugin_id, "name": "X", "version": version, "pluginType": "full", "rustLibrary": "x" },
        "compat": compat,
        "artifact": { "file": format!("{slug}-{end}-v{version}.zip"), "bytes": 42, "sha256": "a".repeat(64) },
    })
}

#[test]
fn validate_release_metadata_accepts_wellformed_with_compat() {
    let meta = metadata(
        "com.wasmnest.file-transfer",
        "0.0.2",
        "desktop",
        json!({ "hostRuntime": "0.0.1", "mountContract": "1", "sdkVersion": "0.0.1", "witVersion": "0.0.1" }),
    );
    let (zip, sha, bytes, compat) = validate_release_metadata(
        &meta,
        "com.wasmnest.file-transfer",
        "desktop",
        "0.0.2",
        &source(),
    )
    .unwrap();
    assert_eq!(zip, "file-transfer-desktop-v0.0.2.zip");
    assert_eq!(sha, "a".repeat(64));
    assert_eq!(bytes, 42);
    assert_eq!(
        compat,
        Some(CompatInfo {
            host_runtime: "0.0.1".into(),
            mount_contract: "1".into(),
            sdk_version: "0.0.1".into(),
            wit_version: "0.0.1".into(),
        })
    );
}

#[test]
fn validate_release_metadata_allows_missing_compat_as_none() {
    let mut raw = metadata(
        "com.wasmnest.file-transfer",
        "0.0.1",
        "desktop",
        Value::Null,
    );
    raw.as_object_mut().unwrap().remove("compat");
    let (_, _, _, compat) = validate_release_metadata(
        &raw,
        "com.wasmnest.file-transfer",
        "desktop",
        "0.0.1",
        &source(),
    )
    .unwrap();
    assert_eq!(compat, None);
}

#[test]
fn validate_release_metadata_rejects_identity_and_integrity_drift() {
    let base = metadata(
        "com.wasmnest.file-transfer",
        "0.0.2",
        "desktop",
        json!({ "hostRuntime": "0.0.1", "mountContract": "1", "sdkVersion": "0.0.1", "witVersion": "0.0.1" }),
    );
    let s = source();
    let mut m = base.clone();
    m["plugin"]["id"] = json!("com.wasmnest.bedcode");
    assert!(
        validate_release_metadata(&m, "com.wasmnest.file-transfer", "desktop", "0.0.2", &s)
            .is_err()
    );
    let mut m = base.clone();
    m["end"] = json!("mobile");
    assert!(
        validate_release_metadata(&m, "com.wasmnest.file-transfer", "desktop", "0.0.2", &s)
            .is_err()
    );
    assert!(
        validate_release_metadata(&base, "com.wasmnest.file-transfer", "desktop", "0.0.3", &s)
            .is_err()
    );
    let mut m = base.clone();
    m["schema"] = json!(2);
    assert!(
        validate_release_metadata(&m, "com.wasmnest.file-transfer", "desktop", "0.0.2", &s)
            .is_err()
    );
    let mut m = base.clone();
    m["artifact"]["sha256"] = json!("deadbeef");
    assert!(
        validate_release_metadata(&m, "com.wasmnest.file-transfer", "desktop", "0.0.2", &s)
            .is_err()
    );
    let mut m = base.clone();
    m["app"] = json!("bedcode");
    assert!(
        validate_release_metadata(&m, "com.wasmnest.file-transfer", "desktop", "0.0.2", &s)
            .is_err()
    );
}

#[test]
fn validate_download_args_self_certifies() {
    let s = source();
    let (tag, version) = validate_download_args(
        &s,
        "desktop",
        "file-transfer-v0.0.2",
        "file-transfer-desktop-v0.0.2.zip",
        &"a".repeat(64),
    )
    .unwrap();
    assert_eq!(tag, "file-transfer-v0.0.2");
    assert_eq!(version, "0.0.2");
    assert!(validate_download_args(
        &s,
        "desktop",
        "file-transfer-v0.0.2",
        "evil.zip",
        &"a".repeat(64)
    )
    .is_err());
    assert!(validate_download_args(
        &s,
        "desktop",
        "https://evil.example/x.zip",
        "file-transfer-desktop-v0.0.2.zip",
        &"a".repeat(64)
    )
    .is_err());
    assert!(validate_download_args(
        &s,
        "desktop",
        "file-transfer-v0.0.2",
        "file-transfer-desktop-v0.0.2.zip",
        "zz"
    )
    .is_err());
    // 端错位：mobile 资产名不能当 desktop 用
    assert!(validate_download_args(
        &s,
        "desktop",
        "file-transfer-v0.0.2",
        "file-transfer-mobile-v0.0.2.zip",
        &"a".repeat(64)
    )
    .is_err());
}

#[test]
fn version_is_newer_is_strict() {
    assert_eq!(version_is_newer("0.0.2", "0.0.1"), Some(true));
    assert_eq!(version_is_newer("0.0.1", "0.0.1"), Some(false));
    assert_eq!(version_is_newer("0.0.1", "0.0.2"), Some(false));
    assert_eq!(version_is_newer("not-semver", "0.0.1"), None);
}
