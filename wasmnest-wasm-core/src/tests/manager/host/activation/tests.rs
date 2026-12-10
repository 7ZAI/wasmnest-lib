use super::*;

// ==================== guest 生命周期门（状态短路判据） ====================

/// 短路门只放开「guest `activate()` 真跑过」的两个状态
///
/// 逐个状态点名，防止后续把 `Error`（激活失败，实例可能未建）或 `Activating`
/// （在途激活）当成可清理态放回 guest 钩子。放回的两个既有故障形态：
/// ① 启动重放卸载对刚创建、从未 activate 的实例调 `export=deactivate` → guest
/// trap（`on_shutdown` 侥幸返回，deactivate 仍炸）；② 先停用撤权、再走卸载 →
/// guest 清理在无权限上下文里执行，报 `permission denied`。
#[test]
fn guest_hooks_run_only_for_initialized_states() {
    assert!(
        guest_lifecycle_runnable(&PluginState::Activated),
        "Activated：guest 已初始化，清理钩子必须执行"
    );
    assert!(
        guest_lifecycle_runnable(&PluginState::Degraded {
            error: "on_startup 失败".into()
        }),
        "Degraded：实例可用，guest 侧状态已建立"
    );
    for not_initialized in [
        PluginState::Loaded,
        PluginState::Activating,
        PluginState::NeedsApproval,
        PluginState::Deactivated,
        PluginState::Error {
            error: "activate 失败".into(),
        },
    ] {
        assert!(
            !guest_lifecycle_runnable(&not_initialized),
            "{not_initialized:?} 状态下 guest 未初始化（或已清理），不得调用钩子"
        );
    }
}

// ==================== 插件名唯一性（用户裁定 ⑨，激活期最终闸门） ====================

fn loaded_plugin(id: &str) -> LoadedPlugin {
    LoadedPlugin {
        manifest: crate::manifest::PluginManifest {
            id: id.to_string(),
            name: id.to_string(),
            version: "1.0.0".to_string(),
            ..Default::default()
        },
        state: PluginState::Activated,
        extension_path: String::new(),
        activated_at: None,
        source: PluginSource::Wasm,
    }
}

fn map_of(entries: Vec<(&str, &str)>) -> std::collections::HashMap<String, LoadedPlugin> {
    // (键, manifest.id)
    entries
        .into_iter()
        .map(|(key, id)| (key.to_string(), loaded_plugin(id)))
        .collect()
}

/// 正常注册表：目标 id 的记录以自身为键 → 无冲突
#[test]
fn duplicate_claim_absent_in_normal_registry() {
    let map = map_of(vec![
        ("com.a.plugin", "com.a.plugin"),
        ("com.b.plugin", "com.b.plugin"),
    ]);
    assert!(find_duplicate_id_claim(&map, "com.a.plugin").is_none());
    assert!(find_duplicate_id_claim(&map, "com.b.plugin").is_none());
}

/// 竞态/异常插入：另一条记录以**其他键**声明了同一 manifest.id → 点名冲突键
#[test]
fn duplicate_claim_detected_on_rogue_insert() {
    let map = map_of(vec![
        ("com.a.plugin", "com.a.plugin"),
        ("rogue-key", "com.a.plugin"), // 冒名记录插在别的键下
    ]);
    assert_eq!(
        find_duplicate_id_claim(&map, "com.a.plugin").as_deref(),
        Some("rogue-key")
    );
    // 目标插件自身（正常键）不构成冲突
    assert!(find_duplicate_id_claim(&map, "rogue-key").is_none());
}

/// 同名不同插件（manifest.id 不同）互不干扰
#[test]
fn duplicate_claim_ignores_distinct_ids() {
    let map = map_of(vec![
        ("com.a.plugin", "com.a.plugin"),
        ("com.b.plugin", "com.b.plugin"),
    ]);
    assert!(find_duplicate_id_claim(&map, "com.nonexistent").is_none());
}

/// 空表：无冲突
#[test]
fn duplicate_claim_absent_in_empty_registry() {
    let map: std::collections::HashMap<String, LoadedPlugin> = std::collections::HashMap::new();
    assert!(find_duplicate_id_claim(&map, "anything").is_none());
}

fn apis(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

/// 改名插件：旧 api 名补齐、新名保留、无重复
#[test]
fn aliases_latest_renamed_plugin_apis() {
    let out = with_api_aliases(
        "com.wasmnest.bedcode",
        &apis(&[
            "com.wasmnest.bedcode.pairing-code-generate",
            "com.wasmnest.bedcode.config-list",
        ]),
    );
    assert_eq!(
        out,
        apis(&[
            "com.wasmnest.bedcode.pairing-code-generate",
            "com.wasmnest.bedcode.config-list",
            "com.wasmnest.session.pairing-code-generate",
            "com.wasmnest.session.config-list",
        ])
    );
}

/// 已在清单里显式声明旧名：去重，不重复登记
#[test]
fn aliases_dedupe_explicit_old_name() {
    let out = with_api_aliases(
        "com.wasmnest.bedcode",
        &apis(&[
            "com.wasmnest.bedcode.trust-list",
            "com.wasmnest.session.trust-list",
        ]),
    );
    assert_eq!(
        out,
        apis(&[
            "com.wasmnest.bedcode.trust-list",
            "com.wasmnest.session.trust-list",
        ]),
        "显式旧名不得重复"
    );
}

/// 未改名插件 / 未知前缀：原样返回，不生成别名
#[test]
fn aliases_off_for_other_plugins() {
    let out = with_api_aliases(
        "com.wasmnest.file-transfer",
        &apis(&["com.wasmnest.file-transfer.list-remote"]),
    );
    assert_eq!(out, apis(&["com.wasmnest.file-transfer.list-remote"]));
    // 前缀必须精确命中改名插件 id（不得把其它 id 误当改名者）
    let out = with_api_aliases(
        "com.wasmnest.bedcode-extra",
        &apis(&["com.wasmnest.bedcode-extra.x"]),
    );
    assert_eq!(out, apis(&["com.wasmnest.bedcode-extra.x"]));
}

/// 空清单：返回空（不生成无意义别名）
#[test]
fn aliases_empty_list_stays_empty() {
    let out = with_api_aliases("com.wasmnest.bedcode", &[]);
    assert!(out.is_empty());
}
