//! 单元测试面（从 `manager/validation.rs` 内联 `mod tests` 抽出）
//!
//! 模块路径与内联形态等价（`manager::validation::tests`），私有项可见性不变。
use super::*;

#[test]
fn rust_library_must_be_single_file_stem() {
    for ok in ["bedcode_plugin", "a", "plugin-1"] {
        assert!(
            validate_rust_library_name(ok).is_ok(),
            "{ok:?} 应为合法 stem"
        );
    }
    for bad in [
        "/tmp/evil",
        "../evil",
        "..",
        ".",
        ".hidden",
        "a/b",
        "a\\b",
        "C:evil",
        "a:b",
    ] {
        let err = validate_rust_library_name(bad).expect_err("路径成分必须被拒绝");
        let text = err.to_string();
        assert!(
            text.contains("rustLibrary") && text.contains(&format!("{bad:?}")),
            "错误必须点名字段与取值，got: {text}"
        );
    }
}

#[test]
fn test_valid_ids() {
    for id in [
        "com.wasmnest.bedcode",
        "com.wasmnest.file-transfer",
        "com.wasmnest.ai-chatbox",
        "com.example.plugin",
        "a.b",
        "a1.b2.c3",
        "com.wasmnest.x-1",
    ] {
        assert!(validate_plugin_id(id), "id should be valid: {}", id);
    }
}

#[test]
fn test_invalid_ids() {
    for id in [
        "",                                 // 空
        "noplugin",                         // 单段
        "my-plugin.com",                    // 首段连字符（拒绝）
        "com..wasmnest",                    // 连续点（空段）
        "com.wasmnest.",                    // 尾点
        ".com.wasmnest",                    // 首点
        "Com.WasmNest.X",                   // 大写
        "com.wasmnest.my_plugin",           // 下划线
        "com.wasmnest.-x",                  // 段首连字符
        "com.wasmnest.x-",                  // 段尾连字符
        "com.wasmnest.x y",                 // 空格
        "com.wasmnest.x/y",                 // 路径分隔符
        &"a".repeat(PLUGIN_ID_MAX_LEN + 1), // 超长
    ] {
        assert!(!validate_plugin_id(id), "id should be invalid: {}", id);
    }
}

// `ptyQuota` 区间仲裁的两条用例随判据迁往能力域：
// `wasmnest-pty-engine::plugin_binding::manifest_quota_tests`。内核不再拥有该判据，
// 在此留同名用例只会要求内核继续解释 manifest 字段。

/// 角色维度：`lifecycle` 声明的校验在**加载期**生效
///
/// 正例：缺省与显式 `persistent` 都照常加载（旧产物零迁移）；
/// 反例：`ephemeral` 必须加载期失败并点名缺什么——静默当常驻处理会让作者
/// 以为 worker 已生效，而常驻恰好是 worker 存在理由的反面（线性内存只增不减）。
// 生命周期声明面 = 桌面 manifest 专属（移动 SDK 无 InstanceLifecycle，fork 迁移时随桌面装配面门控）
#[cfg(feature = "desktop-assembly")]
#[test]
fn lifecycle_ephemeral_is_rejected_at_load_persistent_and_absent_pass() {
    let parse = |extra: &str| -> crate::Result<PluginManifest> {
        parse_manifest_json(&format!(
            r#"{{"id":"com.wasmnest.worker","name":"worker","version":"1.0.0","platform":"both"{extra}}}"#
        ))
    };

    assert!(
        parse("").is_ok(),
        "缺省（未声明 lifecycle）= 常驻，既有插件零迁移"
    );
    assert_eq!(
        parse(r#","lifecycle":"persistent""#)
            .expect("显式声明常驻合法")
            .lifecycle,
        crate::manifest::InstanceLifecycle::Persistent
    );

    let err = parse(r#","lifecycle":"ephemeral""#)
        .err()
        .expect("预留形态声明必须加载期显性拒绝");
    let text = err.to_string();
    assert!(
        text.contains("lifecycle") && text.contains("ephemeral") && text.contains("调度机制"),
        "错误必须点名字段、取值与缺口（否则作者无从下手），got: {text}"
    );

    // 非法取值不得回落常驻（serde 反序列化即拒，host 侧根本拿不到 manifest）
    assert!(
        parse(r#","lifecycle":"workerish""#).is_err(),
        "未知 lifecycle 取值必须失败，不得静默当常驻"
    );
}

/// `wasiPreopenDirs` 的归属类别闸门：仅 worker（`lifecycle: ephemeral`）
/// 可声明，主 wasm-app 文件访问一律走宿主 host-fs。
///
/// 正例：无声明（一切现有 manifest）照常加载；
/// 反例：缺省 / 显式 `persistent` 声明 preopen → 加载期显性拒绝并点名 host-fs 替代；
/// `ephemeral` + preopen → 由既有 `validate_lifecycle` 闸门先拒（worker 未实现，
/// 点名调度机制缺口）——两类缺口不许混同。
///
/// 变异判据：把 `validate_preopen_category` 从 `validate_manifest_required` 摘掉，
/// 反例全部转红（preopen 声明会静默进入宿主、按 manifest 预打开目录）。
// 桌面装配面（desktop-assembly）专属：WASI preopen / 角色 `type` 词汇是桌面
// 契约事实（移动 Manifest 无 kind 字段、无 WASI 面——
// 移动形态零 preopen、零角色驱动加载，语义边界）。
#[cfg(feature = "desktop-assembly")]
#[test]
fn wasi_preopen_dirs_on_non_worker_is_rejected_at_load() {
    let parse = |extra: &str| -> crate::Result<PluginManifest> {
        parse_manifest_json(&format!(
            r#"{{"id":"com.wasmnest.po","name":"po","version":"1.0.0","platform":"both"{extra}}}"#
        ))
    };

    // 无声明：既有 manifest 零迁移
    assert!(parse("").is_ok());
    assert!(parse(r#","lifecycle":"persistent""#).is_ok());

    // 缺省 lifecycle（= persistent）声明 preopen → 拒
    let err = parse(r#","wasiPreopenDirs":["${home}/data"]"#)
        .err()
        .expect("persistent manifest declaring preopen must be rejected");
    let text = err.to_string();
    assert!(
        text.contains("wasiPreopenDirs") && text.contains("host-fs") && text.contains("preauth"),
        "错误必须点名字段与替代机制，got: {text}"
    );

    // 显式 persistent 声明 preopen → 同样拒
    assert!(
        parse(r#","lifecycle":"persistent","wasiPreopenDirs":["/x"]"#).is_err(),
        "显式 persistent 声明 preopen 必须拒绝"
    );

    // ephemeral + preopen：由既有 lifecycle 闸门先拒（worker 未实现），
    // 错误指向调度机制缺口而不是 preopen 类别
    let err = parse(r#","lifecycle":"ephemeral","wasiPreopenDirs":["/x"]"#)
        .err()
        .expect("ephemeral manifest must be rejected by the lifecycle gate");
    assert!(
        err.to_string().contains("调度机制"),
        "ephemeral 缺口必须点名调度机制缺口，got: {err}"
    );
}

/// 角色（`type`）的取值域在反序列化期收口：三角色 + 旧拼写别名，
/// 其余一律拒（不回落缺省 L3——那会让「声明了基础服务却被当业务应用装配」
/// 这类错误一路活到运行期）
// 桌面装配面（desktop-assembly）专属：WASI preopen / 角色 `type` 词汇是桌面
// 契约事实（移动 Manifest 无 kind 字段、无 WASI 面——
// 移动形态零 preopen、零角色驱动加载，语义边界）。
#[cfg(feature = "desktop-assembly")]
#[test]
fn manifest_role_spelling_domain_is_closed_at_load() {
    let parse = |kind: &str| -> crate::Result<PluginManifest> {
        parse_manifest_json(&format!(
            r#"{{"id":"com.wasmnest.role","name":"role","version":"1.0.0","platform":"both","type":"{kind}"}}"#
        ))
    };
    assert!(parse("basic-service").is_ok());
    assert!(parse("internal-business").is_ok());
    assert!(parse("business-app").is_ok());
    assert!(
        parse("system").is_ok(),
        "旧拼写（L1）仍按别名解析，旧产物零迁移"
    );
    assert!(parse("application").is_ok(), "旧拼写（L3）仍按别名解析");
    for bad in ["systemm", "internal", "BASIC-SERVICE", ""] {
        assert!(parse(bad).is_err(), "非法角色取值必须加载期失败: {bad:?}");
    }
}

/// `platform` 声明的门禁语义：只放行本端 / 双端，另一端专属声明加载期显性拒绝
///
/// 正例：`"desktop"` 与 `"both"` 均照常加载；
/// 反例：`"mobile"`（仅移动）必须加载期失败并点名字段与可用取值；
/// 异常：缺失（wire 必填，serde 即拒）与未知取值（`"linux"`）都必须失败——
/// 不得回落 `Default` 的 `Both`（回落会把「装错端」从显性拒绝变成静默装载）。
///
/// 变异判据：把 `validate_platform` 从 `validate_manifest_required` 摘掉，
/// `"mobile"` 反例会静默装载成功（转红）；把 enum 的 serde 换成
/// `#[serde(default)]` 后缺失用例转红。
///
/// 命名说明（「自持标识符零端名」，移动纯净锁
/// `mobile_wasm_core_purity_lock.rs` 扫描声明位）：标识符不得含端名，
/// 本端语义放注释与断言，函数名保持端中立。
#[cfg(feature = "desktop-assembly")]
#[test]
fn platform_declaration_must_cover_hosting_end() {
    use crate::manifest::PluginPlatform;
    let parse = |platform: &str| -> crate::Result<PluginManifest> {
        parse_manifest_json(&format!(
            r#"{{"id":"com.wasmnest.plat","name":"plat","version":"1.0.0","platform":"{platform}"}}"#
        ))
    };

    // 正例：本端专属与双端声明都放行
    assert_eq!(
        parse("desktop").expect("desktop 声明").platform,
        PluginPlatform::Desktop
    );
    assert_eq!(
        parse("both").expect("both 声明").platform,
        PluginPlatform::Both
    );

    // 反例：另一端专属 → 显性拒绝，错误点名字段、声明值与可用取值
    let err = parse("mobile").err().expect("仅移动端声明在桌面端必须拒绝");
    let text = err.to_string();
    assert!(
        text.contains("platform") && text.contains("mobile") && text.contains("both"),
        "错误必须点名字段、声明值与可用取值（否则作者无从下手），got: {text}"
    );

    // 异常：缺失字段（wire 必填无缺省，与 id/name/version 同档）与非法取值均在解析期拒绝
    let missing =
        parse_manifest_json(r#"{"id":"com.wasmnest.plat","name":"plat","version":"1.0.0"}"#)
            .err()
            .expect("platform 缺失必须拒绝");
    assert!(
        missing.to_string().contains("platform"),
        "缺失错误必须点名 platform，got: {missing}"
    );
    assert!(
        parse("linux").is_err(),
        "未知 platform 取值必须失败，不得回落缺省"
    );
}

/// `backgroundTransport` opt-in 必须与入站权限位同声明（应用整段运行期对外可达）
///
/// 变异判据：把 `validate_background_transport` 从 `validate_manifest_required`
/// 摘掉，反例全部转红（只有布尔位、没有服务端权限的 manifest 会静默装载，
/// 运行期却拿不到任何端点，作者会以为「声明生效了」）。
#[test]
fn background_transport_requires_inbound_server_permission() {
    let with = |extra: &str| -> crate::Result<PluginManifest> {
        parse_manifest_json(&format!(
            r#"{{"id":"com.wasmnest.srv","name":"srv","version":"1.0.0","platform":"both"{extra}}}"#
        ))
    };

    // 缺省 / 显式 false：既有 manifest 零迁移
    assert!(!with("").expect("未声明").background_transport);
    assert!(
        !with(r#","backgroundTransport":false"#)
            .expect("显式 false")
            .background_transport
    );

    // true + 任一入站权限位 → 放行
    for permission in ["ws:server", "network:http"] {
        let manifest = with(&format!(
            r#","backgroundTransport":true,"permissions":["{permission}"]"#
        ))
        .unwrap_or_else(|e| panic!("{permission} 应放行: {e}"));
        assert!(manifest.background_transport);
    }

    // true 但无入站权限位（只有出站 ws:client / 只有存储 / 空清单）→ 加载期拒绝
    for permissions in [r#"["storage"]"#, r#"["ws:client"]"#, r#"[]"#] {
        let err = with(&format!(
            r#","backgroundTransport":true,"permissions":{permissions}"#
        ))
        .err()
        .unwrap_or_else(|| panic!("backgroundTransport 无入站权限位必须拒绝: {permissions}"));
        let text = err.to_string();
        assert!(
            text.contains("backgroundTransport")
                && text.contains("ws:server")
                && text.contains("network:http"),
            "错误必须点名字段与缺失权限位，got: {text}"
        );
    }

    // 形态非法（非布尔）在反序列化期拒绝，不得静默回落 false
    assert!(
        with(r#","backgroundTransport":"true""#).is_err(),
        "backgroundTransport 只接受布尔值"
    );
}

/// 授权策略档位声明在**加载期显性拒绝**（宿主不得替插件决定业务策略）
///
/// 变异判据：把 `reject_policy_declaration` 从 `parse_manifest_json` 里摘掉，
/// 本条全部转红（这些 manifest 会静默加载成功，档位声明等于没写）。
#[test]
fn policy_declaration_in_manifest_is_rejected_at_load() {
    let with = |extra: &str| {
        parse_manifest_json(&format!(
            r#"{{"id":"com.wasmnest.p","name":"p","version":"1.0.0","platform":"both"{extra}}}"#
        ))
    };

    // 策略味儿键名：命中即拒，不看取值
    for extra in [
        r#","authStrategy":"always_ask""#,
        r#","authPolicies":{"fs":"default"}"#,
        r#","authorizationStrategies":["always_allow"]"#,
        r#","fsStrategy":"always_allow""#,
        r#","networkStrategy":"default""#,
        r#","permissionStrategies":{"fs":"always_ask"}"#,
    ] {
        let err = with(extra)
            .err()
            .unwrap_or_else(|| panic!("策略声明必须被拒绝: {extra}"));
        assert!(
            err.to_string().contains("不得声明授权策略档位"),
            "错误必须说清拒绝理由，got: {err}"
        );
    }

    // 通用键名 + 档位取值：拒（作者确实在声明档位）
    for extra in [
        r#","strategy":"always_ask""#,
        r#","strategies":["default"]"#,
        r#","policy":{"fs":"always_allow"}"#,
    ] {
        assert!(
            with(extra).is_err(),
            "通用键名带档位取值也必须拒绝: {extra}"
        );
    }

    // 嵌套（contributes 内）与一般未知键：前者拒，后者照常加载（老端忽略未知字段的演进约定）
    assert!(
        with(r#","contributes":{"fsStrategy":"always_ask"}"#).is_err(),
        "嵌套位置的策略声明同样是声明档位（只查顶层等于留一条绕过路径）"
    );
    assert!(
        with(r#","retentionPolicy":"default""#).is_ok(),
        "键名不像策略、取值只是碰巧是 default 的声明不得误伤"
    );
    assert!(
        with(r#","sandbox":"isolated""#).is_ok(),
        "退役字段照常加载——本闸门只针对策略档位"
    );
}

/// 档位词汇表与宿主 `AuthStrategy` 同源（词表漂移会让闸门漏挡或误伤）
#[test]
fn tier_vocabulary_matches_host_strategy_values() {
    assert_eq!(
        TIER_VALUES,
        [
            AuthStrategy::AlwaysAsk.as_str(),
            AuthStrategy::Default.as_str(),
            AuthStrategy::AlwaysAllow.as_str()
        ]
    );
}

/// worker 声明的结构面（worker 机制，双端同机制，不随端装配面门控）
///
/// 变异判据：把 `validate_worker_declarations` 从 `validate_manifest_required`
/// 摘掉，重名 / 路径注入 / 空字段形态全部静默装载（转红）——重名会让第二个
/// 声明永远不可达，路径注入可借 `worker/` 前缀逃逸出插件目录。
#[test]
fn worker_declarations_are_structurally_validated() {
    let with = |workers: &str| -> crate::Result<PluginManifest> {
        parse_manifest_json(&format!(
            r#"{{"id":"com.wasmnest.wk","name":"wk","version":"1.0.0","platform":"both","workers":{workers}}}"#
        ))
    };

    // 正例：单一最小条目照常装载（wasmHash 缺省 = 不校验）
    let ok = with(r#"[{"name":"n","file":"n.wasm"}]"#).expect("最小条目合法");
    assert_eq!(ok.workers.len(), 1);
    assert_eq!(ok.workers[0].wasm_hash, "");

    // 反例：name 重复（重名的第二个声明永远不可达）
    let err = with(r#"[{"name":"n","file":"a.wasm"},{"name":"n","file":"b.wasm"}]"#)
        .err()
        .expect("重名必须拒绝");
    assert!(
        err.to_string().contains("重复"),
        "错误必须点名重名，got: {err}"
    );

    // 反例：file 不是「单一普通文件名」（路径注入面，跨平台同一口径）。用
    // serde_json 构造而不是 format! 直拼：`sub\n.wasm` 的反斜杠在 JSON 文本里
    // 必须写成 `\\`，直拼会被解析成换行转义，测的就不是分隔符了。
    //
    // `C:n.wasm` 是必须挡住的一条：它不含任何分隔符，但 `Path::push` 对带
    // prefix 的路径会**整体替换**——`worker/` 前缀被吃掉，文件落到盘符相对
    // 路径上（Windows 专用逃逸面，Linux 上靠 `:` 判据同口径拒绝）。
    for file in [
        "../escape.wasm",
        "sub/n.wasm",
        "sub\\n.wasm",
        "C:n.wasm",
        "C:/abs.wasm",
        ".",
        "..",
    ] {
        let workers = serde_json::json!([{ "name": "n", "file": file }]).to_string();
        let err = with(&workers)
            .err()
            .unwrap_or_else(|| panic!("路径形态 file 必须拒绝: {file}"));
        // 空 file 走「缺 file」判据，其余走「不是单一文件名」
        assert!(
            err.to_string().contains("不是单一文件名") || err.to_string().contains("缺 file"),
            "错误必须点名路径注入面，got: {err}（file={file}）"
        );
    }

    // 正例：文件名里带 `..` 但仍是单一普通段（旧判据 contains("..") 会误杀）
    assert!(
        with(r#"[{"name":"n","file":"a..b.wasm"}]"#).is_ok(),
        "合法文件名 a..b.wasm 不得被路径判据误杀"
    );

    // 反例：空 name / 空 file（结构性必填）
    assert!(
        with(r#"[{"name":"","file":"n.wasm"}]"#).is_err(),
        "空 name 必须拒绝"
    );
    assert!(
        with(r#"[{"name":"n","file":""}]"#).is_err(),
        "空 file 必须拒绝"
    );

    // 反例：条目数超过上限（把宿主资源面交给清单）
    let max = wasmnest_base::constants::PLUGIN_WORKER_DECLARATIONS_MAX;
    let over: Vec<serde_json::Value> = (0..=max)
        .map(|i| serde_json::json!({ "name": format!("w{i}"), "file": format!("w{i}.wasm") }))
        .collect();
    let err = with(&serde_json::json!(over).to_string())
        .err()
        .expect("超上限必须拒绝");
    assert!(
        err.to_string().contains("超过上限"),
        "错误必须点名条目数上限，got: {err}"
    );
}

/// worker wasm 文件存在性在**装载入口**校验（`validate_worker_files`）
///
/// 变异判据：把 loader 的 `validate_worker_files` 接线摘掉，缺文件声明会一路
/// 活到运行期 `submit` 才以「worker 名不存在」暴露——目录扫描时就能确认的事
/// 不该拖到并行调用路径上（fail-visible 提前量）。
#[test]
fn worker_files_must_exist_under_worker_dir() {
    use std::fs;

    let tmp = tempfile::TempDir::new().unwrap();
    let plugin_dir = tmp.path().join("com.wasmnest.wk");
    fs::create_dir_all(plugin_dir.join("worker")).unwrap();
    fs::write(plugin_dir.join("worker").join("n.wasm"), b"wasm").unwrap();

    let manifest = |file: &str| -> PluginManifest {
        parse_manifest_json(&format!(
            r#"{{"id":"com.wasmnest.wk","name":"wk","version":"1.0.0","platform":"both",
                "workers":[{{"name":"n","file":"{file}"}}]}}"#
        ))
        .expect("结构面合法")
    };

    // 正例：worker/n.wasm 在场
    validate_worker_files(&manifest("n.wasm"), &plugin_dir).expect("在场文件放行");

    // 反例：缺文件点名 worker 名、文件名与 worker/ 目录
    let err = validate_worker_files(&manifest("missing.wasm"), &plugin_dir)
        .err()
        .expect("缺文件必须拒绝");
    let text = err.to_string();
    assert!(
        text.contains("workers[n]") && text.contains("missing.wasm") && text.contains("worker/"),
        "错误必须点名 worker 名、文件与 worker/ 目录，got: {text}"
    );

    // 未声明 workers：零迁移（空清单直接放行）
    let bare = parse_manifest_json(
        r#"{"id":"com.wasmnest.wk","name":"wk","version":"1.0.0","platform":"both"}"#,
    )
    .unwrap();
    validate_worker_files(&bare, &plugin_dir).expect("无 worker 声明零影响");
}

#[test]
fn test_dir_binding() {
    assert!(validate_dir_binding(
        "com.wasmnest.bedcode",
        "com.wasmnest.bedcode"
    ));
    // 目录名与 id 不一致：伪造/复制目录
    assert!(!validate_dir_binding(
        "com.wasmnest.evil",
        "com.wasmnest.bedcode"
    ));
    assert!(!validate_dir_binding("session", "com.wasmnest.bedcode"));
}
