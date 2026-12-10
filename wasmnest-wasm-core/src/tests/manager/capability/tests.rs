use super::*;

/// 测试用能力注册表（host_api 测试构造宿主上下文用；host_api 不命名具体类型）
pub(crate) fn test_registry() -> Arc<CapabilityRegistry> {
    Arc::new(CapabilityRegistry::new())
}

#[test]
fn registry_pre_registers_all_host_primitives() {
    let registry = CapabilityRegistry::new();
    for cap in HOST_PRIMITIVE_CAPABILITIES {
        assert!(registry.is_available(cap), "宿主原语能力应预登记: {}", cap);
        assert_eq!(registry.provider_kind(cap), "host");
    }
    assert!(!registry.is_available("nonexistent-cap"));
}

#[test]
fn missing_reports_unknown_capability_names() {
    let registry = CapabilityRegistry::new();
    let missing = registry.missing(&[
        "host-storage".to_string(),
        "no-such-cap".to_string(),
        "another-missing".to_string(),
    ]);
    assert_eq!(missing, vec!["no-such-cap", "another-missing"]);
    assert!(registry.missing(&[]).is_empty());
}

#[test]
fn register_rejects_non_routable_capability() {
    // 可路由性门禁：仅 ROUTABLE_CAPABILITIES 中的能力可被系统组件接管；
    // 未知/未接入路由的能力注册即拒绝（注册了也无人转发，属部署错误）。
    // （实例构造需真实 Store，门禁判定独立于实例，由 is_routable 单测覆盖）
    assert!(is_routable(CAP_HOST_STORAGE));
    // 能力域行的可路由性由该域**自报**决定（内核不再持字面量）。
    // 内核测试二进制不链能力域 ⇒ 自报集为空，故此处只断言「自报即认」；
    // 「自报行真的到场」由宿主侧锁（`tests/mdns_wiring.rs`）断言。
    for route in wasmnest_host_kit::collected_routable_capabilities() {
        assert!(
            is_routable(route.capability),
            "自报能力 {} 必须可路由",
            route.capability
        );
    }
    // auth-policy 仅探测不路由（消费方是宿主中间件，注册为路由提供者
    // 会让任意插件接管认证策略）——register 必须拒绝
    assert!(!is_routable(CAP_AUTH_POLICY));
    assert!(!is_routable("host-bus"));
    assert!(!is_routable("nonexistent-cap"));
}

// ==================== 闭表锁 ====================

/// 每个可路由能力声明的端口位置（相对 `src-tauri/`）
///
/// **为什么表里带路径**：端口由各能力自己声明，宿主无法经类型系统反查「某能力的
/// 转发方法声明在哪」。路径入表后，端口文件改名 / 搬目录 / 删方法，本锁立刻红
/// （而不是等到某个能力路由用例失败）。
///
/// 既定裁决后两种归属并存：`host-storage` 的端口留在宿主内
/// （`host_api/sqlite_ports.rs`），`host-mdns` 的端口仍在能力域 crate
/// （`wasmnest-discovery-engine/src/ports.rs`）——闭表锁按各自真实落点登记。
const ROUTED_CAPABILITY_PORT_SOURCES: &[(&str, &str)] = &[
    (FORWARD_STORAGE, "src/host_api/sqlite_ports.rs"),
    // 能力域行的前缀由该域自报（`wasmnest-discovery-engine::routing::FORWARD_PREFIX`）；
    // 这里的字面量只出现在**本锁自己的登记表**内——「前缀 → 端口文件」是本锁的输入，
    // 不是内核复述的域词汇（域词汇的真源见该 crate 的 `routing.rs`）。
    ("mdns", "../wasmnest-discovery-engine/src/ports.rs"),
];

/// 抽出 `CapabilityTarget` trait 块内声明的方法名
///
/// 闭表的一端是「声明」而非「调用」，Rust 无反射 ⇒ 读源码文本（与
/// `instance_call_model_test` 的结构锁同手法）。块边界取 trait 行到首个列零的
fn capability_target_methods(ctx_src: &str) -> Vec<String> {
    let start = ctx_src
        .find("pub trait CapabilityTarget")
        .expect("CapabilityTarget trait must exist in context/ports.rs");
    let block = &ctx_src[start..];
    let end = block
        .find("\n}\n")
        .expect("CapabilityTarget trait must be closed");
    block[..end]
        .lines()
        .filter_map(|line| line.trim().strip_prefix("fn "))
        .filter_map(|rest| rest.split('(').next())
        .map(|name| name.to_string())
        .collect()
}

/// 统计文本里 `fn <prefix>_` 形态的声明数（能力域端口的转发方法族）
fn count_forward_decls(src: &str, prefix: &str) -> usize {
    src.lines()
        .filter(|line| {
            line.trim()
                .strip_prefix("fn ")
                .map(|rest| rest.starts_with(&format!("forward_{prefix}_")))
                .unwrap_or(false)
        })
        .count()
}

/// 路由表与三层路由方法**同表同步**（闭表锁，双向）
///
/// 「一个能力一组函数」在本仓库是约定，而约定不加锁等于不存在：新增一组
/// 能力时最容易漏掉的正是「能力域端口声明了 `forward_x_*`、但本模块没有对应
/// 转发函数」（或反之）——那时注册表会认为能力可路由，实际调用永远返回
/// `None`，能力**静默**退回宿主原语，没有任何报错。
///
/// 四条判据：
/// 1. 表里每个能力名都在 [`HOST_PRIMITIVE_CAPABILITIES`]（否则依赖检查永远报缺）；
/// 2. 表里每组能力都有导出函数，且导出路径全部可被 `ItemName` 解析
///    （拼错 ⇒ 探测永远不命中 ⇒ 能力静默不可路由）；
/// 3. 表里每个能力前缀在 `CapabilityTarget` 里**不多不少**地有一族方法
///    （少的是调不到的声明，多的是没人转发的方法）；**反向**（方法 → 表）的孤儿
///    判定在宿主侧锁——内核测试二进制看不到自报行（迁移后）；
/// 4. 每个能力域端口里的 `forward_<prefix>_*` 方法数 == 该能力的导出函数数
///    （一条导出对应一条转发方法，少一条即那条原语永远走宿主原语）。
#[test]
fn routable_capabilities_and_forward_methods_stay_in_sync() {
    let table = routable_capabilities();
    assert!(
        !table.is_empty(),
        "routable capability table must not be empty (host-storage is the baseline)"
    );

    for (cap, prefix, exports) in &table {
        // 1. 能力名必须是注册表已登记的宿主原语能力
        assert!(
                HOST_PRIMITIVE_CAPABILITIES.contains(cap),
                "routable capability '{cap}' is not a registered host primitive capability: {HOST_PRIMITIVE_CAPABILITIES:?}"
            );
        assert!(
            !prefix.is_empty(),
            "routable capability '{cap}' declares an empty forward prefix"
        );
        // 2. 导出函数表非空且每条都能解析（探测面据此逐条命中）
        assert!(
            !exports.is_empty(),
            "routable capability '{cap}' declares no export (a provider could never satisfy it)"
        );
        for export in *exports {
            export
                .parse::<wasmtime::component::wit_parser::ItemName>()
                .unwrap_or_else(|e| {
                    panic!("export '{export}' of '{cap}' is not a valid ItemName: {e}")
                });
        }
        // 4. 能力域端口的转发方法族与导出数一一对应
        let (_, port_src) = ROUTED_CAPABILITY_PORT_SOURCES
            .iter()
            .find(|(p, _)| p == prefix)
            .unwrap_or_else(|| {
                panic!(
                    "forward prefix '{prefix}' (capability '{cap}') has no entry in \
                         ROUTED_CAPABILITY_PORT_SOURCES"
                )
            });
        let port_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(port_src);
        let port_text = std::fs::read_to_string(&port_path).unwrap_or_else(|e| {
            panic!("read capability domain ports {}: {e}", port_path.display())
        });
        let decls = count_forward_decls(&port_text, prefix);
        assert_eq!(
            decls,
            exports.len(),
            "capability '{cap}': capability domain ports {} declare {decls} \
                 `forward_{prefix}_*` methods but the routable table lists {} exports",
            port_path.display(),
            exports.len()
        );
    }

    // 3. 提供者窄端口的方法族与表**逐项对应**（不多不少）
    // 端口 trait 住 `host_api/context/ports.rs`（上下文拆成 结构+访问器 / 端口 / 装配 三文件）
    let ctx_path =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/host_api/context/ports.rs");
    let ctx_src = std::fs::read_to_string(&ctx_path)
        .unwrap_or_else(|e| panic!("read {}: {e}", ctx_path.display()));
    let methods = capability_target_methods(&ctx_src);
    for (_, prefix, exports) in &table {
        let marker = format!("{prefix}_");
        let declared: Vec<&String> = methods.iter().filter(|m| m.starts_with(&marker)).collect();
        assert_eq!(
            declared.len(),
            exports.len(),
            "CapabilityTarget declares {declared:?} for forward prefix '{prefix}' but the \
                 routable table lists {} exports — one method per exported function, no more",
            exports.len()
        );
    }
    // 反向（方法 → 表）**不在此处**：内核测试二进制不链能力域 ⇒ 自报行为空，
    // `mdns_*` 方法族会被误判成「无主孤儿」。该方向由宿主侧对偶锁断言
    // （`src-tauri/src/plugin/mdns.rs` 的
    // `mdns_target_method_family_matches_the_self_reported_exports`——那里自报行全在场）。
    assert!(
        !methods.is_empty(),
        "CapabilityTarget 至少应声明内建行（storage）的方法族（trait 扫描失配即红）"
    );
}

/// 调用面词汇（内核经 `contract::export_item_in(MDNS_PACKAGE, "host-mdns", …)` 派生，wasm 编译期
/// 具名，机制）与域自报词汇（`wasmnest-discovery-engine::routing::EXPORTS` 的字面量）
/// 必须**逐字一致**
///
/// 两处并存的原因见本文件 `host-mdns` 导出表的文档：探测表归域（词汇真源），
/// 调用面留内核（`OpKind::export` 必须编译期具名）。值是同一组字符串 ⇒ 必须有锁，
/// 否则域侧改接口（如 `is-advertising` 改名）后探测永远不命中，WASM 提供者被静默忽略。
///
/// **两侧抽取形态不同**（版本化后必然如此）：域侧是 const 字面量（`inventory` 静态
/// 自报要求编译期常量），内核侧是运行期派生调用。故本锁抽「函数名」两侧对齐后再
/// **值层逐字比对**——只比函数名会漏掉版本漂移（域侧与内核侧各持一份字面量 /
/// 派生值，版本不等时函数名相同、值不等，而值不等正是运行期探测恒 None 的原因）。
#[test]
fn mdns_call_surface_names_match_the_domain_self_report() {
    let kernel_src = std::fs::read_to_string(
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/manager/host/owner.rs"),
    )
    .expect("读调用面所在文件（owner.rs 的 OpKind::export 分支）");
    let kernel_src = format!(
        "{kernel_src}\n{}",
        std::fs::read_to_string(
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/manager/capability.rs"),
        )
        .expect("读本文件（探测表派生点）")
    );
    let domain_src = std::fs::read_to_string(
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../wasmnest-discovery-engine/src/routing.rs"),
    )
    .expect("读域侧路由词汇 routing.rs");

    let kernel_funcs = derived_export_funcs(&kernel_src);
    let domain_funcs = domain_export_funcs(&domain_src);
    assert_eq!(
        domain_funcs.len(),
        5,
        "域自报的 host-mdns 导出表应为 5 条，实际 {domain_funcs:?}（锁自身失效即红）"
    );
    assert_eq!(
        kernel_funcs, domain_funcs,
        "内核调用面的 host-mdns 函数名与域自报词汇不一致"
    );

    // 值层逐字：内核派生值必须与域侧字面量完全相等（含版本后缀）
    let domain_values = export_literals(&domain_src);
    let kernel_values: Vec<String> = kernel_funcs
        .iter()
        .map(|func| {
            crate::contract::export_item_in(crate::contract::MDNS_PACKAGE, "host-mdns", func)
                .to_string()
        })
        .collect();
    let mut domain_sorted = domain_values.clone();
    domain_sorted.sort();
    let mut kernel_sorted = kernel_values.clone();
    kernel_sorted.sort();
    assert_eq!(
        kernel_sorted, domain_sorted,
        "内核派生的 host-mdns 导出名与域自报字面量不一致（版本后缀漂移？）"
    );
}

/// 抽出源码里**未转义**的 host-mdns 导出名字面量（去重排序）
///
/// 匹配前缀 `wasmnest:mdns/host-mdns.`（拆包后 host-mdns 属能力域包）对**有版本 /
/// 无版本**两种形态都成立
/// （版本在末尾），故本抽取对版本位置变化免疫；版本一致性由值层比对与
/// `wit_package_version_lock.rs` 负责。
///
/// 两条排除规则：转义形态（下面的模式串 `\"…`）与文档里带引号的模式串（`"…`）
/// 都不算——否则锁会把自己的模式串当成一条词汇（两条都踩过）。
fn export_literals(src: &str) -> Vec<&str> {
    let mut out: Vec<&str> = src
        .match_indices("\"wasmnest:mdns/host-mdns.")
        .filter(|(idx, _)| !src[..*idx].ends_with('\\'))
        .filter_map(|(idx, _)| {
            let rest = &src[idx + 1..];
            rest.find('"').map(|end| &rest[..end])
        })
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// 抽源码里 `export_item_in(<pkg>, "host-mdns", "<func>")` 形态的函数名（去重排序）
///
/// **逐行跳过注释**（`//` / `///` / `//!` 开头）：文档里的示例形态（如
/// `"<func>"` 占位）不是词汇，不排掉锁会把自己的文档当成一条导出名。
fn derived_export_funcs(src: &str) -> Vec<String> {
    let code: String = src
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    let mut out: Vec<String> = Vec::new();
    // 按 **调用** 解析而不是按形如 `"host-mdns", "` 的同行字面量匹配：
    // rustfmt 会把超长行折成多行调用（参数各占一行），同行 needle 会让本锁
    // 在纯格式化后误报「词汇缺失」——2026-11-09 审核 2.2 的 fmt 修复实测踩到。
    let mut rest = code.as_str();
    while let Some(idx) = rest.find("export_item") {
        let tail = &rest[idx..];
        let Some(open) = tail.find('(') else {
            rest = &tail[1..];
            continue;
        };
        let after_open = &tail[open + 1..];
        let Some(close) = after_open.find(')') else {
            rest = after_open;
            continue;
        };
        let lits = quoted_literals(&after_open[..close]);
        // [iface, func]：接口名是 `export_item` 的第一参、`export_item_in` 的第二参；
        // 包常量不是字面量，故两种形态下「倒数第二个字面量 = 接口名」恒成立。
        if lits.len() >= 2 && lits[lits.len() - 2] == "host-mdns" {
            out.push(lits[lits.len() - 1].clone());
        }
        rest = &after_open[close..];
    }
    out.sort();
    out.dedup();
    out
}

/// 抽一段源码里的字符串字面量（不处理转义：本锁只读接口 / 函数名词汇）
fn quoted_literals(src: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = src;
    while let Some(start) = rest.find('"') {
        let after = &rest[start + 1..];
        let Some(end) = after.find('"') else {
            break;
        };
        out.push(after[..end].to_string());
        rest = &after[end + 1..];
    }
    out
}

/// 抽源码里 host-mdns 导出名字面量里的**函数名**段（`.` 之后、`@` 之前）
fn domain_export_funcs(src: &str) -> Vec<String> {
    let mut out: Vec<String> = export_literals(src)
        .into_iter()
        .map(|lit| {
            // 先剥版本段（`…browse@<version>` → `…browse`），再取点号后的函数名；
            // 顺序反了会被版本的点号（`0.2.0`）切成 `0`
            let without_version = lit.split('@').next().expect("字面量非空");
            without_version
                .rsplit('.')
                .next()
                .expect("字面量含函数名")
                .to_string()
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

/// 路由表本身的三条不变量（表形态漂移的自检）
#[test]
fn routable_table_entries_are_well_formed() {
    let table = routable_capabilities();
    // 能力名不重复（重复项会让 `is_routable` 与探测表语义含糊；自报重复即装配错误，
    // 本处不静默去重——见 host-kit `route` 模块文档）
    let mut names: Vec<&str> = table.iter().map(|(cap, _, _)| *cap).collect();
    let before = names.len();
    names.sort_unstable();
    names.dedup();
    assert_eq!(
        names.len(),
        before,
        "duplicate capability in routable table: {names:?}"
    );

    // 前缀不重复：两个能力共用一个前缀 ⇒ 方法族混在一起，闭表锁的前缀判据失效
    let mut prefixes: Vec<&str> = table.iter().map(|(_, prefix, _)| *prefix).collect();
    let before = prefixes.len();
    prefixes.sort_unstable();
    prefixes.dedup();
    assert_eq!(
        prefixes.len(),
        before,
        "two routable capabilities share one forward prefix: {prefixes:?}"
    );

    // 仅探测能力不得与可路由能力同名（否则「仅探测」的语义说明失真）
    for (cap, _) in probe_only_capabilities() {
        assert!(
            !is_routable(cap),
            "'{cap}' is listed as probe-only but is also routable"
        );
    }
}

#[test]
fn revert_to_host_only_when_provider_matches() {
    // 条件回落：提供者不是指定插件时不动现注册（防重建竞态误撤新实例）
    let registry = CapabilityRegistry::new();
    registry.revert_to_host(CAP_HOST_STORAGE, "com.test.sys");
    assert_eq!(registry.provider_kind(CAP_HOST_STORAGE), "host");
}
