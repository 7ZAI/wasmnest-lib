use super::*;

/// 派生形态是 wasmtime 匹配的事实前提：末尾版本 + 点号路径
///
/// 预期值由真源常量派生（不写版本字面量）——否则 bump 时本用例会静止失败，
/// 而这正是版本单点化要避免的散落副本（`wit_package_version_lock.rs` 同旨）。
#[test]
fn export_item_has_trailing_version_and_dot_path() {
    let name = export_item("events", "on-message");
    assert_eq!(
        name,
        format!("wasmnest:plugin/events.on-message@{PACKAGE_VERSION}")
    );
    // ItemName 必须能解析，且 instance_name 与组件导出实例键逐字一致
    let item = name
        .parse::<wasmtime::component::wit_parser::ItemName>()
        .expect("派生名是合法 ItemName");
    assert_eq!(
        item.instance_name().as_deref(),
        Some(format!("wasmnest:plugin/events@{PACKAGE_VERSION}").as_str()),
        "instance_name 必须等于组件导出实例键（版本在末尾）"
    );
}

/// 旧名（无版本）对版本化产物恒不命中 —— 双形态单测的「旧名」一侧
#[test]
fn unversioned_legacy_name_does_not_match_versioned_instance_key() {
    let legacy = "wasmnest:plugin/events.on-message";
    let item = legacy
        .parse::<wasmtime::component::wit_parser::ItemName>()
        .expect("旧名语法合法");
    assert_eq!(
        item.instance_name().as_deref(),
        Some("wasmnest:plugin/events"),
        "旧名解析出的实例键无版本，与版本化产物的键不等 ⇒ 探测恒 None"
    );
    assert_ne!(
        item.instance_name(),
        export_item("events", "on-message")
            .parse::<wasmtime::component::wit_parser::ItemName>()
            .unwrap()
            .instance_name(),
        "旧名与新名的实例键必须不等（否则版本形同虚设）"
    );
}

/// 平名不是可用的查找形态（历史踩坑：二进制导出从未真正被发现）
///
/// 两类失效方式都被本用例钉住：`events` 语法合法但解析出的实例键是**平名**
/// `events`（≠ 版本化键）；`iface#func` 形态**连语法都不合法**（`#` 是
/// `ItemName` 的非法字符）——后者正是历史上「探测恒返回 None」的机制。
#[test]
fn flat_names_are_not_the_lookup_form() {
    let bare = "events"
        .parse::<wasmtime::component::wit_parser::ItemName>()
        .expect("平名语法合法");
    assert_ne!(
        bare.instance_name().as_deref(),
        Some(interface_path("events")),
        "平名 events 不得解析成版本化实例键"
    );

    for flat in ["events#on-message", "wasmnest:plugin/events#on-message"] {
        assert!(
            flat.parse::<wasmtime::component::wit_parser::ItemName>()
                .is_err(),
            "{flat} 应连 ItemName 语法都不合法（`#` 是非法字符）——若哪天合法了，说明 \
                 wasmtime 改了语法，本仓的路径形态需重新核对"
        );
    }
}

/// 派生池：同一 (iface, func) 恒返回同一指针（闭表按 `&[&'static str]` 比对的前提）
#[test]
fn derive_is_stable_and_distinct() {
    assert_eq!(
        export_item("events", "on-message") as *const str,
        export_item("events", "on-message") as *const str
    );
    assert_ne!(
        export_item("events", "on-message"),
        export_item("events", "on-process-done")
    );
}

/// 一次派生 panic 不得毒化派生池（2026-11-09 审核 3.5）
///
/// 缺 `@` 的包名全名会 panic；旧实现把 `make()` 放在锁里，一次拼错就让
/// `DERIVED` 永久中毒——此后**所有**建核 / 实例化路径连坐 panic。
#[test]
fn derive_panic_does_not_poison_the_pool() {
    let bad =
        std::panic::catch_unwind(|| export_item_in("wasmnest:plugin", "events", "on-message"));
    assert!(bad.is_err(), "缺版本段的包名必须 panic（自身失效即红）");

    // 后续正常派生仍可用（锁未被毒化），且同一键仍返回同一指针
    let name = export_item("events", "on-message");
    assert_eq!(
        name,
        format!("wasmnest:plugin/events.on-message@{PACKAGE_VERSION}")
    );
    assert_eq!(
        name as *const str,
        export_item("events", "on-message") as *const str
    );
}

/// 版本常量与仓根真源一致（真源改版本而本文件未 include 到新值即红）
#[test]
fn package_constants_are_self_consistent() {
    assert_eq!(PACKAGE, format!("{PACKAGE_NAME}@{PACKAGE_VERSION}"));
    let parts: Vec<&str> = PACKAGE_VERSION.split('.').collect();
    assert_eq!(parts.len(), 3, "版本须三段 semver：{PACKAGE_VERSION}");
    assert!(parts.iter().all(|p| p.bytes().all(|b| b.is_ascii_digit())));
}

/// worker world 的 WIT 形状（worker 机制契约面）
///
/// 钉三件事：① `wit/worker.wit` 的 package 行与契约真源同版本——平台锁
/// `wit_package_version_lock` 的 `WIT_SOURCES` 尚未登记本文件（登记随合流进行，
/// 见该锁清单），此单测是**仓内兜底**，防 worker world 与主插件
/// import 名版本漂移（编译面全绿、运行期实例化才炸的同款静默断链）；
/// ② world `worker-guest` **零宿主 import**（WASI 内建由装配面注入，不进 world
/// 声明；world 名带 `-guest` 后缀是因为 WIT 同 package 内 interface 与 world
/// 共享名字空间，导出接口名必须保有契约名 `worker`）；
/// ③ 唯一导出 = `worker` 接口的 `run`（接口名与 [`WORKER_INTERFACE`] 一致，
/// worker 组件的导出键 = `interface_path(WORKER_INTERFACE)`）。
#[test]
fn worker_world_shape_is_contract_aligned() {
    use wasmtime::component::wit_parser::{Resolve, WorldItem, WorldKey};

    let mut resolve = Resolve::new();
    let pkg = resolve
        .push_source("wit/worker.wit", include_str!("../../../wit/worker.wit"))
        .expect("worker.wit 可被 wit-parser 消费（T2 夹具的前置）");
    let package = &resolve.packages[pkg].name;
    assert_eq!(package.namespace, "wasmnest");
    assert_eq!(package.name, "plugin");
    assert_eq!(
        package.version.as_ref().map(|v| v.to_string()).as_deref(),
        Some(PACKAGE_VERSION),
        "worker.wit 的 package 行必须与契约真源同版本（漂移＝运行期实例化失败）"
    );

    let (_, world) = resolve
        .worlds
        .iter()
        .find(|(_, w)| w.name == "worker-guest")
        .expect("worker.wit 必须声明 world worker-guest");
    assert!(
        world.imports.is_empty(),
        "world worker-guest 零宿主 import（WASI 内建由装配面注入，不进 world 声明）"
    );
    assert_eq!(
        world.exports.len(),
        1,
        "world worker-guest 只导出 worker 接口"
    );
    let (exported_iface, exported_iface_id) = world
        .exports
        .iter()
        .find_map(|(key, item)| match (key, item) {
            (WorldKey::Interface(_), WorldItem::Interface { id, .. }) => {
                Some((resolve.interfaces[*id].name.clone().unwrap(), *id))
            }
            _ => None,
        })
        .expect("导出必须是接口形态");
    assert_eq!(
        exported_iface, WORKER_INTERFACE,
        "导出接口名必须与契约常量一致（T2 经 interface_path 派生导出键）"
    );
    let funcs: Vec<&str> = resolve.interfaces[exported_iface_id]
        .functions
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(funcs, ["run"], "worker 唯一导出函数 = run");
}
