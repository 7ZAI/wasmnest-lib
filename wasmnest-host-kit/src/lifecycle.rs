//! 能力域生命周期钩子注册表：让内核在「插件装载 / 停用回收」两个时点回调能力域
//!
//! ## 解决的问题
//!
//! 内核（wasm-core）原本**直接调用**能力域的回收入口
//! （`wasmnest_pty_engine::plugin_binding::register_quota` / `purge_for_plugin`），
//! 于是内核必须 path 依赖每一个能力域 crate：新增能力域要改内核、不含该域的宿主
//! （移动端 / 无头探针）也无法复用内核。这与「装配与实现绑死」是同一个病灶，
//! 只是出现在生命周期面上。
//!
//! 处置与 [`crate::module`] 同范式：能力域用 `inventory::submit!` 自报钩子，内核
//! 遍历回调表 ⇒ **内核源码里不再出现任何能力域 crate 名**。
//!
//! ## 语义红线
//!
//! 钩子参数只许机制语义：`plugin_id` 与 **manifest 原文**。配额与声明项的解析权在
//! 能力域自己——内核一旦解释 manifest 字段（如「pty 配额多少」）就变成解释产品
//! 事件。故 [`DomainHooks::on_manifest_load`] 传的是 JSON 原文而非
//! 结构化配额。
//!
//! ## 与 [`crate::module`] 的分工
//!
//! - [`crate::module::HostModule`]：`linker` 装配（面向 guest import）
//! - 本模块：生命周期回调（面向宿主装载 / 回收）
//!
//! 两者由同一个能力域自报、共用同一个白名单键（[`DomainHooks::name`] 与
//! [`crate::HostModuleDesc::name`] 同源），故宿主白名单校验对两面同时生效。

/// 装载期 manifest 回调的失败分类
///
/// 两个变体的处置**不同**，能力域必须按语义选：
/// - [`Self::Rejected`]：插件自身的声明在本域非法 ⇒ 内核不装载**该插件**；
/// - [`Self::Unavailable`]：本域未就绪（引擎未装配 / 后端不可用）⇒ 内核记录错误后
///   **继续装载**，把失败留给运行期原语显性回报，避免一个域拖垮全部应用。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestLoadFailure {
    /// 插件自身的 manifest 声明在本域非法：该插件不得装载
    Rejected(String),
    /// 本域当前不可用：记录错误，但不阻断该插件及其他插件的装载
    Unavailable(String),
}

impl std::fmt::Display for ManifestLoadFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rejected(reason) | Self::Unavailable(reason) => f.write_str(reason),
        }
    }
}

impl std::error::Error for ManifestLoadFailure {}

/// 能力域生命周期钩子（每项可选：能力域只报自己关心的时点）
#[derive(Debug, Clone, Copy)]
pub struct DomainHooks {
    /// 能力域名（与 [`crate::HostModuleDesc::name`] 同源，宿主白名单键）
    pub name: &'static str,
    /// 装载期回调：`(plugin_id, manifest_json)`——manifest 原文交给能力域自解析
    ///
    /// **为什么传原文而不是结构化配额**：解析 manifest 字段等于替能力域解释它的
    /// 声明语义，且字段一变内核就要跟着改。原文下发后，字段演进只需动能力域。
    ///
    /// **返回 [`ManifestLoadFailure`]**：`Rejected` = 「本域不接受此插件装载」，内核
    /// 据此不装载并把 `reason` 落 `error!`；`Unavailable` = 「本域当前不可用」，内核
    /// 记录错误后继续装载（加载隔离，见 [`DomainHooksRegistry::on_manifest_load`]）。
    /// 域内声明越界（如 `ptyQuota` 超出上限）必须走 `Rejected`，而不是域内记日志后
    /// 静默降级：降级后插件会按自己声明的并发数规划业务、实际却少得多，属 fail-visible
    /// 反例（与 `PLUGIN_PTY_SESSIONS_CEILING_PER_PLUGIN` 的「不夹取」同口径）。
    pub on_manifest_load: Option<fn(&str, &str) -> Result<(), ManifestLoadFailure>>,
    /// 激活成功期回调：`(host, plugin_id, declarations_json)`——能力域在宿主组合根
    /// 完成「随激活生效」的登记（如 manifest 声明的 WS 端点）
    ///
    /// 与 [`Self::on_manifest_load`] 的分界：装载期只做「读声明 / 可否装载」，**不得**
    /// 开放对外端点；需要随激活生命周期建立/回收的资源走本回调。`host` 是本次
    /// 激活的宿主端口（能力域可向下转型取上下文，但只应做本域所需的窄接线）。
    ///
    /// 无返回值：非法声明 / 登记失败由能力域自行 `warn!` + 跳过，不阻断激活
    /// （与既有 manifest WS 端点登记语义一致）。
    pub on_plugin_activate: Option<fn(&dyn crate::ports::HostPorts, &str, &str)>,
    /// 停用期回调：`(plugin_id)`——回收该插件在能力域内的全部资源
    ///
    /// 无返回值：回收是尽力而为的清理（句柄已失效时重复回收必须幂等），失败一律
    /// 由能力域自行记 `warn!`，不上抛、不阻断停用流程。
    pub on_plugin_purge: Option<fn(&str)>,
}

/// inventory 提交类型（能力域用 `submit!` 自报；收集点必须在本 crate，孤儿规则）
///
/// 与 [`crate::ModuleEntry`] 同款约束：`inventory::collect!` 展开为「为本类型实现
/// `inventory::Collect`」，该 trait 要求本地类型 ⇒ 收集点只能在 kit。
pub struct DomainHooksEntry {
    /// 静态单例（能力域用 `&'static` 常量提交）
    pub hooks: &'static DomainHooks,
}

inventory::collect!(DomainHooksEntry);

/// 能力域侧提交宏：把一组生命周期钩子自报进全局注册表
///
/// 用法（能力域 crate 内）：
/// ```ignore
/// static HOOKS: wasmnest_host_kit::DomainHooks = wasmnest_host_kit::DomainHooks {
///     name: MODULE_NAME,
///     on_manifest_load: Some(on_manifest_load),
///     on_plugin_purge: Some(purge_for_plugin),
/// };
/// wasmnest_host_kit::submit_hooks!(HOOKS);
/// ```
#[macro_export]
macro_rules! submit_hooks {
    ($hooks:expr) => {
        ::inventory::submit! {
            $crate::DomainHooksEntry { hooks: &$hooks }
        }
    };
}

/// 生命周期钩子注册表（收集 → 排序 → 白名单校验 → 遍历回调）
///
/// 排序与 [`crate::registry::ModuleRegistry`] 同口径（按名**字典序**）：回调彼此
/// 独立、顺序本无语义，固定顺序只为让日志与报错可复现。
pub struct DomainHooksRegistry {
    hooks: Vec<&'static DomainHooks>,
}

impl std::fmt::Debug for DomainHooksRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list()
            .entries(self.hooks.iter().map(|h| h.name))
            .finish()
    }
}

impl DomainHooksRegistry {
    /// 收集全局已自报的生命周期钩子（未过滤、未校验）
    pub fn collected() -> Self {
        let mut hooks: Vec<&'static DomainHooks> = inventory::iter::<DomainHooksEntry>
            .into_iter()
            .map(|entry| entry.hooks)
            .collect();
        hooks.sort_by_key(|h| h.name);
        Self { hooks }
    }

    /// 已收集钩子的能力域名（字典序）
    pub fn names(&self) -> Vec<&'static str> {
        self.hooks.iter().map(|h| h.name).collect()
    }

    /// 已收集钩子数
    pub fn len(&self) -> usize {
        self.hooks.len()
    }

    /// 是否一个钩子都没收集到（宿主刚起来 / 能力 crate 全没链上的诊断用）
    pub fn is_empty(&self) -> bool {
        self.hooks.is_empty()
    }

    /// 白名单双向校验：收集结果必须与白名单**完全相等**
    ///
    /// 与 [`crate::registry::ModuleRegistry::verify_whitelist`] 同款判据（多出 = 未经
    /// review 进来的能力；少了 = 依赖被删 / 没链上）。差异即显性失败，不静默忽略。
    pub fn verify_whitelist(&self, whitelist: &[&str]) -> crate::Result<()> {
        let mut listed: Vec<&str> = self.hooks.iter().map(|h| h.name).collect();
        listed.sort_unstable();
        let mut expected: Vec<&str> = whitelist.to_vec();
        expected.sort_unstable();

        if listed == expected {
            return Ok(());
        }
        let unlisted: Vec<String> = listed
            .iter()
            .filter(|n| !expected.contains(n))
            .map(|n| (*n).to_string())
            .collect();
        let missing: Vec<String> = expected
            .iter()
            .filter(|n| !listed.contains(n))
            .map(|n| (*n).to_string())
            .collect();
        Err(crate::HostKitError::WhitelistMismatch { unlisted, missing })
    }

    /// 装载期：遍历全部钩子下发 manifest 原文（跳过未实现的时点）
    ///
    /// 内核侧唯一入口——**调用方不得再点名任何能力域 crate**。
    ///
    /// **隔离判据**：
    /// - `Rejected`：该插件已被本域拒绝 ⇒ **短路**并原样上抛；调用方（装载漏斗）
    ///   必须把 `Err` 变成「不装载该插件」，**不得**吞掉后继续（fail-visible）。
    /// - `Unavailable`：本域未就绪，与插件声明本身无关 ⇒ 落 `error!` 后**继续遍历**，
    ///   最终返回 `Ok` 让插件照常装载。该域的运行期原语仍按既有 fail-visible 口径
    ///   逐调用报错（不静默给空数据），但**不阻断**其他插件或无关能力面的加载。
    pub fn on_manifest_load(&self, plugin_id: &str, manifest_json: &str) -> Result<(), String> {
        for hooks in &self.hooks {
            let Some(callback) = hooks.on_manifest_load else {
                continue;
            };
            match callback(plugin_id, manifest_json) {
                Ok(()) => {}
                Err(ManifestLoadFailure::Rejected(reason)) => {
                    return Err(format!(
                        "capability domain `{}` rejected manifest: {reason}",
                        hooks.name
                    ));
                }
                Err(ManifestLoadFailure::Unavailable(reason)) => {
                    // 加载隔离：域不可用是宿主装配 / 后端问题，不是该插件的声明问题。
                    // 只记录并继续，避免一个域把全部应用挡在门外；运行期调用该域原语
                    // 时仍会拿到显性错误。
                    tracing::error!(
                        domain = hooks.name,
                        plugin_id,
                        reason = %reason,
                        "capability domain unavailable while loading manifest; continuing without it"
                    );
                }
            }
        }
        Ok(())
    }

    /// 停用期：遍历全部钩子回收该插件资源（跳过未实现的时点）
    pub fn on_plugin_purge(&self, plugin_id: &str) {
        for hooks in &self.hooks {
            if let Some(callback) = hooks.on_plugin_purge {
                callback(plugin_id);
            }
        }
    }

    /// 激活成功期：遍历全部钩子下发声明端点 JSON（跳过未实现的时点）
    ///
    /// 返回实际被调用的钩子数：`0` = 宿主没有接任何激活钩子，调用方据此
    /// fail-visible（声明端点不会被登记，插件仍可激活但端点不可达）。
    ///
    /// 回调无返回值：非法声明 / 登记失败由能力域自行 `warn!` + 跳过。
    pub fn on_plugin_activate(
        &self,
        host: &dyn crate::ports::HostPorts,
        plugin_id: &str,
        declarations_json: &str,
    ) -> usize {
        let mut called = 0;
        for hooks in &self.hooks {
            if let Some(callback) = hooks.on_plugin_activate {
                callback(host, plugin_id, declarations_json);
                called += 1;
            }
        }
        called
    }
}

#[cfg(test)]
mod tests {
    //! 注册表自身行为的单测（自报与收集需要 inventory 静态，故在本 crate 内起一个
    //! 探针钩子；`tests/` 目录受治理锁约束 ⇒ 一律写在 `src/` 并 `#[cfg(test)] mod` 引入）

    use super::{DomainHooks, DomainHooksRegistry, ManifestLoadFailure};

    static PROBE: DomainHooks = DomainHooks {
        name: "kit-lifecycle-probe",
        on_manifest_load: None,
        on_plugin_activate: Some(observe_activate),
        on_plugin_purge: None,
    };

    static ACTIVATED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    fn observe_activate(_host: &dyn crate::ports::HostPorts, plugin_id: &str, _json: &str) {
        assert!(!plugin_id.is_empty());
        ACTIVATED.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    /// `HostPorts` 的测试占位：激活钩子只校验遍历，不消费宿主能力
    struct DummyHost;

    impl crate::ports::HostPorts for DummyHost {
        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
        fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
            self
        }
    }

    crate::submit_hooks!(PROBE);

    /// 拒绝探针：证明「域可拒绝装载」这条契约路径真被遍历到并原样上抛
    static REJECT_PROBE: DomainHooks = DomainHooks {
        name: "kit-lifecycle-reject-probe",
        on_manifest_load: Some(reject_manifest),
        on_plugin_activate: None,
        on_plugin_purge: None,
    };

    crate::submit_hooks!(REJECT_PROBE);

    fn reject_manifest(plugin_id: &str, manifest_json: &str) -> Result<(), ManifestLoadFailure> {
        if !manifest_json.contains(r#""reject":true"#) {
            return Ok(());
        }
        Err(ManifestLoadFailure::Rejected(format!(
            "kit-lifecycle-reject-probe 拒绝 {plugin_id} 的 manifest 声明"
        )))
    }

    /// 不可用探针：名字排序在观察探针之前，用来证明「Unavailable 不短路」
    static UNAVAILABLE_PROBE: DomainHooks = DomainHooks {
        name: "kit-lifecycle-a-unavailable-probe",
        on_manifest_load: Some(unavailable_manifest),
        on_plugin_activate: None,
        on_plugin_purge: None,
    };

    crate::submit_hooks!(UNAVAILABLE_PROBE);

    fn unavailable_manifest(
        _plugin_id: &str,
        _manifest_json: &str,
    ) -> Result<(), ManifestLoadFailure> {
        Err(ManifestLoadFailure::Unavailable(
            "kit-lifecycle-a-unavailable-probe 暂不可用".to_string(),
        ))
    }

    /// 观察探针：名字排序在不可用探针之后，记录是否仍被遍历到
    static OBSERVER_PROBE: DomainHooks = DomainHooks {
        name: "kit-lifecycle-z-observer-probe",
        on_manifest_load: Some(observe_manifest),
        on_plugin_activate: None,
        on_plugin_purge: None,
    };

    crate::submit_hooks!(OBSERVER_PROBE);

    static OBSERVED_PLUGIN_IDS: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

    fn observe_manifest(plugin_id: &str, _manifest_json: &str) -> Result<(), ManifestLoadFailure> {
        OBSERVED_PLUGIN_IDS
            .lock()
            .expect("observed plugin ids lock")
            .push(plugin_id.to_string());
        Ok(())
    }

    /// 自报的探针必须被收集到（强制引用在本文件内成立 ⇒ inventory 静态被执行）
    #[test]
    fn submitted_probe_is_collected() {
        let registry = DomainHooksRegistry::collected();
        assert!(
            registry.names().contains(&"kit-lifecycle-probe"),
            "自报的探针应被收集到，实际：{:?}",
            registry.names()
        );
    }

    /// 白名单相等时通过
    #[test]
    fn whitelist_matches_returns_ok() {
        let registry = DomainHooksRegistry::collected();
        registry
            .verify_whitelist(&[
                "kit-lifecycle-probe",
                "kit-lifecycle-reject-probe",
                "kit-lifecycle-a-unavailable-probe",
                "kit-lifecycle-z-observer-probe",
            ])
            .expect("白名单与收集结果一致时应通过");
    }

    /// 白名单多出一项 ⇒ missing 方向点名（依赖没链上的典型症状）
    #[test]
    fn whitelist_missing_is_reported() {
        let registry = DomainHooksRegistry::collected();
        let err = registry
            .verify_whitelist(&[
                "kit-lifecycle-probe",
                "kit-lifecycle-reject-probe",
                "kit-lifecycle-a-unavailable-probe",
                "kit-lifecycle-z-observer-probe",
                "not-linked-domain",
            ])
            .expect_err("白名单多出未收集项应失败");
        let msg = err.to_string();
        assert!(msg.contains("not-linked-domain"), "错误须点名缺失域：{msg}");
    }

    /// 回调遍历：未实现 `on_plugin_purge`（None）的钩子被跳过且不 panic
    #[test]
    fn callbacks_skip_unimplemented_hooks() {
        let registry = DomainHooksRegistry::collected();
        // 两个探针的 purge 钩子都是 None ⇒ 遍历应静默跳过
        registry.on_plugin_purge("plugin-a");
    }

    /// 激活成功期：实现 `on_plugin_activate` 的钩子被遍历，计数可用于缺失诊断
    #[test]
    fn activation_hook_is_traversed() {
        let before = ACTIVATED.load(std::sync::atomic::Ordering::SeqCst);
        let registry = DomainHooksRegistry::collected();
        let called = registry.on_plugin_activate(&DummyHost, "plugin-a", "[]");
        assert!(called >= 1, "至少一个激活钩子应被遍历");
        assert!(
            ACTIVATED.load(std::sync::atomic::Ordering::SeqCst) > before,
            "激活探针必须被调用"
        );
    }

    /// 拒绝语义：任一钩子返回 `Err` ⇒ 短路并把该域的原因原样上抛
    ///
    /// 这是「域可拒绝装载」的唯一出口——吞掉它等于让越界声明静默生效
    /// （fail-visible 反例，口径见 `DomainHooks::on_manifest_load`）。
    #[test]
    fn manifest_load_rejection_is_propagated() {
        let registry = DomainHooksRegistry::collected();
        let err = registry
            .on_manifest_load("plugin-a", r#"{"reject":true}"#)
            .expect_err("拒绝探针必须让装载期回调失败");
        assert!(
            err.contains("kit-lifecycle-reject-probe") && err.contains("plugin-a"),
            "错误须点名拒绝域与被拒插件：{err}"
        );
    }

    /// 隔离语义：域返回 `Unavailable` 不得短路，后续域仍被遍历，整体返回 `Ok`
    ///
    /// 现场来源：音频引擎未装配时域钩子拒绝每一个 manifest，10 个随包应用全部
    /// 装载失败。域不可用是宿主装配问题，与插件声明无关，必须只记录错误后放行。
    #[test]
    fn manifest_load_unavailable_neither_blocks_nor_short_circuits() {
        let registry = DomainHooksRegistry::collected();
        let plugin_id = "kit-lifecycle-isolation-probe";
        registry
            .on_manifest_load(plugin_id, "{}")
            .expect("Unavailable 域不得阻断装载");

        let observed = OBSERVED_PLUGIN_IDS
            .lock()
            .expect("observed plugin ids lock");
        assert!(
            observed.iter().any(|id| id == plugin_id),
            "名字排在不可用域之后的钩子仍须被遍历到，实际：{observed:?}"
        );
    }
}
