//! `register` — PluginHost 职责面拆分（P2）
//!
//! 自 `host.rs` 主 impl 拆出；经 `use super::*` 继承 host 模块的
//! 全部导入与常量，方法与字段可见性规则与内联时一致。

use super::*;
impl PluginHost {
    /// 将所有已加载插件的 manifest contributes 注册到 registry
    ///
    /// 只负责取 id 清单，逐个委派给 [`Self::register_plugin_contributions`]——**单条注册
    /// 是唯一实现**：启动期全量 / zip 安装单条 / 热重载三条路径共用它，
    /// 避免同一份六项注册被手抄三遍（历史上一次 contributes 演进要同改三处）。
    ///
    /// 读数与注册分离：id 清单在读锁内收集后立即释放，注册本身 `await`（还会回调宿主），
    /// 不在持锁期间做 I/O。
    pub(crate) async fn register_manifest_contributions(&self) {
        let plugin_ids: Vec<String> = {
            let plugins = self.plugins.read().await;
            plugins.keys().cloned().collect()
        };
        for id in plugin_ids {
            self.register_plugin_contributions(&id).await;
        }
    }

    // ==================== manifests 扩展点注册 ====================

    /// 注册单个插件的 manifest contributes 扩展点（唯一实现：启动期 / 安装 / 热重载共用）
    ///
    /// 覆盖四项：commands / views / terminal handlers / file handlers。**刻意不覆盖**
    /// `configuration` / `lifecycle`（boot 期装配）与 `provides` / `subscribes`（激活期走
    /// 总线订阅，见 `host/activation.rs`）——在未激活时注册这两项会造成「未激活即订阅」。
    ///
    /// **ABI v29（HTTP 路由代码注册下沉）**：`httpEndpoints` 静态声明面退役（用户裁定 ④：
    /// 不通过声明配置路由，插件代码运行时经 `host-http.register-endpoint` 注册）——
    /// HTTP 路由的登记权整体移交插件，宿主不再从 manifest 读路由；`toolProviders` 声明面
    /// 从未落地消费实现（前端注释明示），随 http 端点面一并退役。
    ///
    /// 幂等：registry 侧按 plugin_id 存放，重复注册结果一致（[`Self::register_manifest_contributions`]
    /// 与热重载都会重复走到这里）。插件不在表中时静默返回（卸载竞态）。
    pub(crate) async fn register_plugin_contributions(&self, plugin_id: &str) {
        let loaded = self.plugins.read().await.get(plugin_id).cloned();
        let Some(loaded) = loaded else {
            return;
        };
        let m = &loaded.manifest;
        self.registry
            .register_commands(&m.id, &m.contributes.commands)
            .await;
        self.registry
            .register_views(&m.id, &m.contributes.views)
            .await;
        if let Some(ref term) = m.contributes.terminal {
            self.registry
                .register_terminal_handlers(&m.id, &term.input_handlers, &term.output_parsers)
                .await;
        }
        self.registry
            .register_file_handlers(&m.id, &m.contributes.file_handlers)
            .await;
    }

    /// 激活成功期下发 manifest 声明的 WS 端点（具体登记由宿主激活钩子完成）
    ///
    /// 核心只做机制侧三件事：权限门、声明序列化、钩子遍历；端点表 / 认证档位解析 /
    /// 注册失败的 warn 都在宿主 `plugin/ws.rs`（#32）。返回实际调用的宿主钩子数：
    /// 0 = 宿主未接激活钩子（端点不可达，显性 error，不阻断激活）。
    pub(crate) fn dispatch_declared_ws_endpoints(
        &self,
        plugin_id: &str,
        endpoints: &[crate::manifest::WsEndpointContribution],
    ) -> usize {
        if endpoints.is_empty() {
            return 0;
        }
        if !self
            .permission
            .check(plugin_id, crate::permission::PERMISSION_WS_SERVER)
        {
            tracing::warn!(
                plugin_id = %plugin_id,
                "manifest declared ws endpoints skipped: missing ws:server permission"
            );
            return 0;
        }
        let declarations_json = match serde_json::to_string(endpoints) {
            Ok(json) => json,
            Err(error) => {
                tracing::error!(
                    plugin_id = %plugin_id,
                    error = %error,
                    "manifest declared ws endpoints could not be serialized; not registered"
                );
                return 0;
            }
        };
        let called = wasmnest_host_kit::DomainHooksRegistry::collected().on_plugin_activate(
            self.wasm_host_ctx.as_ref(),
            plugin_id,
            &declarations_json,
        );
        if called == 0 {
            tracing::error!(
                plugin_id = %plugin_id,
                "no host activation hook installed for manifest-declared ws endpoints; they are unreachable"
            );
        }
        called
    }
}
