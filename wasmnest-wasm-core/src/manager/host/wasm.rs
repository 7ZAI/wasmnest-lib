//! `wasm` — PluginHost wasm 实例职责面（自 `host` 拆分而来）
//!
//! 自 `host.rs` 主 impl 拆出；经 `use super::*` 继承 host 模块的
//! 全部导入与常量，方法与字段可见性规则与内联时一致。

use super::*;

/// 扫描实例化同时编译的插件上限（编译峰值内存高，避免按插件数无限起线程）
const MAX_PARALLEL_INSTANTIATIONS: usize = 4;

impl PluginHost {
    /// 插件 WASM 实例化的**唯一实现**
    ///
    /// 启动扫描路径（`host.rs::new` → [`Self::instantiate_scanned_wasm_plugins`]）
    /// 与 zip 安装路径（`install.rs::install_from_zip`）此前各持一份近乎复制的
    /// 实例化逻辑（连 wasm 后缀都是一处硬编码 `".wasm"`、一处走 `WASM_FILE_EXT`
    /// 常量），实例化策略升级必须同改两处——这正是「一处修复要同步两处」的漂移面，
    /// 故收为一条，两入口只负责落表。
    ///
    /// 实例化需要 `&self`：调用模型（`event-loop`）的属主任务必须拿到失败回报
    /// 端口（[`HostOwnerFailureSink`]，持 `Weak<PluginHost>`）——端口只能在宿主
    /// 构造完成后注入，故实例化整体后移到 `Arc<Self>` 就绪之后。
    ///
    /// 返回 `(入表记录, WASM 实例条目)`：
    /// - 未声明 `rust_library` → 纯前端插件：原记录入表，无实例；
    /// - wasm 文件缺失（部署残缺）/ 加载失败（编译或 link 错） → 记录降级为
    ///   `PluginState::Error` 而**不丢弃**：插件仍见于列表且状态可诊断。
    pub(crate) fn instantiate_wasm_plugin(
        &self,
        loaded: &LoadedPlugin,
    ) -> (LoadedPlugin, Option<Arc<WasmInstanceEntry>>) {
        let manifest = &loaded.manifest;
        if manifest.rust_library.is_empty() {
            return (loaded.clone(), None);
        }

        let wasm_path = match Self::resolve_wasm_path(loaded) {
            Ok(path) => path,
            Err(error) => {
                tracing::error!(
                    plugin_id = %manifest.id,
                    error = %error,
                    "WASM module unavailable for plugin; plugin kept as Error state"
                );
                return (
                    LoadedPlugin {
                        state: PluginState::Error { error },
                        ..loaded.clone()
                    },
                    None,
                );
            }
        };

        match self.wasm_runtime.load_plugin_from_file(
            &wasm_path,
            &manifest.id,
            self.wasm_host_ctx.clone(),
            &manifest.wasi_preopen_dirs,
            manifest.resource_overrides.as_ref(),
        ) {
            Ok(instance) => {
                tracing::info!(
                    plugin_id = %manifest.id,
                    version = %manifest.version,
                    call_model = %self.wasm_runtime.config().call_model.as_str(),
                    "WASM plugin loaded"
                );
                (loaded.clone(), Some(self.assemble_instance_entry(instance)))
            }
            Err(e) => {
                tracing::error!(
                    plugin_id = %manifest.id,
                    error = %e,
                    path = %wasm_path.display(),
                    "Failed to load WASM plugin instance; plugin kept as Error state"
                );
                (
                    LoadedPlugin {
                        state: PluginState::Error {
                            error: format!("WASM load failed: {}", e),
                        },
                        ..loaded.clone()
                    },
                    None,
                )
            }
        }
    }

    /// 按当前配置把已加载实例装配成装配条目（调用模型在这里定一次，实例级快照）
    pub(crate) fn assemble_instance_entry(
        &self,
        plugin: LoadedWasmPlugin,
    ) -> Arc<WasmInstanceEntry> {
        let call_model = self.wasm_runtime.config().call_model;
        Arc::new(WasmInstanceEntry::new(
            plugin,
            call_model,
            self.owner_sink.clone(),
        ))
    }

    /// 把已加载实例装配入表（调用模型**显式指定**）
    ///
    /// 生产路径经 [`Self::instantiate_wasm_plugin`] / [`Self::assemble_instance_entry`]
    /// （模型取配置快照）；测试用本方法按模型直接装配——两模型对照用例因此不必
    /// 改全局配置，可并行跑。
    ///
    /// **常编译 pub（纯净性收口）**：lib 集成测试（system_component_test
    /// / 后续 05c 迁移文件）经 `PluginHost::new` 真实装配后注入实例；原 `#[cfg(test)]`
    /// 门控使 lib 依赖链（非 test 构建）不可见。
    pub async fn install_instance(
        &self,
        plugin_id: &str,
        plugin: LoadedWasmPlugin,
        call_model: CallModel,
    ) -> Arc<WasmInstanceEntry> {
        let entry = Arc::new(WasmInstanceEntry::new(
            plugin,
            call_model,
            self.owner_sink.clone(),
        ));
        self.wasm_plugins
            .write()
            .await
            .insert(plugin_id.to_string(), entry.clone());
        entry
    }

    /// 启动扫描路径的实例化：为 `plugins` 表里声明了 `rust_library` 的记录建实例
    ///
    /// 必须在 `Arc<Self>` 构造之后调用（属主失败端口必须先绑定）；zip 安装路径
    /// 单独经 [`Self::instantiate_wasm_plugin`] 落表。
    ///
    /// **限流并行编译**：wasmtime 编译 + 实例化是 CPU 密集的同步调用，串行跑会让 boot
    /// 装配耗时随应用数线性累加（10 个随包应用实测 8.4s，其中单个大组件 3.5s）。
    /// 这里用作用域线程并行跑（`&self` 跨线程借用安全：`PluginHost` 是 `Send + Sync`），
    /// 再按扫描顺序串行落表——写锁不跨 await 持有，记录 / 实例一一对应，语义与串行版
    /// 一致。线程内显式 `enter` 当前 runtime：实例化路径可能 `tokio::spawn`，而
    /// `std::thread` 不继承 runtime 上下文。并发度按 CPU 数与
    /// [`MAX_PARALLEL_INSTANTIATIONS`] 取小，避免编译峰值内存按插件数叠加。
    pub(crate) async fn instantiate_scanned_wasm_plugins(&self) {
        self.instantiate_scanned_wasm_plugins_where(|_| true).await;
    }

    /// 启动扫描路径的实例化：只处理 `filter` 选中的记录
    ///
    /// 两段式启动用它在第二段只编译角色驱动层（L1/L2 服务），业务应用留给
    /// [`Self::ensure_wasm_instance`] 按需加载。
    pub(crate) async fn instantiate_scanned_wasm_plugins_where(
        &self,
        filter: impl Fn(&LoadedPlugin) -> bool,
    ) {
        let candidates: Vec<LoadedPlugin> = {
            let plugins = self.plugins.read().await;
            plugins
                .values()
                .filter(|p| !p.manifest.rust_library.is_empty() && filter(p))
                .cloned()
                .collect()
        };
        if candidates.is_empty() {
            return;
        }

        let runtime = tokio::runtime::Handle::current();
        let max_parallel = std::thread::available_parallelism()
            .map(|parallelism| parallelism.get())
            .unwrap_or(1)
            .min(MAX_PARALLEL_INSTANTIATIONS)
            .min(candidates.len());
        let mut instantiated = Vec::with_capacity(candidates.len());
        for chunk in candidates.chunks(max_parallel) {
            let batch: Vec<(String, LoadedPlugin, Option<Arc<WasmInstanceEntry>>)> =
                std::thread::scope(|scope| {
                    let handles: Vec<_> = chunk
                        .iter()
                        .map(|loaded| {
                            let runtime = runtime.clone();
                            scope.spawn(move || {
                                let _guard = runtime.enter();
                                let plugin_id = loaded.manifest.id.clone();
                                let (record, instance) = self.instantiate_wasm_plugin(loaded);
                                (plugin_id, record, instance)
                            })
                        })
                        .collect();
                    handles
                        .into_iter()
                        .map(|handle| handle.join().expect("wasm instantiation thread panicked"))
                        .collect()
                });
            instantiated.extend(batch);
        }

        for (plugin_id, record, instance) in instantiated {
            if let Some(instance) = instance {
                self.wasm_plugins
                    .write()
                    .await
                    .insert(plugin_id.clone(), instance);
            }
            let mut plugins = self.plugins.write().await;
            if let Some(slot) = plugins.get_mut(&plugin_id) {
                *slot = record;
            }
        }
    }

    /// 扫描期部署完整性预检：只查 wasm 产物存在 / 不逃逸插件目录，**不编译**
    ///
    /// 与全量实例化的诊断口径一致（缺失 → Error 态入表，清单可见可诊断），
    /// 但零编译成本——两段式启动不能为了发现「产物没打进来」去编译全部应用。
    pub(crate) async fn validate_wasm_artifacts(&self) {
        let mut plugins = self.plugins.write().await;
        for loaded in plugins.values_mut() {
            if loaded.manifest.rust_library.is_empty() {
                continue;
            }
            if let Err(error) = Self::resolve_wasm_path(loaded) {
                tracing::error!(
                    plugin_id = %loaded.manifest.id,
                    error = %error,
                    "WASM module unavailable for plugin; plugin kept as Error state"
                );
                loaded.state = PluginState::Error { error };
            }
        }
    }

    /// 解析插件 wasm 产物路径并做目录逃逸校验（扫描实例化 / 按需加载共用）
    ///
    /// 双保险（第一道 = manifest 校验拒绝路径成分）：目录内符号链接仍可把
    /// `{rustLibrary}.wasm` 指到目录外，而审批哈希只覆盖插件目录内容。
    fn resolve_wasm_path(loaded: &LoadedPlugin) -> std::result::Result<PathBuf, String> {
        let wasm_path = Path::new(&loaded.extension_path).join(format!(
            "{}{}",
            loaded.manifest.rust_library,
            wasmnest_base::constants::WASM_FILE_EXT
        ));
        if !wasm_path.exists() {
            return Err(format!("WASM module not found: {}", wasm_path.display()));
        }
        if !wasm_path_inside_plugin_dir(Path::new(&loaded.extension_path), &wasm_path) {
            return Err(format!(
                "WASM module escapes plugin dir: {}",
                wasm_path.display()
            ));
        }
        Ok(wasm_path)
    }

    /// 确保插件的 WASM 后端已编译并实例化（幂等，按插件去重）
    ///
    /// 两段式启动的按需入口：业务应用首次激活时才编译，避免启动期把用户
    /// 不打开的应用全部现编。同一插件只编译一次（后台预载与首次激活撞车时
    /// 由按插件门串行化）；不同插件各持一把门，点击的应用不必排在预载队列后。
    ///
    /// 编译在 `spawn_blocking`：组件编译是 CPU 密集段，不占 async worker。
    pub async fn ensure_wasm_instance(&self, plugin_id: &str) -> crate::Result<()> {
        let loaded = {
            let plugins = self.plugins.read().await;
            let Some(loaded) = plugins.get(plugin_id) else {
                return Err(crate::AppError::Plugin(format!(
                    "Plugin not found: {plugin_id}"
                )));
            };
            if loaded.manifest.rust_library.is_empty() {
                return Ok(());
            }
            loaded.clone()
        };

        if self.wasm_plugins.read().await.contains_key(plugin_id) {
            return Ok(());
        }

        let gate = {
            let mut locks = self.wasm_load_locks.lock().await;
            locks
                .entry(plugin_id.to_string())
                .or_insert_with(|| Arc::new(Mutex::new(())))
                .clone()
        };
        let _gate = gate.lock().await;
        // 二次检查：两个入口（后台预载 / 首次激活）撞同一插件时只编译一次
        if self.wasm_plugins.read().await.contains_key(plugin_id) {
            return Ok(());
        }

        let wasm_path = Self::resolve_wasm_path(&loaded).map_err(crate::AppError::Plugin)?;
        let runtime = self.wasm_runtime.clone();
        let ctx = self.wasm_host_ctx.clone();
        let runtime_handle = tokio::runtime::Handle::current();
        let id = plugin_id.to_string();
        let preopen = loaded.manifest.wasi_preopen_dirs.clone();
        let overrides = loaded.manifest.resource_overrides;
        let instance = tokio::task::spawn_blocking(move || {
            // 实例化路径可能 `tokio::spawn`（event-loop 属主任务）：blocking 线程
            // 不继承调用方的 runtime 上下文，显式 enter（与扫描实例化同口径）。
            let _runtime = runtime_handle.enter();
            runtime.load_plugin_from_file(&wasm_path, &id, ctx, &preopen, overrides.as_ref())
        })
        .await
        .map_err(|e| {
            crate::AppError::Plugin(format!("WASM load task failed for '{plugin_id}': {e}"))
        })??;

        let entry = self.assemble_instance_entry(instance);
        self.wasm_plugins
            .write()
            .await
            .insert(plugin_id.to_string(), entry);
        tracing::info!(plugin_id = %plugin_id, "WASM plugin loaded on demand");
        Ok(())
    }

    /// 重建 WASM 插件实例（load_plugin_from_file + 替换 map 条目）
    ///
    /// 激活路径：声明 WASI 预打开目录的插件首次授权后实例未覆盖新授权目录时
    /// 重建，使 /data 挂载与授权一致；热重载路径同样复用（停用 → 重建 → 重注册）。
    /// 失败上抛（原实例保留，激活流程走既有错误分支置 Error 态）。
    pub(crate) async fn rebuild_wasm_instance(&self, plugin_id: &str) -> crate::Result<()> {
        let (rust_library, extension_path, declared_preopen_dirs, resource_overrides) = {
            let plugins = self.plugins.read().await;
            let loaded = plugins.get(plugin_id).ok_or_else(|| {
                crate::AppError::Plugin(format!("Plugin not found: {}", plugin_id))
            })?;
            (
                loaded.manifest.rust_library.clone(),
                loaded.extension_path.clone(),
                loaded.manifest.wasi_preopen_dirs.clone(),
                loaded.manifest.resource_overrides,
            )
        };

        let plugin_dir = Path::new(&extension_path);
        let wasm_filename = format!("{}.wasm", rust_library);
        let wasm_path = plugin_dir.join(&wasm_filename);
        if !wasm_path_inside_plugin_dir(plugin_dir, &wasm_path) {
            return Err(crate::AppError::Plugin(format!(
                "WASM module escapes plugin dir: {}",
                wasm_path.display()
            )));
        }

        // 先停旧属主再动 map（旧实例的 store 丢弃后才做后续回收；
        // 禁止先替换 Arc——那会让旧属主与资源回收竞争）
        let old_entry = { self.wasm_plugins.read().await.get(plugin_id).cloned() };
        if let Some(old_entry) = old_entry {
            if let Some(report) = old_entry.shutdown().await {
                if report.forced_abort || report.abandoned_requests > 0 {
                    tracing::warn!(
                        plugin_id = %plugin_id,
                        abandoned_requests = report.abandoned_requests,
                        forced_abort = report.forced_abort,
                        "old plugin instance owner stopped before rebuild"
                    );
                }
            }
        }

        let new_wasm_plugin = self.wasm_runtime.load_plugin_from_file(
            &wasm_path,
            plugin_id,
            self.wasm_host_ctx.clone(),
            &declared_preopen_dirs,
            resource_overrides.as_ref(),
        )?;
        let new_entry = self.assemble_instance_entry(new_wasm_plugin);
        self.wasm_plugins
            .write()
            .await
            .insert(plugin_id.to_string(), new_entry);

        // core-plugin-manager：L1 基础服务实例重建后，能力注册表中的旧实例句柄
        // 已失效，按新实例重新装配（trap 自愈回落宿主原语的场景亦在此恢复）
        let provides_capabilities = {
            let plugins = self.plugins.read().await;
            plugins
                .get(plugin_id)
                .map(|p| p.manifest.kind.provides_host_capabilities())
                .unwrap_or(false)
        };
        if provides_capabilities {
            self.wasm_host_ctx.capabilities().revert_all_from(plugin_id);
            self.register_system_capabilities(plugin_id).await;
        }
        Ok(())
    }

    /// 热重载 WASM 插件（开发模式）
    ///
    /// 执行完整的卸载-重载-激活循环：
    /// 1. 停用插件
    /// 2. 重新编译并实例化 WASM 模块
    /// 3. 重新激活插件
    pub async fn reload_wasm_plugin(&self, plugin_id: &str) -> crate::Result<()> {
        {
            let plugins = self.plugins.read().await;
            let loaded = plugins.get(plugin_id).ok_or_else(|| {
                crate::AppError::Plugin(format!("Plugin not found: {}", plugin_id))
            })?;
            if loaded.source != PluginSource::Wasm {
                return Err(crate::AppError::Plugin(format!(
                    "Plugin {} is not a WASM plugin, cannot hot-reload",
                    plugin_id
                )));
            }
        }

        tracing::info!(plugin_id = %plugin_id, "Hot-reloading WASM plugin");

        // 1. 停用插件（不持久化）
        self.deactivate_plugin(plugin_id, false).await?;

        // 2. 重新编译并实例化 WASM 模块（替换 wasm_plugins map 条目）
        self.rebuild_wasm_instance(plugin_id).await?;

        // 3. 重新注册 manifest contributes（委派单条注册唯一实现）
        self.register_plugin_contributions(plugin_id).await;

        // 4. 重新激活
        self.activate_plugin(plugin_id, false).await?;

        tracing::info!(plugin_id = %plugin_id, "WASM plugin hot-reloaded successfully");
        Ok(())
    }
}

/// 最终 wasm 路径 canonicalize 后是否仍在插件目录内（防符号链接逃逸）
///
/// manifest 校验已拒绝路径分隔符 / `..`；本检查是装载期双保险：插件目录里的
/// 符号链接仍可把 `{rustLibrary}.wasm` 指到目录外。canonicalize 失败（路径
/// 不存在 / 环）按不安全处理。
fn wasm_path_inside_plugin_dir(plugin_dir: &Path, wasm_path: &Path) -> bool {
    let Ok(root) = plugin_dir.canonicalize() else {
        return false;
    };
    let Ok(file) = wasm_path.canonicalize() else {
        return false;
    };
    file.starts_with(&root)
}
