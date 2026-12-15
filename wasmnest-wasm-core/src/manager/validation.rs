//! Plugin Identity Validation
//!
//! 插件身份校验 — 防止冒名顶替（插件目录名与 manifest id 不一致、
//! 非法 id 格式、重复 id 静默覆盖）：
//!
//! - `validate_plugin_id`：manifest id 必须为反向域名格式（`com.wasmnest.xxx`），
//!   拒绝大写/下划线/空段等一切非约定格式
//! - `validate_dir_binding`：插件目录名必须与 manifest id 完全一致 ——
//!   watcher 热重载、卸载、文件服务路径全部依赖「目录名 = id」约定，
//!   不一致说明目录被伪造或复制，一律拒绝加载
//!
//! 信任模型：插件身份 = manifest id 自报字符串（无签名链），校验规则
//! 保证 id 不可歧义（一个 id 只对应一个目录、一份 manifest），为审批
//! 门禁（approval.rs）提供可钉扎的身份锚点。完整模型见 docs/adr/。

// 中性词汇：清单统一取自 crate::manifest；`InstanceLifecycle` /
// lifecycle 校验是桌面 manifest 专属面（移动 manifest 无 lifecycle 声明），
// 该校验函数与 import 同随桌面装配面门控（`desktop-assembly`，语义边界不变）
#[cfg(feature = "desktop-assembly")]
use crate::manifest::InstanceLifecycle;
use crate::manifest::PluginManifest;

use crate::security::auth_policy::AuthStrategy;
use std::path::Path;

/// 把应用更新判定的错误映射回内核错误信封（分类与文案不变）
///
/// 判定 crate 零内部依赖、不背本 crate 的信封，映射是消费方边界的责任：
/// 三个分类一一对应，映射后宿主可见的错误文案与下沉前逐字相同。
fn app_update_error(err: wasmnest_app_update::AppUpdateError) -> crate::AppError {
    match err {
        wasmnest_app_update::AppUpdateError::Plugin(msg) => crate::AppError::Plugin(msg),
        wasmnest_app_update::AppUpdateError::Internal(msg) => crate::AppError::Internal(msg),
        wasmnest_app_update::AppUpdateError::InvalidInput(msg) => {
            crate::AppError::InvalidInput(msg)
        }
    }
}

/// 校验 manifest 必填字段
///
/// loader 目录扫描（`loader.rs::load_manifest`）与 zip 安装
/// （`downloader.rs::install_zip`）两条入口此前各抄一份 id/name/version 非空
/// 检查，新增必填约束时须同改两处——收敛到此处成为唯一真源。
///
/// 两条入口各自独有的一道不在收敛范围：安装侧额外要求 id 是反向域名
/// （无签名链时防冒名 id），扫描侧额外要求 TS-only 插件声明 `main`。
/// 它们不是重复项，合并（取并集）会改变既有路径的口径。
pub(crate) fn validate_manifest_required(manifest: &PluginManifest) -> crate::Result<()> {
    if manifest.id.is_empty() {
        return Err(crate::AppError::Plugin(
            "plugin.json missing id field".to_string(),
        ));
    }
    if manifest.name.is_empty() {
        return Err(crate::AppError::Plugin(
            "plugin.json missing name field".to_string(),
        ));
    }
    if manifest.version.is_empty() {
        return Err(crate::AppError::Plugin(
            "plugin.json missing version field".to_string(),
        ));
    }
    // `ptyQuota` 区间仲裁**不在此处**：判据与常量真源都在能力域，
    // 装载期经 `DomainHooks::on_manifest_load` 由 `wasmnest-pty-engine` 自解析、自仲裁，
    // 越界即拒绝装载（`Err` ⇒ 不装载）——内核不再解释该字段。
    // 本函数只保住两处入口（目录扫描 / zip 安装）共用的结构性必填字段。
    // `rustLibrary` 是拼插件目录内 wasm 路径的唯一输入：必须是单段文件 stem，
    // 否则 `Path::join` 可被绝对路径 / `..` 替换基路径（目录外 wasm 不在审批
    // 哈希的钉扎范围内）。
    if !manifest.rust_library.is_empty() {
        validate_rust_library_name(&manifest.rust_library)?;
    }
    // 运行期传输租约的 opt-in 必须与入站权限位同声明（两侧入口同口径）。
    validate_background_transport(manifest)?;
    // worker 声明的结构面（name 唯一 / file 形状）：双端同机制，
    // 不随端装配面门控；file 存在性需要插件目录上下文，挂装载入口
    // [`validate_worker_files`]（与 ptyQuota 的「安装期可通过、装载期拒绝」同款分层）。
    validate_worker_declarations(manifest)?;
    // 应用更新源声明：repo / slug / tagPrefix 是拼 URL 与资产名的输入，
    // 形态非法必须在装载 / 安装期拒绝（fail-visible），不能等到用户点检查更新。
    wasmnest_app_update::resolve_update_source(manifest.update.as_ref(), &manifest.id)
        .map_err(app_update_error)?;
    // 生命周期 / preopen 校验为桌面 manifest 专属面（移动 manifest 无这两个字段，
    // fork 迁移时随桌面装配面门控（`desktop-assembly`）
    #[cfg(feature = "desktop-assembly")]
    {
        validate_lifecycle(manifest)?;
        validate_preopen_category(manifest)?;
        validate_platform(manifest)?;
    }
    Ok(())
}

/// 校验 manifest `rustLibrary` 是单段文件 stem（不含路径成分）
///
/// `rustLibrary` 会被拼成 `插件目录/{rustLibrary}.wasm`。`Path::join` 遇绝对路径
/// 会替换基路径、`..` 可逃逸；审批哈希只覆盖插件目录，指向目录外的 wasm 不在
/// 钉扎范围内——用户批准“目录内良性 wasm”后实际加载的可能是别处的产物。
///
/// 空串合法（纯前端插件）；非空必须是单段文件名，拒绝 `/` `\` `:`（Windows
/// 盘符/ADS）、`.`、`..` 与任何以 `.` 开头的隐藏名。装载期另做 canonicalize
/// 检查（防符号链接），此处是安装/装载共用的第一道门。
pub fn validate_rust_library_name(name: &str) -> crate::Result<()> {
    if name.chars().any(|c| matches!(c, '/' | '\\' | ':'))
        || name == "."
        || name == ".."
        || name.starts_with('.')
    {
        return Err(crate::AppError::Plugin(format!(
            "plugin.json rustLibrary must be a single file stem (no path separators): {name:?}"
        )));
    }
    Ok(())
}

/// 校验运行期传输租约声明（manifest `backgroundTransport`）与入站权限位的搭配
///
/// `backgroundTransport: true` 的语义是「应用整段运行期对外可达」——传输面
/// （端口监听 + mDNS 广播）随应用启动拉起、随停用回收。这个待遇必须与真实
/// 的入站权限位绑定：没有 `ws:server` / `network:http` 的应用既注册不出端点，
/// 也不该仅凭一个布尔位换到「持续对外广播」。
///
/// 权限词汇真源 = 各端 SDK `permission.rs`；此处只比对 wire 字面（内核不反向
/// 依赖端 SDK crate，与 `manager` 其余权限门同形）。**不夹取、不降级**：声明
/// 与权限不配套即拒绝装载，错误点名字段、缺失项与替代做法。
pub(crate) fn validate_background_transport(manifest: &PluginManifest) -> crate::Result<()> {
    if !manifest.background_transport {
        return Ok(());
    }
    const SERVER_PERMISSIONS: [&str; 2] = ["ws:server", "network:http"];
    if manifest
        .permissions
        .iter()
        .any(|permission| SERVER_PERMISSIONS.contains(&permission.as_str()))
    {
        return Ok(());
    }
    Err(crate::AppError::Plugin(
        "plugin.json backgroundTransport=true 但 permissions 未声明入站权限位\
         （ws:server / network:http 至少一个）：运行期持有传输租约 = 应用整段运行期\
         对外可达（端口 + mDNS 广播），必须与对应的服务端权限一起声明。\
         只在界面打开时供服的应用请删去该字段（界面挂载会按需 acquire）"
            .to_string(),
    ))
}

/// 校验 manifest 的平台适配声明覆盖**桌面端**（`platform` 必填面之行为契约）
///
/// `platform` 是必填的 adapt/端声明（wire 层由 serde 拒缺失），本函数补上**门禁**
/// 语义：单端声明装载到另一端即显性拒绝——桌面端只放行 `desktop` / `both`，
/// `mobile`（仅移动）在此处 fail-visible，防止把移动端分发包放到桌面 resources /
/// 用户插件目录后「装了却不出现」或运行期行为错乱。
///
/// 为什么门禁住桌面装配面（`desktop-assembly`）：这就是「桌面端如何解释本端」的
/// 端事实，与 `validate_lifecycle` / `validate_preopen_category` 同档；移动端对等
/// 门禁住移动宿主（`plugin/loader.rs` / `plugin/downloader.rs`，移动 SDK 的
/// `PluginPlatform::supports`）。
#[cfg(feature = "desktop-assembly")]
pub fn validate_platform(manifest: &PluginManifest) -> crate::Result<()> {
    use crate::manifest::PluginPlatform;
    if !manifest.platform.supports(PluginPlatform::Desktop) {
        return Err(crate::AppError::Plugin(format!(
            "plugin.json platform=\"{}\" 与桌面端不匹配：该插件声明仅适配另一端\
             （platform 需为 \"desktop\"；双端适配写 \"both\"），桌面端拒绝装载",
            manifest.platform.as_str()
        )));
    }
    Ok(())
}

/// 校验 manifest 声明的实例生命周期策略
///
/// `ephemeral`（业务 worker 形态）**本期只预留类型**：宿主的一次性实例机制与
/// 调度框架尚未落地（启用清单未定），因此声明即**加载期显性拒绝**。
///
/// 为什么不能「先当常驻处理」：常驻语义下 worker 会与其存在理由**正好相反**地
/// 长驻——线性内存只能 grow 不能 shrink，长驻实例处理大输入会单调增长到宿主
/// 单实例限额（`runtime.rs::memory_growing` 拒绝增长 → guest trap）且不重启进程
/// 好不了。静默降级会让作者以为 worker 生效了，实际既没省内存又没省限额。
/// 拒绝时点名缺什么（缺调度方 + 传参协议 + 配额），便于对着清单补齐后再启用。
#[cfg(feature = "desktop-assembly")]
pub(crate) fn validate_lifecycle(manifest: &PluginManifest) -> crate::Result<()> {
    if manifest.lifecycle != InstanceLifecycle::Persistent {
        return Err(crate::AppError::Plugin(format!(
            "plugin.json lifecycle=\"{}\" 暂不可用：一次性实例机制与调度框架尚未落地 \
             （业务 worker 形态已登记，调度机制尚未启用；启用前需补齐调度方、store 传参协议、\
             权限模型与 per-app 配额）。请改用 lifecycle=\"persistent\" 或删去该字段",
            manifest.lifecycle.as_str()
        )));
    }
    Ok(())
}

/// 校验 manifest 声明的 WASI 预打开目录归属类别
///
/// `wasiPreopenDirs` 仅 worker 类别（`lifecycle: ephemeral`）可用——主 wasm-app
/// 文件访问一律走宿主 `host-fs` 授权机制（`fs:read` / `fs:write` 权限 + `fs_request_auth`
/// / preauth 目录授权）。非 worker 声明即**加载期显性拒绝**：静默忽略会让「声明了却
/// 没人读它」的目录配置一路活到分发链（fail-visible 形态之③）。
///
/// worker 未实现期间（调度机制未落地，双侧拒绝）`ephemeral` 本身被 [`validate_lifecycle`]
/// 拒绝，故本字段当前对一切 manifest 不可达——此处的类别闸门是取值域层面的落死，
/// worker 启用（ephemeral 放行）后 preopen 即恢复为 worker 专属能力。
#[cfg(feature = "desktop-assembly")]
pub(crate) fn validate_preopen_category(manifest: &PluginManifest) -> crate::Result<()> {
    if !manifest.wasi_preopen_dirs.is_empty() && manifest.lifecycle != InstanceLifecycle::Ephemeral
    {
        return Err(crate::AppError::Plugin(
            "plugin.json wasiPreopenDirs 仅 worker 类别（lifecycle=\"ephemeral\"）可用：\
             业务应用文件访问一律走宿主 host-fs 授权机制（permissions 声明 fs:read/fs:write，\
             目录经 fs_request_auth / preauth 授权并持久化）"
                .to_string(),
        ));
    }
    Ok(())
}

/// 校验 manifest 声明的内嵌 worker 条目的结构面（worker 机制，双端同机制）
///
/// - **条目数上限**：`PLUGIN_WORKER_DECLARATIONS_MAX`——每个条目都是一个独立 Store
///   的潜在实例化目标（默认 64 MiB 档），条数不设上限等于把宿主资源面交给清单；
/// - **name 在同一清单内唯一**：`host-worker.submit(worker)` 按名寻址，重名会让
///   第二个声明永远不可达——静默忽略重名等于让作者以为两个 worker 都存在；
/// - **name / file 非空**：空 name 无法寻址、空 file 无法定位，均为结构性必填；
/// - **file 必须是单一普通文件名**：worker wasm 固定住插件包 `worker/` 目录，
///   `file` 只是文件名——带分隔符 / 盘符 / `..` 的声明是路径注入面（借 `worker/`
///   前缀逃逸出插件目录），一律拒绝。
///
/// **file 存在性不在本函数**（需要插件目录上下文），挂装载入口
/// [`validate_worker_files`]；**`wasmHash` 也不在本函数**，挂在安装入口
/// （`manager::downloader::install_zip`，与主 `wasmHash` 同一入口）。
pub(crate) fn validate_worker_declarations(manifest: &PluginManifest) -> crate::Result<()> {
    let max = wasmnest_base::constants::PLUGIN_WORKER_DECLARATIONS_MAX;
    if manifest.workers.len() > max {
        return Err(crate::AppError::Plugin(format!(
            "plugin.json workers[] 共 {} 条，超过上限 {max}：每个 worker 都是一次独立 \
             Store 的实例化目标（默认 64 MiB 档），条数必须收敛",
            manifest.workers.len()
        )));
    }
    let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for (index, worker) in manifest.workers.iter().enumerate() {
        if worker.name.is_empty() {
            return Err(crate::AppError::Plugin(format!(
                "plugin.json workers[{index}] 含空 name：worker 名是 host-worker.submit \
                 的寻址键，必须非空"
            )));
        }
        if worker.file.is_empty() {
            return Err(crate::AppError::Plugin(format!(
                "plugin.json workers[{}] 缺 file：worker wasm 文件名必须非空\
                 （相对插件包 worker/ 目录，不含路径）",
                worker.name
            )));
        }
        // 跨平台同一口径（清单会被另一端装载，判据不能只在当前 OS 成立）：`/` 与
        // `\` 一律拒（另一端的分隔符），`:` 拒（Windows 盘符前缀 `C:n.wasm`——
        // `Path::push` 对带 prefix 的路径会**整体替换**掉 `worker/` 前缀；也是
        // NTFS 备用数据流语法），再按路径段兜住 `.` / `..` / 多段 / 根路径。
        // 逐字符查 `".."` 会误杀合法文件名（`a..b.wasm`），故按段判。
        let mut components = Path::new(&worker.file).components();
        let single_normal_name = matches!(components.next(), Some(std::path::Component::Normal(_)))
            && components.next().is_none();
        if !single_normal_name
            || worker.file.contains('/')
            || worker.file.contains('\\')
            || worker.file.contains(':')
        {
            return Err(crate::AppError::Plugin(format!(
                "plugin.json workers[{}] file=\"{}\" 不是单一文件名：worker wasm \
                 固定在插件包 worker/ 目录下，file 只写文件名、不含路径分隔符 / 盘符 / \"..\"\
                 （路径注入面，拒绝装载）",
                worker.name, worker.file
            )));
        }
        if !seen.insert(worker.name.as_str()) {
            return Err(crate::AppError::Plugin(format!(
                "plugin.json workers[] name=\"{}\" 重复：worker 名在同一清单内必须唯一\
                 （重名的第二个声明永远不可达）",
                worker.name
            )));
        }
    }
    Ok(())
}

/// 校验 manifest 声明的 worker wasm 文件在插件包 `worker/` 目录下存在（装载入口调用）
///
/// 结构校验（[`validate_worker_declarations`]，无目录上下文）已过之后的一道：
/// `plugin_dir/worker/<file>` 必须是存在文件。静默跳过缺失文件的声明会让
/// `submit` 到运行期才以「worker 名不存在」报错——目录扫描 / zip 解压时就能
/// 确认的事，不该拖到并行调用路径上（fail-visible 提前量）。
///
/// **摘要不在这里**：`wasmHash` 与主 `wasmHash` 同语义，校验落在安装入口
/// （`manager::downloader::install_zip`）——装载入口不重复读盘算哈希。
pub(crate) fn validate_worker_files(
    manifest: &PluginManifest,
    plugin_dir: &Path,
) -> crate::Result<()> {
    for worker in &manifest.workers {
        let path = plugin_dir.join("worker").join(&worker.file);
        if !path.is_file() {
            return Err(crate::AppError::Plugin(format!(
                "plugin.json workers[{}] file=\"{}\" 在插件包 worker/ 目录下不存在\
                 （期望 {}）：worker 声明必须有对应 wasm 产物",
                worker.name,
                worker.file,
                path.display()
            )));
        }
    }
    Ok(())
}

/// 解析 manifest 文本（含必填字段校验 + 授权策略声明拒绝）——两条入口的统一口径
///
/// 先解析成 `serde_json::Value` 再查策略声明、最后反序列化：宿主 manifest 结构里
/// **根本没有**策略字段，反序列化之后未知键已被 serde 丢掉，届时再查就查不到了
/// （这正是不加这道检查时「声明了也静默无效」的机制）。
pub(crate) fn parse_manifest_json(content: &str) -> crate::Result<PluginManifest> {
    let value: serde_json::Value = serde_json::from_str(content)
        .map_err(|e| crate::AppError::Plugin(format!("Failed to parse plugin.json: {}", e)))?;
    reject_policy_declaration(&value)?;
    let manifest: PluginManifest = serde_json::from_value(value)
        .map_err(|e| crate::AppError::Plugin(format!("Failed to parse plugin.json: {}", e)))?;
    validate_manifest_required(&manifest)?;
    Ok(manifest)
}

/// 授权策略相关的 manifest 键名（小写比较；**命中即拒，不看取值**）
///
/// 键名按「插件作者会怎么写」列全而不是只挡一个拼写：漏挡的后果是允许一条
/// 「声明了却没有任何一行代码读它」的配置留在包里，作者以为档位生效了。
const POLICY_DECLARATION_KEYS: &[&str] = &[
    "authstrategy",
    "authstrategies",
    "authpolicy",
    "authpolicies",
    "authorizationstrategy",
    "authorizationstrategies",
    "authorizationpolicy",
    "authorizationpolicies",
    "permissionstrategy",
    "permissionstrategies",
    "fsstrategy",
    "fsstrategies",
    "networkstrategy",
    "networkstrategies",
];

/// 通用键名（`strategy` / `policy` 一类）：只在取值命中档位词汇表时才拒
///
/// 这类键名太常见（别的用途也会叫 policy），一律拒会误伤正常声明；
/// 「键名像策略 + 取值是档位词汇」的组合才说明作者确实在声明档位。
const GENERIC_POLICY_KEYS: &[&str] = &["strategy", "strategies", "policy", "policies"];

/// 档位取值词汇表（与宿主 `AuthStrategy` 的 wire 值同源，两处各拼一套必然漂移）
const TIER_VALUES: [&str; 3] = [
    AuthStrategy::AlwaysAsk.as_str(),
    AuthStrategy::Default.as_str(),
    AuthStrategy::AlwaysAllow.as_str(),
];

/// manifest 不得声明授权策略档位 —— 声明即加载期显性拒绝
///
/// 档位是**用户**对某个应用的安全决定（宿主主库 `plugin_auth_policies` 是真源）；
/// manifest 是应用自报的静态声明，若允许它声明档位，等于应用自报「我可以免询问」。
/// 静默忽略比报错更危险：作者会以为声明生效了（详见 `parse_manifest_json` 的注释）。
pub(crate) fn reject_policy_declaration(value: &serde_json::Value) -> crate::Result<()> {
    if let Some((key_path, shown)) = find_policy_declaration(value) {
        return Err(crate::AppError::Plugin(format!(
            "plugin.json 不得声明授权策略档位（发现 {key_path} = {shown}）：\
             策略由用户在设置页按应用设置，真源在宿主主库，manifest 声明不会被读取"
        )));
    }
    Ok(())
}

/// 递归查找策略声明，返回 `(键路径, 取值摘要)`
///
/// 递归（含 `contributes` 等嵌套对象与数组元素）：写 `contributes.fsStrategy` 与写
/// 顶层一样都是「声明档位」，只查顶层等于留一条绕过路径。
fn find_policy_declaration(value: &serde_json::Value) -> Option<(String, String)> {
    find_policy_declaration_at(value, "")
}

fn find_policy_declaration_at(value: &serde_json::Value, path: &str) -> Option<(String, String)> {
    match value {
        serde_json::Value::Object(map) => {
            for (key, child) in map {
                let key_lc = key.to_ascii_lowercase();
                let key_path = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                if POLICY_DECLARATION_KEYS.contains(&key_lc.as_str()) {
                    return Some((key_path, describe_value(child)));
                }
                if GENERIC_POLICY_KEYS.contains(&key_lc.as_str()) && carries_tier_value(child) {
                    return Some((key_path, describe_value(child)));
                }
                if let Some(found) = find_policy_declaration_at(child, &key_path) {
                    return Some(found);
                }
            }
            None
        }
        serde_json::Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                if let Some(found) = find_policy_declaration_at(item, &format!("{path}[{index}]")) {
                    return Some(found);
                }
            }
            None
        }
        _ => None,
    }
}

/// 取值（含数组元素形态）是否命中档位词汇表
fn carries_tier_value(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::String(s) => TIER_VALUES.contains(&s.as_str()),
        serde_json::Value::Array(items) => items.iter().any(carries_tier_value),
        serde_json::Value::Object(map) => map.values().any(carries_tier_value),
        _ => false,
    }
}

/// 取值摘要（错误文案点名用；超长截断，避免把整个 manifest 抄进错误里）
fn describe_value(value: &serde_json::Value) -> String {
    let raw = value.to_string();
    if raw.chars().count() > 60 {
        format!("{}…", raw.chars().take(60).collect::<String>())
    } else {
        raw
    }
}

/// 插件 id 最大长度（反向域名约定，避免超长 id 打日志/路径）
pub(crate) const PLUGIN_ID_MAX_LEN: usize = 100;

/// 校验插件 id 是否为合法反向域名格式
///
/// 规则：小写字母/数字开头的小写段，以 `.` 分段（至少两段），
/// 段内可含连字符（不允许首尾连字符、连续点、下划线、大写）。
/// 如 `com.wasmnest.bedcode` ✓，`Com.WasmNest.X` ✗，`my_plugin` ✗。
pub fn validate_plugin_id(id: &str) -> bool {
    if id.is_empty() || id.len() > PLUGIN_ID_MAX_LEN {
        return false;
    }
    // 至少两段反向域名：segment(.segment)+
    let segments: Vec<&str> = id.split('.').collect();
    if segments.len() < 2 {
        return false;
    }
    segments.iter().enumerate().all(|(i, seg)| {
        if seg.is_empty() {
            return false;
        }
        let bytes = seg.as_bytes();
        // 首段必须纯字母数字（^[a-z0-9]+），拒绝 "my-plugin.com" 形态
        if i == 0 {
            return bytes
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
        }
        if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
            return false;
        }
        if !bytes[bytes.len() - 1].is_ascii_lowercase() && !bytes[bytes.len() - 1].is_ascii_digit()
        {
            return false;
        }
        bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    })
}

/// 校验插件目录名与 manifest id 绑定一致
///
/// 目录名是插件文件系统的物理锚点（watcher 热重载按目录名取 id、
/// 卸载按 `plugins_dir/{id}` 删除、文件服务挂载路径含 id），
/// manifest.id 是权限/存储/注册表的逻辑锚点。两者不一致 =
/// 目录被复制改名或 manifest 被替换，直接拒绝。
pub fn validate_dir_binding(dir_name: &str, manifest_id: &str) -> bool {
    dir_name == manifest_id
}

#[cfg(test)]
#[path = "../tests/manager/validation/tests.rs"]
mod tests;
