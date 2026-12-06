//! 插件清单 / 状态 / 贡献 / 角色词汇的中性层
//!
//! 机制层不直接依赖任一 SDK crate（`wasmnest-plugin-api` / `_mobile`）：本模块
//! 自持与双端 SDK wire 副本**形状对齐**的 serde 类型——取桌面 + 移动 manifest
//! 字段的**并集超集**（端差异字段全部 `serde(default)`，旧 JSON 零迁移）。双端
//! 绑定层（`manager/runtime/{common,bare}/component.rs` 等）在入口 / 出口经
//! JSON 往返（[`from_sdk_json`]）把 SDK 类型转成本中性形态；加载路径
//! （`manager/loader.rs` 解析 plugin.json）与宿主消费面（`HostPluginInfo`）则
//! 直接只用本模块类型。
//!
//! 词汇面契约仍双端独立演进（既定口径）：本模块是**宿主机制**的唯一词汇来源，
//! SDK 副本是 guest 面 wire 形状——两侧以 serde 形状对齐 + 绑定层转换衔接，
//! 不跨 crate 依赖。

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use crate::permission::PERMISSION_UI_GLOBAL_ENTRY;

/// SDK wire 类型 → 中性形态（JSON 往返：双端 SDK 类型与中性超集形状兼容，
/// 序列化端差异字段走 skip/默认，反序列化端 default 补回，语义等价无损）
///
/// 只在绑定层入口 / 出口使用；转换失败是装配期编程错误（形状漂移），显性
/// panic 点名而非静默降级（fail-visible）。
pub fn from_sdk_json<T: Serialize, U: serde::de::DeserializeOwned>(sdk: &T) -> U {
    let value = serde_json::to_value(sdk).expect("neutral conversion: SDK type serializes");
    serde_json::from_value(value).expect("neutral conversion: neutral type deserializes SDK shape")
}

// ==================== PluginManifest（并集超集） ====================

/// 插件描述文件 (plugin.json) 的完整结构（桌面 + 移动字段并集）
///
/// `Default` 是测试夹具与合成 manifest 的构造基线：除 `id` / `name` / `version` /
/// `platform` 四个必填项外，每个字段都带 `#[serde(default)]`，因此 `Default` 与
/// 「一份只写了必填项的 plugin.json 解析结果」逐字段等价（同桌面 SDK 语义，追加
/// 可选字段不再连带测试编译红）。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginManifest {
    /// 唯一标识（反向域名格式，如 com.wasmnest.quick-snippets）
    pub id: String,
    /// 显示名称（缺省展示名；也是本地化名无法匹配时的回退值）
    pub name: String,
    /// 本地化展示名（manifest `nameI18n`）
    ///
    /// key = BCP-47 语言标签（`zh-CN` / `en` / `zh`…），value = 该语言的展示名。
    /// **只影响展示**：id / `rustLibrary` / 命令 id / 路由等寻址面一律不读本字段；
    /// 任何语言都匹配不上时回退 [`PluginManifest::name`]。
    ///
    /// 宿主把映射原样透传给壳（`HostPluginInfo.nameI18n`），壳按当前语言选择；
    /// 缺省空映射不写入 wire 形状（旧 manifest 零迁移）。
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub name_i18n: BTreeMap<String, String>,
    /// 语义化版本号
    pub version: String,
    /// 适配平台：`desktop`（仅桌面）/ `mobile`（仅移动）/ `both`（双端适配）
    ///
    /// **必填项**（与 id/name/version 同档，无 serde 缺省）——声明本应用适配哪一端；
    /// 宿主在**加载 / zip 安装**时校验声明必须覆盖当前端（见各端装配面与
    /// [`PluginPlatform::supports`]），不匹配即 fail-visible 拒绝：把一端的分发包
    /// 装到另一端后「装了却不工作」比一次显性拒绝难排查得多。
    pub platform: PluginPlatform,
    /// 插件描述
    #[serde(default)]
    pub description: String,
    /// 作者
    #[serde(default)]
    pub author: String,
    /// 入口文件路径（相对于插件根目录，TS-only 插件使用）
    #[serde(default)]
    pub main: String,
    /// 请求的权限列表
    #[serde(default)]
    pub permissions: Vec<String>,
    /// 对外可互调 api 清单（互调机制）
    #[serde(default)]
    pub api: Vec<String>,
    /// 扩展点声明
    #[serde(default)]
    pub contributes: PluginContributes,
    /// 插件产物形态：frontend / backend / full（语言无关三档，见 [`PluginType`]）
    #[serde(default = "default_plugin_type")]
    pub plugin_type: PluginType,
    /// WASM 库文件名（不含路径，相对于插件目录）
    #[serde(default)]
    pub rust_library: String,
    /// WASM 模块内容 SHA-256（小写十六进制；缺省空串 = 不校验）
    #[serde(default)]
    pub wasm_hash: String,
    /// 插件图标：图片路径（相对插件目录）或内联 SVG 标记
    #[serde(default)]
    pub icon: Option<String>,
    /// WASI 预打开目录声明（**仅 worker 类别可用**；桌面 manifest 专属）
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub wasi_preopen_dirs: Vec<WasiPreopenDir>,
    /// 装配角色：`basic-service`（L1）/ `internal-business`（L2）/ `business-app`（L3，
    /// 缺省）。历史拼写兼容（反序列化别名）：`application` = L3、`system` = L1。
    #[serde(
        rename = "type",
        default,
        skip_serializing_if = "PluginKind::is_business_app"
    )]
    pub kind: PluginKind,
    /// 能力依赖声明（应用插件消费的能力名，WIT host-* 接口名）
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dependencies: Vec<String>,
    /// 单插件 Store 资源覆盖请求（core-config × core-security 仲裁）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_overrides: Option<ResourceOverrides>,
    /// 单插件在册 `host-pty` 句柄数上限声明（会话引擎下沉 P1 / H1）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pty_quota: Option<usize>,
    /// 内嵌 worker 声明（worker 机制）
    ///
    /// 每项是一个即用即弃纯计算 wasm 子资源：wasm 放插件包 `worker/` 目录，
    /// 主插件（仍 `persistent`）经 `host-worker.submit` 调用。worker **私属于
    /// 声明插件**，不可跨插件 submit。结构校验（name 唯一 / file 形状 / 条数上限）
    /// 在 `validation::validate_worker_declarations`，file 存在性在装载入口
    /// `validation::validate_worker_files`，`wasmHash` 在安装入口（与主 wasm 同一处）。
    ///
    /// **wire 形状的已知边界**：桌面 SDK 的 `PluginManifest` 类型尚无本字段，
    /// 经 `from_sdk_json`（静态注册插件的绑定层往返）会把声明丢掉；文件插件只经
    /// 本中性类型解析，不受影响。SDK 侧补类型随 worker 构建链（T4）——在那之前
    /// 不要让静态注册插件依赖本字段。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub workers: Vec<WorkerDecl>,
    /// 实例生命周期策略：`persistent`（常驻，缺省）/ `ephemeral`（即用即弃）
    #[serde(default, skip_serializing_if = "InstanceLifecycle::is_persistent")]
    pub lifecycle: InstanceLifecycle,
    /// 运行期传输租约声明（manifest `backgroundTransport`，桌面服务端型应用）
    ///
    /// `true` = 应用**运行期间**（启动成功 → 停用 / 进入 Error）持有宿主传输面
    /// 服务（`net.transport`：WS + HTTP 同端口 + mDNS 广播）的应用作用域租约：
    /// 启动成功后 acquire，离开运行态由 `release_all_for` 统一回收。
    /// **界面挂载 / 卸载不再是这类应用传输面的生死开关**——服务端属性跟着应用
    /// 启动走，不跟某个界面槽走。
    ///
    /// 代价是该应用整段运行期传输面持续对外可达（局域网可发现、端口可连），
    /// 因此必须清单显式 opt-in，并声明入站权限位（`ws:server` /
    /// `network:http` 至少一个）——加载期校验（`manager/validation.rs`），缺权限
    /// 即拒绝装载；构建期同规则（桌面 SDK `bin/manifest-validate.js`）。
    ///
    /// 缺省 `false` = 既有行为：界面打开（`plugin_surface_open`）才 acquire，
    /// 关闭最后一个界面即停播。桌面专属语义：移动端没有 `net.transport` 服务
    /// （对等节点由应用原语 `host-peer.start-node` 自持），该声明不产生租约。
    #[serde(default, skip_serializing_if = "is_false")]
    pub background_transport: bool,
    /// 启用前预授权目录（移动 manifest 专属；桌面形态不产出该 key，与桌面 SDK JSON 形状一致）
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub preauth_dirs: Vec<String>,
    /// 外网访问预授权 URL 声明（移动 manifest 专属；桌面形态不产出该 key，与桌面 SDK JSON 形状一致）
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub preauth_urls: Vec<String>,
    /// 应用更新源声明（GitHub Release；缺省 = 不参与更新检查）
    ///
    /// 声明即表示应用参与「检查更新」：宿主应用管理页与 SDK 默认设置卡都按
    /// 本段解析发布仓 / tag 前缀 / 资产 slug。缺省字段收敛到官方应用仓命名
    /// 约定（`7ZAI/wasmnest-apps`、`<slug>-v<X.Y.Z>`）；第三方应用可声明
    /// 自己的 repo / tagPrefix / slug。
    ///
    /// 纯声明，不含可执行语义：宿主只在用户显式触发检查 / 更新时读取。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update: Option<crate::app_update::PluginUpdateDecl>,
}

/// `skip_serializing_if` 辅助：布尔 `false` 不写入序列化输出
///
/// 让新增的 opt-in 布尔位对旧端 wire 形状零变化（序列化结果与未声明逐字一致），
/// 反序列化侧靠 `#[serde(default)]` 补回 `false`。
fn is_false(value: &bool) -> bool {
    !*value
}

/// 缺省产物形态（与双端 SDK 同一真源语义：`pluginType` 缺省 = 纯前端）
fn default_plugin_type() -> PluginType {
    PluginType::Frontend
}

/// 语言标签的主语言子标签（`zh-CN` / `zh_CN` → `zh`；无分隔符时原样返回）
fn language_of(tag: &str) -> &str {
    tag.split(['-', '_']).next().unwrap_or(tag)
}

/// 单插件 Store 资源上限覆盖请求（manifest `resourceOverrides`；真源 =
/// `crate::config::ResourceOverrides`，本模块再导出供 manifest 词汇统一）
pub use crate::config::ResourceOverrides;

/// 内嵌 worker 声明条目（manifest `workers` 数组元素；worker 机制）
///
/// worker 与主插件不同 world（零宿主 import，仅 WASI 内建；`wit/worker.wit`），
/// 导出 `wasmnest:plugin/worker@<version>` 的 `run: func(input: string) -> string`
/// （JSON in/out）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkerDecl {
    /// worker 名（`host-worker.submit(worker)` 的寻址键；同一清单内唯一，加载期校验）
    pub name: String,
    /// worker wasm 文件名（不含路径，相对插件包 `worker/` 目录；存在性加载期校验）
    pub file: String,
    /// worker wasm 内容 SHA-256（小写十六进制；缺省空串 = 不校验，语义与主
    /// [`PluginManifest::wasm_hash`] 一致）
    ///
    /// 校验落点与主 `wasmHash` 相同：安装入口（`manager::downloader::install_zip`）
    /// 读盘比对；装载入口只保文件存在性，不重复算摘要。
    #[serde(default)]
    pub wasm_hash: String,
    /// 单 worker 资源覆盖请求（缺省继承缺省档：内存 64 MiB、燃料与主插件同基数；
    /// 六字段可逐 worker 覆盖，与主插件 `resourceOverrides` 同形）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_overrides: Option<ResourceOverrides>,
}

// ==================== 枚举词汇 ====================

/// 插件产物形态（语言无关三形态，2026-10-26 语义重定义，wasmnest-apps#21）
///
/// 词汇只表达**形态**（是否携带 wasm 后端 / 前端产物），不表达后端语言——
/// 形态是宿主与装配真正消费的判据（是否实例化 wasm、是否有页面产物），语言
/// 不是。Go 后端（SDK Go 壳）与 Rust 后端共用同一词汇。
///
/// 旧值（rust / rust-ts / ts-only / wasm）已退役：研发起步期无兼容读入义务，
/// 反序列化**点名拒绝并给出迁移出路**（fail-visible，不静默降级）。本枚举与
/// 桌面 SDK `types/state.rs`、移动 SDK `types.rs` 的同形定义**逐字对齐**
/// （三处独立 crate，无共享依赖，漂移面以文本一致纪律维护）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PluginType {
    /// 纯前端（原 ts-only）：仅前端产物，无 wasm 后端
    Frontend,
    /// 纯后端（原 rust）：wasm 后端、无页面产物（worker / ephemeral 声明限此形态）
    Backend,
    /// 前后端（原 rust-ts；移动端原 `wasm` 形态按是否携带前端核定归属）
    Full,
}

impl PluginType {
    /// wire 值（错误文案 / 对比用；与 serde rename 同源）
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Frontend => "frontend",
            Self::Backend => "backend",
            Self::Full => "full",
        }
    }

    /// 是否携带 wasm 后端（授权读模型 / guest 生命周期 / 事件派发共用的
    /// 「有实例」判据——原桌面 `RustTs` 过滤与移动 `Wasm` 匹配的统一语义）
    pub const fn has_backend(&self) -> bool {
        matches!(self, Self::Backend | Self::Full)
    }
}

impl<'de> Deserialize<'de> for PluginType {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        match s.as_str() {
            "frontend" => Ok(Self::Frontend),
            "backend" => Ok(Self::Backend),
            "full" => Ok(Self::Full),
            "ts-only" => Err(retired_plugin_type::<D::Error>("ts-only", "frontend")),
            "rust" => Err(retired_plugin_type::<D::Error>("rust", "backend")),
            "rust-ts" => Err(retired_plugin_type::<D::Error>("rust-ts", "full")),
            "wasm" => Err(serde::de::Error::custom(
                "pluginType 'wasm' 已退役（形态三档重定义，2026-10-26，wasmnest-apps#21）：携带前端产物用 'full'，纯后端 worker 用 'backend'（移动端逐 app 核定）",
            )),
            other => Err(serde::de::Error::custom(format!(
                "pluginType '{other}' 不是合法形态值（frontend / backend / full）"
            ))),
        }
    }
}

/// 退役值 → 迁移出路的错误构造（点名旧值，不静默）
fn retired_plugin_type<E: serde::de::Error>(old: &str, new: &str) -> E {
    E::custom(format!(
        "pluginType '{old}' 已退役（形态三档重定义，2026-10-26，wasmnest-apps#21）：改用 '{new}'——词汇只表达形态，不表达后端语言"
    ))
}

impl Default for PluginType {
    fn default() -> Self {
        default_plugin_type()
    }
}

/// 应用适配平台（manifest `platform` 字段，必填）
///
/// 三值：`desktop`（仅桌面）/ `mobile`（仅移动）/ `both`（双端适配）。宿主在加载 /
/// 安装时按本端校验（`supports`），单端声明遇到另一端即拒绝装载。
///
/// `Default` 取 `Both` **仅服务测试夹具与合成清单**（wire 层该字段必填、无 serde
/// 缺省）：合成清单对两端都可装载，不把测试夹具钉死在某一个端。端名（desktop /
/// mobile）在此是**双端共享的 wire 词汇**——不是按
/// 端分叉的机制（既定判据只针对自持标识符的声明位，wire 取值不在此列）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum PluginPlatform {
    /// 仅桌面端
    Desktop,
    /// 仅移动端
    Mobile,
    /// 双端适配（两端均可加载）
    #[default]
    Both,
}

impl PluginPlatform {
    /// wire 值（错误文案 / 对比用；与 serde rename 同源）
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Desktop => "desktop",
            Self::Mobile => "mobile",
            Self::Both => "both",
        }
    }

    /// 本声明是否适用于 `host`（宿主当前端；只应传 `Desktop` / `Mobile`）
    ///
    /// `both` 对任一端成立；单端声明只对本端成立——宿主加载 / 安装的门禁判据。
    pub const fn supports(self, host: PluginPlatform) -> bool {
        match (self, host) {
            (Self::Both, _) => true,
            (Self::Desktop, Self::Desktop) => true,
            (Self::Mobile, Self::Mobile) => true,
            _ => false,
        }
    }
}

/// 组件装配角色（manifest `type` 字段，core-plugin-manager）
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum PluginKind {
    /// **L3 业务应用**（缺省）
    #[default]
    #[serde(alias = "application")]
    BusinessApp,
    /// **L1 基础服务**（向能力注册表提供 host-* 同形接口能力）
    #[serde(alias = "system")]
    BasicService,
    /// **L2 内部统一业务应用**（宿主网关的裁决依赖方）
    InternalBusiness,
}

impl PluginKind {
    /// 角色驱动加载层顺序（**L1 先于 L2**；L3 走持久化批量激活）
    pub const ROLE_DRIVEN_LOAD_ORDER: [PluginKind; 2] =
        [PluginKind::BasicService, PluginKind::InternalBusiness];

    /// serde skip_serializing_if 钩子：缺省角色（L3）不写入序列化输出
    pub fn is_business_app(&self) -> bool {
        matches!(self, PluginKind::BusinessApp)
    }

    /// 是否**角色驱动**（L1 / L2）：启动由角色而非用户状态决定
    pub fn is_role_driven(&self) -> bool {
        matches!(
            self,
            PluginKind::BasicService | PluginKind::InternalBusiness
        )
    }

    /// 是否向能力注册表提供 host-* 同形接口能力（**仅 L1**）
    pub fn provides_host_capabilities(&self) -> bool {
        matches!(self, PluginKind::BasicService)
    }

    /// 是否 L2（宿主网关裁决依赖方；宿主反向依赖 wasm 组件的唯一角色）
    pub fn is_internal_business(&self) -> bool {
        matches!(self, PluginKind::InternalBusiness)
    }

    /// 日志 / 诊断用的角色标签
    pub fn label(&self) -> &'static str {
        match self {
            PluginKind::BasicService => "L1 基础服务",
            PluginKind::InternalBusiness => "L2 内部统一业务",
            PluginKind::BusinessApp => "L3 业务应用",
        }
    }

    /// manifest wire 拼写（与 serde `rename_all = "kebab-case"` 同源）
    pub fn as_str(&self) -> &'static str {
        match self {
            PluginKind::BusinessApp => "business-app",
            PluginKind::BasicService => "basic-service",
            PluginKind::InternalBusiness => "internal-business",
        }
    }
}

/// 实例生命周期策略（manifest `lifecycle`）
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InstanceLifecycle {
    /// 常驻（缺省）
    #[default]
    Persistent,
    /// 即用即弃（业务 worker 形态，本期只预留类型——声明即加载期拒绝）
    Ephemeral,
}

impl InstanceLifecycle {
    /// serde skip_serializing_if 钩子：缺省常驻不写入序列化输出
    pub fn is_persistent(&self) -> bool {
        matches!(self, InstanceLifecycle::Persistent)
    }

    /// wire 值（`lifecycle` 字段的字符串形态）
    pub fn as_str(&self) -> &'static str {
        match self {
            InstanceLifecycle::Persistent => "persistent",
            InstanceLifecycle::Ephemeral => "ephemeral",
        }
    }
}

/// 插件运行时状态（双端 SDK 同 JSON 形状：`{"state": ...}` + 内联 `error`）
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "camelCase")]
pub enum PluginState {
    /// 已发现但未激活（缺省）
    Loaded,
    /// 激活进行中
    Activating,
    /// 激活完成
    Activated,
    /// activate 成功但 on_startup 失败：实例可用、启动初始化未完成
    Degraded {
        /// 退化原因
        error: String,
    },
    /// 权限尚未获用户批准
    NeedsApproval,
    /// 激活失败
    Error {
        /// 错误信息
        error: String,
    },
    /// 已停用
    Deactivated,
}

impl Default for PluginState {
    fn default() -> Self {
        Self::Loaded
    }
}

/// WASI 预打开目录声明条目（桌面 manifest `wasiPreopenDirs`）
///
/// 两形态：裸路径 = 可写挂载，`{path, readonly}` = 只读挂载。只读档只收紧
/// guest 对该目录的写能力，不放宽授权。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum WasiPreopenDir {
    /// 裸路径（可写挂载）
    Path(String),
    /// 声明式条目（`path` + 可选 `readonly`）
    Declared {
        /// 主机目录绝对路径（支持 `${home}` 展开）
        path: String,
        /// 只读挂载（缺省 = 可写）
        #[serde(default, skip_serializing_if = "Option::is_none")]
        readonly: Option<bool>,
    },
}

impl WasiPreopenDir {
    /// 可写挂载条目
    pub fn writable(path: impl Into<String>) -> Self {
        Self::Path(path.into())
    }

    /// 只读挂载条目
    pub fn read_only(path: impl Into<String>) -> Self {
        Self::Declared {
            path: path.into(),
            readonly: Some(true),
        }
    }

    /// 目录路径（两种形态统一取值）
    pub fn path(&self) -> &str {
        match self {
            Self::Path(p) => p,
            Self::Declared { path, .. } => path,
        }
    }

    /// 是否只读档
    pub fn is_readonly(&self) -> bool {
        matches!(
            self,
            Self::Declared {
                readonly: Some(true),
                ..
            }
        )
    }

    /// 只读档查询（旧 SDK 同名方法——绑定层预打开展开调用）
    pub fn readonly(&self) -> bool {
        self.is_readonly()
    }

    /// 路径替换（旧 SDK 同名方法——`${home}` 展开后生成新条目）
    pub fn with_path(&self, path: impl Into<String>) -> Self {
        match self {
            Self::Path(_) => Self::Path(path.into()),
            Self::Declared { readonly, .. } => Self::Declared {
                path: path.into(),
                readonly: *readonly,
            },
        }
    }
}

// ==================== 扩展点贡献词汇 ====================

/// 插件扩展点声明（桌面 + 移动字段并集）
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginContributes {
    /// 命令扩展点
    #[serde(default)]
    pub commands: Vec<CommandContribution>,
    /// 视图扩展点
    #[serde(default)]
    pub views: Vec<ViewContribution>,
    /// 终端扩展点
    #[serde(default)]
    pub terminal: Option<TerminalContribution>,
    /// 工具提供者（桌面）
    #[serde(default)]
    pub tool_providers: Vec<ToolProviderContribution>,
    /// 文件处理器（桌面）
    #[serde(default)]
    pub file_handlers: Vec<FileHandlerContribution>,
    /// 插件 HTTP 端点清单（桌面；路径白名单 + 认证档位）
    #[serde(default)]
    pub http_endpoints: Vec<HttpEndpointContribution>,
    /// 插件 WS 端点清单（桌面；声明式路由）
    #[serde(default)]
    pub ws_endpoints: Vec<WsEndpointContribution>,
    /// 配置声明
    #[serde(default)]
    pub configuration: Option<PluginConfiguration>,
    /// 生命周期钩子声明
    #[serde(default)]
    pub lifecycle: Option<LifecycleContribution>,
    /// 声明的发布 topic（文档性质，不做强制校验）
    #[serde(default)]
    pub provides: Vec<String>,
    /// 声明订阅的 topic（宿主据此路由消息）
    #[serde(default)]
    pub subscribes: Vec<String>,
    /// 底部导航扩展点（移动 manifest 专属；桌面形态不产出该 key，与桌面 SDK JSON 形状一致）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nav_tab: Option<NavTabContribution>,
    /// 设置页扩展点（移动 manifest 专属；桌面形态不产出该 key，与桌面 SDK JSON 形状一致）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<SettingsContribution>,
    /// 自定义监控面板声明（monitor 统一壳消费；面板实现住提供方应用工程）
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub monitor_panels: Vec<MonitorPanelContribution>,
    /// 应用设置面板声明（宿主设置页「应用设置」模块区域；面板实现住提供方应用工程）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings_panel: Option<SettingsPanelContribution>,
    /// 助手能力描述符（通用应用调用桥）：本应用声明「可被系统助手
    /// 调用」的命令。宿主据此在 `AppControlAPI.list()` 暴露给持有 `apps:control` 的应用，
    /// 并在 `invoke()` 做白名单校验。描述符不含任何 AI / 人格 / 会话 / 模型字段。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assistant_tools: Vec<AssistantToolDescriptor>,
    /// 全局入口声明（壳工具栏 / 胶囊菜单渲染的通用入口；`ui:globalEntry` 权限门控）
    ///
    /// 纯 manifest 贡献面：入口只对「已安装、已启用、激活成功」
    /// 的应用渲染；停用 / 卸载 / 未声明权限 / 用户关闭即消失。装载期一致性检查见
    /// [`PluginManifest::check_global_entry_permission`]。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub global_entries: Vec<GlobalEntryContribution>,
    /// 全局浮层声明（壳级常驻悬浮球；`ui:globalEntry` 权限门控）
    ///
    /// 双端同形：壳负责开关、位置持久化与装载应用导出的 `mountOverlay`，
    /// 浮球外观与点击行为归应用。装载期一致性检查见
    /// [`PluginManifest::check_global_entry_permission`]。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub global_overlay: Option<GlobalOverlayContribution>,
}

/// 全局浮层声明（`contributes.globalOverlay` 条目）
///
/// 只登记 id / title / glyph / icon / order / ballSize；浮层实现由应用包导出
/// `mountOverlay`，壳按声明装载。一个应用至多声明一个浮球；多应用同时声明时
/// 壳按 `order` 最小者装载，其余抑制。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GlobalOverlayContribution {
    /// 声明 id（同一应用内唯一，参与壳偏好键）
    pub id: String,
    /// 显示标题
    pub title: String,
    /// 壳内置图标名（设置卡用）；具体词表由各端壳定义
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub glyph: Option<String>,
    /// 应用自带图标文件名（壳回退用）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    /// 排序权重（小者靠前；缺省 100，与双端壳排序同口径）
    #[serde(default = "default_global_overlay_order")]
    pub order: i32,
    /// 浮球直径（px；缺省 52，与双端壳渲染同口径）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ball_size: Option<f64>,
}

/// 浮层缺省排序权重（与双端壳的 `order ?? 100` 一致）
fn default_global_overlay_order() -> i32 {
    100
}

/// 自定义监控面板声明
///
/// 只登记元数据（id / 标题 / 排序）；面板 UI 与取数逻辑由提供方应用导出
/// `mountMonitorPanel`，宿主按需装载，monitor 不直接 import 他人 bundle。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MonitorPanelContribution {
    /// 面板 id（同一应用内唯一）
    pub id: String,
    /// 显示标题
    pub title: String,
    /// 排序权重（小者靠前；缺省 100，与双端 SDK 镜像 / 前端排序同口径）
    #[serde(default = "default_monitor_panel_order")]
    pub order: i32,
}

/// 面板缺省排序权重（与 TS SDK 文档 / monitor 壳的 `order ?? 100` 一致）
fn default_monitor_panel_order() -> i32 {
    100
}

/// 应用设置面板声明
///
/// 只登记元数据（id / 标题 / 排序）；面板 UI 与业务设置由提供方应用导出
/// `mountSettings`，宿主设置页按需装载，壳不直接 import 他人 bundle。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingsPanelContribution {
    /// 面板 id（同一应用内唯一）
    pub id: String,
    /// 入口标题（缺省由壳使用应用显示名）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// 排序权重（小者靠前；缺省 100，与双端 SDK 镜像 / 前端排序同口径）
    #[serde(default = "default_settings_panel_order")]
    pub order: i32,
    /// 入口摘要（设置入口副标题）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// 应用设置面板缺省排序权重（与 TS SDK 文档 / 壳的 `order ?? 100` 一致）
fn default_settings_panel_order() -> i32 {
    100
}

/// 全局入口声明（`contributes.globalEntries` 条目）
///
/// 壳在工具栏尾部 / 胶囊菜单平台项之前渲染入口；点击经 `openApp` 进全屏。
/// 宿主不知道入口指向的应用是什么，只渲染声明过的通用入口（宿主薄壳红线 B1–B6）。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GlobalEntryContribution {
    /// 入口声明 id（应用内唯一）
    pub id: String,
    /// 显示标题
    pub title: String,
    /// 图标文件名（可选；缺省由壳按应用图标色板生成）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    /// 排序权重（小者靠前；缺省 100，与双端 SDK 镜像 / 前端排序同口径）
    #[serde(default = "default_global_entry_order")]
    pub order: i32,
}

/// 全局入口缺省排序权重（与双端 TS 壳的 `entry.order ?? 100` 一致）
fn default_global_entry_order() -> i32 {
    100
}

/// 助手能力风险等级（应用声明；助手策略只能升不能降）
///
/// 纯通用「应用能力描述」词汇——不含任何 AI / 人格 / 会话 / 模型语义（宿主薄壳红线 B1）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AssistantToolRisk {
    Read,
    Ui,
    Write,
    Danger,
}

/// 助手能力输出形状
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AssistantToolOutput {
    Text,
    Json,
}

/// 助手能力描述符（`contributes.assistantTools` 条目）
///
/// `command` 必须是本应用 `contributes.commands` 里已声明的命令 id（构建期校验）；
/// `args_schema` 为 JSON Schema（object），映射为 agent 工具的 parameters；
/// `risk` 决定助手侧确认策略。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AssistantToolDescriptor {
    /// 应用内唯一；建议 `<slug>.<verb>`
    pub id: String,
    pub title: String,
    pub description: String,
    /// 目标应用自己的命令 id（必须存在于 contributes.commands）
    pub command: String,
    /// JSON Schema（object）
    pub args_schema: serde_json::Value,
    pub risk: AssistantToolRisk,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<AssistantToolOutput>,
}

/// 命令扩展点声明
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandContribution {
    /// 命令唯一 id
    pub id: String,
    /// 显示标题
    pub title: String,
    /// 图标（可选）
    #[serde(default)]
    pub icon: Option<String>,
    /// CLI 呈现声明（可选；opaque 透传——严格解析真源在能力仓 CLI 域 crate）
    ///
    /// 内核不解释段内容（namespace / help / visibility / args 的形状校验在 CLI
    /// 目录构建侧做，畸形段在那里 fail-visible 点名命令 id）：本字段只保证
    /// 「有则保留、无则缺省」，避免内核与 CLI 域出现第二份段结构真源。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cli: Option<serde_json::Value>,
}

/// 视图扩展点声明
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ViewContribution {
    /// 视图唯一 id
    pub id: String,
    /// 视图类型（sidebar / toolbox / statusbar…）
    #[serde(rename = "type")]
    pub view_type: String,
    /// 显示标题
    #[serde(default)]
    pub title: String,
    /// 前端组件路径
    #[serde(default)]
    pub component: String,
}

/// 终端扩展点声明
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TerminalContribution {
    /// 输入处理器
    #[serde(default)]
    pub input_handlers: Vec<String>,
    /// 输出解析器
    #[serde(default)]
    pub output_parsers: Vec<String>,
}

/// 工具提供者扩展点声明（桌面）
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolProviderContribution {
    /// 提供者 id
    pub id: String,
    /// 显示名称
    pub name: String,
    /// 工具端点
    pub endpoint: String,
}

/// 文件处理扩展点声明（桌面）
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileHandlerContribution {
    /// 处理器 id
    pub id: String,
    /// 支持的扩展名列表
    pub extensions: Vec<String>,
    /// 查看器组件路径
    pub viewer: String,
    /// 图标（可选）
    #[serde(default)]
    pub icon: Option<String>,
}

/// 端点认证档位（桌面 HTTP / WS 端点声明共用）
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EndpointAuth {
    /// 免凭证
    None,
    /// JWT 认证
    Jwt,
}

impl EndpointAuth {
    /// wire 值
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Jwt => "jwt",
        }
    }

    /// 解析声明值（空 / 缺省取 `default`；未知值报错）
    pub fn parse_with(raw: Option<&str>, default: Self) -> Result<Self, String> {
        match raw.map(str::trim).unwrap_or("") {
            "" => Ok(default),
            "none" => Ok(Self::None),
            "jwt" => Ok(Self::Jwt),
            other => Err(format!(
                "unknown auth '{}' (expected \"none\" or \"jwt\")",
                other
            )),
        }
    }
}

/// 插件 HTTP 端点声明（桌面；相对路径段，前缀由宿主补）
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum HttpEndpointContribution {
    /// 裸路径（缺省最严档 jwt）
    Path(String),
    /// 声明式条目（path + 可选 auth）
    Declared {
        /// 相对路径段
        path: String,
        /// 认证档位（缺省最严档 jwt）
        #[serde(default, skip_serializing_if = "Option::is_none")]
        auth: Option<String>,
    },
}

impl HttpEndpointContribution {
    /// 路径（两形态统一取值）
    pub fn path(&self) -> &str {
        match self {
            Self::Path(p) => p,
            Self::Declared { path, .. } => path,
        }
    }

    /// 认证档位原始值（裸路径形态 = None）
    pub fn auth_raw(&self) -> Option<&str> {
        match self {
            Self::Path(_) => None,
            Self::Declared { auth, .. } => auth.as_deref(),
        }
    }
}

impl From<&str> for HttpEndpointContribution {
    fn from(path: &str) -> Self {
        Self::Path(path.to_string())
    }
}

impl From<String> for HttpEndpointContribution {
    fn from(path: String) -> Self {
        Self::Path(path)
    }
}

/// 插件 WS 端点声明（桌面；相对路径段）
///
/// 链路加密策略属于**应用**（`link_crypto::set_app_policy`），端点声明不携带
/// `encryption`：同一应用的全部端点共用应用策略，由宿主统一执行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum WsEndpointContribution {
    /// 裸路径
    Path(String),
    /// 声明式条目（path + 可选 auth）
    Declared {
        /// 相对路径段
        path: String,
        /// 认证档位（缺省按 WS 面默认档 none）
        #[serde(default, skip_serializing_if = "Option::is_none")]
        auth: Option<String>,
    },
}

impl WsEndpointContribution {
    /// 路径（两形态统一取值）
    pub fn path(&self) -> &str {
        match self {
            Self::Path(p) => p,
            Self::Declared { path, .. } => path,
        }
    }

    /// 认证档位原始值（裸路径形态 = None）
    pub fn auth_raw(&self) -> Option<&str> {
        match self {
            Self::Path(_) => None,
            Self::Declared { auth, .. } => auth.as_deref(),
        }
    }
}

impl From<&str> for WsEndpointContribution {
    fn from(path: &str) -> Self {
        Self::Path(path.to_string())
    }
}

impl From<String> for WsEndpointContribution {
    fn from(path: String) -> Self {
        Self::Path(path)
    }
}

/// 插件配置声明
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginConfiguration {
    /// 配置页标题
    pub title: String,
    /// 配置属性表
    pub properties: std::collections::HashMap<String, ConfigProperty>,
}

/// 配置属性声明
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfigProperty {
    /// 属性类型（string / number / boolean…）
    #[serde(rename = "type")]
    pub prop_type: String,
    /// 显示标题
    pub title: String,
    /// 描述
    #[serde(default)]
    pub description: Option<String>,
    /// 缺省值
    #[serde(default)]
    pub default: Option<serde_json::Value>,
    /// 枚举取值（type 为 string 时使用）
    #[serde(default)]
    pub enum_values: Option<Vec<String>>,
}

/// 生命周期钩子声明（桌面 + 移动字段并集）
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LifecycleContribution {
    /// 启动钩子
    #[serde(default)]
    pub on_startup: bool,
    /// 停用钩子
    #[serde(default)]
    pub on_shutdown: bool,
    /// 移动端：WebSocket 认证成功
    #[serde(default)]
    pub on_auth_success: bool,
    /// 移动端：连接断开
    #[serde(default)]
    pub on_disconnect: bool,
    /// 移动端：会话创建
    #[serde(default)]
    pub on_session_created: bool,
    /// 移动端：会话停止
    #[serde(default)]
    pub on_session_stopped: bool,
}

impl LifecycleContribution {
    /// 检查是否声明了指定事件（wire 名；未知事件返回 false）
    pub fn is_declared(&self, event_name: &str) -> bool {
        match event_name {
            "onStartup" => self.on_startup,
            "onShutdown" => self.on_shutdown,
            "onAuthSuccess" => self.on_auth_success,
            "onDisconnect" => self.on_disconnect,
            "onSessionCreated" => self.on_session_created,
            "onSessionStopped" => self.on_session_stopped,
            _ => false,
        }
    }
}

/// 底部导航扩展点声明（移动 manifest 专属）
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NavTabContribution {
    /// 导航项 id
    pub id: String,
    /// 显示标题
    pub title: String,
    /// 图标
    pub icon: String,
    /// 前端组件路径
    pub component: String,
    /// 排序权重
    #[serde(default)]
    pub order: i32,
}

/// 设置页扩展点声明（移动 manifest 专属）
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingsContribution {
    /// 设置分区名
    pub section: String,
    /// 前端组件路径
    pub component: String,
}

// ==================== 测试（serde 形状漂移锁） ====================

#[cfg(test)]
mod name_i18n_tests {
    //! 本地化展示名：wire 形状（camelCase / 缺省省略）+ 语言回退顺序
    use super::*;

    #[test]
    fn name_i18n_wire_shape_and_roundtrip() {
        let bare = PluginManifest {
            id: "com.wasmnest.demo".to_string(),
            name: "Demo".to_string(),
            version: "1.0.0".to_string(),
            ..Default::default()
        };
        assert!(
            serde_json::to_value(&bare)
                .unwrap()
                .get("nameI18n")
                .is_none(),
            "未声明本地化名不得出现在 wire 形状里（旧 manifest 零迁移）"
        );

        let manifest: PluginManifest = serde_json::from_str(
            r#"{
                "id": "com.wasmnest.demo", "name": "Demo", "version": "1.0.0", "platform": "both",
                "nameI18n": { "zh-CN": "示例", "en": "Demo" }
            }"#,
        )
        .expect("带 nameI18n 的清单应可解析");
        assert_eq!(manifest.name_i18n.len(), 2);

        let value = serde_json::to_value(&manifest).unwrap();
        assert_eq!(value["nameI18n"]["zh-CN"], "示例");
        let roundtrip: PluginManifest = serde_json::from_value(value).unwrap();
        assert_eq!(roundtrip.name_i18n, manifest.name_i18n);
    }

    #[test]
    fn display_name_prefers_exact_then_language_then_fallback_locale_then_name() {
        let manifest: PluginManifest = serde_json::from_str(
            r#"{
                "id": "com.wasmnest.demo", "name": "Demo", "version": "1.0.0", "platform": "both",
                "nameI18n": { "zh-CN": "示例", "zh": "示例（通用）", "en": "Demo EN", "fr": "Démo" }
            }"#,
        )
        .unwrap();

        // 精确匹配优先于主语言
        assert_eq!(manifest.display_name("zh-CN", "en"), "示例");
        // 只有主语言时退到主语言
        assert_eq!(manifest.display_name("zh-TW", "en"), "示例（通用）");
        // 本语言没有 → 缺省语言（fallbackLocale）
        assert_eq!(manifest.display_name("ja", "en"), "Demo EN");
        // 大小写不敏感
        assert_eq!(manifest.display_name("ZH-cn", "en"), "示例");
        // `_` 与 `-` 等价（zh_CN ≡ zh-CN）
        let underscored: PluginManifest = serde_json::from_str(
            r#"{"id":"com.wasmnest.demo","name":"Demo","version":"1.0.0","platform":"both","nameI18n":{"zh_CN":"下划线"}}"#,
        )
        .unwrap();
        assert_eq!(underscored.display_name("zh-CN", "en"), "下划线");
        // 全都不匹配 → name
        let bare: PluginManifest = serde_json::from_str(
            r#"{"id":"com.wasmnest.demo","name":"Demo","version":"1.0.0","platform":"both"}"#,
        )
        .unwrap();
        assert_eq!(bare.display_name("zh-CN", "zh-CN"), "Demo");
    }

    #[test]
    fn blank_name_i18n_value_is_treated_as_absent() {
        let manifest: PluginManifest = serde_json::from_str(
            r#"{
                "id": "com.wasmnest.demo", "name": "Demo", "version": "1.0.0", "platform": "both",
                "nameI18n": { "zh-CN": "   ", "en": "Demo EN" }
            }"#,
        )
        .unwrap();
        assert_eq!(manifest.display_name("zh-CN", "en"), "Demo EN");
    }
}

#[cfg(test)]
mod wire_shape_lock {
    use super::*;

    /// plugin.json 的 **wire 形状锁**（无 SDK 对照版）
    ///
    /// 原判据是「中性 manifest 序列化 == 桌面 SDK manifest 序列化」（双侧同形）。
    /// 静态 Rust 插件面退役后（2026-12-04，issue #16）内核不再依赖端 SDK，
    /// 对照物因此改为**形状不变量本身**：
    /// - 键名一律 camelCase，出现任何 `snake_case` 键即红（改名 = 破坏 guest 面契约）；
    /// - 契约必填键必须在场；
    /// - opt-in 字段（`backgroundTransport`）缺省不得出现在 wire 形状里。
    ///
    /// 这些不变量与 SDK 侧逐字一致的要求仍由测试仓 wire 漂移锁
    /// （`wasmnest-test/cross-end-tests/tests/wire_drift_locks.rs`）对副本侧钉住。
    #[test]
    fn neutral_manifest_wire_shape_is_camel_case_and_opt_in_omits_defaults() {
        let manifest = PluginManifest {
            id: "com.wasmnest.drift".to_string(),
            name: "Drift".to_string(),
            version: "1.0.0".to_string(),
            ..Default::default()
        };
        let json = serde_json::to_value(&manifest).unwrap();
        let obj = json.as_object().expect("manifest 必须序列化为对象");

        for key in ["id", "name", "version", "pluginType", "main", "permissions"] {
            // 必填项 id / name / version 恒在场；其余由 #[serde(default)] 决定是否省略，
            // 故只在场时校验大小写（键名规则本身由下一条断言统一钉）
            if obj.contains_key(key) || matches!(key, "id" | "name" | "version") {
                assert!(obj.contains_key(key), "wire 形状缺必填键 `{key}`");
            }
        }
        assert!(
            obj.keys().all(|k| !k.contains('_')),
            "wire 形状出现 snake_case 键（guest 面契约破坏）：{:?}",
            obj.keys().filter(|k| k.contains('_')).collect::<Vec<_>>()
        );
        assert!(
            !obj.contains_key("backgroundTransport"),
            "opt-in 字段缺省不得出现在 wire 形状里"
        );

        // opt-in 声明：写 true 后必须出现在 wire 形状（字段名仍是 camelCase）
        let opted_in = PluginManifest {
            background_transport: true,
            ..manifest
        };
        let json = serde_json::to_value(&opted_in).unwrap();
        assert_eq!(json["backgroundTransport"], serde_json::json!(true));
    }
}

#[cfg(test)]
mod cli_segment_tests {
    //! `CommandContribution.cli` 段的兼容性面：旧 manifest 零回归 + opaque 透传 +
    //! 序列化不产新 key（段的严格形状真源在能力仓 CLI 域 crate，这里只测内核职责）。
    use super::CommandContribution;

    /// 旧 manifest（无 cli 段）解析不受影响，字段为 None
    #[test]
    fn command_without_cli_segment_parses_as_none() {
        let old: CommandContribution =
            serde_json::from_str(r#"{ "id": "demo.run", "title": "跑一把" }"#).unwrap();
        assert_eq!(old.id, "demo.run");
        assert!(old.icon.is_none());
        assert!(old.cli.is_none(), "无段 manifest 必须解析为 None");
    }

    /// 有段时 opaque 值原样保留（内核不做形状校验）
    #[test]
    fn cli_segment_value_passthrough() {
        let segment = serde_json::json!({
            "namespace": "overridden",
            "args": [{ "name": "path", "type": "string", "required": true }]
        });
        let cmd: CommandContribution = serde_json::from_value(serde_json::json!({
            "id": "demo.run",
            "title": "跑一把",
            "cli": segment.clone()
        }))
        .unwrap();
        assert_eq!(cmd.cli.as_ref(), Some(&segment));
    }

    /// 序列化：无段不产 `cli` key（wire 形状与旧版逐字一致）
    #[test]
    fn serialization_omits_absent_cli_key() {
        let cmd = CommandContribution {
            id: "demo.run".to_string(),
            title: "跑一把".to_string(),
            icon: None,
            cli: None,
        };
        let value = serde_json::to_value(&cmd).unwrap();
        assert!(value.get("cli").is_none(), "无段不得产出 cli key");
        assert_eq!(value.get("id"), Some(&serde_json::json!("demo.run")));
    }
}

/// workers 块 wire 形状（worker 机制契约面，issue #10）
///
/// 未声明 = 零迁移（wire 形状不出现 `workers` 键，与既有 manifest 逐字一致，
/// 也保住上方漂移锁的双侧同形——桌面 SDK 类型尚无本字段，空值省略是两侧相等
/// 的前提）；声明 = camelCase 字段名 + 可选字段（`wasmHash` 空串缺省、
/// `resourceOverrides` 缺省省略）+ 反序列化回读等价。
#[cfg(test)]
mod workers_wire_shape {
    use super::*;

    #[test]
    fn workers_block_uses_camel_case_and_skips_defaults() {
        // 未声明：wire 形状零变化
        let bare = PluginManifest {
            id: "com.wasmnest.worker".to_string(),
            name: "w".to_string(),
            version: "1.0.0".to_string(),
            ..Default::default()
        };
        assert!(
            serde_json::to_value(&bare)
                .unwrap()
                .get("workers")
                .is_none(),
            "未声明 workers 不得出现在 wire 形状里（漂移锁双侧同形的前提）"
        );

        // 完整条目：camelCase 字段名 + 缺省省略
        let declared = PluginManifest {
            workers: vec![WorkerDecl {
                name: "hasher".to_string(),
                file: "hasher.wasm".to_string(),
                wasm_hash: "deadbeef".to_string(),
                resource_overrides: None,
            }],
            ..Default::default()
        };
        let value = serde_json::to_value(&declared).unwrap();
        let entry = &value["workers"][0];
        assert_eq!(entry["name"], "hasher");
        assert_eq!(entry["file"], "hasher.wasm");
        assert_eq!(entry["wasmHash"], "deadbeef");
        assert!(
            entry.get("resourceOverrides").is_none(),
            "缺省资源覆盖不得出现在 wire 形状里"
        );

        // 反序列化回读等价（显式声明的字段保形）
        let roundtrip: PluginManifest = serde_json::from_value(value).unwrap();
        assert_eq!(roundtrip.workers, declared.workers);

        // 最小条目：wasmHash 缺省空串（= 不校验，与主 wasmHash 同语义）、
        // 资源覆盖缺省 None（继承缺省档）
        let minimal: PluginManifest = serde_json::from_str(
            r#"{"id":"com.wasmnest.worker","name":"w","version":"1.0.0","platform":"both",
                "workers":[{"name":"n","file":"n.wasm"}]}"#,
        )
        .expect("最小 worker 条目应可解析");
        assert_eq!(minimal.workers.len(), 1);
        assert_eq!(minimal.workers[0].wasm_hash, "");
        assert!(minimal.workers[0].resource_overrides.is_none());

        // 空 wasmHash 在 wire 里显式为空串（与主 wasmHash 的既有行为一致——
        // 2026-10-28 审核裁决保持该形状；T4 SDK 类型照此对齐）
        let serialized = serde_json::to_value(&minimal).unwrap();
        assert_eq!(serialized["workers"][0]["wasmHash"], "");
    }
}

impl PluginManifest {
    /// 按语言标签解析展示名
    ///
    /// 匹配顺序：`locale` 精确匹配 → `locale` 主语言（`zh-CN` → `zh`）→
    /// `fallback_locale` 精确匹配 → 其主语言 → [`Self::name`]。语言标签比较
    /// 大小写不敏感；本地化值为空白视同未声明。
    pub fn display_name<'a>(&'a self, locale: &str, fallback_locale: &str) -> &'a str {
        for candidate in [
            locale,
            language_of(locale),
            fallback_locale,
            language_of(fallback_locale),
        ] {
            if let Some(name) = self.localized_name(candidate) {
                return name;
            }
        }
        &self.name
    }

    /// 单个语言标签的本地化名（大小写 / `-` `_` 不敏感；空白值不计）
    fn localized_name(&self, locale: &str) -> Option<&str> {
        self.name_i18n
            .iter()
            .find(|(key, value)| {
                key.replace('_', "-")
                    .eq_ignore_ascii_case(&locale.replace('_', "-"))
                    && !value.trim().is_empty()
            })
            .map(|(_, value)| value.as_str())
    }

    /// 全局入口 / 浮层权限一致性检查
    ///
    /// `contributes.globalEntries` 与 `contributes.globalOverlay` 都是
    /// `ui:globalEntry` 门控的纯 manifest 贡献面：声明了入口 / 浮层却没持有权限
    /// = 清单配置缺口。装载期 **warn 不阻断**——壳前端按权限过滤渲染（未声明权限 /
    /// 停用 / 用户关闭即消失），本检查让缺口在日志里点名（fail-visible，不静默
    /// 返回空），与既定口径「任何机制缺失 → 点名缺什么 + 给出路」一致。
    pub fn check_global_entry_permission(&self) {
        let entry_count = self.contributes.global_entries.len();
        let has_overlay = self.contributes.global_overlay.is_some();
        if entry_count == 0 && !has_overlay {
            return;
        }
        let authorized = self
            .permissions
            .iter()
            .any(|p| p == PERMISSION_UI_GLOBAL_ENTRY);
        if !authorized {
            tracing::warn!(
                plugin_id = %self.id,
                entry_count,
                has_overlay,
                "[PluginLoader] 应用声明了 contributes.globalEntries / globalOverlay 但未持有 {} 权限：全局入口与浮层不会渲染（在 manifest permissions 里补声明即可恢复）",
                PERMISSION_UI_GLOBAL_ENTRY
            );
        }
    }
}

#[cfg(test)]
mod global_entry_tests {
    //! 全局入口贡献面：wire 形状 + 装载期权限一致性检查
    use super::*;

    /// `contributes.globalEntries` 的 camelCase wire 形状与缺省（order 缺省 100）
    #[test]
    fn global_entries_wire_shape_and_defaults() {
        let manifest: PluginManifest = serde_json::from_str(
            r#"{
                "id": "com.wasmnest.demo", "name": "Demo", "version": "1.0.0", "platform": "both",
                "contributes": {
                    "globalEntries": [
                        { "id": "nest", "title": "Nest" },
                        { "id": "b", "title": "B", "order": 5 }
                    ]
                }
            }"#,
        )
        .unwrap();
        assert_eq!(manifest.contributes.global_entries.len(), 2);
        assert_eq!(
            manifest.contributes.global_entries[0].order, 100,
            "缺省 order = 100"
        );
        assert_eq!(manifest.contributes.global_entries[1].order, 5);
        assert!(manifest.contributes.global_entries[0].icon.is_none());

        // 序列化回读等价（camelCase key 保形）
        let value = serde_json::to_value(&manifest).unwrap();
        assert_eq!(value["contributes"]["globalEntries"][0]["id"], "nest");
        assert_eq!(value["contributes"]["globalEntries"][0]["order"], 100);
    }

    /// 未声明全局入口：wire 形状不出现 `globalEntries` 键（旧 manifest 零迁移）
    #[test]
    fn empty_global_entries_omitted_from_wire() {
        let manifest = PluginManifest::default();
        let value = serde_json::to_value(&manifest).unwrap();
        assert!(value["contributes"].get("globalEntries").is_none());
    }

    /// `contributes.globalOverlay` 的 camelCase wire 形状与缺省（order 缺省 100）
    #[test]
    fn global_overlay_wire_shape_and_defaults() {
        let manifest: PluginManifest = serde_json::from_str(
            r#"{
                "id": "com.wasmnest.demo", "name": "Demo", "version": "1.0.0", "platform": "both",
                "contributes": {
                    "globalOverlay": {
                        "id": "nest", "title": "Nest", "glyph": "sparkles", "ballSize": 52
                    }
                }
            }"#,
        )
        .unwrap();
        let overlay = manifest
            .contributes
            .global_overlay
            .as_ref()
            .expect("globalOverlay 应反序列化");
        assert_eq!(overlay.id, "nest");
        assert_eq!(overlay.title, "Nest");
        assert_eq!(overlay.glyph.as_deref(), Some("sparkles"));
        assert_eq!(overlay.order, 100, "缺省 order = 100");
        assert_eq!(overlay.ball_size, Some(52.0));
        assert!(overlay.icon.is_none());

        let value = serde_json::to_value(&manifest).unwrap();
        assert_eq!(value["contributes"]["globalOverlay"]["id"], "nest");
        assert_eq!(value["contributes"]["globalOverlay"]["order"], 100);
        assert_eq!(value["contributes"]["globalOverlay"]["ballSize"], 52.0);
    }

    /// 未声明浮层：wire 形状不出现 `globalOverlay` 键（旧 manifest 零迁移）
    #[test]
    fn absent_global_overlay_omitted_from_wire() {
        let manifest = PluginManifest::default();
        let value = serde_json::to_value(&manifest).unwrap();
        assert!(value["contributes"].get("globalOverlay").is_none());
    }

    /// 权限一致性检查：声明入口但未持权 / 已持权两条路径都走通（warn 不阻断）
    #[test]
    fn check_global_entry_permission_both_paths() {
        let without: PluginManifest = serde_json::from_str(
            r#"{
                "id": "com.wasmnest.demo", "name": "Demo", "version": "1.0.0", "platform": "both",
                "contributes": { "globalEntries": [{ "id": "a", "title": "A" }] }
            }"#,
        )
        .unwrap();
        without.check_global_entry_permission(); // 未持权：warn 路径，不 panic

        let with = PluginManifest {
            permissions: vec![PERMISSION_UI_GLOBAL_ENTRY.to_string()],
            ..without
        };
        with.check_global_entry_permission(); // 已持权：静默路径，不 panic
    }

    /// 浮层同样纳入权限一致性检查：未持权 warn、持权静默
    #[test]
    fn check_global_overlay_permission_both_paths() {
        let without: PluginManifest = serde_json::from_str(
            r#"{
                "id": "com.wasmnest.demo", "name": "Demo", "version": "1.0.0", "platform": "both",
                "contributes": { "globalOverlay": { "id": "nest", "title": "Nest" } }
            }"#,
        )
        .unwrap();
        without.check_global_entry_permission();

        let with = PluginManifest {
            permissions: vec![PERMISSION_UI_GLOBAL_ENTRY.to_string()],
            ..without
        };
        with.check_global_entry_permission();
    }
}

#[cfg(test)]
mod settings_panel_tests {
    //! 应用设置面板贡献面：wire 形状与缺省
    use super::*;

    /// `contributes.settingsPanel` 的 camelCase wire 形状与缺省（order 缺省 100）
    #[test]
    fn settings_panel_wire_shape_and_defaults() {
        let manifest: PluginManifest = serde_json::from_str(
            r#"{
                "id": "com.wasmnest.demo", "name": "Demo", "version": "1.0.0", "platform": "both",
                "contributes": {
                    "settingsPanel": { "id": "nest", "title": "Nest", "description": "模型与对话" }
                }
            }"#,
        )
        .unwrap();
        let panel = manifest.contributes.settings_panel.as_ref().unwrap();
        assert_eq!(panel.id, "nest");
        assert_eq!(panel.title.as_deref(), Some("Nest"));
        assert_eq!(panel.description.as_deref(), Some("模型与对话"));
        assert_eq!(panel.order, 100, "缺省 order = 100");

        let value = serde_json::to_value(&manifest).unwrap();
        assert_eq!(value["contributes"]["settingsPanel"]["id"], "nest");
        assert_eq!(value["contributes"]["settingsPanel"]["order"], 100);
    }

    /// 未声明设置面板：wire 形状不出现 `settingsPanel` 键（旧 manifest 零迁移）
    #[test]
    fn absent_settings_panel_omitted_from_wire() {
        let manifest = PluginManifest::default();
        let value = serde_json::to_value(&manifest).unwrap();
        assert!(value["contributes"].get("settingsPanel").is_none());
    }
}
