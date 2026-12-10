//! 统一授权框架（core-security 骨架）
//!
//! 资源授权的三段决策管线（任一阶段拒绝即整体拒绝）：
//!
//! 1. [`ResourceAuthorizer::check_declared`]——manifest 声明快速失败
//!    （前端校验仅是 UX，声明检查是宿主侧第一道闸门）
//! 2. [`ResourceAuthorizer::check_approved`]——授权审批/持久化授权记录
//!    （默认无审批段直接放行；返回 [`AuthDecision::RequireApproval`] 不中止
//!    管线，交由 enforce 内完成弹窗/等待——fs 三层校验即此形态）
//! 3. [`ResourceAuthorizer::enforce`]——运行时强制（Rust 端最终仲裁）
//!
//! 既有实现的归位映射：
//! - fs 资源：[`FsAuthorizer`]——check_permission（阶段 1）+ FsAuthChecker
//!   三层校验（阶段 2/3）；宿主侧 fs 域实现（`src-tauri/src/plugin/fs.rs`）
//!   调用链即此管线的手工内联形态
//! - api-call 资源：[`ApiCallAuthorizer`]——互调门（既定裁决：注册即声明，
//!   未声明不可调）；bus_publish 门禁经本框架路由
//!
//! 新资源类型实现 [`ResourceAuthorizer`] 并 [`SecurityFramework::register`]
//! 即接入管线；每次决策计数埋点进 core-monitor（plugin_id 维度）。

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use crate::config::StoreLimits;
use crate::monitor::{AuthzDecisionKind, MetricsRegistry};
use crate::permission::{PermissionManager, PERMISSION_FS_READ, PERMISSION_FS_WRITE};
// ResourceOverrides：中性单份（既定单份化，crate::config 唯一真源）
use crate::config::ResourceOverrides;

use super::api_registry::ApiRegistry;
use super::fs_auth::{FsAuthChecker, FsOp, FsOps};

// ==================== 资源与决策 ====================

/// 受管资源类型（`Custom` 容纳框架外演进的新资源，避免枚举膨胀即破坏）
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ResourceKind {
    Fs,
    Network,
    Process,
    Storage,
    Bus,
    ApiCall,
    Custom(&'static str),
}

/// 一次授权请求：谁在什么资源上做什么操作（目标）
#[derive(Debug, Clone)]
pub struct AuthRequest<'a> {
    /// 发起方插件 ID
    pub plugin_id: &'a str,
    /// 资源类型
    pub resource: ResourceKind,
    /// 操作（fs: "read"/"write"；api-call: "invoke"；……）
    pub operation: &'a str,
    /// 操作目标（路径 / api 全限定名 / topic ……）
    pub target: &'a str,
}

/// 授权决策
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthDecision {
    /// 放行
    Allow,
    /// 拒绝（携带人类可读原因，不含凭据）
    Deny(String),
    /// 需要授权审批（阶段 2 语义；不中止管线，由 enforce 完成弹窗/等待）
    RequireApproval,
}

impl From<&AuthDecision> for AuthzDecisionKind {
    fn from(d: &AuthDecision) -> Self {
        match d {
            AuthDecision::Allow => AuthzDecisionKind::Allow,
            AuthDecision::Deny(_) => AuthzDecisionKind::Deny,
            AuthDecision::RequireApproval => AuthzDecisionKind::RequireApproval,
        }
    }
}

// ==================== 资源仲裁器 ====================

/// 资源仲裁器：每类受管资源实现本 trait 接入三段决策管线
pub trait ResourceAuthorizer: Send + Sync + 'static {
    /// 仲裁的资源类型
    fn kind(&self) -> ResourceKind;
    /// 阶段 1：manifest 声明快速失败
    fn check_declared(&self, req: &AuthRequest) -> AuthDecision;
    /// 阶段 2：授权审批/持久化授权记录（默认无审批段直接放行）
    fn check_approved(&self, _req: &AuthRequest) -> AuthDecision {
        AuthDecision::Allow
    }
    /// 阶段 3：运行时强制（最终仲裁）
    fn enforce(&self, req: &AuthRequest) -> AuthDecision;
}

// ==================== 授权框架 ====================

/// 统一授权框架：仲裁器注册表 + 三段决策管线执行 + 决策埋点
///
/// 挂于 `WasmHostContext`（能力上下文），监控句柄两阶段注入
/// （`set_monitor`——core-monitor 生于 WasmRuntime，晚于宿主上下文构建）
pub struct SecurityFramework {
    authorizers: RwLock<HashMap<ResourceKind, Arc<dyn ResourceAuthorizer>>>,
    monitor: RwLock<Option<Arc<MetricsRegistry>>>,
}

impl SecurityFramework {
    pub fn new() -> Self {
        Self {
            authorizers: RwLock::new(HashMap::new()),
            monitor: RwLock::new(None),
        }
    }

    /// 注入监控句柄（决策计数埋点；两阶段初始化）
    pub fn set_monitor(&self, monitor: Arc<MetricsRegistry>) {
        *self
            .monitor
            .write()
            .expect("security monitor lock poisoned") = Some(monitor);
    }

    /// 注册资源仲裁器（同类型后注册覆盖）
    pub fn register(&self, authorizer: Arc<dyn ResourceAuthorizer>) {
        self.authorizers
            .write()
            .expect("authorizer lock poisoned")
            .insert(authorizer.kind(), authorizer);
    }

    /// 三段决策管线：声明 → 审批 → 强制；任一拒绝即整体拒绝
    ///
    /// RequireApproval 不中止管线（enforce 内完成弹窗/等待，见 fs 资源）。
    /// 每次调用的最终决策计数进 core-monitor。
    pub fn authorize(&self, req: &AuthRequest) -> AuthDecision {
        let authorizer = {
            self.authorizers
                .read()
                .expect("authorizer lock poisoned")
                .get(&req.resource)
                .cloned()
        };
        let decision = match authorizer {
            None => AuthDecision::Deny(format!("资源 {:?} 未注册仲裁器，默认拒绝", req.resource)),
            Some(a) => {
                let first = a.check_declared(req);
                let second = match first {
                    AuthDecision::Allow => a.check_approved(req),
                    other => other,
                };
                match second {
                    AuthDecision::Allow | AuthDecision::RequireApproval => a.enforce(req),
                    other => other,
                }
            }
        };
        if let Some(m) = self
            .monitor
            .read()
            .expect("security monitor lock poisoned")
            .as_ref()
        {
            m.plugin(req.plugin_id)
                .record_authz_decision(AuthzDecisionKind::from(&decision));
        }
        decision
    }
}

impl Default for SecurityFramework {
    fn default() -> Self {
        Self::new()
    }
}

// ==================== fs 资源仲裁器 ====================

/// fs 资源仲裁器：现有 fs 三层校验的框架适配
///
/// 管线映射（与宿主侧 fs 域实现的手工内联链语义一致）：
/// - 阶段 1：manifest `fs:read` / `fs:write` 权限声明（PermissionManager）
/// - 阶段 2：免弹窗判定——硬拒绝记录 / 第一方目录 / 授权记录（含操作集）/ 旧记录
///   （`FsAuthChecker::is_granted`，操作拆分后带所需能力集）
/// - 阶段 3：完整判定（命中放行，未命中弹窗，`FsAuthChecker::check`）
pub(crate) struct FsAuthorizer {
    permission: Arc<PermissionManager>,
    fs_auth: Arc<FsAuthChecker>,
}

impl FsAuthorizer {
    pub fn new(permission: Arc<PermissionManager>, fs_auth: Arc<FsAuthChecker>) -> Self {
        Self {
            permission,
            fs_auth,
        }
    }
}

/// fs 操作名 → 操作类型（未知操作返回 None，调用方按拒绝处理）
///
/// 单点映射：阶段 1（权限位）、阶段 2（所需能力集）、阶段 3（弹窗文案与落账）
/// 必须对同一操作名给出一致理解，否则「声明了 fs:read 却按写放行」这类错位会藏在
/// 三处各写一遍的 match 里。
fn fs_op_of(operation: &str) -> Option<FsOp> {
    match operation {
        "read" => Some(FsOp::Read),
        "write" => Some(FsOp::Write),
        _ => None,
    }
}

impl ResourceAuthorizer for FsAuthorizer {
    fn kind(&self) -> ResourceKind {
        ResourceKind::Fs
    }

    fn check_declared(&self, req: &AuthRequest) -> AuthDecision {
        let permission = match fs_op_of(req.operation) {
            Some(FsOp::Read) => PERMISSION_FS_READ,
            Some(FsOp::Write) => PERMISSION_FS_WRITE,
            None => return AuthDecision::Deny(format!("未知 fs 操作 '{}'", req.operation)),
        };
        if self.permission.check(req.plugin_id, permission) {
            AuthDecision::Allow
        } else {
            AuthDecision::Deny(format!("插件未声明权限 '{permission}'"))
        }
    }

    fn check_approved(&self, req: &AuthRequest) -> AuthDecision {
        // 所需能力 = 本次操作（操作拆分）：授权记录带操作集，「授权读」不再覆盖写。
        // 阶段 1 已对未知操作 Deny，这里再兜一次（本函数可被单独调用）
        let Some(op) = fs_op_of(req.operation) else {
            return AuthDecision::Deny(format!("未知 fs 操作 '{}'", req.operation));
        };
        let granted = crate::runtime_util::block_on_async(self.fs_auth.is_granted(
            req.plugin_id,
            req.target,
            FsOps::single(op),
        ));
        if granted {
            AuthDecision::Allow
        } else {
            AuthDecision::RequireApproval
        }
    }

    fn enforce(&self, req: &AuthRequest) -> AuthDecision {
        let Some(op) = fs_op_of(req.operation) else {
            return AuthDecision::Deny(format!("未知 fs 操作 '{}'", req.operation));
        };
        let allowed =
            crate::runtime_util::block_on_async(self.fs_auth.check(req.plugin_id, req.target, op));
        if allowed {
            AuthDecision::Allow
        } else {
            AuthDecision::Deny("fs 三层校验拒绝".to_string())
        }
    }
}

// ==================== api-call 资源仲裁器 ====================

/// 互调资源仲裁器（互调门禁层 1 的框架适配）
///
/// 阶段 1 恒放行：互调无调用方声明段——目标方 manifest `api` 声明
/// 已由注册表承载（激活登记/停用注销）；阶段 3 即注册表命中判定。
pub(crate) struct ApiCallAuthorizer {
    registry: Arc<ApiRegistry>,
}

impl ApiCallAuthorizer {
    pub fn new(registry: Arc<ApiRegistry>) -> Self {
        Self { registry }
    }
}

impl ResourceAuthorizer for ApiCallAuthorizer {
    fn kind(&self) -> ResourceKind {
        ResourceKind::ApiCall
    }

    fn check_declared(&self, _req: &AuthRequest) -> AuthDecision {
        AuthDecision::Allow
    }

    fn enforce(&self, req: &AuthRequest) -> AuthDecision {
        // 走 `gate`（单读锁内「存在性 + 属主」）而非裸 `contains`：与回复道
        // 的属主解析（api_gate_target_owner 亦用 gate）同一语义同一把锁，
        // 门禁放行与属主解析不跨锁漂移
        if self.registry.gate(req.target).is_some() {
            AuthDecision::Allow
        } else {
            AuthDecision::Deny(format!(
                "api '{}' 未由任何已激活插件声明（互调门）",
                req.target
            ))
        }
    }
}

// ==================== 资源覆盖仲裁 ====================

impl SecurityFramework {
    /// 单插件 Store 资源覆盖的仲裁（core-config × core-security）
    ///
    /// 插件只能自我收紧：最终值逐字段取 `min`（请求值、内核配置值、编译期
    /// 硬上限）——放宽请求被钳回上限并 warn（结构化字段 `plugin_id`）。
    /// 无请求（旧插件 / 未声明 `resourceOverrides`）时原样返回内核配置，
    /// 行为与此前完全一致（零迁移）。
    ///
    /// 仲裁点在安全模块而非配置模块：资源上限属于安全边界，与授权决策同源
    /// （配置模块既定决策：per-plugin 覆盖由安全模块钳制在安全上限内）。
    pub(crate) fn resolve_store_limits(
        &self,
        plugin_id: &str,
        config: &StoreLimits,
        request: Option<&ResourceOverrides>,
    ) -> StoreLimits {
        let Some(req) = request else {
            return config.clone();
        };
        let merged = crate::config::apply_store_overrides(config, req);
        // 双重天花板：不得突破运维配置值（配置覆盖有效），也不得突破编译期硬上限
        let granted = merged
            .clamped_within(config)
            .clamped_within(&StoreLimits::default());
        if granted != merged {
            tracing::warn!(
                plugin_id = %plugin_id,
                "[SecurityFramework] 插件资源覆盖请求超出上限，已钳制（插件只能自我收紧）"
            );
        }
        granted
    }
}

// ==================== Tests ====================

#[cfg(test)]
#[path = "../tests/security/framework/tests.rs"]
mod tests;
