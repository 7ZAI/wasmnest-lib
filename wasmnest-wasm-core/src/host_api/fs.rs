//! 文件系统域宿主实现（三层访问校验：权限 → 白名单 → 弹窗授权）
//!
//! 读写/复制均支持 WSL UNC 路径（`\\wsl.localhost\` / `\\wsl$\`）：
//! 发行版 Stopped 时 UNC 路径不可达，自动改用 wsl.exe 桥接访问。

use super::{wsl_fs, wsl_path};
use crate::host_api::context::WasmHostContext;
use crate::host_api::unit_executor::UnitExecutor;
use crate::permission::{PERMISSION_FS_READ, PERMISSION_FS_WRITE};
use crate::runtime_util::block_on_async;
use crate::security::fs_auth::FsOps;
use std::sync::Arc;

// ==================== 任务单元执行器（core-task 经注册表分发到域实现） ====================

/// 执行器自报：内核装配点经 `collected_unit_executors` 遍历注册
/// ——manager 不点名本域；执行器随 fs 域（核心子集）留内核，自报静态随之常编译。
fn make_fs_executor() -> Arc<dyn UnitExecutor> {
    Arc::new(FsUnitExecutor)
}

crate::submit_unit_executor!("fs.", make_fs_executor);

/// fs 单元执行器（kind 前缀 `fs.`）
///
/// 执行前按管线顺序预检声明闸门 + fs_auth 已授权（判据同源、**绝不从池线程触发
/// 弹窗**——未授权 fail-visible 并指名 `host-fs.request-auth` 出路）；
/// 预检通过后再调用单路径 fs 原语，错误文案与同步链逐字一致。
pub(crate) struct FsUnitExecutor;

impl UnitExecutor for FsUnitExecutor {
    fn matches(&self, kind: &str) -> bool {
        kind.starts_with("fs.")
    }

    fn execute(
        &self,
        host_ctx: &Arc<WasmHostContext>,
        owner: &str,
        kind: &str,
        params: &serde_json::Value,
    ) -> Result<Option<String>, String> {
        ensure_unit_path_granted(host_ctx, owner, kind, params)?;
        match kind {
            "fs.read" => {
                let path = params.get("path").and_then(|v| v.as_str());
                match path {
                    Some(p) => fs_read(host_ctx.as_ref(), owner, p)
                        .map(|v| v.map(|c| serde_json::json!(c).to_string())),
                    None => Err("fs.read: missing path".to_string()),
                }
            }
            "fs.read-dir" => {
                let path = params.get("path").and_then(|v| v.as_str());
                match path {
                    Some(p) => fs_read_dir(host_ctx.as_ref(), owner, p).map(Some),
                    None => Err("fs.read-dir: missing path".to_string()),
                }
            }
            "fs.stat" => {
                let path = params.get("path").and_then(|v| v.as_str());
                match path {
                    Some(p) => fs_stat(host_ctx.as_ref(), owner, p),
                    None => Err("fs.stat: missing path".to_string()),
                }
            }
            "fs.exists" => {
                let path = params.get("path").and_then(|v| v.as_str());
                match path {
                    Some(p) => fs_exists(host_ctx.as_ref(), owner, p)
                        .map(|b| Some(serde_json::json!(b).to_string())),
                    None => Err("fs.exists: missing path".to_string()),
                }
            }
            "fs.write" => {
                let path = params.get("path").and_then(|v| v.as_str());
                let data = params.get("data").and_then(|v| v.as_str());
                match (path, data) {
                    (Some(p), Some(d)) => {
                        fs_write(host_ctx.as_ref(), owner, p, d).map(|_| Some("null".to_string()))
                    }
                    (Some(_), None) => Err("fs.write: missing data".to_string()),
                    _ => Err("fs.write: missing path".to_string()),
                }
            }
            other => Err(format!("task: unknown unit kind '{other}'")),
        }
    }
}

/// fs.* 单元执行的授权预检（按管线**同一顺序**预判，判据同源；只做已授权校验，
/// **绝不从池线程触发用户弹窗**——那会占池槽位 30s 并在错误时机打扰用户）：
///
/// 1. 声明闸门（`fs:read` / `fs:write`）——缺声明时返回与内层链逐字相同的
///    `"permission denied"`，否则单元错误会从「你没声明这个权限」变成「去申请目录」；
/// 2. 目录授权（与弹窗路径同一判据）——未授权 fail-visible 并指名
///    `host-fs.request-auth` 这条出路（缺 path 的单元由各 kind 自己报错，这里不替它判）。
fn ensure_unit_path_granted(
    host_ctx: &Arc<WasmHostContext>,
    owner: &str,
    kind: &str,
    params: &serde_json::Value,
) -> Result<(), String> {
    if !kind.starts_with("fs.") {
        return Ok(());
    }
    let needs_write = kind == "fs.write";
    let permission = if needs_write {
        PERMISSION_FS_WRITE
    } else {
        PERMISSION_FS_READ
    };
    if !host_ctx.permission().check(owner, permission) {
        return Err("permission denied".to_string());
    }
    let Some(path) = params.get("path").and_then(|v| v.as_str()) else {
        // 缺路径的单元由各 kind 自己报错（那才是它契约里的事），这里不替它判
        return Ok(());
    };
    // 所需能力按单元种类取：写单元要写授权，其余要读授权——
    // 不带操作集的话「授权读」的目录能跑写单元，池线程这条无弹窗通道就成了绕过口
    let needed = if needs_write {
        FsOps::WRITE
    } else {
        FsOps::READ
    };
    // `is_granted` 是 FsAuthChecker 具体机制方法（不在窄 FsAuthGate trait
    // 上）——经下转型访问器取回（桌面装配形态恒 Some）
    let checker = host_ctx.fs_auth_checker();
    if block_on_async(checker.is_granted(owner, path, needed)) {
        return Ok(());
    }
    Err(format!(
        "fs unit path not authorized: {} — request it via host-fs.request-auth before submitting units",
        path
    ))
}

/// 授权判定与真实 IO 共用的路径口径（2026-11-02 安全审查修复建议 2）
///
/// 每个 fs 原语只解析一次路径，并用**同一份结果**做授权与读 / 写 / 删：
/// 「校验一份、落盘另一份」是多组件路径（`..` / 符号链接）被两侧解释出差异的根源，
/// 差异一处即为沙箱逃逸。解析失败即拒（fail-visible），不降级为原始路径。
///
/// WSL UNC 路径由 `wsl.exe` 桥接解释（远端自己解析 `..`），本地规范化会破坏其
/// 形态，故原样透传——它仍要过同一条 fs 授权链。
fn io_target(path: &str) -> Result<String, String> {
    if wsl_path::is_wsl_unc_path(path) {
        return Ok(path.to_string());
    }
    crate::security::fs_auth::FsAuthChecker::resolve_for_io(path)
        .and_then(|p| p.to_str().map(|s| s.to_string()))
        .ok_or_else(|| format!("fs error: path cannot be resolved: {path}"))
}

/// 读取文本文件（WSL UNC 路径走 wsl.exe 桥接）
fn read_text_file(path: &str) -> std::io::Result<String> {
    if let Some((distro, wsl_path)) = wsl_path::parse_wsl_unc_path(path) {
        return wsl_fs::read_to_string_via_wsl(&distro, &wsl_path);
    }
    std::fs::read_to_string(path)
}

/// 写入文本文件（WSL UNC 路径走 wsl.exe 桥接，自动创建父目录）
fn write_text_file(path: &str, content: &str) -> std::io::Result<()> {
    if let Some((distro, wsl_path)) = wsl_path::parse_wsl_unc_path(path) {
        return wsl_fs::write_bytes_via_wsl(&distro, &wsl_path, content.as_bytes());
    }
    if let Some(parent) = std::path::Path::new(path).parent() {
        if !parent.exists() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(path, content)
}

/// fs 资源授权：统一经 core-security 三段决策管线
///
/// 替代改造前的手工内联链（`super::check_permission` + `fs_auth.check`）：
/// 语义等价（声明 → 审批 → 强制，fs 三层校验为框架的 fs 资源实现），
/// 对外错误文案保持 `"permission denied"`（插件契约与既有用例锁定）。
///
/// 差异仅在可观测性：决策进 core-monitor `authz` 埋点——fs 是插件最活跃的
/// 资源路径，改造前不进监控（框架的唯一生产接入点是总线互调门）。
/// 授权拒绝属「可恢复异常/过滤拒绝」，按日志红线走 warn + 结构化字段。
fn authorize_fs(
    sec: &dyn crate::host_api::context::SecurityScope,
    plugin_id: &str,
    path: &str,
    operation: &str,
) -> Result<(), String> {
    let req = crate::security::AuthRequest {
        plugin_id,
        resource: crate::security::ResourceKind::Fs,
        operation,
        target: path,
    };
    let decision = sec.security().authorize(&req);
    if decision != crate::security::AuthDecision::Allow {
        // 拒绝原因结构化落日志：`AuthDecision::Deny` 带具体阶段原因（含「资源未注册
        // 仲裁器」这类装配漏配），只有笼统的 "permission denied" 文案会让真机排障
        // 卡在「到底哪一层拒的」上（2026-10-15 移动 fs 恒拒即此类）。
        tracing::warn!(
            plugin_id = %plugin_id,
            path = %path,
            operation = %operation,
            decision = ?decision,
            "fs: access denied by security framework"
        );
        return Err("permission denied".to_string());
    }
    Ok(())
}

/// 批量请求目录授权（权限 + fs_auth 批量弹窗校验）
///
/// 注：批量预授权（一次弹窗覆盖多路径，`check_batch` 语义）**不并入单路径
/// 授权函数**——管线 fs 资源实现的强制段是单路径 `check`，批量语义不同，
/// 强行合并会改变弹窗次数与用户交互，故保留原手工链。
///
/// paths-json 为 JSON 字符串数组；返回是否全部同意（拒绝/超时均为 false）
pub(crate) fn fs_request_auth(
    fs_auth: &dyn crate::host_api::context::FsAuthScope,
    perm: &dyn crate::host_api::context::PermissionScope,
    plugin_id: &str,
    paths_json: &str,
) -> Result<bool, String> {
    if !super::check_permission(perm, plugin_id, PERMISSION_FS_READ, "host_fs_request_auth") {
        return Err("permission denied".to_string());
    }
    let paths: Vec<String> = serde_json::from_str(paths_json)
        .map_err(|e| format!("fs error: invalid paths json: {}", e))?;
    if paths.is_empty() {
        return Ok(true);
    }
    let fs_auth = fs_auth.fs_auth_checker();
    // 操作集 = 读 + 写：`request-auth` 的 WIT 签名没有操作维度，插件的用途（fs 单元
    // 可读可写）决定这里要申请两种能力——与改造前「无操作维度 = 读写等价」逐字一致
    // （拆分与落账不动这条原语的契约；将来要收窄需 WIT 加参）
    let allowed = block_on_async(fs_auth.check_batch(plugin_id, &paths, FsOps::READ_WRITE));
    if !allowed {
        tracing::warn!(
            plugin_id = %plugin_id,
            paths = ?paths,
            "fs_request_auth: denied by user"
        );
        return Ok(false);
    }
    Ok(true)
}

/// 读取文件原始字节（WSL UNC 路径走 wsl.exe 桥接）
fn read_file_bytes(path: &str) -> std::io::Result<Vec<u8>> {
    if let Some((distro, wsl_path)) = wsl_path::parse_wsl_unc_path(path) {
        return wsl_fs::read_bytes_via_wsl(&distro, &wsl_path);
    }
    std::fs::read(path)
}

/// 写入文件原始字节（WSL UNC 路径走 wsl.exe 桥接，自动创建父目录）
fn write_file_bytes(path: &str, content: &[u8]) -> std::io::Result<()> {
    if let Some((distro, wsl_path)) = wsl_path::parse_wsl_unc_path(path) {
        return wsl_fs::write_bytes_via_wsl(&distro, &wsl_path, content);
    }
    if let Some(parent) = std::path::Path::new(path).parent() {
        if !parent.exists() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(path, content)
}

/// 复制文件（源或目标为 WSL UNC 路径时拆为读源 + 写目标，支持跨域复制）
fn copy_file(src: &str, dst: &str) -> std::io::Result<()> {
    if wsl_path::is_wsl_unc_path(src) || wsl_path::is_wsl_unc_path(dst) {
        let data = read_file_bytes(src)?;
        return write_file_bytes(dst, &data);
    }
    if let Some(parent) = std::path::Path::new(dst).parent() {
        if !parent.exists() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::copy(src, dst).map(|_| ())
}

/// 删除文件（WSL UNC 路径走 wsl.exe 桥接；文件不存在视为成功，幂等）
fn delete_file(path: &str) -> std::io::Result<()> {
    if let Some((distro, wsl_path)) = wsl_path::parse_wsl_unc_path(path) {
        return wsl_fs::delete_via_wsl(&distro, &wsl_path);
    }
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// 读取文本文件（权限 + 三层访问校验）
pub(crate) fn fs_read(
    sec: &dyn crate::host_api::context::SecurityScope,
    plugin_id: &str,
    path: &str,
) -> Result<Option<String>, String> {
    let target = io_target(path)?;
    authorize_fs(sec, plugin_id, &target, "read")?;
    read_text_file(&target).map(Some).or_else(|e| {
        // SDK HostFs 契约：文件不存在返回 Ok(None)（store.rs 等插件依赖此语义处理新建文件）
        if e.kind() == std::io::ErrorKind::NotFound {
            Ok(None)
        } else {
            Err(format!("fs error: file read failed: {}", e))
        }
    })
}

/// 写入文本文件（权限 + 三层访问校验）
pub(crate) fn fs_write(
    sec: &dyn crate::host_api::context::SecurityScope,
    plugin_id: &str,
    path: &str,
    data: &str,
) -> Result<(), String> {
    let target = io_target(path)?;
    authorize_fs(sec, plugin_id, &target, "write")?;
    write_text_file(&target, data).map_err(|e| format!("fs error: file write failed: {}", e))
}

/// 复制文件（读源 + 写目标双授权）
pub(crate) fn fs_copy(
    sec: &dyn crate::host_api::context::SecurityScope,
    plugin_id: &str,
    src: &str,
    dst: &str,
) -> Result<(), String> {
    // 双授权：源读 + 目标写（与改造前一致，逐路径经授权管线）；
    // 两侧各解析一次，随后用同一份结果做授权与复制
    let src_target = io_target(src)?;
    let dst_target = io_target(dst)?;
    authorize_fs(sec, plugin_id, &src_target, "read")?;
    authorize_fs(sec, plugin_id, &dst_target, "write")?;
    copy_file(&src_target, &dst_target).map_err(|e| format!("fs error: file copy failed: {}", e))
}

/// 删除文件（权限 + 三层访问校验；文件不存在视为成功，幂等）
pub(crate) fn fs_delete(
    sec: &dyn crate::host_api::context::SecurityScope,
    plugin_id: &str,
    path: &str,
) -> Result<(), String> {
    let target = io_target(path)?;
    authorize_fs(sec, plugin_id, &target, "write")?;
    delete_file(&target).map_err(|e| format!("fs error: file delete failed: {}", e))
}

/// 检查文件是否存在（权限 + 三层访问校验，支持 WSL UNC 路径）
pub(crate) fn fs_exists(
    sec: &dyn crate::host_api::context::SecurityScope,
    plugin_id: &str,
    path: &str,
) -> Result<bool, String> {
    let target = io_target(path)?;
    authorize_fs(sec, plugin_id, &target, "read")?;
    // 支持 WSL UNC 路径
    if let Some((distro, wsl_path)) = wsl_path::parse_wsl_unc_path(&target) {
        return wsl_fs::exists_via_wsl(&distro, &wsl_path)
            .map_err(|e| format!("fs error: WSL check failed: {}", e));
    }
    Ok(std::path::Path::new(&target).exists())
}

// ==================== v19 追加：文件浏览域 ====================
//
// （v36 交集切片）：三个函数拆入 `host-fs-desktop` interface，其
// **WIT impl 迁宿主**（`src-tauri/src/plugin/fs.rs` 路径 B）。实现本体留内核作
// **机制**（与 `check_permission` 提 pub 同款先例）：① 内核 `FsUnitExecutor`
// （`fs.read-dir` / `fs.stat` task 单元）仍消费同一条实现；② 宿主 WIT impl 经
// 公开面复用，行为逐字不变。函数签名（`SecurityScope` + 权限判据 + 错误文案）
// 不随迁改变。

/// 目录直读（v19 追加）：`[{name, nodeType}]`（JSON 字符串）
///
/// `nodeType` 由 `DirEntry::file_type` 判定：目录 → "folder"、文件 → "file"、
/// 其余（symlink / 特殊条目）→ "other"——与宿主 file_controller::scan_dir
/// 「跳过非目录非文件条目」的语义对齐（symlink 不进文件树）。
/// 权限 `fs:read` + fs_auth 三层校验；不支持 WSL UNC（与宿主 file_controller
/// 的 std::fs 语义一致，working_dir 是宿主路径）。
pub fn fs_read_dir(
    sec: &dyn crate::host_api::context::SecurityScope,
    plugin_id: &str,
    path: &str,
) -> Result<String, String> {
    let target = io_target(path)?;
    authorize_fs(sec, plugin_id, &target, "read")?;
    let read_dir = std::fs::read_dir(&target)
        .map_err(|e| format!("fs error: read dir '{}' failed: {}", target, e))?;
    let mut entries = Vec::new();
    for entry in read_dir {
        let entry = entry.map_err(|e| format!("fs error: read dir entry failed: {}", e))?;
        let name = entry.file_name().to_string_lossy().to_string();
        let file_type = entry
            .file_type()
            .map_err(|e| format!("fs error: dir entry file type failed: {}", e))?;
        let node_type = if file_type.is_dir() {
            "folder"
        } else if file_type.is_file() {
            "file"
        } else {
            "other"
        };
        entries.push(serde_json::json!({ "name": name, "nodeType": node_type }));
    }
    serde_json::to_string(&entries)
        .map_err(|e| format!("fs error: read dir serialize failed: {}", e))
}

/// canonicalize 绝对路径（v19 追加）；路径不存在返回 `Ok(None)`
///
/// 供 `../` 穿越与 symlink 逃逸的 containment 判定（宿主 file 控制器
/// 同语义：canonicalize 后校验前缀在根目录内）。
///
/// 消费方在桌面装配面（`host_api.rs` 再导出 → 桌面宿主 `plugin/fs.rs`）；移动形态
/// 经 fs_mobile 域直连实现，不消费本函数——单形态共享故保留 + 按形态豁免。
/// 防回接锁（lib.rs 锁测试）钉住源码文本 `pub fn fs_canonicalize`，不得删除。
#[cfg_attr(not(feature = "desktop-assembly"), allow(dead_code))]
pub fn fs_canonicalize(
    sec: &dyn crate::host_api::context::SecurityScope,
    plugin_id: &str,
    path: &str,
) -> Result<Option<String>, String> {
    authorize_fs(sec, plugin_id, path, "read")?;
    match std::fs::canonicalize(path) {
        Ok(canonical) => Ok(Some(canonical.to_string_lossy().to_string())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("fs error: canonicalize '{}' failed: {}", path, e)),
    }
}

/// 文件元数据（v19 追加）：`{size, isFile, isDir}`；路径不存在返回 `Ok(None)`
///
/// 供文件大小上限判定（与宿主 file 域的大小上限语义一致）。
pub fn fs_stat(
    sec: &dyn crate::host_api::context::SecurityScope,
    plugin_id: &str,
    path: &str,
) -> Result<Option<String>, String> {
    let target = io_target(path)?;
    authorize_fs(sec, plugin_id, &target, "read")?;
    match std::fs::metadata(&target) {
        Ok(meta) => Ok(Some(
            serde_json::json!({
                "size": meta.len(),
                "isFile": meta.is_file(),
                "isDir": meta.is_dir(),
            })
            .to_string(),
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("fs error: stat '{}' failed: {}", target, e)),
    }
}

// ==================== Tests ====================

#[cfg(test)]
#[path = "../tests/host_api/fs/tests.rs"]
mod tests;
