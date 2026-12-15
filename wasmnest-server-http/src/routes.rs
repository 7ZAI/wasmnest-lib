//! HTTP 传输面路由装配：公开端点 + `/api` scope
//!
//! 从 `core/app.rs` 拆出：公开端点（`health_check` / 静态文件伺服）与 `/api` scope
//! （含其 `wrap` 链）整块搬入——注册顺序与 `wrap` 相对次序**一字不改**
//! （`Scope::wrap` 后注册者先执行，网关写在验签之前是硬约束，见 `configure_routes`
//! 内注释）。此后 HTTP 面的路由改动只落在本文件。
//!
//! 常量语义分工：`API_HEALTH_PATH` 归本面（`/api/health` 健康检查路由）；
//! `WS_EVENT_PATH` 归 WS 面（`wasmnest-server-websocket` 的 `routes.rs`）——端点常量不留在
//! 组合物里，避免「内核知道具体路由」的错觉。
//!
//! 依赖方向：本文件只**向下**依赖 `wasmnest-server-link-crypto` 与系统常量，
//! 与 `websocket` 面零横向 import（由边界锁固定）。

use actix_web::{web, HttpResponse};
use serde_json::json;

use crate::controllers::plugin_controller;
use wasmnest_base::constants::API_HEALTH_PATH;

/// 健康检查端点 — 移动端 WS 连接前探测桌面端是否可达
async fn health_check() -> HttpResponse {
    // 状态真源住宿主 supervisor，经只读端口取快照；无头 / 单测无端口时取
    // 保守默认值（stopped / 默认端口），与既有「无 supervisor 全局」语义一致
    let status_info = match wasmnest_base::ports::get() {
        Some(ports) => ports.status.status_info().await,
        None => wasmnest_base::status::ServerStatusInfo::default(),
    };
    HttpResponse::Ok().json(json!({
        "status": "ok",
        "port": status_info.port,
        // 运行态 WS 面端口（与 HTTP 面各自监听；局域网直连的客户端必须用本
        // 字段建 WS 连接，不能假设与 HTTP 同端口）。隧道 `kind=http` 的单入口
        // 场景由客户端按入口端口回退；本字段始终是桌面实际绑定的 WS 端口。
        "wsPort": status_info.ws_port,
        "uptime_secs": status_info.uptime_secs,
        // 链路加密过滤器是否在链上（2026-11-04）：移动端据此决定是否为**应用发起**
        // 的 HTTP 加信封。对端全 off 时链上没有过滤器，加信封只会被 fail-visible
        // 400；这里只暴露布尔能力位，不暴露应用策略/清单。
        "linkCryptoActive": wasmnest_server_link_crypto::filter_active(),
        // 应用策略快照（未登记的应用不出现 = off）：只读、非机密；移动端据此决定
        // 是否为**该应用**发起的 HTTP 加信封（off = 不要求，保持明文）。
        "linkCryptoPolicies": wasmnest_server_link_crypto::app_policy_snapshot(),
    }))
}

/// 扩展名 → Content-Type 映射（静态文件伺服用；未知扩展名走二进制流）
fn static_content_type(ext: &str) -> &'static str {
    match ext {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "bmp" => "image/bmp",
        "svg" => "image/svg+xml",
        "ico" => "image/x-icon",
        _ => "application/octet-stream",
    }
}

/// 静态文件伺服端点 — 应用数据目录内 `<file_prefix>.<ext>` 的**声明驱动**通用伺服
///
/// **ABI v29 下沉（HTTP 路由代码注册）**：URL 归属与伺服参数（文件名前缀 / 扩展名
/// 白名单 / 字节上限）全部由插件注册声明（host 别名 `/static/<alias>` + `fileServe`
/// 声明，auth:none——静态资源经 CSS 等无法携带凭证的通道消费），传输面只按声明伺服，
/// 零业务语义。插件未注册 / 属主未激活 / 目录无匹配文件 → 404（fail-visible）。
///
/// 文件读取保留宿主：资产在应用数据目录，而 host-fs 只有文本读取（`fs:read` 返回
/// String，图像二进制不可经插件读），故「宿主读文件」是二进制通道缺口下的机制形态——
/// 读哪个文件、读多少由声明决定，传输面不解读内容。
///
/// 字节上限按声明执行：文件大于 `maxBytes` → 413（不截断、不静默降级）。
async fn serve_static_file(path: web::Path<String>) -> HttpResponse {
    // `{path:.*}` 捕获的是 /static/ 之后的剩余段（不含前缀），按路由面拼回完整别名
    let alias = format!("/static/{}", path.into_inner());
    // 注册表门控（ABI v29）：URL 由插件注册归属；未注册 → 404
    let Some(host_match) = crate::registry::find_by_host(&alias, "GET") else {
        return HttpResponse::NotFound().finish();
    };
    // 无 fileServe 声明的别名不是静态伺服面（普通插件端点走 /api 网关转发）
    let Some(decl) = host_match.entry.file_serve.as_ref() else {
        return HttpResponse::NotFound().finish();
    };
    // 宿主壳注入的 PluginInvoker 端口；无端口（无头/测试上下文）→ 插件面不可判定
    // → 保守 404（与既有「无 AppContext → false」同语义）
    let activated = match wasmnest_base::ports::get() {
        Some(ports) => ports.plugin_invoker.is_activated(&host_match.entry.owner).await,
        None => false,
    };
    if !activated {
        return HttpResponse::NotFound().finish();
    }

    // 宿主壳注入的 PathsPort；无端口（无头/测试上下文无 AppHandle）→ 视为无静态资产
    let data_dir = match wasmnest_base::ports::get() {
        Some(ports) => match ports.paths.app_data_dir() {
            Ok(dir) => dir,
            Err(e) => {
                tracing::error!("解析应用数据目录失败: {e}");
                return HttpResponse::InternalServerError().finish();
            }
        },
        None => return HttpResponse::NotFound().finish(),
    };

    // 扫描目录找到声明前缀 + 白名单扩展名的文件（选图时扩展名可能变化，不能写死）
    let entries = match tokio::fs::read_dir(&data_dir).await {
        Ok(entries) => entries,
        Err(_) => return HttpResponse::NotFound().finish(),
    };

    let prefix = format!("{}.", decl.file_prefix);
    let mut found: Option<std::path::PathBuf> = None;
    let mut iter = entries;
    while let Ok(Some(entry)) = iter.next_entry().await {
        let name = entry.file_name().to_string_lossy().to_string();
        if let Some(ext) = name.strip_prefix(&prefix) {
            if decl.extensions.iter().any(|e| e.eq_ignore_ascii_case(ext)) {
                found = Some(entry.path());
                break;
            }
        }
    }

    let Some(path) = found else {
        return HttpResponse::NotFound().finish();
    };

    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();

    // 声明字节上限：超限 413（不读入超限文件、不截断）
    if let Ok(meta) = tokio::fs::metadata(&path).await {
        if meta.len() > decl.max_bytes {
            tracing::warn!(
                path = %path.display(),
                size = meta.len(),
                limit = decl.max_bytes,
                "static file exceeds declared max-bytes"
            );
            return HttpResponse::PayloadTooLarge().finish();
        }
    }

    match tokio::fs::read(&path).await {
        Ok(bytes) => HttpResponse::Ok()
            .content_type(static_content_type(&ext))
            // 前端通过 ?t= 时间戳防缓存，服务端不额外下发长缓存头
            .insert_header(("Cache-Control", "no-cache"))
            .body(bytes),
        Err(e) => {
            tracing::error!("读取静态文件失败 {}: {e}", path.display());
            HttpResponse::InternalServerError().finish()
        }
    }
}

/// 构建 HTTP 路由配置：两个公开端点 + `/api` scope
pub fn configure_routes(cfg: &mut web::ServiceConfig) {
    // 健康检查（公开，无需 JWT，供移动端探测连通性）
    cfg.route(API_HEALTH_PATH, web::get().to(health_check));

    // 静态文件伺服（公开，无需 JWT；CSS background-image 无法携带认证头）——
    // 声明驱动：插件注册 `/static/<alias>` + fileServe 声明，传输面通用伺服
    cfg.route("/static/{path:.*}", web::get().to(serve_static_file));

    // /api scope — 中间件顺序即请求顺序：JWT 验签 → HTTP 协议网关 → 路由
    // 顺序是硬约束：网关只能在验签之后介入，业务 JWT 的验签执行点不下沉；
    // 由 server/gateway.rs 的 unverified_requests_never_reach_gateway 在真实 actix 栈上钉死
    cfg.service(
        web::scope("/api")
            // 注册顺序 = 由内到外（`Scope::wrap` 后注册者先执行），故业务网关在前、认证闸门在后。
            // 顺序语义由 server/gateway.rs 的中间件用例钉死；即便写反，业务网关的「已认证」
            // 前置也会把未认证的业务请求挡在插件之外（降级宿主，由认证闸门 401）。
            .wrap(actix_web::middleware::from_fn(crate::gateway::business_gateway))
            .wrap(actix_web::middleware::from_fn(
                crate::middleware::auth_gateway::auth_gateway,
            ))
            // ABI v29（HTTP 路由代码注册下沉）：/api/sessions* 七条与 /api/auth/* 七条
            // 已随终端插件 activate 期代码注册接管（host-http.register-endpoint 模板别名），
            // 宿主不再注册任何业务路由——网关查动态注册表转发；未注册 → 404
            // 插件动态 HTTP 端点代理 — 中间件允许 JWT 或 plugin token
            .route(
                "/plugin/{plugin_id}/{path:.*}",
                web::route().to(plugin_controller::plugin_http_endpoint),
            ),
    );
}
