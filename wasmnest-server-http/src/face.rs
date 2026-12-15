//! HTTP 面的组合装配实现（`TransportFace` 契约）
//!
//! 面内中间件（`TrafficFilter`）随面下沉；对等面路径门禁已上移组合层，
//! 本面不再负责 WS 路由的安全装配。

use actix_service::boxed::BoxService;
use actix_web::body::BoxBody;
use actix_web::dev::{ServiceRequest, ServiceResponse, Transform};
use actix_web::{web, Error};
use futures_util::FutureExt;
use wasmnest_base::transport::TransportFace;

use crate::middleware::http_filter::TrafficFilter;

/// face 中间件链的装箱服务类型（与 [`TransportFace::wrap`] 契约一致）
type FaceService = BoxService<ServiceRequest, ServiceResponse<BoxBody>, Error>;

/// HTTP 面：路由装配 + `TrafficFilter` 中间件
///
/// `TrafficFilter` 挂在 face 层：CORS / 日志层拒绝的请求不进入缓冲逻辑，
/// 链为空时零介入。
pub struct HttpTransportFace;

impl TransportFace for HttpTransportFace {
    fn configure(&self, cfg: &mut web::ServiceConfig) {
        crate::configure_routes(cfg);
    }

    fn wrap(&self, next: FaceService) -> FaceService {
        // new_transform 的 Future 是 `std::future::Ready`、InitError 是 `()`：
        // 中间件装配期即完成且不可能失败，故同步取回后装箱接进 face 链
        let service = TrafficFilter
            .new_transform(next)
            .now_or_never()
            .and_then(|result| result.ok())
            .expect("TrafficFilter 中间件装配失败（new_transform 契约为 Ready + InitError=()）");
        actix_service::boxed::service(service)
    }
}
