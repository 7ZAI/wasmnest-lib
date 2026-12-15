//! `http.fetch` 执行器已迁宿主。
//!
//! 本文件不再声明模块、不再被任何 `mod` 引用；保留为迁移指针，避免旧的
//! `src/host_api/http.rs` 路径在未同步的本地构建里被误读为仍在内核。
//!
//! 现位置：
//! - 桌面宿主 `src-tauri/src/plugin/http.rs`：`HttpUnitExecutor` +
//!   `submit_unit_executor!("http.fetch", ...)`，执行时经
//!   `wasmnest_host_kit::ports::domain_ports` + `HttpPorts` 取本次上下文端口；
//! - 内核 `src/host_api/unit_executor.rs`：只保留 `UnitExecutor` 接口、自报收集与
//!   重复名校验，不再认识 HTTP 类型。
//!
//! 结构锁：`src/backflow_lock_tests.rs` 的 `http_executor_must_not_return_to_wasm_core`
//! 钉住「内核生产源码不得重新出现 `HttpUnitExecutor` / `wasmnest_server_http`」；
//! 宿主侧正向锚点在桌面 `plugin/http.rs` 的单元测试。
