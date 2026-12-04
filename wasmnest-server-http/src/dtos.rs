//! Server DTOs
//!
//! 请求/响应数据传输对象
//!
//! ## 编译面纪律
//!
//! 本模块只有 `common_dto` 进生产构建——通用 `ApiResponse` 信封与两个业务码常量，
//! 是传输面自己要的机制面东西。
//!
//! 其余四组（会话 / 配置 / 文件 / git）是**跨端 wire 形状的历史真身**，生产路由早已
//! 移交插件（ABI v29），宿主不再构造它们。它们只作为「移动端看到的字节」这一契约的
//! 黄金样本存在，故整组 `#[cfg(test)]` 门控：门控即锁——生产代码一旦引用这些类型，
//! **编译器**直接报错，不需要另设断言锁（这是本仓库少见的「锁即类型系统」位置）。
//!
//! `config_dto` 是唯一的例外，见下。

pub mod common_dto;
/// 跨端 wire 黄金样本：配置域 DTO（configs / quick-actions）。
///
/// 整组 `#[cfg(test)]` 门控：生产路由早已移交插件（ABI v29），宿主不再构造；
/// 消费方（宿主侧集成闭环的黄金比对）已改自持黄金形状，本组只剩形状锁 +
/// wasm-core 侧历史比对（如有）。门控即锁——生产代码引用即编译失败。
#[cfg(test)]
pub mod config_dto;
/// 跨端 wire 黄金样本：文件浏览 / diff DTO。
#[cfg(test)]
pub mod file_dto;
/// 跨端 wire 黄金样本：git 域 DTO（status / branches / checkout）。
#[cfg(test)]
pub mod git_dto;
/// 跨端 wire 黄金样本：会话域 DTO（list / start / resize / input / history）。
#[cfg(test)]
pub mod session_dto;

pub use common_dto::{ApiResponse, CODE_INVALID_REQUEST, CODE_PLUGIN_AUTH_FAILED};
