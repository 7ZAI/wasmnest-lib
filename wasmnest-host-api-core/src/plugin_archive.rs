//! 插件安装包读取/展开窄端口
//!
//! 核心在安装、升级与预读插件 id 时需要从分发包（zip）里拿到 `plugin.json`
//! 原始文本，并把整包展开到临时目录；但**归档格式驱动与进程内解压不是插件机制
//! 语义**，具体实现必须由宿主共用的适配 crate 提供，核心不直接链接压缩包驱动。
//!
//! 本模块只定义消费方所需的最小接口与显性错误分类：
//!
//! - 适配器负责**归档格式安全**：拒绝绝对路径、盘符、`.`/`..` 路径分量、符号
//!   链接与其他非普通文件，并按条目数、单文件、总字节上限 fail-visible 拒绝；
//! - 适配器**不**负责 manifest 字段校验、插件 id 身份、WASM 摘要、审批记录与
//!   插件生命周期——这些裁决全部留在核心；
//! - 不暴露底层归档句柄：核心只消费 manifest 文本、展开结果与错误分类，换实现
//!   （例如换成另一种压缩容器）不影响安装语义。

use std::fmt;
use std::path::Path;

/// 安装包读取/展开错误分类
///
/// 分类供调用方显性归因；`Display` 输出的是面向用户的完整错误文本。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PluginArchiveErrorKind {
    /// 包不存在或无法打开
    Open,
    /// 归档格式损坏 / 不是合法安装包
    InvalidPackage,
    /// 包内缺少 `plugin.json`
    MissingManifest,
    /// 包内条目路径不安全（绝对路径 / 盘符 / `.`、`..` 路径分量）
    UnsafePath,
    /// 包内包含符号链接或其他非普通文件
    NonRegularEntry,
    /// 条目总数超过上限
    TooManyEntries,
    /// 单文件解压后超过上限
    EntryTooLarge,
    /// 解压后总字节超过上限
    TotalTooLarge,
    /// 读取 / 写入过程 I/O 失败
    Io,
}

/// 安装包读取/展开的显性错误
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginArchiveError {
    kind: PluginArchiveErrorKind,
    message: String,
}

impl PluginArchiveError {
    /// 按分类与完整错误文本构造
    pub fn new(kind: PluginArchiveErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    /// 错误分类
    pub fn kind(&self) -> PluginArchiveErrorKind {
        self.kind
    }

    /// 完整错误文本（供调用方原样透传到既有错误信封）
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for PluginArchiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for PluginArchiveError {}

/// 插件安装包读取/展开端口
///
/// 实现方（共享归档适配 crate）只做格式解析与展开；安装语义裁决留在核心。
pub trait PluginArchiveReader: Send + Sync {
    /// 读取包内 `plugin.json` 的原始 UTF-8 文本
    ///
    /// 不解码业务字段、不校验 id 格式；解析与身份校验由核心完成。
    ///
    /// # Errors
    ///
    /// 包不存在、归档损坏、缺少 `plugin.json` 或 `plugin.json` 不是合法 UTF-8 时
    /// 返回 [`PluginArchiveError`]。
    fn read_manifest(&self, package: &Path) -> Result<String, PluginArchiveError>;

    /// 将包内全部普通文件展开到 `dest`
    ///
    /// `dest` 由调用方准备与清理；实现只创建 / 覆盖文件。失败时可能留下部分
    /// 文件，清理责任在调用方（与临时目录生命周期一致）。
    ///
    /// # Errors
    ///
    /// 路径穿越 / 盘符 / 绝对路径、符号链接或其他非普通文件、超过条目数 /
    /// 单文件 / 总字节上限、归档损坏或 I/O 失败时返回 [`PluginArchiveError`]。
    fn extract_all(&self, package: &Path, dest: &Path) -> Result<(), PluginArchiveError>;
}

/// 未装配的安装包读取器：一切调用显性失败
///
/// 无头宿主 / 单元测试的缺省占位；命中即报错，绝不静默返回空包或成功。
#[derive(Debug, Default, Clone, Copy)]
pub struct UnimplementedPluginArchiveReader;

impl PluginArchiveReader for UnimplementedPluginArchiveReader {
    fn read_manifest(&self, _package: &Path) -> Result<String, PluginArchiveError> {
        Err(PluginArchiveError::new(
            PluginArchiveErrorKind::Open,
            "plugin archive reader not wired",
        ))
    }

    fn extract_all(&self, _package: &Path, _dest: &Path) -> Result<(), PluginArchiveError> {
        Err(PluginArchiveError::new(
            PluginArchiveErrorKind::Open,
            "plugin archive reader not wired",
        ))
    }
}
