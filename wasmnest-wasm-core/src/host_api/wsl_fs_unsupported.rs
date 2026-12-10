//! 非 Windows 目标上的 WSL 桥接占位：**显性不支持**，绝不静默降级
//!
//! WSL 是 Windows 专属能力（`wsl.exe` 子进程 + `\\wsl.localhost\…` UNC 路径）。
//! 非 Windows 目标上本文件替代 [`super::wsl_fs`] 参与编译，保证：
//!
//! - 内核 fs 面不再携带 Windows 平台实现（`wsl.exe` / `creation_flags` 等代码
//!   在这些目标上根本不编译）；
//! - fs 交集原语遇到 `\\wsl$\` / `\\wsl.localhost\` 形态路径时拿到
//!   [`std::io::ErrorKind::Unsupported`]，而不是 `NotFound`（会被调用方当成
//!   「文件不存在 → 跳过 / 重建」静默吞掉）或「普通本地路径」。
//!
//! 路径形态的判定与解析是全平台机制，住 [`super::wsl_path`]。

fn unsupported(distro: &str, wsl_path: &str) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        format!("WSL UNC paths are only available on Windows (distro={distro}, path={wsl_path})"),
    )
}

/// 非 Windows 目标：显性不支持（不返回空内容）
pub fn read_bytes_via_wsl(distro: &str, wsl_path: &str) -> std::io::Result<Vec<u8>> {
    Err(unsupported(distro, wsl_path))
}

/// 非 Windows 目标：显性不支持（不返回空串）
pub fn read_to_string_via_wsl(distro: &str, wsl_path: &str) -> std::io::Result<String> {
    Err(unsupported(distro, wsl_path))
}

/// 非 Windows 目标：显性不支持（不静默丢弃写入）
pub fn write_bytes_via_wsl(distro: &str, wsl_path: &str, _content: &[u8]) -> std::io::Result<()> {
    Err(unsupported(distro, wsl_path))
}

/// 非 Windows 目标：显性不支持（不把「未删除」当成功）
pub fn delete_via_wsl(distro: &str, wsl_path: &str) -> std::io::Result<()> {
    Err(unsupported(distro, wsl_path))
}

/// 非 Windows 目标：显性不支持（**不得**返回 `Ok(false)`——那会被当成「明确不存在」）
pub fn exists_via_wsl(distro: &str, wsl_path: &str) -> std::io::Result<bool> {
    Err(unsupported(distro, wsl_path))
}

#[cfg(test)]
#[path = "../tests/host_api/wsl_fs_unsupported/tests.rs"]
mod tests;
