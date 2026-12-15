//! WSL UNC 路径的纯字符串判定与解析（全平台常编译的机制面）
//!
//! fs 交集原语（`host_api/fs.rs`）必须在**任何平台**上先认清 `\\wsl.localhost\|distro>\…`
//! 与 `\\wsl$\<distro>\…` 的形态：
//!
//! - Windows 上它们走 `wsl.exe` 桥接（见 [`super::wsl_fs`]）；
//! - 非 Windows 上它们必须得到**显性不支持错误**，不得被当成普通本地路径处理
//!   （那会让「路径不存在 / 无法解析」的报错误导排障，也可能把 UNC 字符串落到
//!   文件系统原语上）。
//!
//! 因此形态判定与解析住本模块（零平台依赖），桥接实现按目标平台二选一。

/// 判断路径是否为 WSL UNC 路径（兼容 `/` 与 `\` 分隔符混合）
pub fn is_wsl_unc_path(path: &str) -> bool {
    let normalized = path.replace('/', "\\");
    normalized.starts_with("\\\\wsl.localhost\\") || normalized.starts_with("\\\\wsl$\\")
}

/// 从 WSL UNC 路径解析发行版名称与 WSL 内部路径
///
/// `\\wsl.localhost\Ubuntu\home\binblink\project\blink` → `("Ubuntu", "/home/binblink/project/blink")`
pub fn parse_wsl_unc_path(path: &str) -> Option<(String, String)> {
    let normalized = path.replace('/', "\\");
    let rest = normalized
        .strip_prefix("\\\\wsl.localhost\\")
        .or_else(|| normalized.strip_prefix("\\\\wsl$\\"))?;

    let (distro, inner) = rest.split_once('\\')?;
    if distro.is_empty() || inner.is_empty() {
        return None;
    }
    Some((distro.to_string(), format!("/{}", inner.replace('\\', "/"))))
}

#[cfg(test)]
#[path = "../tests/host_api/wsl_path/tests.rs"]
mod tests;
