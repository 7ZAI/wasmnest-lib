//! `WasmNest` OS 能力契约房（**只持契约，零实现**）
//!
//! ## 承载域
//!
//! - `clipboard`：`host-clipboard`（读 / 写系统剪贴板文本）→ `wit/clipboard.wit`
//! - `notify`：`host-notify`（发送系统通知）→ `wit/notify.wit`
//!
//! ## 为什么两域合住一个 crate
//!
//! 两者都是「**双端同功能、共享引擎为零**」的 OS 面能力（R2 功能级交集）：
//! 桌面经 Tauri clipboard-manager / 事件 toast 实现，移动经 Android clipboard 桥 /
//! 通知桥实现，底层机制完全不同且都只有几行宿主代码 → 没有可共享的引擎实现，
//! 按 ADR 0052 D2/D4 用**轻量契约房**承载：crate 只持 WIT，实现按端住宿主
//! （桌面 / 移动各自 `src-tauri/src/plugin/{clipboard,notify}.rs`）。
//!
//! 2026-12-04 由 `wasmnest-clipboard-engine` 与 `wasmnest-notify-engine` 合并而来，
//! 判据是合并三条件同时成立：**同一变更原因**（OS 面宿主契约）、**同一发布节奏**
//! （只随各自 WIT 分片 bump）、**无 feature 分叉**（两者都零 feature、零 Rust 代码）。
//!
//! **crate 合并 ≠ 包合并**：两个域仍是独立 WIT 包（`wasmnest:clipboard@0.0.1` /
//! `wasmnest:notify@0.0.1`），版本各自 bump，互不牵连；合并只减一个 crate 壳
//! （一份 manifest / lock / target），不动任何 ABI、权限位或 compose 产物形状。
//!
//! ## 边界（防回接）
//!
//! - 本 crate **不得**出现任何桌面 / 移动专属实现或依赖（端差异归宿主），
//!   `[dependencies]` 恒空由下方锁断言；
//! - 每域 WIT 分片是该域 `host-<domain>` 接口的**唯一真源**——双端 `compose.json`
//!   经 `caps.clipboard` / `caps.notify` 直接指向它，端生成物由
//!   `scripts/compose-wit.mjs` 拼装；
//! - 剪贴板操作返回 `result<T, string>`，错误内容为宿主侧可读的 UTF-8 消息；
//! - 通知的**平台不支持项静默忽略**（桌面无震动 / 提示音通道）写死在契约文档里，
//!   实现端不得改成报错。
//!
//! 实现落点与权限语义的现行口径见各 WIT 的 interface 文档与各端宿主 adapter
//! （本文件不复制漂移源）。

// ==================== 契约包身份（一域一包，WIT 按包拆分） ====================

/// 剪贴板域契约（`host-clipboard` 唯一真源在 [`crate`] 的 `wit/clipboard.wit`）
pub mod clipboard {
    /// 本域 WIT 包全名（`namespace:name@version`）
    ///
    /// 与 `wit/clipboard.wit` 的 `package` 行逐字一致（下方锁测试断言），也是宿主
    /// `MODULE_INTERFACES` 各项的前缀。域包独立版本：只在本域 WIT 变更时 bump，
    /// 不随 `wasmnest:plugin` 全局版本前进。
    pub const WIT_PACKAGE: &str = "wasmnest:clipboard@0.0.1";
}

/// 通知域契约（`host-notify` 唯一真源在 [`crate`] 的 `wit/notify.wit`）
pub mod notify {
    /// 本域 WIT 包全名（`namespace:name@version`）
    ///
    /// 与 `wit/notify.wit` 的 `package` 行逐字一致（下方锁测试断言），也是宿主
    /// `MODULE_INTERFACES` 各项的前缀。域包独立版本：只在本域 WIT 变更时 bump，
    /// 不随 `wasmnest:plugin` 全局版本前进。
    pub const WIT_PACKAGE: &str = "wasmnest:notify@0.0.1";
}

#[cfg(test)]
mod contract_room_lock {
    use super::{clipboard, notify};

    const CLIPBOARD_WIT: &str = include_str!("../wit/clipboard.wit");
    const NOTIFY_WIT: &str = include_str!("../wit/notify.wit");

    /// 登记表：域 / WIT 包身份 / 分片路径 / 分片原文。
    /// 新增域只改这一处（缺登记 = 包的 `package` 行无人校验）。
    const SLICES: &[(&str, &str, &str, &str)] = &[
        (
            "clipboard",
            clipboard::WIT_PACKAGE,
            "clipboard.wit",
            CLIPBOARD_WIT,
        ),
        ("notify", notify::WIT_PACKAGE, "notify.wit", NOTIFY_WIT),
    ];

    /// 契约房身份自证：`[dependencies]` 恒空（「零 Rust 实现」的唯一退化方向
    /// 是被顺手加一个 engine 模块/依赖，与 `wasmnest-contract` 同款常驻断言）
    #[test]
    fn manifest_has_no_dependencies() {
        let manifest = include_str!("../Cargo.toml");
        let offenders: Vec<&str> = manifest
            .lines()
            .map(str::trim)
            .filter(|line| {
                line.starts_with("[dependencies")
                    || line.starts_with("[build-dependencies")
                    || line.starts_with("[dev-dependencies")
                    || (line.starts_with("[target") && line.contains("dependencies"))
            })
            .collect();
        assert!(
            offenders.len() <= 1 && offenders.iter().all(|s| *s == "[dependencies]"),
            "契约房必须保持零依赖：{offenders:?}"
        );
        let mut in_deps = false;
        for line in manifest.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with('[') {
                in_deps = trimmed == "[dependencies]";
                continue;
            }
            assert!(
                !in_deps || trimmed.is_empty() || trimmed.starts_with('#'),
                "契约房 `[dependencies]` 段出现依赖条目：{trimmed}"
            );
        }
    }

    /// 常量 ↔ 分片真源 package 行（两侧任一手改即红），并钉住末段
    /// `world cap-<domain>`（端组合入口，双端 `caps.<domain>` 直指分片）
    #[test]
    fn wit_package_and_world_match_slice() {
        for (domain, package, file, raw) in SLICES {
            let line = raw
                .lines()
                .map(str::trim)
                .find(|l| l.starts_with("package "))
                .unwrap_or_else(|| panic!("wit/{file} 缺 package 行"));
            assert_eq!(
                line,
                format!("package {package};"),
                "wit/{file} 的 package 行与 {domain}::WIT_PACKAGE 不一致"
            );

            let world = format!("world cap-{domain} {{");
            assert!(
                raw.lines().any(|l| l.trim() == world),
                "wit/{file} 缺端组合 world `{world}`"
            );
        }
    }

    /// `wit/` 下不得出现未登记的分片：未进 [`SLICES`] 的分片不会被任何断言
    /// 校验 package 行，也不会被双端 `compose.json` 指向——等于死契约。
    #[test]
    fn wit_dir_has_no_unregistered_slice() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("wit");
        let mut found: Vec<String> = std::fs::read_dir(&dir)
            .expect("读不到 wit/ 目录")
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".wit"))
            .collect();
        found.sort();

        let mut registered: Vec<String> = SLICES.iter().map(|(_, _, f, _)| f.to_string()).collect();
        registered.sort();

        assert_eq!(
            found, registered,
            "wit/ 分片清单与 SLICES 登记表不一致（新增分片必须登记 + 被 compose.json 消费）"
        );
    }
}
