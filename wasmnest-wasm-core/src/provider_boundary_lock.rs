//! 内核「具体提供者」源码棘轮锁
//!
//! ## 判据
//!
//! `wasm-core` 的**生产源码**（含 `test-support` 功能面）不得新增对具体实现的
//! 依赖引用：`tauri` / `rusqlite` / `reqwest` / `notify` / `zip` / `dbus` /
//! `webkit2gtk` / `actix*` 与三个传输面 crate（`wasmnest_server_{http,websocket,
//! peer_net}`）。这些边由 [`BASELINE`] 逐条登记，**只许减不许增**。
//!
//! ## 为什么是棘轮而不是「清零才绿」
//!
//! 引入本锁时的基线是：内核当时整体持具体实现（Cargo 无条件依赖 + 源码直引），
//! 一次性清零会让本锁长期红着、进而被绕过。棘轮把「当前欠账」变成可审阅的清单：
//! 新增一处 = 红；迁走一处 = 必须同批从 `BASELINE` 删行（棘轮前进），否则红。
//! 终态`BASELINE` 为空。
//!
//! ## 扫描面与豁免
//!
//! - 扫 `src/` 下全部 `.rs`，**排除**目录名为 `tests` 的测试子模块，以及
//!   `tests.rs` / `*_tests.rs` 两种 `#[cfg(test)]` 抽出形态（不构成生产依赖边）。
//! - **不排除** `src/test_support/`：它在 `test-support` feature 下参与生产编译，
//!   排除它等于给「重新引入具体依赖」开后门（明令）。
//! - 只扫**行首注释以外**的行：注释解释「为什么」，不产生依赖边；锁自身也不惩罚
//!   解释。行尾注释仍计（保守方向）。
//! - needle 一律要求**路径形态**（`tauri::` 而非裸 `tauri`），故日志过滤器里的
//!   `"actix_web=info"` 这类字符串字面量不会假红。
//!
//! ## 与依赖门禁的分工
//!
//! 本锁只回答「源码有没有直引」；「Cargo 声明与依赖树有没有带进来」由
//! `scripts/check-wasm-core-host-deps.sh`（四形态、按包名精确匹配）回答。两者
//! 互补：源码可直引而不声明（不可能编译），也可声明而无引用（本锁看不见）。

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use regex::Regex;

/// 本锁文件名（needle 字面量的定义处，跳过避免自匹配）
const SELF_FILE: &str = "provider_boundary_lock.rs";

/// 具体提供者 needle：`(簇名, 正则)`
///
/// 正则统一锚在**路径形态**（`::`）或 crate 根标识符上——裸词会命中普通英文
/// 词汇（`notify` / `zip`）与配置字符串，制造无法收敛的假红。
fn needles() -> Vec<(&'static str, Regex)> {
    let pats: &[(&str, &str)] = &[
        ("tauri", r"\btauri::"),
        ("rusqlite", r"\brusqlite::"),
        ("reqwest", r"\breqwest::"),
        ("notify", r"\bnotify::"),
        ("zip", r"\bzip::"),
        ("dbus", r"\bdbus::"),
        ("webkit2gtk", r"\bwebkit2gtk\b"),
        // 传输面首版内核可选依赖（desktop-assembly / test-support 打开）
        ("wasmnest_server_http", r"\bwasmnest_server_http\b"),
        (
            "wasmnest_server_websocket",
            r"\bwasmnest_server_websocket\b",
        ),
        ("wasmnest_server_peer_net", r"\bwasmnest_server_peer_net\b"),
        // 末端带 `::`：排除 `actix_web=info` 这类 EnvFilter 默认值字符串
        ("actix", r"\bactix[a-z0-9_-]*::"),
    ];
    pats.iter()
        .map(|(name, pat)| {
            (
                *name,
                Regex::new(pat).unwrap_or_else(|e| panic!("锁正则非法（{name}）：{e}")),
            )
        })
        .collect()
}

/// 棘轮基线：`(相对 crate 根的源文件, 当前命中的簇)`——**只许删行 / 删簇元素**
///
/// 每行对应一处待迁移的直引；迁移完成后删除对应元素。`BASELINE` 为空即终态
/// （内核生产源码零具体提供者）——2026-12-09 起已清空，此后任何新增直引即红。
const BASELINE: &[(&str, &[&str])] = &[];

fn src_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

#[test]
fn production_source_has_no_new_concrete_provider_reference() {
    let needles = needles();
    let mut actual: BTreeMap<String, Vec<String>> = BTreeMap::new();

    let mut files = Vec::new();
    collect_rs(&src_dir(), &mut files);
    for path in files {
        let rel = path
            .strip_prefix(Path::new(env!("CARGO_MANIFEST_DIR")))
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let Ok(content) = std::fs::read_to_string(&path) else {
            continue;
        };
        let mut hit: Vec<&str> = Vec::new();
        for raw in content.lines() {
            let line = raw.trim_start();
            if line.starts_with("//") || line.starts_with("/*") || line.starts_with('*') {
                continue;
            }
            for (name, re) in &needles {
                if re.is_match(raw) && !hit.contains(name) {
                    hit.push(name);
                }
            }
        }
        if !hit.is_empty() {
            hit.sort_unstable();
            actual.insert(rel, hit.into_iter().map(str::to_string).collect());
        }
    }

    let baseline: BTreeMap<&str, &[&str]> = BASELINE
        .iter()
        .map(|(file, needles)| (*file, *needles))
        .collect();

    // ① 基线文件必须仍在场：改名 / 移动会让条目悬空，锁退化成「扫不到即绿」
    let mut problems: Vec<String> = Vec::new();
    for file in baseline.keys() {
        if !Path::new(env!("CARGO_MANIFEST_DIR")).join(file).exists() {
            problems.push(format!(
                "基线条目指向的文件不存在：{file}（文件改名/移动后须同批更新 BASELINE）"
            ));
        }
    }

    // ② 新增：实际有、基线没有
    for (file, found) in &actual {
        let known = baseline.get(file.as_str()).copied().unwrap_or(&[]);
        for name in found {
            if !known.contains(&name.as_str()) {
                problems.push(format!(
                    "新增具体提供者直引：{file} → {name}（内核不得新增对具体实现的引用；\
                     走端口/宿主装配，不得扩基线）"
                ));
            }
        }
    }

    // ③ 已清除：基线有、实际没有——棘轮必须前进，否则基线变成过期欠账单
    for (file, known) in &baseline {
        let found = actual.get(*file).cloned().unwrap_or_default();
        for name in known.iter() {
            if !found.iter().any(|f| f == name) {
                problems.push(format!(
                    "基线已被清除但未删行：{file} → {name}（迁移完成请从 BASELINE 删除该元素，\
                     让棘轮前进）"
                ));
            }
        }
    }

    assert!(
        problems.is_empty(),
        "内核具体提供者源码棘轮失配（{count} 处）：\n{list}\n\n基线真源：src/provider_boundary_lock.rs \
         的 BASELINE；依赖树面另见 scripts/check-wasm-core-host-deps.sh。",
        count = problems.len(),
        list = problems.join("\n")
    );
}

/// 债务上限：`(文件数, 命中簇数)`——**只许下调**
///
/// 为什么用上限而不是等值：迁移**减少**欠账是好事，不该逼着每次同批改数字（多个
/// 迁移并行落地时还会互相踩）；但**增长**必须被拦住——超过上限即红。欠账下降时
/// 把这里同步下调，让上限始终贴着真实水位。
const DEBT_CEILING: (usize, usize) = (0, 0);

/// 基线规模只降不升（防止「删一处、加一处」互相抵消后总数不变）
#[test]
fn baseline_debt_never_grows() {
    let pairs: usize = BASELINE.iter().map(|(_, n)| n.len()).sum();
    assert!(
        BASELINE.len() <= DEBT_CEILING.0 && pairs <= DEBT_CEILING.1,
        "棘轮基线增长（当前 {} 文件 / {pairs} 处，上限 {} / {}）：新增条目须先在票面评审；\
         欠账减少时把 DEBT_CEILING 同步下调（只许降）",
        BASELINE.len(),
        DEBT_CEILING.0,
        DEBT_CEILING.1
    );
}

/// 递归收集扫描面内的 `.rs`（跳过 `tests` 目录 / `*_tests.rs` / 本锁自身）
fn collect_rs(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            // `tests` 子模块 = `#[cfg(test)]` 面，不构成生产依赖边
            if name == "tests" {
                continue;
            }
            collect_rs(&path, out);
            continue;
        }
        let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        if file_name.ends_with("_tests.rs") || file_name == "tests.rs" || file_name == SELF_FILE {
            continue;
        }
        out.push(path);
    }
}

/// 平台系统 API 边的唯一保留面：`manager/host/app_cli.rs` 的 Windows PATH 广播
///
/// 归属说明：CLI 安装（PATH 增删 / symlink / 目录校验）是
/// **跨端 host-cli 机制**，不是桌面产品语义；Windows 写注册表后必须广播
/// `WM_SETTINGCHANGE` 让新进程刷新环境变量，这一条 Win32 调用没有等价的跨端
/// 原语，故按「确属跨端机制而保留的原语」留核心，但钉死两点：
/// - 只在 `cfg(windows)` 目标依赖里声明 `windows-sys`，且 feature 仅两个；
/// - 源码中除 `app_cli.rs` 外不得出现 `windows_sys::`。
///
/// `system/opener.rs` 只保留 URL scheme 白名单纯函数（平台定位已迁桌面宿主）。
#[test]
fn platform_system_edges_are_scoped_to_cross_platform_cli() {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    let cargo = std::fs::read_to_string(&manifest).expect("read Cargo.toml");

    for dep in ["notify", "webkit2gtk", "dbus", "tauri"] {
        let declared = cargo.lines().any(|line| {
            let line = line.trim_start();
            line.starts_with(&format!("{dep} "))
                || line.starts_with(&format!("{dep}="))
                || line.starts_with(&format!("{dep} ="))
        });
        assert!(!declared, "核心不得再直接声明平台依赖 {dep}（已迁宿主）");
    }

    assert!(
        cargo.contains("[target.'cfg(windows)'.dependencies]"),
        "windows-sys 只允许作为 Windows 目标依赖声明"
    );
    let win_line = cargo
        .lines()
        .find(|line| line.trim_start().starts_with("windows-sys ="))
        .expect("windows-sys 声明必须存在（app_cli 的 WM_SETTINGCHANGE 广播）");
    assert!(
        win_line.contains("Win32_Foundation") && win_line.contains("Win32_UI_WindowsAndMessaging"),
        "windows-sys feature 只允许 Foundation + WindowsAndMessaging: {win_line}"
    );

    let mut hits = Vec::new();
    let mut files = Vec::new();
    collect_rs(&src_dir(), &mut files);
    for path in files {
        let content = std::fs::read_to_string(&path).unwrap_or_default();
        let has_call = content
            .lines()
            .any(|line| !line.trim_start().starts_with("//") && line.contains("windows_sys::"));
        if has_call {
            hits.push(
                path.strip_prefix(Path::new(env!("CARGO_MANIFEST_DIR")))
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/"),
            );
        }
    }
    assert_eq!(
        hits,
        vec!["src/manager/host/app_cli.rs".to_string()],
        "windows_sys 只允许出现在 app_cli.rs（实际 {hits:?}）"
    );

    let opener = std::fs::read_to_string(src_dir().join("system/opener.rs")).expect("opener.rs");
    assert!(
        !opener.contains("Command::new"),
        "system/opener.rs 只保留 URL 白名单纯函数，平台定位必须住宿主"
    );
}
