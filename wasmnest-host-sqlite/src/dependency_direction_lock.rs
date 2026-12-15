//! 依赖方向锁
//!
//! ## 判据
//!
//! 1. **只能依赖共享地基**：本 crate 的 `Cargo.toml [dependencies]` 不得出现
//!    `wasmnest-wasm-core`（反向依赖核心 ⇒ 循环）、传输面 crate（http/websocket/peer-net）、
//!    宿主框架（tauri）与具体网络/压缩/监听实现（reqwest / actix* / zip / notify）、
//!    平台绑定的 GUI 库（webkit2gtk / dbus）；
//! 2. **实现必须真的在**：`rusqlite` 与 `wasmnest-base` 必须声明（缺了说明有人把
//!    连接/schema 复制回消费方，或本 crate 被削成空壳）；
//! 3. **源码不回接**：本 crate 源码不得出现 `wasmnest_wasm_core` / `tauri::` / `reqwest::`
//!    / `actix_web::`——依赖清单能挡编译期，这一条挡「注释与字符串里的回接暗示」；
//! 4. **防空转**：`src` 至少 4 个 `.rs` 且 `schema.sql` 的必需 DDL 在场，路径写错时先红。
//!
//! 与 `wasmnest-server-websocket` / `wasmnest-server-peer-net` 的同名锁同款思路：
//! 依赖清单按**键**判定（不收整段文本），源码按**词边界**判定（`wasmnest_wasm_corex`
//! 不算命中）。锁自身携带全部禁用字面量，扫描时自排除。

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// 不得出现在 `[dependencies]` 的 crate（反向依赖 + 具体提供者 + 宿主框架）
const FORBIDDEN_DEPS: &[&str] = &[
    "wasmnest-wasm-core",
    "wasmnest-server-http",
    "wasmnest-server-websocket",
    "wasmnest-server-peer-net",
    "wasmnest-server-core",
    "tauri",
    "reqwest",
    "actix",
    "actix-web",
    "zip",
    "notify",
    "webkit2gtk",
    "dbus",
];

/// 必须声明的 crate（缺了 = 实现被搬空或清单被误删）
const REQUIRED_DEPS: &[&str] = &["rusqlite", "wasmnest-base"];

/// 源码不得出现的回接形态（词边界匹配）
const FORBIDDEN_SOURCE: &[&str] = &["wasmnest_wasm_core", "tauri", "reqwest", "actix_web"];

/// 本锁文件名（携带全部禁用字面量，扫描自排除）
const SELF_FILE: &str = "dependency_direction_lock.rs";

/// `src` 下 `.rs` 文件数下限（database / lib / models / operations / schema_source_lock 之后留余量）
const MIN_SRC_FILES: usize = 4;

fn crate_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).to_path_buf()
}

/// 取 `[dependencies]` 段的依赖键集合（按行切段；`features = [...]` 里的方括号不截断）
fn dependency_table(manifest: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut in_deps = false;
    for line in manifest.lines() {
        let trimmed = line.trim();
        if trimmed == "[dependencies]" {
            in_deps = true;
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_deps = false;
            continue;
        }
        if !deps_entry(in_deps, trimmed) {
            continue;
        }
        let key = trimmed.split('=').next().unwrap_or("").trim();
        assert!(
            !key.is_empty(),
            "`{trimmed}` 行没有 `=` —— 依赖声明形态与本锁假设不符"
        );
        out.insert(key.to_string());
    }
    assert!(
        !out.is_empty(),
        "Cargo.toml 的 [dependencies] 段为空或不存在——清单形态与本锁假设不符"
    );
    out
}

/// 段内且非注释、非空行才算依赖条目
fn deps_entry(in_deps: bool, trimmed: &str) -> bool {
    in_deps && !trimmed.is_empty() && !trimmed.starts_with('#')
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// 词边界命中位置（`wasmnest_wasm_corex` 不算命中 `wasmnest_wasm_core`）
fn find_word_positions(src: &str, needle: &str) -> Vec<usize> {
    let bytes = src.as_bytes();
    let mut positions = Vec::new();
    let mut search = 0usize;
    while let Some(rel) = src[search..].find(needle) {
        let start = search + rel;
        let before_ok = start == 0 || !is_ident_byte(bytes[start - 1]);
        let after_ok = bytes
            .get(start + needle.len())
            .map_or(true, |&b| !is_ident_byte(b));
        if before_ok && after_ok {
            positions.push(start);
        }
        search = start + 1;
    }
    positions
}

/// 枚举 `src/**/*.rs`（自排除本锁），返回相对 crate 根的路径
fn collect_src_files() -> Vec<String> {
    let root = crate_root().join("src");
    let mut out = Vec::new();
    let mut stack = vec![root.clone()];
    while let Some(dir) = stack.pop() {
        let entries = std::fs::read_dir(&dir)
            .unwrap_or_else(|e| panic!("结构锁无法枚举 {}：{e}", dir.display()));
        for entry in entries {
            let path = entry
                .unwrap_or_else(|e| panic!("read_dir 条目错误：{e}"))
                .path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            if path.extension().and_then(|s| s.to_str()) != Some("rs") {
                continue;
            }
            let rel = path
                .strip_prefix(crate_root())
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            if rel.ends_with(SELF_FILE) {
                continue;
            }
            out.push(rel);
        }
    }
    out.sort();
    out
}

#[test]
fn manifest_only_depends_on_shared_base_and_its_driver() {
    let manifest = std::fs::read_to_string(crate_root().join("Cargo.toml"))
        .expect("本 crate 的 Cargo.toml 必须在场");
    let deps = dependency_table(&manifest);

    for forbidden in FORBIDDEN_DEPS {
        assert!(
            !deps.contains(*forbidden),
            "依赖方向违反：wasmnest-host-sqlite 的 [dependencies] 出现 `{forbidden}`\
             （不得反向依赖核心，也不得持有宿主框架 / 具体网络与 GUI 提供者）"
        );
    }
    for required in REQUIRED_DEPS {
        assert!(
            deps.contains(*required),
            "实现缺失：依赖清单缺少 `{required}`——连接/schema 被搬回消费方，或本 crate 被削空"
        );
    }
}

#[test]
fn source_never_reaches_back_into_core_or_host_frameworks() {
    let files = collect_src_files();
    assert!(
        files.len() >= MIN_SRC_FILES,
        "结构锁空转：src 只枚举到 {} 个 .rs（下限 {MIN_SRC_FILES}）——路径错或 read_dir 异常被吞",
        files.len()
    );
    let schema = std::fs::read_to_string(crate_root().join("src/schema.sql"))
        .expect("schema.sql 必须在场（唯一真源的载体）");
    for needle in [
        "CREATE TABLE IF NOT EXISTS settings",
        "CREATE TABLE IF NOT EXISTS plugin_auth_records",
        "CREATE INDEX IF NOT EXISTS idx_auth_records_lookup",
    ] {
        assert!(schema.contains(needle), "schema.sql 缺少 `{needle}`");
    }

    let mut hits = Vec::new();
    for rel in &files {
        let src = std::fs::read_to_string(crate_root().join(rel))
            .unwrap_or_else(|e| panic!("结构锁无法读取 {rel}：{e}"));
        for line in src.lines() {
            let trimmed = line.trim_start();
            // 注释解释「为什么」，不产生依赖边；行内注释仍计（保守方向）
            if trimmed.starts_with("//") || trimmed.starts_with('*') || trimmed.starts_with("/*") {
                continue;
            }
            for needle in FORBIDDEN_SOURCE {
                if !find_word_positions(line, needle).is_empty() {
                    hits.push(format!("{rel}: {line}"));
                }
            }
        }
    }
    assert!(
        hits.is_empty(),
        "源码回接：wasmnest-host-sqlite 出现核心 / 宿主框架引用（实现不得感知上层）：\n{}",
        hits.join("\n")
    );
}

/// 判据自身的契约例（防匹配规则被改坏后假绿）
#[test]
fn matching_follows_word_boundaries_and_dependency_keys() {
    assert_eq!(
        find_word_positions("use wasmnest_wasm_core::db;", "wasmnest_wasm_core").len(),
        1
    );
    assert!(
        find_word_positions("wasmnest_wasm_corex::y", "wasmnest_wasm_core").is_empty(),
        "同名前缀不得误判"
    );

    let manifest = "[package]\nname = \"x\"\n\n[dependencies]\nrusqlite = { version = \"0.32\", \
                    features = [\"bundled\"] }\nwasmnest-base = { path = \"../base\" }\n\n\
                    [dev-dependencies]\ntauri = \"2\"\n";
    let deps = dependency_table(manifest);
    assert!(deps.contains("rusqlite"));
    assert!(deps.contains("wasmnest-base"));
    assert!(
        !deps.contains("tauri"),
        "dev-dependencies 不得污染正常依赖判定"
    );
}
