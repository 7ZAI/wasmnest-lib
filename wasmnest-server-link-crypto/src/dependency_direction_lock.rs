//! 链路加密宿主域的依赖方向锁。
//!
//! 本 crate 是传输面与组合内核共同向下取用的**加密域**，不是传输实现。
//! 三条断言：
//!
//! - **只向下取地基**：依赖清单必须含 `wasmnest-base`（错误 / 过滤链）、
//!   `wasmnest-crypto-engine`（算法原语）与 `wasmnest-link-crypto`（字节协议）；
//!   缺了说明实现被复制进本 crate 或清单被误删。
//! - **不横向认识传输面**：不得出现 `wasmnest-server-core` / `-http` /
//!   `-websocket` / `-peer-net` / `-transport-api` 与宿主框架 / 传输栈。
//! - **源码不回接**：不得出现传输面 crate 名、`crate::server::`、`tauri::`、
//!   `actix_web::`。
//!
//! 锁自身携带全部禁用字面量，扫描时自排除。

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// 本 crate 源码 `.rs` 文件数下限（本锁自身不参与枚举，故只剩 lib）
const MIN_FILES: usize = 1;

/// 哨兵文件
const SENTINEL_FILES: &[&str] = &["src/lib.rs"];

/// 必须出现在依赖清单里的 crate
const REQUIRED_DEPS: &[&str] = &[
    "wasmnest-base",
    "wasmnest-crypto-engine",
    "wasmnest-link-crypto",
    "rusqlite",
];

/// 不得出现在依赖清单里的 crate（传输面 / 组合内核 / 宿主框架 / 传输栈）
const FORBIDDEN_DEPS: &[&str] = &[
    "wasmnest-server-core",
    "wasmnest-server-http",
    "wasmnest-server-websocket",
    "wasmnest-server-peer-net",
    "wasmnest-server-transport-api",
    "tauri",
    "actix",
    "actix-web",
];

/// 不得出现在源码里的传输面 crate 名与宿主路径前缀
const FORBIDDEN_SOURCE_PREFIXES: &[&str] = &[
    "wasmnest_server_core",
    "wasmnest_server_http",
    "wasmnest_server_websocket",
    "wasmnest_server_peer_net",
    "wasmnest_server_transport_api",
    "crate::server::",
    "tauri::",
    "actix_web::",
];

fn crate_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).to_path_buf()
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// 递归枚举本 crate `src/**/*.rs`（排除本锁文件）
fn collect_crate_rs_files() -> Vec<String> {
    let root = crate_root().join("src");
    let mut stack = vec![root];
    let mut out = Vec::new();
    while let Some(dir) = stack.pop() {
        let entries = std::fs::read_dir(&dir).unwrap_or_else(|e| panic!("结构锁无法枚举 {}：{e}", dir.display()));
        for entry in entries {
            let entry = entry.unwrap_or_else(|e| panic!("结构锁 read_dir 条目错误：{e}"));
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().and_then(|s| s.to_str()) == Some("rs") {
                let rel = path
                    .strip_prefix(crate_root())
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                if rel.ends_with("dependency_direction_lock.rs") {
                    continue;
                }
                out.push(rel);
            }
        }
    }
    out.sort();
    out
}

fn read_file(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("结构锁无法读取 {}：{e}", path.display()))
}

fn line_number(src: &str, pos: usize) -> usize {
    src[..pos].bytes().filter(|b| *b == b'\n').count() + 1
}

fn line_content(src: &str, pos: usize) -> String {
    let start = src[..pos].rfind('\n').map(|i| i + 1).unwrap_or(0);
    let end = src[pos..].find('\n').map(|i| pos + i).unwrap_or(src.len());
    src[start..end].trim_end_matches('\r').to_string()
}

/// 词边界匹配（crate 名是裸标识符，前面没有 `::`）
fn find_word_positions(src: &str, needle: &str) -> Vec<usize> {
    let bytes = src.as_bytes();
    let mut positions = Vec::new();
    let mut search = 0usize;
    while let Some(rel) = src[search..].find(needle) {
        let start = search + rel;
        let end = start + needle.len();
        let before_ok = start == 0 || !is_ident_byte(bytes[start - 1]);
        let after_ok = bytes.get(end).map_or(true, |&b| !is_ident_byte(b));
        if before_ok && after_ok {
            positions.push(start);
        }
        search = start + 1;
    }
    positions
}

/// 前缀命中（左侧必须是标识符边界）
fn find_prefix_hits<'a>(src: &'a str, prefixes: &[&'a str]) -> Vec<(&'a str, usize)> {
    let bytes = src.as_bytes();
    let mut hits = Vec::new();
    for prefix in prefixes {
        let prefix: &'a str = prefix;
        let mut search = 0usize;
        while let Some(offset) = src[search..].find(prefix) {
            let start = search + offset;
            let before_ok = start == 0 || !is_ident_byte(bytes[start - 1]);
            if before_ok {
                hits.push((prefix, start));
            }
            search = start + 1;
        }
    }
    hits.sort_by_key(|(_, pos)| *pos);
    hits
}

/// 取 `[dependencies]` 段的依赖键集合（段内方括号不得截断段尾）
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
        if !in_deps || trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let key = trimmed.split('=').next().unwrap_or("").trim();
        assert!(!key.is_empty(), "`{trimmed}` 行没有 `=` —— 依赖声明形态与本锁假设不符");
        out.insert(key.to_string());
    }
    assert!(
        !out.is_empty(),
        "Cargo.toml 的 [dependencies] 段为空或不存在——清单形态与本锁假设不符"
    );
    out
}

/// 锁本体 A：向下取用地基与协议，不横向认识传输面
#[test]
fn link_crypto_domain_stays_below_transports() {
    let manifest = read_file(&crate_root().join("Cargo.toml"));
    let deps = dependency_table(&manifest);

    for required in REQUIRED_DEPS {
        assert!(
            deps.contains(*required),
            "向下依赖缺失：`{required}` 不在 [dependencies]——实现被复制进本 crate 或清单被误删"
        );
    }
    for forbidden in FORBIDDEN_DEPS {
        assert!(
            !deps.contains(*forbidden),
            "横向 / 回接依赖：`{forbidden}` 出现在链路加密域清单（传输面与组合内核只允许依赖本域，不得反向）"
        );
    }
}

/// 锁本体 B：源码不回接传输面 / 宿主
#[test]
fn link_crypto_source_never_reaches_transports_or_host() {
    let files = collect_crate_rs_files();
    assert!(
        files.len() >= MIN_FILES,
        "结构锁空转：本 crate src 只枚举到 {} 个 .rs（下限 {MIN_FILES}）",
        files.len()
    );
    for sentinel in SENTINEL_FILES {
        assert!(
            files.iter().any(|p| p == sentinel),
            "结构锁空转：枚举清单缺少哨兵文件 {sentinel}"
        );
    }

    let mut hits = Vec::new();
    for rel in &files {
        let src = read_file(&crate_root().join(rel));
        for needle in FORBIDDEN_SOURCE_PREFIXES {
            for pos in find_word_positions(&src, needle) {
                hits.push((rel.clone(), line_number(&src, pos), line_content(&src, pos)));
            }
        }
    }
    assert!(
        hits.is_empty(),
        "链路加密域源码出现回接形态：{hits:?}\n（传输面 / 宿主能力一律经注入端口，不在本域取用）"
    );
}

/// 判据自身的契约例（防匹配规则被改坏后假绿）
#[test]
fn matching_and_manifest_parser_are_self_consistent() {
    let src = "use wasmnest_server_core::app;\n\
               use wasmnest_server_httpx::y;\n\
               let _ = wasmnest_base::error::AppError::Internal(String::new());\n";
    assert_eq!(find_word_positions(src, "wasmnest_server_core").len(), 1);
    assert_eq!(find_word_positions(src, "wasmnest_server_http").len(), 0);
    // 前缀判据覆盖整个 `wasmnest_server_` 命名空间（含 `_httpx` 这类同前缀假名）；
    // 具体黑名单由锁本体用词边界逐项判定。
    assert_eq!(find_prefix_hits(src, &["wasmnest_server_"]).len(), 3);

    let manifest = "[package]\nname = \"x\"\n\n[dependencies]\nserde = { version = \"1\", features = [\"derive\"] }\n\
                    wasmnest-base = \"1\"\n\n[dev-dependencies]\nwasmnest-server-core = \"1\"\n";
    let deps = dependency_table(manifest);
    assert!(deps.contains("wasmnest-base"));
    assert!(!deps.contains("wasmnest-server-core"), "dev 段不得污染生产判定");
}
