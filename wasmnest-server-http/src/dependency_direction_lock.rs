//! HTTP 传输面的依赖方向锁。
//!
//! 传输面只向下依赖**共享基底**，不依赖任何组合装配层，也不横向依赖另一条传输面：
//!
//! - **向下取用**：依赖清单必须含 `wasmnest-base`（错误 / 常量 / 端口 traits /
//!   过滤链 / 指标 + `transport` feature 的 `TransportFace`）、
//!   `wasmnest-server-link-crypto`（链路加密域）与 `wasmnest-host-kit`（能力域装配）。
//! - **基底必须开 `transport`**：face 契约已并入基底，没开 feature 就实现不了本面。
//! - **不反向认识组合层**：不得出现 `wasmnest-server-core` / `wasmnest-server-transport-api`
//!   （两者已退役，重建 = 又一层只为契约/锁存在的薄壳 crate），也不得出现
//!   `wasmnest-server-websocket` / `-peer-net`（横向传输面）。
//! - **源码零回接**：不得出现上述 crate 名、`crate::server::` 或 `tauri::`。
//!
//! 锁自身携带全部禁用字面量，扫描时自排除。

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// 本 crate 源码 `.rs` 文件数下限（锁自身不参与枚举）
const MIN_FILES: usize = 10;

/// 哨兵文件：枚举失败 / 路径写错时防「清单为空 → 断言恒真」
const SENTINEL_FILES: &[&str] = &["src/lib.rs", "src/face.rs", "src/routes.rs"];

/// 必须出现在依赖清单里的 crate
const REQUIRED_DEPS: &[&str] = &["wasmnest-base", "wasmnest-server-link-crypto", "wasmnest-host-kit"];

/// 不得出现在依赖清单里的 crate（退役的组合/契约薄壳 / 横向传输面 / 宿主）
const FORBIDDEN_DEPS: &[&str] = &[
    "wasmnest-server-core",
    "wasmnest-server-transport-api",
    "wasmnest-server-websocket",
    "wasmnest-server-peer-net",
    "tauri",
];

/// 不得出现在源码里的 crate 名与宿主路径前缀
const FORBIDDEN_SOURCE_PREFIXES: &[&str] = &[
    "wasmnest_server_core",
    "wasmnest_server_transport_api",
    "wasmnest_server_websocket",
    "wasmnest_server_peer_net",
    "crate::server::",
    "tauri::",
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

/// 取某依赖键的声明文本（缺键返回空串；用于 feature 断言）
fn dependency_entry(manifest: &str, key: &str) -> String {
    manifest
        .lines()
        .map(str::trim)
        .find(|line| line.starts_with(&format!("{key} =")))
        .unwrap_or("")
        .to_string()
}

/// 锁本体 A：向下依赖契约与共享域，不反向认识组合层 / 另一条传输面
#[test]
fn http_face_stays_below_composition_and_sideways_free() {
    let manifest = read_file(&crate_root().join("Cargo.toml"));
    let deps = dependency_table(&manifest);

    for required in REQUIRED_DEPS {
        assert!(
            deps.contains(*required),
            "向下依赖缺失：`{required}` 不在 [dependencies]——面实现被复制进本 crate 或清单被误删"
        );
    }
    let base_entry = dependency_entry(&manifest, "wasmnest-base");
    assert!(
        base_entry.contains("\"transport\""),
        "`wasmnest-base` 必须显式开启 `transport` feature（face 契约住在基底；{base_entry}）"
    );
    for forbidden in FORBIDDEN_DEPS {
        assert!(
            !deps.contains(*forbidden),
            "横向 / 反向依赖：`{forbidden}` 出现在 HTTP 面清单（面只依赖共享基底与加密域）"
        );
    }
}

/// 锁本体 B：源码不回接组合层、不横向认识另一条传输面、不回接宿主
#[test]
fn http_face_source_never_reaches_composition_or_sideways() {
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

    let mut hits: Vec<(String, usize, String)> = Vec::new();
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
        "HTTP 面源码出现横向 / 回接形态：{hits:?}\n（组合层与另一传输面一律不得被面引用）"
    );
}

/// 判据自身的契约例（防匹配规则被改坏后假绿）
#[test]
fn matching_and_manifest_parser_are_self_consistent() {
    let src = "use wasmnest_server_core::app;\n\
               use wasmnest_server_websocket::registry;\n\
               use wasmnest_server_link_crypto::NEGOTIATION_HEADER;\n\
               use wasmnest_server_httpx::y;\n";
    assert_eq!(find_word_positions(src, "wasmnest_server_core").len(), 1);
    assert_eq!(find_word_positions(src, "wasmnest_server_websocket").len(), 1);
    assert_eq!(find_word_positions(src, "wasmnest_server_http").len(), 0);
    assert_eq!(find_prefix_hits(src, &["wasmnest_server_"]).len(), 4);

    let manifest = "[package]\nname = \"x\"\n\n[dependencies]\nserde = { version = \"1\", features = [\"derive\"] }\n\
                    wasmnest-base = \"1\"\n\n[dev-dependencies]\nwasmnest-server-core = \"1\"\n";
    let deps = dependency_table(manifest);
    assert!(deps.contains("wasmnest-base"));
    assert!(!deps.contains("wasmnest-server-core"), "dev 段不得污染生产判定");
}
