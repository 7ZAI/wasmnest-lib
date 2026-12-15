//! host_api 共享实现核边界锁
//!
//! lib.rs 模块文档「边界判据」的机械执行面：
//!
//! 1. **不依赖双端 SDK**：`plugin_api`（needle 同时命中桌面 `wasmnest_plugin_api` 与
//!    移动 `wasmnest_plugin_api_mobile`）不得出现在实现层；
//! 2. **不回引双端 wasm-core**：`wasm_core`（双端 crate 名 `wasmnest_wasm_core` /
//!    `wasmnest_wasm_core_mobile` 同含该子串）不得出现；
//! 3. **不依赖宿主平台与运行时**：`tauri` / `tokio` 不得出现——阻塞与异步驱动是
//!    各端 adapter 的职责，实现层保持机制级最小依赖；
//! 4. **域文件在场**：实现层模块不得以「重构」为名被清空（缺失 = 共享核名存实亡）。
//!
//! 只扫非注释行：注释解释「为什么」，锁不惩罚解释。

use std::path::{Path, PathBuf};

/// 本锁自身文件名（自带被禁 needle 字面量，必须自排除——见 visit_rs）
const SELF_LOCK_FILE: &str = "boundary_lock.rs";

fn src_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

#[test]
fn impl_layer_has_no_sdk_wasm_core_host_platform_or_runtime_deps() {
    let retired_needles = ["plugin_api", "wasm_core", "tauri", "tokio"];
    let mut violations: Vec<String> = Vec::new();
    visit_rs(&src_dir(), &mut |rel, content| {
        for (idx, raw) in content.lines().enumerate() {
            let line = raw.trim_start();
            if line.starts_with("//") || line.starts_with("/*") || line.starts_with('*') {
                continue;
            }
            for needle in retired_needles {
                if line.contains(needle) {
                    violations.push(format!("{rel}:{}: {line}", idx + 1));
                }
            }
        }
    });
    assert!(
        violations.is_empty(),
        "host_api 共享实现核出现越界依赖（实现层不得引用 SDK / wasm-core / 宿主平台 / 运行时）：\n{}",
        violations.join("\n")
    );
}

#[test]
fn domain_impl_files_stay_present() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let required = [
        "src/lib.rs",
        "src/gate.rs",
        "src/storage.rs",
        "src/bus.rs",
        "src/database.rs",
        "src/log.rs",
        "src/events.rs",
        "src/fs.rs",
        // 窄端口层：SQLite 执行本体、归档驱动、设置项 / 密钥 / KV / 授权账本
        // 都由实现方 crate 提供，端口与错误分类留在这里，不能以「迁移」为名清空。
        "src/auth.rs",
        "src/kv.rs",
        "src/plugin_db.rs",
        "src/plugin_archive.rs",
        "src/secrets.rs",
        "src/settings.rs",
    ];
    for rel in required {
        assert!(
            root.join(rel).exists(),
            "共享实现核域文件缺失（「重构」不得清空实现层）：{rel}"
        );
    }
}

/// 实现层不得把 SQLite 驱动拉回正常依赖树
///
/// SQL 执行本体（连接、参数绑定、行投影、progress handler）已迁出本 crate，
/// `wasmnest-host-sqlite` 是唯一实现。源码扫描看不见「只声明、不 `use`」的依赖，
/// 故这里直接读清单：`[dependencies]` 段出现 `rusqlite` 即红。
///
/// 只看 `[dependencies]`：`[dev-dependencies]` / `[build-dependencies]` 是测试与
/// 构建面，不构成实现层的生产依赖边。
#[test]
fn manifest_has_no_sqlite_driver_dependency() {
    let manifest =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"))
            .expect("读不到本 crate 的 Cargo.toml");

    let mut in_deps = false;
    let mut hits: Vec<String> = Vec::new();
    for raw in manifest.lines() {
        let line = raw.trim();
        if line.starts_with('[') {
            in_deps = line == "[dependencies]";
            continue;
        }
        if in_deps && !line.starts_with('#') && line.contains("rusqlite") {
            hits.push(line.to_string());
        }
    }
    assert!(
        hits.is_empty(),
        "实现层出现 SQLite 驱动依赖（执行本体已迁 wasmnest-host-sqlite）：\n{}",
        hits.join("\n")
    );
}

/// 递归访问 src 下全部 .rs 文件（相对 src/ 的路径 + 内容）
fn visit_rs(dir: &Path, f: &mut impl FnMut(&str, &str)) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            visit_rs(&path, f);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            let rel = path
                .strip_prefix(&src_dir())
                .unwrap_or(&path)
                .to_string_lossy();
            // 自排除：锁自身声明 needle 数组，不扫描自己
            if rel == SELF_LOCK_FILE {
                continue;
            }
            let rel = rel.replace('\\', "/");
            if let Ok(content) = std::fs::read_to_string(&path) {
                f(&format!("src/{rel}"), &content);
            }
        }
    }
}
