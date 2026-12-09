//! 唯一 schema 真源锁
//!
//! ## 判据
//!
//! 1. 本 crate 的 `src/schema.sql` 存在，且五张表与查表索引齐全（被清空 = 真源名存实亡）；
//! 2. **全仓只有这一份 `schema.sql`**——`wasmnest-wasm-core/src/db/schema.sql` 这条旧路径
//!    一旦重新出现，就是第二份 DDL（2026-10-14 实证过漂移后果：旧形状缺 `id`，
//!    `fs_auth` 每次读取都报 `no such column: id`，授权记录面恒失败）；
//! 3. 旧路径「消失」必须显性可判：本用例先确认旧路径**不存在**，而不是靠「扫不到就当没有」
//!    蒙混——若仓库布局改了（例如核心又有了 `db/` 目录），下面的存在性断言会先红。
//!
//! 扫的是**能力仓全文**（排除构建产物与版本库目录），因此任何新 crate 偷偷带一份 DDL
//! 都会被拦下，而不是只盯核心一个路径。

use std::path::{Path, PathBuf};

/// 五张表 + 查表索引：schema 真源的最小内容面
const REQUIRED_DDL: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS settings",
    "CREATE TABLE IF NOT EXISTS plugin_storage",
    "CREATE TABLE IF NOT EXISTS plugin_secrets",
    "CREATE TABLE IF NOT EXISTS plugin_auth_policies",
    "CREATE TABLE IF NOT EXISTS plugin_auth_records",
    "CREATE INDEX IF NOT EXISTS idx_auth_records_lookup",
];

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("wasmnest-host-sqlite 必有父目录（能力仓根）")
        .to_path_buf()
}

#[test]
fn schema_sql_is_the_only_ddl_source_in_the_repo() {
    let own = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/schema.sql");
    let content = std::fs::read_to_string(&own)
        .expect("唯一真源缺失：wasmnest-host-sqlite/src/schema.sql 必须存在");
    for needle in REQUIRED_DDL {
        assert!(
            content.contains(needle),
            "schema.sql 缺少 `{needle}`——真源被清空/改残时迁移会静默少建表"
        );
    }

    // 旧路径必须消失（显性判据，不是「扫不到就算」）
    let legacy = repo_root().join("wasmnest-wasm-core/src/db/schema.sql");
    assert!(
        !legacy.exists(),
        "旧 schema 路径重新出现：{}（唯一真源在 wasmnest-host-sqlite/src/schema.sql；\
         两份 DDL 必然漂移）",
        legacy.display()
    );

    // 全仓不得有第二份 schema.sql
    let mut others = Vec::new();
    collect_schema_files(&repo_root(), &own, &mut others);
    assert!(
        others.is_empty(),
        "发现第二份 schema.sql（双份 DDL 是禁止形态）：{:#?}",
        others
    );
}

/// 递归找 `schema.sql`，跳过构建产物 / 版本库目录 / 自身
fn collect_schema_files(dir: &Path, own: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if matches!(name, "target" | ".git" | "node_modules" | "dist") {
                continue;
            }
            collect_schema_files(&path, own, out);
            continue;
        }
        if path.file_name().and_then(|n| n.to_str()) == Some("schema.sql") && path != *own {
            out.push(path);
        }
    }
}
