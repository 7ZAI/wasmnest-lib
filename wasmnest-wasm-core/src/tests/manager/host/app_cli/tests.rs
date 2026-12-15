use super::*;

#[test]
fn path_add_is_idempotent_and_case_insensitive_on_windows() {
    // 新增
    let p = path_add("C:\\a;C:\\b", "C:\\new");
    assert_eq!(p, "C:\\a;C:\\b;C:\\new");
    // 重复（精确）
    assert_eq!(path_add(&p, "C:\\new"), "C:\\a;C:\\b;C:\\new");
    // Windows 大小写不敏感（测试在任意平台跑：cfg 下仅本机 windows 生效）
    #[cfg(target_os = "windows")]
    assert_eq!(path_add(&p, "c:\\NEW"), "C:\\a;C:\\b;C:\\new");
    // 空 PATH
    assert_eq!(path_add("", "C:\\x"), "C:\\x");
    // 规范化空条目（前后空格/连续分号）
    assert_eq!(path_add("C:\\a; ;C:\\b;;", "C:\\c"), "C:\\a;C:\\b;C:\\c");
}

#[test]
fn path_remove_keeps_other_entries() {
    let path = "C:\\a;C:\\b;C:\\c";
    let (updated, changed) = path_remove(path, "C:\\b");
    assert!(changed);
    assert_eq!(updated, "C:\\a;C:\\c");
    // 再次移除：无变更
    let (_, changed) = path_remove(&updated, "C:\\b");
    assert!(!changed);
    // 移除不存在的条目：无变更
    let (_, changed) = path_remove(path, "C:\\zzz");
    assert!(!changed);
    // 空 PATH 移除：无变更
    let (_, changed) = path_remove("", "C:\\a");
    assert!(!changed);
    // Windows 大小写不敏感
    #[cfg(target_os = "windows")]
    {
        let (u2, c2) = path_remove(path, "c:\\B");
        assert!(c2);
        assert_eq!(u2, "C:\\a;C:\\c");
    }
}

#[test]
fn exe_name_appends_exe_on_windows_only() {
    #[cfg(target_os = "windows")]
    {
        assert_eq!(exe_name("bedtask"), "bedtask.exe");
        assert_eq!(exe_name("bedtask.exe"), "bedtask.exe");
        assert_eq!(exe_name(""), "bedtask.exe");
    }
    #[cfg(not(target_os = "windows"))]
    {
        assert_eq!(exe_name("bedtask"), "bedtask");
        assert_eq!(exe_name(""), "bedtask");
    }
}

// ==================== 目录级登记：allowlist + unix symlink ====================

/// allowlist：根之内放行、根之外拒绝、相对路径拒绝、`..` 不得穿透根
#[test]
fn path_dir_allowed_enforces_roots() {
    let roots = vec![
        PathBuf::from("/home/u/.wasmnest"),
        PathBuf::from("/home/u/.local"),
    ];
    // 根之内（含嵌套）
    assert!(path_dir_allowed_in(
        Path::new("/home/u/.wasmnest/agent-hub/runtime/node/v24.22.1/bin"),
        &roots
    ));
    assert!(path_dir_allowed_in(Path::new("/home/u/.local/bin"), &roots));
    // 根之外
    assert!(!path_dir_allowed_in(Path::new("/tmp/evil"), &roots));
    assert!(!path_dir_allowed_in(Path::new("/home/u/other"), &roots));
    assert!(!path_dir_allowed_in(Path::new("/etc"), &roots));
    // 相对路径一律拒绝
    assert!(!path_dir_allowed_in(Path::new("relative/dir"), &roots));
    // `..` 不得穿透根（词法归一后再判定）
    assert!(!path_dir_allowed_in(
        Path::new("/home/u/.wasmnest/../evil"),
        &roots
    ));
    // 根自身放行（等号边界）
    assert!(path_dir_allowed_in(Path::new("/home/u/.wasmnest"), &roots));
}

/// allowlist：`..` 归一后仍在根内则放行（不得误杀合法嵌套路径）
#[test]
fn path_dir_allowed_normalizes_dot_segments() {
    let roots = vec![PathBuf::from("/home/u/.wasmnest")];
    assert!(path_dir_allowed_in(
        Path::new("/home/u/.wasmnest/agent-hub/./runtime"),
        &roots
    ));
    assert!(path_dir_allowed_in(
        Path::new("/home/u/.wasmnest/agent-hub/runtime/../runtime"),
        &roots
    ));
}

/// 默认根含应用数据根与用户 bin 根（越界目录必被拒）
#[test]
fn default_roots_cover_app_data_and_local_bin() {
    let roots = allowed_path_roots();
    assert!(!roots.is_empty());
    let _home = dirs::home_dir().expect("home dir");
    assert!(roots.iter().any(|r| r.ends_with(".wasmnest")));
    assert!(roots.iter().any(|r| r.ends_with(".local")));
    assert!(!path_dir_allowed(Path::new("/tmp/evil")));
}

/// unix：为目录下每个可执行常规文件建链（无执行位 / 目录不链），幂等
#[cfg(not(target_os = "windows"))]
#[test]
fn register_path_dir_unix_links_executables_only() {
    use std::os::unix::fs::PermissionsExt;
    let base = std::env::temp_dir().join(format!("appcli-dir-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let src = base.join("src");
    let links = base.join("links");
    std::fs::create_dir_all(&src).expect("src dir");

    let exe = src.join("node");
    std::fs::write(&exe, b"#!/bin/sh\n").expect("write exe");
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let plain = src.join("README.md");
    std::fs::write(&plain, b"x").expect("write plain");
    std::fs::create_dir_all(src.join("subdir")).expect("subdir");

    let names = register_path_dir_unix_in(&src, &links).expect("register ok");
    // 只链「可执行常规文件」
    assert_eq!(names, vec!["node".to_string()]);
    assert!(links.join("node").exists());
    assert!(!links.join("README.md").exists());
    // 幂等：重复登记不报错，链接仍指向源文件
    let again = register_path_dir_unix_in(&src, &links).expect("register again ok");
    assert_eq!(again, vec!["node".to_string()]);
    assert_eq!(
        std::fs::read_link(links.join("node")).expect("read link"),
        exe
    );
    let _ = std::fs::remove_dir_all(&base);
}

/// unix：摘除只删指向本目录的链接，同名真实文件与其他目录的链接不碰
#[cfg(not(target_os = "windows"))]
#[test]
fn unregister_path_dir_unix_only_removes_own_links() {
    let base = std::env::temp_dir().join(format!("appcli-rm-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let src = base.join("src");
    let other = base.join("other");
    let links = base.join("links");
    std::fs::create_dir_all(&src).expect("src dir");
    std::fs::create_dir_all(&other).expect("other dir");
    std::fs::create_dir_all(&links).expect("links dir");

    // 指向本目录的链接 + 指向别处的链接 + 同名真实文件
    std::os::unix::fs::symlink(src.join("a"), links.join("a")).expect("symlink a");
    std::fs::write(other.join("b"), b"x").expect("write target b");
    std::os::unix::fs::symlink(other.join("b"), links.join("b")).expect("symlink b");
    std::fs::write(links.join("c"), b"real file").expect("write c");

    let removed = unregister_path_dir_unix_in(&src, &links).expect("unregister ok");
    assert_eq!(removed, vec!["a".to_string()]);
    assert!(!links.join("a").exists());
    // 别的目录的链接与真实文件都不动
    assert!(links.join("b").exists());
    assert!(links.join("c").exists());
    let _ = std::fs::remove_dir_all(&base);
}
