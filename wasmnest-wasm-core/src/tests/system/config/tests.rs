//! 单元测试面（从 `system/config.rs` 内联 `mod tests` 抽出）
//!
//! 模块路径与内联形态等价（`system::config::tests`），私有项可见性不变。
use super::*;

#[test]
fn test_parse_properties_basic() {
    let content = r#"
# 这是一个注释
network.port=8765

# 另一个注释
channels.lifecycle_capacity=16
"#;
    let props = parse_properties(content);
    assert_eq!(props.get("network.port").unwrap(), "8765");
    assert_eq!(props.get("channels.lifecycle_capacity").unwrap(), "16");
}

#[test]
fn test_parse_properties_ignores_comments() {
    let content = "# comment\nkey=value";
    let props = parse_properties(content);
    assert_eq!(props.len(), 1);
    assert_eq!(props.get("key").unwrap(), "value");
}

#[test]
fn test_parse_properties_trims_whitespace() {
    let content = "  key  =  value  ";
    let props = parse_properties(content);
    assert_eq!(props.get("key").unwrap(), "value");
}

#[test]
fn test_from_properties_defaults() {
    let props = HashMap::new();
    let config = AppConfig::from_properties(&props);
    assert_eq!(config.network.port, 8765);
    assert_eq!(config.network.auto_start, true);
    assert_eq!(config.ui.theme, "system");
    assert_eq!(config.ui.terminal_theme, "dracula");
    assert_eq!(config.ui.terminal_bg_image, None);
    assert_eq!(config.ui.terminal_bg_opacity, 30);
    // 字间距缺省回退 0（旧配置文件无该键不得改变既有行为）
    assert_eq!(config.ui.terminal_letter_spacing, 0);
}

#[test]
fn test_from_properties_override() {
    let mut props = HashMap::new();
    props.insert("network.port".to_string(), "9999".to_string());
    props.insert("network.auto_start".to_string(), "false".to_string());
    props.insert("ui.theme".to_string(), "dark".to_string());
    let config = AppConfig::from_properties(&props);
    assert_eq!(config.network.port, 9999);
    assert_eq!(config.network.auto_start, false);
    assert_eq!(config.ui.theme, "dark");
}

#[test]
fn test_to_properties_roundtrip() {
    let config = AppConfig::default();
    let content = config.to_properties_string();
    let props = parse_properties(&content);
    let config2 = AppConfig::from_properties(&props);

    assert_eq!(config.network.port, config2.network.port);
    assert_eq!(config.network.auto_start, config2.network.auto_start);
    assert_eq!(config.ui.theme, config2.ui.theme);
    assert_eq!(config.ui.terminal_theme, config2.ui.terminal_theme);
    assert_eq!(config.ui.terminal_bg_image, config2.ui.terminal_bg_image);
    assert_eq!(
        config.ui.terminal_bg_opacity,
        config2.ui.terminal_bg_opacity
    );
    assert_eq!(config.terminal.default_cols, config2.terminal.default_cols);
}

#[test]
fn test_terminal_letter_spacing_override_roundtrip() {
    // 正例：配置里写 3px → 解析生效；序列化再解析保持同值
    let mut props = HashMap::new();
    props.insert("ui.terminal_letter_spacing".to_string(), "3".to_string());
    let config = AppConfig::from_properties(&props);
    assert_eq!(config.ui.terminal_letter_spacing, 3);

    let content = config.to_properties_string();
    let reparsed = AppConfig::from_properties(&parse_properties(&content));
    assert_eq!(reparsed.ui.terminal_letter_spacing, 3);

    // 反例/边界：非法值（非数字 / 越界）按缺省回退 0，不炸
    props.insert("ui.terminal_letter_spacing".to_string(), "abc".to_string());
    assert_eq!(
        AppConfig::from_properties(&props)
            .ui
            .terminal_letter_spacing,
        0
    );
    props.insert("ui.terminal_letter_spacing".to_string(), "99".to_string());
    assert_eq!(
        AppConfig::from_properties(&props)
            .ui
            .terminal_letter_spacing,
        99
    );
}

#[test]
fn test_save_and_load() {
    let tmp_dir = tempfile::TempDir::new().unwrap();
    let path = tmp_dir.path().join("config.properties");

    let config = AppConfig::default();
    config.save(&path).unwrap();

    let loaded = AppConfig::load(&path).unwrap();
    assert_eq!(config.network.port, loaded.network.port);
    assert_eq!(config.network.auto_start, loaded.network.auto_start);
    // 色板必须写入 properties 文件并能往返（曾遗漏导致重启后色板重置）
    assert_eq!(config.ui.theme_palette, loaded.ui.theme_palette);
    assert!(std::fs::read_to_string(&path)
        .unwrap()
        .contains("ui.theme_palette=warm"));
}

#[test]
fn test_load_nonexistent_returns_default() {
    let path = PathBuf::from("/nonexistent/config.properties");
    let config = AppConfig::load(&path).unwrap();
    assert_eq!(config.network.port, 8765);
}

#[test]
fn test_properties_output_has_comments() {
    let config = AppConfig::default();
    let content = config.to_properties_string();
    // 验证包含分组标题
    assert!(content.contains("# ==================== 网络配置 ===================="));
    // 验证包含字段注释
    assert!(content.contains("# WebSocket 服务器端口"));
    // 验证包含 key=value
    assert!(content.contains("network.port=8765"));
}

#[test]
fn test_terminal_bg_image_from_properties() {
    let mut props = HashMap::new();
    props.insert(
        "ui.terminal_bg_image".to_string(),
        "terminal_bg.png".to_string(),
    );
    props.insert("ui.terminal_bg_opacity".to_string(), "45".to_string());
    let config = AppConfig::from_properties(&props);
    assert_eq!(
        config.ui.terminal_bg_image,
        Some("terminal_bg.png".to_string())
    );
    assert_eq!(config.ui.terminal_bg_opacity, 45);

    // 空字符串视为未设置
    let mut props = HashMap::new();
    props.insert("ui.terminal_bg_image".to_string(), String::new());
    let config = AppConfig::from_properties(&props);
    assert_eq!(config.ui.terminal_bg_image, None);
}

#[test]
fn test_removed_keys_ignored_on_load() {
    // 验证已移除的配置 key（output_history、display）不影响加载
    let mut props = HashMap::new();
    props.insert("network.port".to_string(), "9999".to_string());
    props.insert(
        "output_history.ring_buffer_capacity".to_string(),
        "5000".to_string(),
    );
    props.insert("display.max_read_size".to_string(), "100".to_string());
    let config = AppConfig::from_properties(&props);
    // 有效的 key 正常读取
    assert_eq!(config.network.port, 9999);
    // 已移除的 key 被忽略，不影响 AppConfig 结构
}

#[test]
fn test_log_config_defaults() {
    let config = LogConfig::default();
    assert_eq!(config.file_level, "info");
    assert_eq!(
        config.console_filter,
        "wasmnest_desktop_lib=debug,actix_web=info,actix_http=info"
    );
    assert_eq!(config.rotation, "daily");
    assert_eq!(config.max_files, 7);
    assert!(!config.console_in_release);
}

#[test]
fn test_log_config_from_properties() {
    let mut props = HashMap::new();
    props.insert("log.file_level".to_string(), "debug".to_string());
    props.insert("log.console_filter".to_string(), "warn".to_string());
    props.insert("log.rotation".to_string(), "hourly".to_string());
    props.insert("log.max_files".to_string(), "14".to_string());
    props.insert("log.console_in_release".to_string(), "true".to_string());
    let config = AppConfig::from_properties(&props);
    assert_eq!(config.log.file_level, "debug");
    assert_eq!(config.log.console_filter, "warn");
    assert_eq!(config.log.rotation, "hourly");
    assert_eq!(config.log.max_files, 14);
    assert!(config.log.console_in_release);
}

#[test]
fn test_log_config_roundtrip() {
    let config = AppConfig::default();
    let content = config.to_properties_string();
    let props = parse_properties(&content);
    let config2 = AppConfig::from_properties(&props);
    assert_eq!(config.log.file_level, config2.log.file_level);
    assert_eq!(config.log.console_filter, config2.log.console_filter);
    assert_eq!(config.log.rotation, config2.log.rotation);
    assert_eq!(config.log.max_files, config2.log.max_files);
    assert_eq!(
        config.log.console_in_release,
        config2.log.console_in_release
    );
}

#[test]
fn test_log_config_in_properties_output() {
    let config = AppConfig::default();
    let content = config.to_properties_string();
    assert!(content.contains("# ==================== 日志配置 ===================="));
    assert!(content.contains("log.file_level=info"));
    assert!(content.contains("log.rotation=daily"));
    assert!(content.contains("log.max_files=7"));
    assert!(content.contains("log.console_in_release=false"));
}
