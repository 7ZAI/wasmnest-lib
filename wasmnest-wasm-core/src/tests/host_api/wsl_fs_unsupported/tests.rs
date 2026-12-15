use super::*;

/// fail-visible 判据：五个入口全部是 `Unsupported`，不是 NotFound / Ok(false)
#[test]
fn wsl_bridging_is_explicitly_unsupported() {
    let d = "Ubuntu";
    let p = "/home/user/file.txt";
    let checks: Vec<std::io::Error> = vec![
        read_bytes_via_wsl(d, p).unwrap_err(),
        read_to_string_via_wsl(d, p).unwrap_err(),
        write_bytes_via_wsl(d, p, b"x").unwrap_err(),
        delete_via_wsl(d, p).unwrap_err(),
        exists_via_wsl(d, p).unwrap_err(),
    ];
    for err in checks {
        assert_eq!(err.kind(), std::io::ErrorKind::Unsupported);
        assert!(
            err.to_string().contains("only available on Windows"),
            "错误文案必须点名平台限制：{err}"
        );
    }
}
