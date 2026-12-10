use super::*;

/// 请求 id 全局单调递增且带宿主前缀（回复 topic 用它寻址，重复即串台）
#[test]
fn request_ids_are_unique_and_prefixed() {
    let a = next_host_request_id();
    let b = next_host_request_id();
    assert_ne!(a, b, "id 必须唯一（否则并发调用串台）");
    for id in [&a, &b] {
        assert!(id.starts_with("host-req-"), "前缀约定: {id}");
        assert!(
            id["host-req-".len()..].parse::<u64>().is_ok(),
            "尾部是计数: {id}"
        );
    }
    // 单调
    let a_n: u64 = a["host-req-".len()..].parse().expect("n");
    let b_n: u64 = b["host-req-".len()..].parse().expect("n");
    assert!(b_n > a_n, "必须单调递增: {a} -> {b}");
}
