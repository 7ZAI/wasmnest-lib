//! 反面：不提及夹具库 ⇒ 未被引用的 rlib 不进最终链接，自报不执行
//!
//! 这是「漏链接」的可观察形态：不报错、不 panic，只是收集结果里少一项。宿主
//! 必须在装配期用本二进制的断言式校验（或生产等价检查）把它变成显性失败。

use wasmnest_wasm_core::host_api::unit_executor::{
    collected_unit_executors, validate_collected_unit_executors,
};

fn main() {
    let names: Vec<&str> = collected_unit_executors().map(|entry| entry.name).collect();
    assert!(
        !names.contains(&"probe.echo"),
        "未引用夹具库时 probe.echo 不应被收集（漏链接必须可见），实际: {names:?}"
    );
    validate_collected_unit_executors().expect("内核自身自报仍应唯一");
    println!("unlinked: probe.echo absent as expected (missing-link is observable)");
}
