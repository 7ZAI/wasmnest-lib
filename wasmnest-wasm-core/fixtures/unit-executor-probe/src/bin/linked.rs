//! 正面：强制引用夹具库 ⇒ `probe.echo` 被链接期自报收集
//!
//! 删掉下面这行 `use ... as _;`，本断言会立刻红——这就是本二进制的全部价值。

use wasmnest_fixture_unit_executor_probe_lib as _;

use wasmnest_wasm_core::host_api::unit_executor::{
    collected_unit_executors, register_collected_unit_executors_with,
    validate_collected_unit_executors,
};

fn main() {
    let names: Vec<&str> = collected_unit_executors().map(|entry| entry.name).collect();
    assert!(
        names.contains(&"probe.echo"),
        "强制引用后宿主自报必须被收集，实际: {names:?}"
    );
    validate_collected_unit_executors().expect("unique self-reports");

    let mut registered: Vec<&str> = Vec::new();
    let count = register_collected_unit_executors_with(|name, _executor| registered.push(name))
        .expect("组合根注册入口必须接受合法自报");
    assert_eq!(count, names.len());
    assert!(
        registered.contains(&"probe.echo"),
        "生产组合根同一入口必须看到宿主执行器，实际: {registered:?}"
    );
    println!(
        "linked: collected {count} executors, probe.echo present (production registration path)"
    );
}
