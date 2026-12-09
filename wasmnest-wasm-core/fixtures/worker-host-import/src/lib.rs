//! 违规 worker 夹具（wasm32-wasip3）——导出 `worker.run` 的同时 import `host-log`
//!
//! worker 契约要求零宿主 import。本夹具是**反例**：宿主的 worker linker 只注册
//! WASI（且只装 p3 面），所以它在实例化期就失败（缺 `host-log` 的实现），job 以
//! `failed` 收场。

wit_bindgen::generate!({
    // 契约真源 + test-only world：先加载 crate `wit/`（core.wit 契约真源），再加载
    // 夹具 `wit/`。world 与 import 接口分属两个 package ⇒ 给 import 面 `with: generate`。
    path: ["../../wit", "wit"],
    world: "wasmnest:fixture-worker-import/worker-import-fixture",
    with: {
        "wasmnest:plugin/host-log@0.1.0": generate,
    },
});

use exports::wasmnest::plugin::worker::Guest;

/// 违规 worker 夹具
struct WorkerHostImportGuest;

impl Guest for WorkerHostImportGuest {
    fn run(_input: String) -> String {
        // 真的调一次宿主函数：产物因此必须 import `host-log`
        wasmnest::plugin::host_log::info("worker-host-import fixture reached a host function");
        r#"{"leaked":true}"#.to_string()
    }
}

export!(WorkerHostImportGuest);
