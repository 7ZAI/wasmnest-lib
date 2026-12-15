//! 单元测试面（从 `manifest.rs` 内联测试模块与根级 `manifest_type_tests.rs` 抽出）
//!
//! 模块路径与内联形态等价（`manifest::tests::<域>`），私有项可见性不变；
//! 子模块经 `use super::*` 继承本模块对 `manifest` 的导入。

use super::*;

#[path = "tests/cli_segment.rs"]
mod cli_segment;
#[path = "tests/global_entry.rs"]
mod global_entry;
#[path = "tests/name_i18n.rs"]
mod name_i18n;
#[path = "tests/plugin_type.rs"]
mod plugin_type;
#[path = "tests/settings_panel.rs"]
mod settings_panel;
#[path = "tests/wire_shape_lock.rs"]
mod wire_shape_lock;
#[path = "tests/workers_wire_shape.rs"]
mod workers_wire_shape;
