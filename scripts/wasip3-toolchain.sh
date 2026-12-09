#!/bin/sh
# ==================== wasip3 工具链（worker 夹具 / 插件产物） ====================
#
# 用法：
#   sh scripts/wasip3-toolchain.sh health    # 检查 pinned nightly + wasm32-wasip3 是否就绪
#   sh scripts/wasip3-toolchain.sh install   # 安装 pinned nightly 与 wasm32-wasip3 target
#
# 版本真源 = `wasmnest-wasm-core/src/manager/runtime.rs` 的 `WASIP3_NIGHTLY` 常量。
# 本脚本不复制版本号，每次从源码解析：常量改一处，脚本与测试自动跟随，不会漂移。
#
# 谁需要它：worker 夹具（`wasmnest-wasm-core/fixtures/worker-*`）与插件产物按
# `wasm32-wasip3` 构建——worker linker 只装配 WASI 0.3 面，按 wasip2 构建的 worker
# 组件在实例化期即失败。产物已存在且新鲜时不需要工具链（无需重编），只有缓存失效
# 才会要求本脚本装好的工具链。
#
# 自测：`sh scripts/wasip3-toolchain.sh health` 在未安装时以非零退出并给出安装命令。
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
CONST_FILE="$ROOT/wasmnest-wasm-core/src/manager/runtime.rs"
TARGET=wasm32-wasip3

# 从 Rust 常量解析 pinned nightly（缺失即红：常量形状变了不能静默用一个过期默认值）
nightly() {
  NIGHTLY=$(sed -n 's/^pub(crate) const WASIP3_NIGHTLY: &str = "\(.*\)";$/\1/p' "$CONST_FILE" | head -n 1)
  if [ -z "$NIGHTLY" ]; then
    echo "✗ 无法从 $CONST_FILE 解析 WASIP3_NIGHTLY（常量形状变化？）" >&2
    exit 1
  fi
  printf '%s' "$NIGHTLY"
}

case "${1:-}" in
  install)
    N=$(nightly)
    echo "安装 $N + $TARGET …"
    rustup toolchain install "$N" --profile minimal --target "$TARGET"
    echo "✓ 已安装：$N ($TARGET)"
    ;;
  health)
    N=$(nightly)
    if ! rustup run "$N" rustc --version >/dev/null 2>&1; then
      echo "✗ 工具链 $N 未安装——执行：sh scripts/wasip3-toolchain.sh install" >&2
      exit 1
    fi
    if ! rustup run "$N" rustup target list --installed 2>/dev/null | grep -qx "$TARGET"; then
      echo "✗ $N 缺 $TARGET target——执行：sh scripts/wasip3-toolchain.sh install" >&2
      exit 1
    fi
    echo "✓ $N + $TARGET 就绪"
    ;;
  -h|--help|"")
    sed -n '2,18p' "$0"
    ;;
  *)
    echo "未知子命令：$1（可用：install / health）" >&2
    exit 1
    ;;
esac
