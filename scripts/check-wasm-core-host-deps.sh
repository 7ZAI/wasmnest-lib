#!/bin/sh
# ==================== wasm-core 具体提供者依赖门禁（四形态） ====================
#
# 判据：`wasmnest-wasm-core` 在**四种生产 feature 形态**下——
#   default（desktop-assembly）、--no-default-features、--features test-support、
#   --no-default-features --features test-support——
# 既不得在 Cargo 清单里**声明**具体提供者，也不得让它们出现在**正常依赖树**里：
#   tauri / rusqlite（含 libsqlite3-sys）/ reqwest / notify / zip / dbus /
#   webkit2gtk / actix* / wasmnest-server-{http,websocket,peer-net,core}
#
# 为什么不是「有命中就红」：引入本门禁时四形态**全都带**这些包（连
# `--no-default-features` 都被无条件依赖拖入 1364 个包）。本门禁因此是**棘轮**：
# 基线登记在 `scripts/wasm-core-host-deps-ratchet.txt`，只许减不许增——
#   · 出现基线外的包 → 红（禁止新增具体耦合）；
#   · 基线里的包消失   → 红（迁移已发生，须同批删行让棘轮前进）；
#   · 二者一致         → 绿。
# 终态（棘轮文件只剩表头）门禁退化为「零具体提供者」的硬断言。
#
# 与源码锁的分工：本脚本只看 Cargo 声明与依赖图；源码直引面由
# `wasmnest-wasm-core/src/provider_boundary_lock.rs` 管（同款棘轮）。
#
# 用法：
#   sh scripts/check-wasm-core-host-deps.sh              # 检查（CI / 本地）
#   sh scripts/check-wasm-core-host-deps.sh --offline    # 本地用 registry 缓存
#   sh scripts/check-wasm-core-host-deps.sh --baseline   # 打印当前基线（重生成棘轮）
#
# 自测钩子（证明门禁不会假绿）：
#   CARGO=/bin/false sh scripts/check-wasm-core-host-deps.sh   # cargo 任何调用失败即红
#   sh scripts/check-wasm-core-host-deps.sh --manifest /nonexistent  # 清单缺失即红
#   sh scripts/check-wasm-core-host-deps.sh --ratchet /dev/null      # 空基线 ≠ 放行
#
# 匹配纪律（重要）：包名从 `cargo tree --prefix none` 的第二列 / `cargo metadata`
# 的 `name` 字段取，**按精确包名**比对；不得裸 grep——仓库绝对路径含
# `.../tauriProject/...`，裸 grep 会逐行假红。
#
# 平台差异：dbus / webkit2gtk 只在 Linux 宿主入树（`cargo tree` 默认解析宿主
# 目标）。棘轮对这两项标 `linux`，非 Linux 宿主跳过它们而**不**判「基线失效」。
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)

MANIFEST="$ROOT/wasmnest-wasm-core/Cargo.toml"
RATCHET="$SCRIPT_DIR/wasm-core-host-deps-ratchet.txt"
CARGO_BIN=${CARGO:-cargo}
OFFLINE=""
MODE="check"

while [ $# -gt 0 ]; do
  case "$1" in
    --offline) OFFLINE="--offline"; shift ;;
    --baseline) MODE="baseline"; shift ;;
    --manifest)
      [ $# -ge 2 ] || { echo "✗ --manifest 缺少参数"; exit 2; }
      MANIFEST=$2; shift 2 ;;
    --ratchet)
      [ $# -ge 2 ] || { echo "✗ --ratchet 缺少参数"; exit 2; }
      RATCHET=$2; shift 2 ;;
    -h|--help) sed -n '2,40p' "$0"; exit 0 ;;
    *) echo "✗ 未知参数：$1"; exit 2 ;;
  esac
done

# ==================== 前置检查（缺失即红，绝不静默跳过） ====================

if [ ! -f "$MANIFEST" ]; then
  echo "✗ 门禁目标清单缺失：$MANIFEST"
  echo "  （路径写错会让「扫不到」伪装成通过，故此处直接失败）"
  exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "✗ 缺少 python3：本门禁用它解析 cargo metadata JSON 与比对棘轮"
  exit 1
fi

if [ "$MODE" = "check" ] && [ ! -f "$RATCHET" ]; then
  echo "✗ 棘轮基线文件缺失：$RATCHET"
  echo "  用 --baseline 生成后提交；空基线会被判为「全部新增」而非放行"
  exit 1
fi

if ! command -v "$CARGO_BIN" >/dev/null 2>&1; then
  echo "✗ 找不到 cargo：$CARGO_BIN"
  exit 1
fi

PLATFORM=other
case "$(uname -s 2>/dev/null || echo unknown)" in
  Linux) PLATFORM=linux ;;
esac

TMP=$(mktemp -d "${TMPDIR:-/tmp}/wasm-core-host-deps.XXXXXX")
trap 'rm -rf "$TMP"' EXIT HUP INT TERM

# ==================== 声明面：cargo metadata ====================

if ! "$CARGO_BIN" metadata --no-deps --format-version 1 \
      --manifest-path "$MANIFEST" $OFFLINE >"$TMP/meta.json" 2>"$TMP/meta.err"; then
  echo "✗ cargo metadata 失败（无法读取 $MANIFEST 的依赖声明）"
  sed 's/^/    /' "$TMP/meta.err"
  exit 1
fi

# ==================== 树面：四形态 cargo tree ====================

run_tree() {
  slug=$1
  shift
  if ! "$CARGO_BIN" tree --manifest-path "$MANIFEST" -e normal --prefix none \
        $OFFLINE "$@" >"$TMP/tree-$slug.txt" 2>"$TMP/tree-$slug.err"; then
    echo "✗ cargo tree 失败：形态 $slug（$*）"
    sed 's/^/    /' "$TMP/tree-$slug.err"
    echo "  依赖查询失败必须红：吞掉失败会把「解析不了」当成「没有违规」。"
    exit 1
  fi
}

run_tree default
run_tree nodefault --no-default-features
run_tree test --features test-support
run_tree both --no-default-features --features test-support

# ==================== 比对（棘轮） ====================

set +e
python3 - "$TMP" "$RATCHET" "$PLATFORM" "$MODE" <<'PY'
import json
import os
import sys

tmp, ratchet_path, platform, mode = sys.argv[1:5]

FORMS = [
    ("default", "default（desktop-assembly）"),
    ("nodefault", "nodefault（--no-default-features）"),
    ("test", "test（--features test-support）"),
    ("both", "both（no-default + test-support）"),
]

# 具体提供者判定：包名级（精确），不按 family 放行——
# 新增一个 actix-* 子 crate 也必须显形，而不是被 family 吸收。
EXACT = {
    "rusqlite", "libsqlite3-sys", "reqwest", "notify", "zip", "dbus",
    "wasmnest-server-http", "wasmnest-server-websocket",
    "wasmnest-server-peer-net",
}
PREFIX = ("tauri", "actix", "webkit2gtk")


def is_provider(name):
    if name in EXACT:
        return True
    return any(name == p or name.startswith(p + "-") or name.startswith(p + "_")
               for p in PREFIX)


def read_provider_names(tree_path):
    names = set()
    with open(tree_path, encoding="utf-8") as fh:
        for line in fh:
            parts = line.split()
            if len(parts) >= 2 and parts[1].startswith("v"):
                name = parts[0].lower()
                if is_provider(name):
                    names.add(name)
    return names


def read_direct_names(meta_path):
    with open(meta_path, encoding="utf-8") as fh:
        meta = json.load(fh)
    # 无 workspace：只应有一个包；多于一个说明清单结构变了，必须显形
    pkgs = meta.get("packages", [])
    if len(pkgs) != 1:
        print("✗ cargo metadata 返回 %d 个包（期望 1）：无法确定判据对象" % len(pkgs))
        sys.exit(1)
    pkg = pkgs[0]
    names = set()
    for dep in pkg.get("dependencies", []):
        if dep.get("kind") is not None:
            continue  # dev/build 依赖不属于正常形态（dev-deps 单独记录，见说明）
        name = dep.get("name", "").lower()
        # 重命名不改变被判对象：`name` 恒为包名，`rename` 才是本地别名
        if is_provider(name):
            names.add(name)
    return names


def read_ratchet(path):
    rows = []
    with open(path, encoding="utf-8") as fh:
        for lineno, raw in enumerate(fh, 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            fields = line.split()
            if len(fields) < 3:
                print("✗ 棘轮第 %d 行格式非法（需 <form> <scope> <package> [platform]）：%s"
                      % (lineno, line))
                sys.exit(1)
            form, scope, name = fields[0], fields[1], fields[2]
            plat = fields[3] if len(fields) > 3 else "any"
            if scope not in ("direct", "tree"):
                print("✗ 棘轮第 %d 行 scope 非法：%s（只允许 direct / tree）" % (lineno, scope))
                sys.exit(1)
            if scope == "direct" and form != "-":
                print("✗ 棘轮第 %d 行：direct 行与 feature 无关，form 必须写 `-`" % lineno)
                sys.exit(1)
            if form != "-" and form not in [f[0] for f in FORMS]:
                print("✗ 棘轮第 %d 行 form 非法：%s" % (lineno, form))
                sys.exit(1)
            if plat not in ("any", "linux"):
                print("✗ 棘轮第 %d 行 platform 非法：%s（只允许 any / linux）" % (lineno, plat))
                sys.exit(1)
            if not is_provider(name):
                print("✗ 棘轮第 %d 行不是具体提供者：%s（棘轮只登记待清除项）" % (lineno, name))
                sys.exit(1)
            rows.append((form, scope, name, plat))
    # 重复行 = 手改棘轮时的粘贴错误，会让「删行」失效（删一行仍有另一行顶着）
    seen = set()
    for row in rows:
        if row in seen:
            print("✗ 棘轮存在重复行：%s %s %s %s" % row)
            sys.exit(1)
        seen.add(row)
    return rows


def active(row):
    _, _, _, plat = row
    return plat == "any" or plat == platform


rows = read_ratchet(ratchet_path) if mode == "check" else []
direct_actual = read_direct_names(os.path.join(tmp, "meta.json"))
tree_actual = {slug: read_provider_names(os.path.join(tmp, "tree-%s.txt" % slug))
               for slug, _ in FORMS}

if mode == "baseline":
    print("# wasm-core 具体提供者棘轮基线——只许减不许增")
    print("#")
    print("# 生成：sh scripts/check-wasm-core-host-deps.sh --baseline")
    print("# 字段：<form> <scope> <package> [<platform>]")
    print("#   form     default | nodefault | test | both；direct 行固定 `-`（与 feature 无关）")
    print("#   scope    direct = Cargo 清单声明（normal kind）｜tree = `cargo tree -e normal`")
    print("#   platform any | linux（dbus / webkit2gtk 仅在 Linux 宿主入树）")
    print("#")
    print("# 更新纪律：迁移掉一个包 → 删除对应行（棘轮前进），否则门禁会报「基线已失效」；")
    print("#           新增行必须在本票评审里说明理由（原则上不允许）。")
    print("#")
    print("# 重生成请在 **Linux 宿主** 执行：树面按宿主目标解析，在 macOS/Windows 重生成")
    print("# 会丢掉 dbus / webkit2gtk 行，之后在 Linux 跑就会误报「新增」。")
    print()
    for name in sorted(direct_actual):
        print("- direct %s" % name)
    for slug, _ in FORMS:
        for name in sorted(tree_actual[slug]):
            plat = "linux" if name in ("dbus", "webkit2gtk", "webkit2gtk-sys") else "any"
            print("%s tree %s %s" % (slug, name, plat))
    sys.exit(0)


failures = []

# ① 声明面
expected = {r[2] for r in rows if r[1] == "direct" and active(r)}
for name in sorted(direct_actual - expected):
    failures.append(("direct", name, "新增"))
for name in sorted(expected - direct_actual):
    failures.append(("direct", name, "失效"))
if not failures:
    print("✓ 声明面（cargo metadata，normal kind）：%d 项欠账，与棘轮一致" % len(expected))

# ② 树面（逐形态）
for slug, label in FORMS:
    expected = {r[2] for r in rows if r[0] == slug and r[1] == "tree" and active(r)}
    actual = tree_actual[slug]
    form_failures = []
    for name in sorted(actual - expected):
        form_failures.append(("tree:" + slug, name, "新增"))
    for name in sorted(expected - actual):
        form_failures.append(("tree:" + slug, name, "失效"))
    failures.extend(form_failures)
    if not form_failures:
        print("✓ 树面 %s：%d 项欠账，与棘轮一致" % (label, len(expected)))

if failures:
    print()
    for where, name, kind in failures:
        if kind == "新增":
            print("✗ %s 出现基线外的具体提供者：%s" % (where, name))
        else:
            print("✗ %s 基线包已不在图中：%s（迁移完成请从棘轮删行）" % (where, name))
    # 诊断面：把需要打印反向路径的包名交给 sh 侧
    with open(os.path.join(tmp, "diagnose.txt"), "w", encoding="utf-8") as fh:
        for where, name, kind in failures:
            if kind == "新增":
                form = where.split(":", 1)[1] if ":" in where else ""
                fh.write("%s\t%s\n" % (form, name))
    print()
    print("门禁失败：内核在目标形态引入了具体提供者依赖，或棘轮未随迁移前进。")
    print("修法：走端口 / 宿主装配（见 AGENTS.md 的边界与依赖方向两节），不得扩棘轮。")
    sys.exit(1)

if sum(1 for r in rows if active(r)) == 0:
    print("✓ 棘轮为空且四形态零具体提供者")
sys.exit(0)
PY
status=$?
set -e

# 反向依赖路径（仅失败时诊断，不代表验收通过）
if [ "$status" -ne 0 ] && [ -f "$TMP/diagnose.txt" ]; then
  echo "── 反向依赖路径（诊断）──"
  while IFS="$(printf '\t')" read -r form name; do
    [ -n "$name" ] || continue
    case "$form" in
      nodefault) args="--no-default-features" ;;
      test) args="--features test-support" ;;
      both) args="--no-default-features --features test-support" ;;
      *) args="" ;;
    esac
    echo "  [$name]"
    "$CARGO_BIN" tree --manifest-path "$MANIFEST" -e normal -i "$name" $args $OFFLINE 2>&1 \
      | sed 's/^/    /' || true
  done <"$TMP/diagnose.txt"
fi

exit "$status"
