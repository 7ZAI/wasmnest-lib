#!/usr/bin/env python3
# ==================== 测试布局迁移清单生成器（src/tests + #[path]） ====================
#
# 用法：
#   cd wasmnest-wasm-core && python3 ../scripts/gen-test-layout-plan.py > plan.md
#   cd wasmnest-wasm-core && python3 ../scripts/gen-test-layout-plan.py -o plan.md
#   python3 scripts/gen-test-layout-plan.py --src wasmnest-wasm-core/src -o plan.md
#   python3 scripts/gen-test-layout-plan.py --strict -o plan.md   # 有未定位声明时退出码 1
#
# 做什么：扫 `src/` 里所有「测试专用」模块声明，输出把测试搬进 `src/tests/` 所需的
#   全部机械改动：
#     1. 父文件声明点 → 要改成哪个 `#[path]`
#     2. 入口文件内的子模块声明 → 必须显式 `#[path]`（非 mod.rs 入口的裸 `mod x;`
#        会解析到**同一目录**，不同模块的同名子模块会撞名）
#     3. 物理文件搬移映射（现位置 → 目标）
#     4. `include_str!` 相对路径 re-base
#     5. 按规则不搬的声明
#     6. 锁与工具核对、验证口径
#
# 布局规则：`src/tests/<完整模块路径>.rs` 作入口，其子模块放
#   `src/tests/<完整模块路径>/`；父模块保留一行
#   `#[cfg(test)] #[path = "…"] mod tests;`。模块路径不变 ⇒ 白盒与 pub 面零变化。
#   目录名必须 `tests`（复数）：`provider_boundary_lock` 只跳过目录名 `tests`
#   与文件名 `tests.rs` / `*_tests.rs`。
#
# 判定规则：只有 `cfg(test)` 或 `cfg(all(test, …))`（顶层合取项含 test）算测试专用；
#   `cfg(any(test, feature = …))` 在默认形态会进生产编译面，不搬。
#
# 谁需要它：把测试与生产彻底分开的那次搬动。清单按**当前工作树**生成，
#   源码有变动后重跑即可刷新——执行搬动前必须重跑一次。
#
# 依赖：python3 标准库（无第三方包）。只读：不写仓库任何文件。
#
# 自测：在 `wasmnest-wasm-core` 下跑一次，退出码 0 且「声明了但找不到文件」一节为空。
"""生成「测试与生产彻底分开」迁移清单（src/tests/ + #[path]）。"""

import argparse
import os
import re
import sys

TESTS_ROOT = "src/tests"


def cfg_attr_span(line):
    """整行是 `#[cfg(…)]` 时返回 (表达式, 属性结束下标)，否则 None（支持嵌套括号）"""
    s = line.strip()
    if not s.startswith("#[cfg("):
        return None
    depth = 0
    for idx, ch in enumerate(s):
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return (s[6:idx], idx + 2) if s[idx + 1:idx + 2] == "]" else None
    return None


def split_top_level(s):
    """按顶层逗号切分（忽略嵌套括号内的逗号）"""
    out, depth, cur = [], 0, ""
    for ch in s:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur)
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur)
    return out


def is_test_only_cfg(expr):
    """`cfg(test)` 或 `cfg(all(test, …))` → 测试专用；`cfg(any(test, …))` / 纯 feature → 不是"""
    e = expr.strip()
    if re.match(r"^test\s*$", e):
        return True
    m = re.match(r"^all\s*\((.*)\)\s*$", e, re.S)
    if m:
        return any(p.strip() == "test" for p in split_top_level(m.group(1)))
    return False


def is_test_path(rel):
    parts = rel.split(os.sep)
    base = parts[-1]
    return ("tests" in parts) or base == "tests.rs" or base.endswith("_tests.rs")


def rel_from(frm_file, to_path):
    return os.path.relpath(to_path, os.path.dirname(frm_file)).replace(os.sep, "/")


def module_entry(dirpath, name):
    """Rust 2018 布局：`<dir>/<name>.rs` 或 `<dir>/<name>/mod.rs`"""
    a = os.path.join(dirpath, name + ".rs")
    b = os.path.join(dirpath, name, "mod.rs")
    return a if os.path.exists(a) else (b if os.path.exists(b) else None)


def submodule_dir(f):
    """非 mod.rs 文件的子模块目录 = <所在目录>/<文件名去扩展名>；mod.rs / lib.rs / main.rs 为所在目录"""
    d = os.path.dirname(f)
    base = os.path.basename(f)
    if base in ("mod.rs", "lib.rs", "main.rs"):
        return d
    return os.path.join(d, base[:-3])


def collect(src):
    decls, inline_blocks, moves, submods, skipped, missing = [], [], [], [], [], []
    for dp, dn, fn in os.walk(src):
        dn.sort()
        for f in sorted(fn):
            if not f.endswith(".rs"):
                continue
            p = os.path.join(dp, f)
            rel = os.path.relpath(p, src)
            if is_test_path(rel):
                continue
            lines = open(p, encoding="utf-8").read().split("\n")
            i = 0
            while i < len(lines):
                sp = cfg_attr_span(lines[i])
                if not sp:
                    i += 1
                    continue
                j = i + 1
                while j < len(lines) and lines[j].strip().startswith("#["):
                    j += 1
                head = lines[j] if j < len(lines) else ""
                m = re.match(
                    r"\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*(\{)?\s*;?\s*$",
                    head,
                )
                if not m:
                    i = j + 1
                    continue
                name, inline = m.group(1), bool(m.group(2))
                if not is_test_only_cfg(sp[0]):
                    skipped.append((p, i + 1, head.strip(), sp[0]))
                    i = j + 1
                    continue
                parent_mod = rel[:-3].replace(os.sep, "::")
                mod_path = [name] if parent_mod == "lib" else parent_mod.split("::") + [name]
                tgt = os.path.join(TESTS_ROOT, *mod_path) + ".rs"
                decls.append((p, i + 1, head.strip(), "::".join(mod_path), rel_from(p, tgt)))
                if inline:
                    depth = started = 0
                    k = j
                    while k < len(lines):
                        depth += lines[k].count("{") - lines[k].count("}")
                        if "{" in lines[k]:
                            started = 1
                        if started and depth <= 0:
                            break
                        k += 1
                    inline_blocks.append((p, i + 1, k + 1, "::".join(mod_path), tgt))
                    moves.append((f"{p}:{i + 1}-{k + 1}（内联块）", tgt))
                    i = k + 1
                    continue
                entry = module_entry(submodule_dir(p), name)
                if entry is None:
                    missing.append((p, i + 1, name))
                    i = j + 1
                    continue
                moves.append((entry, tgt))
                stack = [(entry, tgt)]
                while stack:
                    cur_entry, cur_tgt = stack.pop()
                    if not os.path.isfile(cur_entry):
                        continue
                    for idx, line in enumerate(
                        open(cur_entry, encoding="utf-8").read().split("\n"), 1
                    ):
                        mm = re.match(
                            r"\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*;\s*$",
                            line,
                        )
                        if not mm:
                            continue
                        sub = mm.group(1)
                        sub_src = module_entry(submodule_dir(cur_entry), sub)
                        if sub_src is None:
                            continue
                        sub_tgt = os.path.join(submodule_dir(cur_tgt), sub + ".rs")
                        submods.append((cur_entry, idx, line.strip(), rel_from(cur_tgt, sub_tgt)))
                        moves.append((sub_src, sub_tgt))
                        stack.append((sub_src, sub_tgt))
                i = j + 1
    return decls, inline_blocks, moves, submods, skipped, missing


def render(src, decls, inline_blocks, moves, submods, skipped, missing):
    out = []
    w = out.append
    w("# 测试与生产彻底分开：迁移清单（src/tests/ + #[path]）\n")
    w(f"- 扫描根：`{src}`；声明点 **{len(decls)}**、入口内子模块声明 **{len(submods)}**、"
      f"搬移条目 **{len(moves)}**、待抽内联块 **{len(inline_blocks)}**、按规则不搬 **{len(skipped)}**。")
    w("- 布局：`src/tests/<完整模块路径>.rs` 作入口，子模块放 `src/tests/<完整模块路径>/`，"
      "入口内必须写显式 `#[path]`。")
    w("- 目录名必须 `tests`（复数），否则具体提供者棘轮锁会把测试文件当生产源码扫。")
    w("- 只搬测试专用模块（`cfg(test)` / `cfg(all(test, …))`）；`cfg(any(test, feature = …))` 不搬。\n")

    w("## 1. 父文件声明点（把 `mod X;` 换成 `#[path]`）\n")
    w("| 父文件:行 | 当前 | 模块路径 | 改成 |")
    w("| --- | --- | --- | --- |")
    for p, ln, head, modpath, attr in decls:
        w(f"| `{p}:{ln}` | `{head}` | `crate::{modpath}` | `#[path = \"{attr}\"]` |")

    w("\n## 2. 入口文件内的子模块声明（必须显式 `#[path]`）\n")
    w("| 入口文件:行 | 当前 | 改成 |")
    w("| --- | --- | --- |")
    for f, ln, head, attr in submods:
        w(f"| `{f}:{ln}` | `{head}` | `#[path = \"{attr}\"]` |")

    w("\n## 3. 物理文件搬移\n")
    w("| 现位置 | 目标 |")
    w("| --- | --- |")
    for s, d in moves:
        w(f"| `{s}` | `{d}` |")

    w("\n## 4. include_str! re-base（搬动后必须改）\n")
    w("| 文件:行 | 现写法 | 改成 |")
    w("| --- | --- | --- |")
    for s, d in moves:
        if not os.path.isfile(s):
            continue
        for idx, line in enumerate(open(s, encoding="utf-8").read().split("\n"), 1):
            for m in re.finditer(r'include_str!\("([^"]+)"\)', line):
                old = m.group(1)
                old_abs = os.path.normpath(os.path.join(os.path.dirname(s), old))
                new_rel = os.path.relpath(old_abs, os.path.dirname(d)).replace(os.sep, "/")
                w(f"| `{s}:{idx}` | `include_str!(\"{old}\")` | `include_str!(\"{new_rel}\")` |")

    w("\n## 5. 按规则不搬（feature 门控或 `cfg(any(test, feature))`）\n")
    for p, ln, head, expr in skipped:
        w(f"- `{p}:{ln}` `{head}` —— `cfg({expr})`")

    w("\n## 6. 锁与工具核对\n")
    w("| 项 | 结论 |")
    w("| --- | --- |")
    w("| 具体提供者棘轮锁 | 无需改：跳过目录名 `tests`（`src/tests/` 整棵跳过） |")
    w("| crate 边界锁 | 无需改：只登记 `src` 扫描根，不枚举文件；本身常编译，留在 `src/` |")
    w("| 内核防回接锁 | 自身搬进 `src/tests/`；判据用清单目录拼路径，不受位置影响 |")
    w("| 装配顺序锁 / 贡献面锁 / 生命周期锁 | **要改**：`include_str!` re-base（见第 4 节） |")
    w("| 零平台引用锁 | 无需改：扫仓根全文，与布局无关 |")
    w("| `cargo fmt` / `cargo test` | `#[path]` 模块正常收集与格式化 |")

    w("\n## 7. 验证口径\n")
    w("```bash")
    w("cd wasmnest-wasm-core")
    w("cargo fmt --check")
    w("cargo test --offline")
    w("cargo test --offline --no-default-features")
    w("cargo test --offline --features test-support")
    w("cargo test --offline --no-default-features --features test-support")
    w("# 平台仓治理锁需由有平台上下文的人复跑")
    w("```")

    if missing:
        w("\n## 声明了但找不到文件（需人工确认）\n")
        for p, ln, name in missing:
            w(f"- `{p}:{ln}` `mod {name};`")
    return "\n".join(out) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description="生成测试布局迁移清单（src/tests/ + #[path]）")
    ap.add_argument("--src", default="src", help="crate 的 src 目录（默认：当前目录下的 src）")
    ap.add_argument("-o", "--output", default="-", help="输出文件；默认 - 表示标准输出")
    ap.add_argument("--strict", action="store_true", help="有未定位声明时以退出码 1 结束")
    args = ap.parse_args(argv)

    if not os.path.isdir(args.src):
        print(f"找不到 src 目录：{args.src}（在 crate 目录下运行，或用 --src 指定）", file=sys.stderr)
        return 2

    decls, inline_blocks, moves, submods, skipped, missing = collect(args.src)
    text = render(args.src, decls, inline_blocks, moves, submods, skipped, missing)

    if args.output == "-":
        sys.stdout.write(text)
    else:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text)
        print(f"已写入 {args.output}（声明点 {len(decls)}、搬移 {len(moves)}、"
              f"子模块声明 {len(submods)}、内联块 {len(inline_blocks)}、未定位 {len(missing)}）",
              file=sys.stderr)

    if missing:
        print(f"警告：{len(missing)} 处声明找不到对应文件", file=sys.stderr)
        if args.strict:
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
