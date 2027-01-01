# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the complete Rust lock and npm production closure, refresh attribution on request."""
import argparse
import collections
import json
import re
import subprocess
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
UI = ROOT / "ui"
NOTICES = ROOT / "THIRD_PARTY_NOTICES.md"
ALLOWED = set(tomllib.loads((ROOT / "deny.toml").read_text("utf-8"))["licenses"]["allow"])
RUST_SOURCE = "registry+https://github.com/rust-lang/crates.io-index"
FRONTEND = {
    "@tauri-apps/api": ["LICENSE-MIT"],
    "d3-hierarchy": ["LICENSE"],
    "echarts": ["NOTICE", "LICENSE", "licenses/LICENSE-d3"],
    "lucide-react": ["LICENSE"],
    "react": ["LICENSE"],
    "react-dom": ["LICENSE"],
    "scheduler": ["LICENSE"],
    "tslib": ["LICENSE.txt"],
    "zrender": ["LICENSE"],
}


def require(condition, detail):
    if not condition:
        raise SystemExit(detail)


def check(name, expression):
    require(expression, f"{name}: missing license")
    # Cargo historically accepted slash as OR. No unknown branch may pass silently.
    expr = re.sub(r"\s*/\s*", " OR ", expression)
    if name == "r-efi" and expr == "MIT OR Apache-2.0 OR LGPL-2.1-or-later":
        return "MIT"
    tokens = re.findall(r"[^()\s]+|[()]", expr)
    level = 0
    operand = True
    while tokens:
        word = tokens.pop(0)
        if operand and word == "(":
            level += 1
        elif not operand and word == ")" and level:
            level -= 1
        elif not operand and word in {"AND", "OR"}:
            operand = True
        else:
            if tokens[:1] == ["WITH"] and len(tokens) >= 2:
                word += " " + " ".join(tokens[:2])
                del tokens[:2]
            require(operand and word in ALLOWED, f"{name}: unapproved expression {expression}")
            operand = False
    require(not level and not operand, f"{name}: malformed expression {expression}")
    return expr


def rust():
    output = subprocess.check_output(
        ["cargo", "metadata", "--locked", "--format-version", "1", "--all-features"], cwd=ROOT
    )
    metadata = json.loads(output)
    packages = metadata["packages"]
    lock = tomllib.loads((ROOT / "Cargo.lock").read_text("utf-8"))["package"]

    def keys(entries):
        return collections.Counter((p["name"], p["version"], p.get("source")) for p in entries)

    require(keys(packages) == keys(lock), "Cargo metadata does not cover the exact lock")
    groups = collections.defaultdict(list)
    for p in packages:
        name = p["name"]
        if p["id"] in metadata["workspace_members"]:
            require(p["license"] == "GPL-3.0-or-later", name)
            continue
        require(p["source"] == RUST_SOURCE, f"{name}: unexpected origin")
        license_id = check(name, p.get("license"))
        groups[license_id].append(f'{name}@{p["version"]}')
    return groups, len(lock), len(metadata["workspace_members"])


def frontend():
    lock = json.loads((UI / "package-lock.json").read_text("utf-8"))["packages"]
    rows = []
    for key, p in sorted(lock.items()):
        if not key or p.get("dev") is True:
            continue
        name = key.rsplit("node_modules/", 1)[-1]
        require(name in FRONTEND, f"{name}: review attribution first")
        folder = UI / key
        manifest = json.loads((folder / "package.json").read_text("utf-8"))
        require(manifest["name"] == name and manifest["version"] == p["version"], key)
        require(manifest.get("license") == p.get("license"), f"{name}: lock license mismatch")
        license_id = check(name, p.get("license"))
        texts = [(folder / f).read_text("utf-8-sig").strip() for f in FRONTEND[name]]
        require(all(texts), f"{name}: missing license text")
        rows.append((f'{name}@{p["version"]}', license_id, texts))
    return rows


def render(groups, deps, total, local):
    lines = [
        "# Kleno 第三方声明 / Third-party notices",
        "",
        "Kleno · GPL-3.0-or-later",
        "",
        "## 前端生产依赖 / npm production packages",
        "",
        *[f"- {name} — {lic}" for name, lic, _ in deps],
        "",
        "Lucide 含 Feather 的 MIT 授权部分。ECharts 含 d3.js 的 BSD-3-Clause 授权部分。",
        "Tauri API 采用 MIT 选项。上游版权、授权条款及 Apache NOTICE 附后。",
        "",
        "## Rust 依赖 / crates.io packages",
        "",
        f"Cargo.lock 共 {total} 项，含本项目 {local} 项。以下按授权表达式列出所有平台、构建和测试依赖。",
        "包名与版本可在 https://crates.io/crates/<name>/<version> 查阅源码、版权和许可文件。",
        "旧式斜线按 OR 处理。r-efi 的 MIT OR Apache-2.0 OR LGPL-2.1-or-later 采用 MIT 选项。",
        "MPL-2.0 组件沿用上游授权，原始源代码可按下列版本从 crates.io 获取。",
        "",
    ]
    for license_id, packages in sorted(groups.items()):
        lines.extend([f"### {license_id}", ""])
        names = sorted(packages)
        for i in range(0, len(names), 6):
            lines.append("- " + ", ".join(names[i:i + 6]))
        lines.append("")
    lines.extend([
        "## 思路致谢 / Design acknowledgments",
        "",
        "BleachBit (GPL-3.0-or-later) 清理规则与预览思路。",
        "BCUninstaller (Apache-2.0) 卸载及残留检查思路。两者均非锁定依赖。",
        "",
        "## Frontend copyright and license texts",
        "",
    ])
    for name, _, texts in deps:
        lines.append(f"### {name}")
        for text in texts:
            for paragraph in re.split(r"\n\s*\n", text):
                lines.append(" ".join(paragraph.split()))
        lines.append("")
    require(len(lines) <= 400, "split the notices before adding more packages")
    return "\n".join(lines)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    groups, total, local = rust()
    deps = frontend()
    result = render(groups, deps, total, local)
    if args.write:
        NOTICES.write_text(result, encoding="utf-8", newline="\n")
    require(NOTICES.read_text("utf-8") == result, "outdated notices, run with --write")
    print(f"Cargo.lock {total} ({total-local} external + {local} workspace), npm production {len(deps)}, 0 rejected")
