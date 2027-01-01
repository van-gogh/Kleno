# SPDX-License-Identifier: GPL-3.0-or-later
"""Kleno source policy. The hook checks the index, manual runs check the worktree."""

import argparse
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REQUIRED = {"BOUNDARIES.md", "THIRD_PARTY_NOTICES.md"}
CODE = {
    ".rs", ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts",
    ".css", ".scss", ".html", ".vue", ".svelte", ".sh", ".ps1", ".cmd", ".bat",
    ".c", ".cpp", ".h", ".hpp", ".cs", ".go", ".toml",
}
SPDX = "SPDX-License-Identifier: GPL-3.0-or-later"


def git(*args, data=None):
    return subprocess.run(
        ["git", *args], cwd=ROOT, input=data, stdout=subprocess.PIPE, check=True
    ).stdout


def sources(staged):
    args = [] if staged else ["--others", "--exclude-standard"]
    names = git("ls-files", "-z", "--cached", *args).decode("utf-8").split("\0")
    paths = [p for p in names if p and (
        p in REQUIRED or Path(p).suffix.lower() in CODE or p.startswith(".githooks/")
    )]
    if not staged:
        for path in paths:
            source = ROOT / path
            if source.is_file() and not source.is_symlink():
                yield path, source.read_text(encoding="utf-8-sig")
        return

    # Read all index blobs in one process, including files only partially staged.
    request = b"".join(b":" + p.encode() + b"\0" for p in paths)
    blobs = git("cat-file", "--batch", "-z", data=request)
    offset = 0
    for path in paths:
        end = blobs.index(b"\n", offset)
        size = int(blobs[offset:end].split()[-1])
        offset = end + 1
        yield path, blobs[offset:offset + size].decode("utf-8-sig")
        offset += size + 1


def violations(path, text):
    lines = text.splitlines()
    if len(lines) > 400:
        yield f"{len(lines)} lines exceeds 400"
    if SPDX not in "\n".join(lines[:2]):
        yield "missing GPL-3.0-or-later SPDX header"
    if path.startswith("ui/src/") and re.search(r"<\s*(select|svg)\b", text, re.I):
        yield "use CustomSelect or Lucide"
    if path.startswith(("crates/domain/", "crates/providers/")) and re.search(r"\bunsafe\b", text):
        yield "unsafe is forbidden"
    if path.endswith(".rs") and re.search(r"\bremove_dir_all\b", text):
        yield "remove_dir_all is forbidden"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--staged", action="store_true")
    missing = REQUIRED.copy()
    errors = []
    count = 0
    for path, text in sources(parser.parse_args().staged):
        if path in REQUIRED:
            if text.strip():
                missing.discard(path)
            continue
        count += 1
        errors.extend(f"{path}: {msg}" for msg in violations(path, text))
    errors.extend(f"{p}: missing or empty" for p in sorted(missing))
    for error in errors[:12]:
        print(error)
    print(f"Kleno guard: {count} source files, {len(errors)} violations")
    return int(bool(errors))


if __name__ == "__main__":
    raise SystemExit(main())
