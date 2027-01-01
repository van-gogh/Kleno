# Contributing to Kleno

Read the [code of conduct](CODE_OF_CONDUCT.md), [engineering boundaries](BOUNDARIES.md) and [security policy](SECURITY.md). Report vulnerabilities privately. For other changes, describe the problem and a small reproducible example in an issue.

## Local setup

Use Windows 11 x64 with Git, stable Rust for `x86_64-pc-windows-msvc`, Clippy, Visual Studio Build Tools with Desktop development with C++ and a Windows SDK, Node.js 24 with npm, Python 3.11+ and Microsoft Edge WebView2 Runtime.

Run these commands in PowerShell at the repository root.

```powershell
git config core.hooksPath .githooks
rustup component add clippy
npm --prefix ui ci
npm --prefix ui run build
cargo run -p kleno-app
```

Run the desktop as a standard user. For synthetic data and hot reload, run `npm --prefix ui run dev` and open `http://127.0.0.1:1420`. Rebuild the UI before compiling the embedded desktop.

## Where changes belong

| Path | Responsibility |
| --- | --- |
| `ui/` | React views, review state and typed IPC. Keep filesystem paths and commands out of action requests. |
| `apps/kleno/` | Tauri host, privilege checks, window policy and read-only commands. |
| `crates/domain/` | Shared contracts and final confirmation rules. No unsafe code or platform calls. |
| `crates/providers/`, `crates/win-read/` | Scan rules and Windows readers. Keep unsafe Win32 calls in the reader with adjacent SAFETY notes. |
| `crates/fixtures/` | Synthetic data for repeatable tests. |
| `crates/plan/` | Protection policy, selection, identity deduplication and conflict checks. |
| `crates/executor/` | Exclusive owner of system writes, isolated from the read-only host. |
| `scripts/`, `.githooks/` | Source policy and dependency license checks. |

Keep source files at most 400 lines with a GPL-3.0-or-later SPDX header in the first two lines. Coordinate shared contract changes before editing both sides. Use synthetic fixtures for failures, conflicting identities and protected paths.

## Before opening a pull request

1. Branch from current main. Keep the diff focused and include regression tests.
2. Run the checks below. The license audit needs the npm installation and both lockfiles. For intentional dependency changes, review licenses, run `python scripts/audit_licenses.py --write` and inspect the notice diff.
3. Inspect `git diff --cached` before committing. The [pre-commit hook](.githooks/pre-commit) runs the guard against the staged snapshot, including partial staging.
4. Open a PR against main with the issue, user impact, safety boundaries and test outcomes. Include redacted screenshots for UI changes. Explain skipped tests and wait for both Windows CI jobs.

```powershell
python scripts/guard.py
python scripts/audit_licenses.py
npm --prefix ui test
npm --prefix ui run build
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo test -p kleno-executor --locked --no-default-features --features full-write
```

The last command tests simulations and the acceptance lock. Never enable guest variables or run ignored native write tests on a workstation. The [CI guest job](.github/workflows/ci.yml) alone runs those tests on a disposable GitHub-hosted Windows VM. The manual read-only discovery smoke test is separate from automated checks.

## Packaging

Follow the [build guide](README.md#build-from-source). The [release workflow](.github/workflows/release.yml) builds an existing version tag, packages the default read-only binary and publishes two EXEs with checksums. Manual dispatch requires an existing tag. Keep package metadata in sync before tagging. Never use a release to bypass the executor acceptance lock.
