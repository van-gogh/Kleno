# Kleno

Windows 11 x64 桌面维护工具，采用 Rust、Tauri v2、React 和 TypeScript，按 [GPL-3.0-or-later](LICENSE) 发布。
五个模块覆盖系统清理、应用卸载与残留检查、磁盘彩色矩形图、实时系统监控、启动项与优化建议。

Kleno is a Windows 11 x64 GUI for system cleanup, application removal and leftover review,
disk treemaps, live monitoring, and startup management. Licensed under GPL-3.0-or-later.

## M0 · Read-only foundation

当前仅提供接口和页面骨架。浏览器预览使用模拟数据，桌面端返回空快照。没有实际扫描或写入。
只读 IPC 由白名单控制。提权进程不创建 WebView2，写能力隔离在 executor，开发测试只使用内存夹具。

The desktop shell exposes eight read-only commands and returns empty snapshots.
Elevated processes never start a webview. Only an explicitly confirmed backend plan can
reach the executor contract. Host testing is limited to builds and in-memory tests.

## 本地检查 / Local checks

在 Windows 上准备 Rust MSVC、VS Build Tools、Node.js、npm 和 Python 3。新工作树需单独启用提交钩子。

```powershell
git config --local extensions.worktreeConfig true
git config --worktree core.hooksPath .githooks
npm --prefix ui ci
python scripts/guard.py
npm --prefix ui run build
cargo check --workspace
cargo test -p kleno-domain
```

浏览器预览使用 `npm --prefix ui run dev`，仅监听 127.0.0.1:1420。
For contract ownership and licensing see [BOUNDARIES.md](BOUNDARIES.md) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
