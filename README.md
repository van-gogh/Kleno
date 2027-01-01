# Kleno

Windows 11 x64 桌面维护工具，采用 Rust、Tauri v2、React 和 TypeScript，按 [GPL-3.0-or-later](LICENSE) 发布。
五个模块覆盖系统清理、应用卸载与残留检查、磁盘彩色矩形图、实时系统监控、启动项与优化建议。

Kleno is a Windows 11 x64 GUI for system cleanup, application removal and leftover review,
disk treemaps, live monitoring, and startup management. Licensed under GPL-3.0-or-later.

## 便携只读版 / Read-only desktop

默认构建启用 readonly-host 与 custom-protocol，内嵌 ui/dist。单个 EXE 需系统已有 WebView2 Runtime。
桌面端读取真实数据。浏览器预览使用模拟数据。仅注册八个只读命令，提权时不启动 WebView2。
清理候选默认未勾选，临时碎片默认仅显示超过 7 天的 .tmp 和 .temp。占用查询只接受当前清理扫描的候选 ID。
磁盘分析限当前用户目录。目录遍历默认每个根最多 8192 个条目、8 层，结果不代表完整卷统计。
写能力隔离在 executor。full-write 只运行内存仿真测试，不在宿主机执行写操作。

## 本地检查 / Local checks

在 Windows 上准备 Rust MSVC、VS Build Tools、Node.js、npm 和 Python 3.11+。新工作树需单独启用提交钩子。

```powershell
git config --local extensions.worktreeConfig true
git config --worktree core.hooksPath .githooks
npm --prefix ui ci
python scripts/guard.py
npm --prefix ui run build
python scripts/audit_licenses.py
cargo test --workspace
cargo test -p kleno-executor --no-default-features --features full-write
cargo clippy --workspace --all-targets
cargo test -p kleno-app --lib readonly_smoke -- --ignored --nocapture
cargo build --release -p kleno-app
```

浏览器预览使用 `npm --prefix ui run dev`，仅监听 127.0.0.1:1420。
For contract ownership and licensing see [BOUNDARIES.md](BOUNDARIES.md) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
