# Kleno

[English](README.md) · [更新记录](CHANGELOG.md) · [安全策略](SECURITY.md) · [贡献指南](CONTRIBUTING.md)

Kleno 是适用于 Windows 11 x64 的桌面维护工具。你可以在同一个窗口里查看磁盘占用、已装应用、资源活动和启动项。项目使用 Rust、Tauri 2、React 和 TypeScript 开发。

**v0.1.0-preview 是只读架构验证版。** 桌面端可读取真实 Windows 数据并展示候选项。预览版不会清理文件、卸载应用、修改启动项或写入注册表。请以普通用户权限启动。

## 五个模块

| 模块 | 可查看的内容 |
| --- | --- |
| 系统清理 | 查看候选项、风险、预计可回收空间和文件占用。临时碎片默认仅显示超过 7 天的 `.tmp` 和 `.temp` 文件。 |
| 应用卸载与残留检查 | 核对已安装应用、安装来源、潜在残留与保护原因。WSL 发行版及其虚拟磁盘受保护。 |
| 磁盘分析 | 用彩色矩形图逐层查看当前用户目录。每个扫描根默认最多遍历 8 层、8,192 个条目，统计可能不完整。 |
| 实时监控 | 查看 CPU、内存、磁盘、网络活动和运行中的进程。 |
| 启动项与优化建议 | 核对启动来源、启用状态和建议，判断哪些项目值得进一步检查。 |

## 下载与校验

打标签的构建通过 [GitHub Releases](https://github.com/van-gogh/Kleno/releases) 分发。两种安装形态都需要系统已安装 Microsoft Edge WebView2 Runtime。

| 文件 | 用法 |
| --- | --- |
| `Kleno-x64-portable.exe` | 便携版，单个可执行文件内嵌界面，直接运行。 |
| `Kleno-x64-setup.exe` | NSIS 安装版，为当前用户安装相同的只读应用。 |
| `SHA256SUMS.txt` | 列出两个 EXE 的最终文件名及 SHA-256 校验值。 |

运行前，从同一个发布页下载校验文件，在 PowerShell 中将完整哈希与对应文件名所在行逐位核对。安装版请替换为安装包文件名。

```powershell
Get-FileHash .\Kleno-x64-portable.exe -Algorithm SHA256
Get-Content .\SHA256SUMS.txt
```

校验不一致时停止运行。哈希值可以检查文件完整性，无法单独证明发布者身份。

## 安全架构

- **默认空选。** 扫描目录和计划版本由后端持有。常规计划拒绝高风险候选项。独立二次确认必须同时匹配一个高风险候选 ID、扫描代次和计划版本。受保护项及只读项在两条路径中均无法确认。
- **WebView2 零提权。** 桌面端在创建窗口前检查进程令牌。已提权或权限状态不明时停止启动。本地界面只注册八个只读命令。浏览器演示使用模拟数据。
- **同柄同卷隔离仓设计。** 执行器核对 NTFS 卷、128 位文件 ID、父目录和隔离仓权限。隔离或还原时，复用执行身份校验的文件句柄在同一卷内移动。多硬链接、目录联接、云占位文件和身份变化都会阻止操作。
- **注册表备份设计。** 每次仅处理白名单内的一个值，写入前备份原始类型、字节、用户和注册表视图。敏感备份使用 DPAPI 保护。若操作后该值又被修改，回滚会拒绝覆盖。

隔离仓和注册表写入仍在隔离环境验证。默认启用 `readonly-host` 和 `custom-protocol`。与只读特性互斥的 `full-write` 执行器仍受生产验收锁限制。未来开放写入需另行评审。已知限制和漏洞私密报告方式见[安全策略](SECURITY.md)。

## 从源码构建

准备 Windows 11 x64、Rust 稳定版 MSVC 工具链、Visual Studio C++ Build Tools、Windows SDK、Node.js 24 与 npm、Python 3.11+、WebView2。在仓库根目录打开 PowerShell 并执行以下命令。

```powershell
git config core.hooksPath .githooks
npm --prefix ui ci
npm --prefix ui run build
cargo build --release --locked -p kleno-app
```

便携程序位于 `target/release/kleno-app.exe`。如需生成当前用户安装包，继续执行以下命令。

```powershell
Push-Location apps/kleno
npm exec --yes --package=@tauri-apps/cli@2.13.1 -- tauri bundle --bundles nsis
Pop-Location
```

安装包输出到 `target/release/bundle/nsis/`。预览模拟数据可运行 `npm --prefix ui run dev`，访问 `http://127.0.0.1:1420`。测试流程见[贡献指南](CONTRIBUTING.md)，模块分工见[工程边界](BOUNDARIES.md)。

## 许可与致谢

Kleno 采用 [GPL-3.0-or-later](LICENSE) 许可。依赖清单、许可文本及 BleachBit、BCUninstaller 等设计参考见[第三方声明与致谢](THIRD_PARTY_NOTICES.md)。
