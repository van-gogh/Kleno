# Kleno 工程边界 · v1.0

这是目标契约。Stage 1 仍只注册原有八个读命令，生产执行锁关闭。完整契约不表示动作已放行。

## 分层与所有权

UI → Tauri 本地 main 窗口 → apps/kleno 会话与目录 → providers 扫描、win-read 取证、plan 授权、executor 落盘。
providers 只经 domain trait 读取，测试注入 fixtures。plan、executor、fixtures 各自只依赖 domain 这一内部库。
业务写入由 executor 独占。domain 和 providers 禁止 unsafe。Win32 调用紧邻 SAFETY 注释，说明句柄、缓冲区与生命周期。

| Stage 2 并行线 | 独占路径（含模块测试） |
| --- | --- |
| Lane 1 计划与写入 | `crates/plan/src/`、`crates/executor/src/`，含隔离、备份、启动控制、存储与审计 |
| Lane 2 扫描与取证 | `crates/providers/src/`、`crates/win-read/src/`，含文件、应用、启动与磁盘身份 |
| Lane 3 前端 | `ui/src/` 页面、组件、样式、入口、示例与测试，排除冻结文件 |
| 协调者 | 冻结 `crates/domain/`、各共享 lib.rs、fixtures、所有依赖清单与锁、`apps/kleno/`、`ui/src/types/kleno.ts`、`ui/src/lib/ipc.ts`、边界文档、CI 和发布脚本。统一接线、调整契约与验收 |

## 模式与权限

- 开发默认 `readonly-host,custom-protocol`，应用依赖图不得包含 plan 或 executor。正式包仅以 `--no-default-features --features full-write,custom-protocol` 构建，两个宿主特性互斥。未知或提升令牌在探测 WebView2 前原生提示并退出。
- 仅普通用户、有效策略、本地打包资源和逐项通过 guest 审查的 reviewed_actions 可写。HKLM、ProgramData、系统临时目录、机器仓、系统服务、跨 SID 对象拒写。禁提权重试、native_machine、服务或任务代理。WSL、凭据、项目、数据库、备份与内置保护不可绕过。
- 编译、CLI `--readonly`、开发预览和损坏只读不得被设置覆盖。开启偏好只读即时清草稿并撤销令牌。仅偏好只读可经原生确认申请下次启动退出，本会话不升权。只读不创建仓、设置、备份或审计。
- 本机仅只读与内存仿真。一次性 VM 例外见 SECURITY.md。禁止递归删除 API。UI 用 CustomSelect 和 Lucide，禁裸 `<select>` 与手画 `<svg>`，保留键盘焦点。源码上限 400 行，domain 新契约上限 320 行，前两行带 GPL-3.0-or-later SPDX。

## IPC 单源清单

以 [ipc.ts 的 ipc 对象](ui/src/lib/ipc.ts) 内字面量为唯一 v1 命令清单。接线时按 read/native 两组生成或核对 build.rs AppManifest、按模式的 handler 和 main 本地 capability。禁通配、远程来源和通用系统插件。每次调用复核窗口、origin、模式及权限。浏览器只读样例，所有 native 调用拒绝并返回 AppErrorDto。

- 新增有参命令只收 `{request: ...}`，无参省略。原 query_file_locks 兼容平铺 `{id}`。拒未知字段、重复键、超限条数与超长 ID。字节与毫秒按 JS 安全整数检查。错误与审计脱敏。
- 维护只传不透明对象 ID（I）、扫描代次（G）、计划版本（V）、一次性确认令牌（A）。禁止从 ID 解码路径，禁止回传展示路径、命令、注册表名、动作、风险、候选或整份计划。设置标量、审计筛选独立限型。定位仅接收 `{source:"disk",generation,id}`，逐段复验真实节点后以绝对 PIDL 调 SHOpenFolderAndSelectItems，禁命令拼接。
- 后端持有 FileProof、PolicySnapshot、SID、目录及跨源依赖。默认零选，按真实身份去重。普通批次只含 Low/Medium。单 High 独立预览及原生确认，128 位随机 A 绑定会话、SID、G/V、策略版本、动作及身份，限时单用，不记录。重扫、策略变化、过期、取消撤销相关授权。卸载单列。
- ConfirmedPlan 仅由 DraftPlan::confirm 产生，执行须核 allows_item、动作和实时证据。恢复、永久清空、回滚分用 RestorePlan、PurgePlan、RollbackPlan。禁止公开字段构造与反序列化。相同 G/V 返回已有进度或回执，取消仅在安全点生效。未核实结果标 unverified。

## 存储与保护

- 当前用户 LocalAppData 下 Kleno 目录的 `settings.json` 只存版本化偏好、保护记录和存储引用。`stores.json` 独立追踪新旧仓和备份根的卷、目录身份、SID 与退役状态。重置或改址保留历史、WAL 和审计。原生选择器签发短期 I，添加应用需同代 G/I。保存须校验 revision、值域、身份与保护，写同目录临时文件、sync_all、复读、ReplaceFileW。损坏或未知版本强制只读，不静默重置。
- 临时文件阈值 1–365 天，默认 7。私有 owner-only DACL 同卷仓默认 2048 MiB，80% / 14 天仅提醒，超额阻止新增。逐项 .meta 与操作 .wal，原父 ID 不变且目标叶空闲才能恢复，允许兄弟文件。清空冻结普通隔离集合、单独确认、同柄 FileDispositionInfoEx。启动托管与 DPAPI 备份不得混入清空。
