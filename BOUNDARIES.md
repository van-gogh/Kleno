# Kleno 工程边界 · M0

## 依赖与分工

箭头指向被依赖方。UI → Tauri 只读命令 → providers 和 win-read → domain。
plan、executor、fixtures 各自只依赖 domain。providers 通过 domain trait 读取，测试可注入 fixtures。
domain 与 providers 均禁止 unsafe。Win32 调用要在紧邻的 SAFETY 注释里说明句柄、缓冲区和生命周期。

| 负责人 | 独占文件或目录 |
| --- | --- |
| A | providers/src/clean.rs、plan、executor |
| B | providers/src/{uninstall,startup}.rs、win-read/src/{registry,uninstall,known_folders}.rs |
| C | providers/src/{disk,monitor}.rs、win-read/src/{fs,pdh,restart_manager}.rs |
| D | ui/src/pages、ui/src/components、ui/src/main.tsx、ui/src/styles.css |

路径以 crates/ 或仓库根目录为准。domain、共享 lib.rs、fixtures、清单与锁文件、apps/kleno、types/kleno.ts 和 lib/ipc.ts 冻结。契约变更由协调者统一合入。测试放在各自模块内。

## 安全与界面

- executor 独占系统写能力。全项目禁止 remove_dir_all。开发机只做只读构建和内存仿真测试，严禁触碰真实用户数据或修改注册表。
- 默认 readonly-host，零写命令注册，禁用原生提权写入口。full-write 与其互斥。提权进程绝不加载 WebView2，普通进程只允许本地应用来源。
- 前端只传 CandidateId 与 PlanVersion，禁止回传路径、命令行、候选项或计划对象。后端持有扫描代次、目录和计划，执行前须复核身份、保护条件及版本。
- 候选项默认未选。跨页按 ID 去重，受保护和只读项不得确认。ConfirmedPlan 只能由 DraftPlan::confirm 产生，禁止反序列化或公开可变字段。
- UI 禁裸 `<select>` 与手画 `<svg>`，用 CustomSelect 和 Lucide。图标与文字视觉居中，保留键盘焦点，不堆灰字。
- 单个源码文件上限 400 行，新增源码必须带 GPL-3.0-or-later SPDX 头。提交前检查暂存内容，不豁免历史超限。
