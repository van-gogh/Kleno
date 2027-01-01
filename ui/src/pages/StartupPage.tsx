// SPDX-License-Identifier: GPL-3.0-or-later
import { Power } from "lucide-react"
import { SnapshotPanel } from "../components/SnapshotPanel"
import { ipc } from "../lib/ipc"

export function StartupPage() {
  return <SnapshotPanel title="启动管理" icon={Power}
    description="查看启动来源、启用状态与优化建议。"
    label="启动项" load={async () => (await ipc.scanStartup()).items.length} />
}
