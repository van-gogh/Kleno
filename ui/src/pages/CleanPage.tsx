// SPDX-License-Identifier: GPL-3.0-or-later
import { Brush } from "lucide-react"
import { SnapshotPanel } from "../components/SnapshotPanel"
import { ipc } from "../lib/ipc"

export function CleanPage() {
  return <SnapshotPanel title="系统清理" icon={Brush}
    description="按类别查看缓存、临时文件与可回收空间。"
    label="候选项" load={async () => (await ipc.scanClean()).candidates.length} />
}
