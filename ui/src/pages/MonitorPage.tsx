// SPDX-License-Identifier: GPL-3.0-or-later
import { Activity } from "lucide-react"
import { SnapshotPanel } from "../components/SnapshotPanel"
import { ipc } from "../lib/ipc"

export function MonitorPage() {
  return <SnapshotPanel title="实时监控" icon={Activity}
    description="查看处理器、内存、磁盘与网络活动。"
    label="采样点" load={async () => (await ipc.getMonitorSnapshot()).samples.length} />
}
