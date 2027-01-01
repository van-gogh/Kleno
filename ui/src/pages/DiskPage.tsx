// SPDX-License-Identifier: GPL-3.0-or-later
import { PanelsTopLeft } from "lucide-react"
import { SnapshotPanel } from "../components/SnapshotPanel"
import { ipc } from "../lib/ipc"

export function DiskPage() {
  return <SnapshotPanel title="磁盘分析" icon={PanelsTopLeft}
    description="通过彩色矩形图比较文件与文件夹的实际占用。"
    label="磁盘节点" load={async () => (await ipc.scanDisk()).nodes.length} />
}
