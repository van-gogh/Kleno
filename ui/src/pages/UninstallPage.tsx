// SPDX-License-Identifier: GPL-3.0-or-later
import { Blocks } from "lucide-react"
import { SnapshotPanel } from "../components/SnapshotPanel"
import { ipc } from "../lib/ipc"

export function UninstallPage() {
  return <SnapshotPanel title="应用卸载" icon={Blocks}
    description="核对安装来源、应用信息与卸载残留。"
    label="应用" load={async () => (await ipc.scanUninstall()).apps.length} />
}
