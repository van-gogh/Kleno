// SPDX-License-Identifier: GPL-3.0-or-later
import { Panel, type PanelProps } from "./Panel"

export function QuarantineDrawer({ onClose }: PanelProps) {
  return <Panel title="隔离区" onClose={onClose} drawer>
    <p>当前版本尚未接入隔离记录。</p>
  </Panel>
}
