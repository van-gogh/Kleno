// SPDX-License-Identifier: GPL-3.0-or-later
import type { DraftPlan } from "../types/kleno"
import { Panel, type PanelProps } from "./Panel"

export function ConfirmDrawer({ plan, onClose }: PanelProps & { plan: DraftPlan }) {
  return <Panel title="计划预览" onClose={onClose} drawer>
    <p>共 {plan.items.length} 项。只读模式下无法执行。</p>
    <ul>{plan.items.map(item => <li key={item.id}>{item.displayName}</li>)}</ul>
  </Panel>
}
