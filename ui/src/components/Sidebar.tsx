// SPDX-License-Identifier: GPL-3.0-or-later
import { Activity, Blocks, Brush, PanelsTopLeft, Power, Layers3 } from "lucide-react"
import type { ModuleKind } from "../types/kleno"

export const menu = {
  clean: { icon: Brush, label: "日常清理" },
  uninstall: { icon: Blocks, label: "彻底卸载" },
  disk: { icon: PanelsTopLeft, label: "磁盘分析" },
  monitor: { icon: Activity, label: "系统监控" },
  startup: { icon: Power, label: "启动优化" },
}

export function Sidebar({ active, onChange, version }: {
  active: ModuleKind, onChange: (page: ModuleKind) => void, version?: string
}) {
  return <aside>
    <div className="brand"><span><Layers3 /></span>Kleno</div>
    <nav aria-label="主导航">{(Object.keys(menu) as ModuleKind[]).map(key => {
      const { icon: Icon, label } = menu[key]
      return <button key={key} aria-current={key === active ? "page" : undefined}
        onClick={() => onChange(key)}><Icon />{label}</button>
    })}</nav>
    <small>{version && "Kleno  v" + version}</small>
  </aside>
}
