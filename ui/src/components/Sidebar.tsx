// SPDX-License-Identifier: GPL-3.0-or-later
import { Activity, Archive, Blocks, Brush, ChartNoAxesCombined, PanelsTopLeft, Power } from "lucide-react"
import type { ModuleKind } from "../types/kleno"

const menu = {
  clean: { icon: Brush, label: "系统清理" },
  uninstall: { icon: Blocks, label: "应用卸载" },
  disk: { icon: PanelsTopLeft, label: "磁盘分析" },
  monitor: { icon: Activity, label: "实时监控" },
  startup: { icon: Power, label: "启动管理" },
}

interface Props {
  active: ModuleKind
  onChange: (page: ModuleKind) => void
  onQuarantine: () => void
}

export function Sidebar({ active, onChange, onQuarantine }: Props) {
  return <aside className="flex flex-col border-r border-slate-200 bg-white p-4">
    <div className="flex items-center gap-3 px-3 py-4 text-2xl font-bold tracking-tight">
      <span className="grid size-9 place-items-center rounded-xl bg-teal-700 text-white">
        <ChartNoAxesCombined size={21} />
      </span>
      Kleno
    </div>
    <nav aria-label="主导航" className="mt-7 grid gap-1">
      {(Object.keys(menu) as ModuleKind[]).map(key => {
        const { icon: Icon, label } = menu[key]
        return <button key={key} className="nav-item" aria-current={key === active ? "page" : undefined}
          onClick={() => onChange(key)}>
          <Icon size={19} />{label}
        </button>
      })}
    </nav>
    <button className="nav-item mt-auto" onClick={onQuarantine}><Archive size={19} />隔离区</button>
  </aside>
}
