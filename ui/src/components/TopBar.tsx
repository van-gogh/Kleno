// SPDX-License-Identifier: GPL-3.0-or-later
import { BookOpen, ShieldCheck } from "lucide-react"
import { preview } from "../lib/ipc"

export function TopBar({ onNotices }: { onNotices: () => void }) {
  return <header className="flex h-16 items-center justify-between border-b border-slate-200 bg-white px-8 text-sm">
    <span className="inline-flex items-center gap-2 font-medium text-teal-800">
      <ShieldCheck size={18} />{preview ? "浏览器预览 · 模拟数据" : "只读模式"}
    </span>
    <button className="action" onClick={onNotices}><BookOpen size={16} />开源声明</button>
  </header>
}
