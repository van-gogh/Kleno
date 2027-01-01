// SPDX-License-Identifier: GPL-3.0-or-later
import { useState } from "react"
import { RefreshCw, type LucideIcon } from "lucide-react"

interface Props {
  title: string
  description: string
  label: string
  icon: LucideIcon
  load: () => Promise<number>
}

export function SnapshotPanel({ title, description, label, icon: Icon, load }: Props) {
  const [status, setStatus] = useState("尚未读取快照")
  const [busy, setBusy] = useState(false)
  async function refresh() {
    setBusy(true)
    try {
      const count = await load()
      setStatus(`${label} · ${count} 项`)
    } catch {
      setStatus("读取失败，请重试")
    } finally {
      setBusy(false)
    }
  }

  return <section className="mx-auto max-w-6xl p-10">
    <h1 className="text-3xl font-semibold tracking-tight">{title}</h1>
    <p className="mt-2 text-slate-600">{description}</p>
    <div className="mt-8 grid min-h-96 place-items-center rounded-2xl border border-slate-200 bg-white">
      <div className="flex flex-col items-center gap-4">
        <span className="grid size-16 place-items-center rounded-2xl bg-teal-50 text-teal-700">
          <Icon size={32} strokeWidth={1.7} />
        </span>
        <h2 className="text-xl font-medium" role="status">{busy ? "正在读取…" : status}</h2>
        <p className="text-sm text-slate-600">当前为接口预览，尚未读取本机数据。</p>
        <button className="action primary" onClick={refresh} disabled={busy}>
          <RefreshCw size={16} />读取快照
        </button>
      </div>
    </div>
  </section>
}
