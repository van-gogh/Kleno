// SPDX-License-Identifier: GPL-3.0-or-later
import { Check, ChevronDown } from "lucide-react"
import { useRef } from "react"

interface Props {
  label: string
  value: string
  options: readonly string[]
  onChange: (value: string) => void
}

export function CustomSelect({ label, value, options, onChange }: Props) {
  const ref = useRef<HTMLDetailsElement>(null)
  function close() {
    if (!ref.current) return
    ref.current.open = false
    ref.current.querySelector("summary")?.focus()
  }

  return <details ref={ref} className="relative" onKeyDown={e => {
    if (e.key === "Escape") close()
  }} onBlur={e => {
    if (!e.currentTarget.contains(e.relatedTarget)) e.currentTarget.open = false
  }}>
    <summary className="action list-none border border-slate-200">{label} · {value}<ChevronDown size={16} /></summary>
    <div className="absolute right-0 z-10 mt-1 grid min-w-full rounded-xl bg-white p-1 shadow-lg">
      {options.map(option => <button type="button" key={option} aria-pressed={option === value}
        className="action justify-between whitespace-nowrap" onClick={() => { onChange(option); close() }}>
        {option}{option === value && <Check size={16} />}
      </button>)}
    </div>
  </details>
}
