// SPDX-License-Identifier: GPL-3.0-or-later
import { Check, ChevronDown } from "lucide-react"
import { useRef } from "react"

interface Props {
  disabled?: boolean
  label: string
  value: string
  options: readonly string[]
  onChange: (value: string) => void
}

export function CustomSelect({ disabled,label, value, options, onChange }: Props) {
  const ref = useRef<HTMLDetailsElement>(null)
  function close() {
    if (!ref.current) return
    ref.current.open = false
    ref.current.querySelector("summary")?.focus()
  }
  if(disabled)return <button disabled aria-label={label+" "+value}>{value}<ChevronDown/></button>
  return <details className="choice" ref={ref} onToggle={e=>{
    const el=e.currentTarget
    if(!el.open)return
    const box=el.closest(".settings-content")
    const list=el.querySelector("div")
    if(box&&list){
      const space=box.getBoundingClientRect()
      const pos=el.getBoundingClientRect()
      el.classList.toggle("above",pos.bottom+list.offsetHeight>space.bottom && pos.top-space.top>space.bottom-pos.bottom)
    }
  }} onKeyDown={e => {
    if (!e.currentTarget.open && e.key === "Escape" || e.nativeEvent.isComposing) return
    if (e.key === "Escape") { e.preventDefault(); close(); return }
    if (!["ArrowDown","ArrowUp","Home","End"].includes(e.key)) return
    e.preventDefault()
    const el = e.currentTarget
    const buttons = [...el.querySelectorAll("button")]
    const i = buttons.findIndex(b => b === document.activeElement)
    el.open = true
    const next = e.key === "Home" ? 0 : e.key === "End" ? buttons.length-1 :
      i < 0 ? Math.max(0,options.indexOf(value)) : (i + (e.key === "ArrowDown" ? 1 : -1) + buttons.length) % buttons.length
    buttons[next]?.focus()
  }} onBlur={e => {
    if (!e.currentTarget.contains(e.relatedTarget)) e.currentTarget.open = false
  }}>
    <summary aria-label={label+" "+value}><span>{value}</span><ChevronDown /></summary>
    <div>{options.map(option => <button type="button" key={option} aria-pressed={option === value}
      onClick={() => { onChange(option); close() }}>{option}{option === value && <Check />}</button>)}</div>
  </details>
}
