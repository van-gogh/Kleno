// SPDX-License-Identifier: GPL-3.0-or-later
import { Archive, ClipboardCheck, Info, Settings, LockKeyhole, ShieldCheck, ScrollText } from "lucide-react"
import { useEffect, useRef, useState } from "react"
import { preview } from "../lib/ipc"
import { menuIndex, modeName } from "./policy"
import { useSession } from "./Session"
import { Tabs } from "./Controls"

export const pages = ["清理","软件","优化","分析","状态"] as const
export type Page = typeof pages[number]
const links = [
  ["confirm","核对清单",ClipboardCheck],["quarantine","恢复仓",Archive],
  ["settings","设置",Settings],["about","关于 Kleno",Info],["notices","开源许可",ScrollText],
] as const
export type PanelName = typeof links[number][0]
export function ModeBadge() {
  const {info}=useSession()
  const Icon=info?.mode==="fullWriteUser" && !info.readOnly?ShieldCheck:LockKeyhole
  const label=(preview?"示例数据 · ":"")+modeName(info)
  return <span className="mode" tabIndex={0} role="note" aria-label={label} title={label}>
    {preview && <span>示例数据</span>}<Icon/><span className="mode-text">{modeName(info)}</span></span>
}
export function Brand({count,open}:{count:number,open:(p:PanelName)=>void}) {
  const [menu,setMenu] = useState(false)
  const brand = useRef<HTMLButtonElement>(null)
  useEffect(() => {
    if (!menu) return
    document.querySelector<HTMLElement>(".menu button")?.focus()
    function outside(e:PointerEvent) {
      if (!(e.target as Element).closest(".brand")) setMenu(false)
    }
    document.addEventListener("pointerdown",outside)
    return () => document.removeEventListener("pointerdown",outside)
  },[menu])
  return (
    <div className="brand" onBlur={e => { if (!e.currentTarget.contains(e.relatedTarget)) setMenu(false) }}>
      <button aria-label="Kleno 菜单" ref={brand} aria-haspopup="menu" aria-expanded={menu}
        onMouseDown={e => { if (menu) e.preventDefault() }}
        onClick={() => setMenu(!menu)}><span className="mark"><i/></span></button>
      {menu && <div className="menu" role="menu" onKeyDown={e => {
        if (e.nativeEvent.isComposing) return
        const all = [...e.currentTarget.querySelectorAll("button")]
        const i = all.indexOf(document.activeElement as HTMLButtonElement)
        if (e.key==="Escape") { e.preventDefault(); setMenu(false); brand.current?.focus(); return }
        const next = menuIndex(e.key,i,all.length)
        if (next != null) { e.preventDefault(); all[next].focus() }
      }}>
        {links.map(([id,label,Icon]) => <button role="menuitem" className={id==="settings"?"divider":""} key={id}
          onClick={() => { setMenu(false); brand.current?.focus(); open(id) }}>
          <Icon/>{label}{id==="settings" && <small className="push">Ctrl+,</small>}{id==="confirm" && <span className="push">{count}</span>}</button>)}
      </div>}
    </div>
  )
}
export function TopBar({ page, count, go, open }: {
  page:Page, count:number, go:(p:Page,keyboard:boolean)=>void, open:(p:PanelName)=>void
}) {
  return <header>
    <Brand count={count} open={open}/>
    <Tabs dock options={[...pages]} value={page} change={(p,k) => go(p as Page,k)}/>
    <div className="row push">{count>0 && <button className="soft" onClick={() => open("confirm")}>
      核对 {count} 项</button>}<ModeBadge/></div>
  </header>
}
