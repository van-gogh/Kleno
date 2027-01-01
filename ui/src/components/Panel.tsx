// SPDX-License-Identifier: GPL-3.0-or-later
import { X } from "lucide-react"
import { useLayoutEffect, useRef, useState, type ReactNode } from "react"

export interface PanelProps { onClose:()=>void }

export function Panel({ title,onClose,children,kind="drawer" }: PanelProps & {
  title:string, children:ReactNode, kind?:"drawer"|"notices"|"about"
}) {
  const ref = useRef<HTMLDialogElement>(null)
  const [closing,setClosing] = useState(false)
  useLayoutEffect(() => {
    ref.current?.showModal()
    ref.current?.querySelector("button")?.focus()
  },[])
  function close() {
    if (closing) return
    setClosing(true)
    setTimeout(() => {
      ref.current?.close()
      onClose()
    },matchMedia("(prefers-reduced-motion:reduce)").matches ? 0 : 160)
  }
  return <dialog ref={ref} aria-label={title} className={kind+(closing?" closing":"")}
    onCancel={e => { e.preventDefault(); close() }} onKeyDown={e => {
      if (e.key!=="Tab") return
      const list = [...e.currentTarget.querySelectorAll<HTMLElement>('button:enabled,[tabindex="0"]')]
      if (document.activeElement===(e.shiftKey?list[0]:list.at(-1))) {
        e.preventDefault()
        ;(e.shiftKey?list.at(-1):list[0])?.focus()
      }
    }}>
    <div className="panel-head row"><h2>{title}</h2>
      <button className="push" aria-label="关闭" onClick={close}><X/></button></div>
    {children}
  </dialog>
}
