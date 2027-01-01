// SPDX-License-Identifier: GPL-3.0-or-later
import { X } from "lucide-react"
import { useEffect, useRef, type ReactNode } from "react"

export interface PanelProps {
  onClose: () => void
}

export function Panel({ title, onClose, children, drawer = false }: PanelProps & {
  title: string
  children: ReactNode
  drawer?: boolean
}) {
  const ref = useRef<HTMLDialogElement>(null)
  useEffect(() => { ref.current?.showModal() }, [])
  return <dialog ref={ref} aria-label={title} onClose={onClose} className={drawer ? "drawer" : ""}>
    <div className="row"><h2>{title}</h2><div className="spacer" />
      <button aria-label="关闭" onClick={() => ref.current?.close()}><X /></button></div>
    {children}
  </dialog>
}
