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
  return <dialog ref={ref} aria-label={title} onClose={onClose}
    className={drawer ? "ml-auto h-full max-h-full w-96 p-6" : "m-auto w-2xl rounded-2xl p-6"}>
    <div className="mb-5 flex items-center justify-between">
      <h2 className="text-xl font-semibold">{title}</h2>
      <button className="action" aria-label="关闭" onClick={() => ref.current?.close()}><X size={18} /></button>
    </div>
    {children}
  </dialog>
}
