// SPDX-License-Identifier: GPL-3.0-or-later
import { X } from "lucide-react"
import { useLayoutEffect, useRef, useState, type ReactNode } from "react"
import { useSession } from "./Session"

export interface PanelProps { onClose:()=>void }

export function Panel({ title,onClose,children,kind="drawer",allowClose,focusContainer=false }: PanelProps & {
  title:string, children:ReactNode|((close:()=>void)=>ReactNode), kind?:"drawer"|"notices"|"about"|"settings"
  allowClose?:()=>boolean, focusContainer?:boolean
}) {
  const {reduced}=useSession()
  const ref=useRef<HTMLDialogElement>(null)
  const [closing,setClosing]=useState(false)
  const done=useRef(false)
  const closeHandler=useRef(onClose)
  closeHandler.current=onClose
  useLayoutEffect(()=>{
    const el=ref.current!
    el.autofocus=focusContainer
    el.showModal()
    if(focusContainer){el.focus({preventScroll:true});return}
    const first=el.querySelector<HTMLElement>("[data-return]")??el.querySelector("button")
    first?.focus({preventScroll:true})
  },[focusContainer])
  function close(){
    if (closing || done.current || allowClose?.()===false) return
    setClosing(true)
  }
  useLayoutEffect(()=>{
    if(!closing)return
    const el=ref.current!
    function finish(){
      if(done.current)return
      done.current=true
      el.close()
      closeHandler.current()
    }
    function end(e:AnimationEvent){
      if(e.target===el && e.animationName==="leave")finish()
    }
    if(reduced || getComputedStyle(el).animationName==="none"){finish();return}
    el.addEventListener("animationend",end)
    el.addEventListener("animationcancel",end)
    const timer=setTimeout(finish,230)
    return ()=>{
      clearTimeout(timer)
      el.removeEventListener("animationend",end)
      el.removeEventListener("animationcancel",end)
    }
  },[closing,reduced])
  return <dialog ref={ref} tabIndex={focusContainer?-1:undefined} aria-label={title} className={kind+(closing?" closing":"")}
    onClickCapture={e=>{if(closing||e.detail>1){e.preventDefault();e.stopPropagation()}}}
    onCancel={e=>{e.preventDefault();close()}} onKeyDown={e=>{
      if(e.nativeEvent.isComposing)return
      if(e.key==="Escape" && !e.defaultPrevented){e.preventDefault();if(!e.repeat)close()}
      if(e.key!=="Tab")return
      const list=[...e.currentTarget.querySelectorAll<HTMLElement>('button:enabled,input:enabled,summary,[tabindex="0"]')]
        .filter(el=>el.offsetWidth && !el.closest("[inert]"))
      if((e.shiftKey && document.activeElement===e.currentTarget) || document.activeElement===(e.shiftKey?list[0]:list.at(-1))){
        e.preventDefault()
        const target=e.shiftKey?list.at(-1):list[0]
        target?.focus()
      }
    }}>
    <div className="panel-head row"><h2>{title}</h2>
      <button className="push" aria-label="关闭" onClick={close}><X/></button></div>
    {typeof children==="function"?children(close):children}
  </dialog>
}
