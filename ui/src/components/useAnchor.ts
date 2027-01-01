// SPDX-License-Identifier: GPL-3.0-or-later
import { useLayoutEffect, useRef, useState } from "react"

export function useAnchor<T>() {
  const [active,choose]=useState<T>()
  const saved=useRef<{row:HTMLElement,box:HTMLElement,top:number,scroll:number}>(undefined)
  function toggle(key:T) {
    return (e:React.MouseEvent<HTMLButtonElement>)=>{
      const row=e.currentTarget.parentElement!
      const box=row.closest<HTMLElement>(".scroll")
      if (box) saved.current={row,box,top:row.getBoundingClientRect().top,scroll:box.scrollTop}
      choose(key===active?undefined:key)
    }
  }
  useLayoutEffect(()=>{
    const anchor=saved.current
    saved.current=undefined
    if(!anchor) return
    const {row,box,top,scroll}=anchor
    if(!row.isConnected || box.scrollTop!==scroll || !row.offsetWidth) return
    const delta=row.getBoundingClientRect().top-top
    if(delta) box.scrollTop+=delta
  },[active])
  return { active,choose,toggle }
}
