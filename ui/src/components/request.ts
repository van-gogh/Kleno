// SPDX-License-Identifier: GPL-3.0-or-later
// Discarding a reply does not release the underlying IPC slot.
export function requestGate() {
  let next = 0
  let pending = 0
  let accepted = 0
  return {
    begin() {
      if (pending) return
      return pending = accepted = ++next
    },
    stop() { accepted = 0 },
    finish(id: number) {
      if (id !== pending) return false
      pending = 0
      return accepted === id
    },
  }
}

export function retain(ids: Set<string>, available: ReadonlyMap<string, unknown>) {
  return new Set([...ids].filter(id => available.has(id)))
}

export function needsPreview(count:number,confirmed:number|undefined) {
  return count>0 && confirmed!==count
}

// Only an explicit return from a warning should move focus. Navigation owns its own focus.
export function refreshFocus() {
  const triggers=new Map<string,HTMLButtonElement>()
  let pending:HTMLButtonElement|undefined
  return {
    record(source:string,button:HTMLButtonElement) { triggers.set(source,button) },
    dismiss(source:string,restore:boolean) {
      pending=restore?triggers.get(source):undefined
      triggers.delete(source)
    },
    commit() {
      const button=pending
      pending=undefined
      if(button?.isConnected && !button.disabled && button.offsetWidth && !button.closest("[inert]"))
        button.focus({preventScroll:true})
    },
  }
}
