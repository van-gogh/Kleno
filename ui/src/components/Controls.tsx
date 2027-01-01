// SPDX-License-Identifier: GPL-3.0-or-later
import { useState, type ReactNode } from "react"
import { Check, CircleAlert, CircleCheck, Copy, Inbox, LockKeyhole, Search, Shield, TriangleAlert } from "lucide-react"
import { risks, type Review } from "./review"
import type { RiskLevel } from "../types/kleno"

export interface Selection {
  selected: Set<string>
  available: Map<string, Review>
  toggle: (id: string) => void
}

export function Pick({ item, selection }: { item: Review, selection: Selection }) {
  const reason = item.reason || (!selection.available.has(item.id) && "不可勾选")
  return reason ? <span className="locked" title={reason} aria-label={reason}><LockKeyhole /></span> :
    <input type="checkbox" aria-label={item.name} checked={selection.selected.has(item.id)}
      onChange={() => selection.toggle(item.id)} />
}

export function Risk({ risk, count }: { risk: RiskLevel, count?: number }) {
  const Icon = { low: CircleCheck, medium: CircleAlert, high: TriangleAlert, protected: LockKeyhole }[risk]
  return <span className={"badge " + risk}><Icon />{risks[risk]}{count != null && " " + count}</span>
}

export function Admin() {
  return <span className="badge"><Shield />需管理员</span>
}

export function Path({ path }: { path: string }) {
  const [status, setStatus] = useState("")
  async function copy() {
    try {
      await navigator.clipboard.writeText(path)
      setStatus("已复制")
    } catch { setStatus("请手动复制") }
    setTimeout(() => setStatus(""), 1800)
  }
  return <div className="path"><code>{path || "未提供路径"}</code>
    {path && <button className="quiet" aria-label="复制路径" title="复制路径" onClick={copy}>
      {status === "已复制" ? <Check /> : <Copy />}{status}</button>}
  </div>
}

export function Filter({ value, change, placeholder }: {
  value: string, change: (s: string) => void, placeholder: string
}) {
  return <label className="search"><Search /><input type="search" value={value} aria-label={placeholder}
    placeholder={placeholder} onChange={e => change(e.target.value)} /></label>
}

export function Tabs({ options, value, change }: {
  options: string[], value: string, change: (s: string) => void
}) {
  return <div className="tabs">{options.map(o =>
    <button key={o} aria-pressed={value === o} onClick={() => change(o)}>{o}</button>)}</div>
}

export function Empty({ children = "没有匹配的项目" }: { children?: ReactNode }) {
  return <div className="empty"><Inbox />{children}</div>
}

export function Table({ headings, children, count }: {
  headings: string[], children: ReactNode, count: number
}) {
  return <div className="scroll"><table><thead><tr>{headings.map(h =>
    <th key={h} className={h.startsWith("#") ? "num" : ""}>{h.replace(/^#/, "")}</th>)}</tr></thead>
    <tbody>{children}</tbody></table>{!count && <Empty />}</div>
}

export function Name({ name, choose, children }: { name: string, choose: () => void, children?: ReactNode }) {
  return <td className="name"><button title={name} onClick={choose}><span>{name}</span></button>{children}</td>
}

export const hostWarning = "当前为宿主机只读验收模式，真实写入须通过隔离测试机验收后解锁"
export function WriteNotice({ readOnly }: { readOnly: boolean }) {
  return <div className="warning"><LockKeyhole />{readOnly ? hostWarning : "当前未接入写入接口，操作已锁定"}</div>
}
