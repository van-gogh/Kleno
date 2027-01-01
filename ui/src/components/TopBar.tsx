// SPDX-License-Identifier: GPL-3.0-or-later
import { BookOpen, RefreshCw, ShieldCheck, Square } from "lucide-react"
import { preview } from "../lib/ipc"

interface Props {
  title: string
  readOnly: boolean
  monitor: boolean
  busy: boolean
  scan: () => void
  cancel: () => void
  onNotices: () => void
}

export function TopBar({ title, readOnly, monitor, busy, scan, cancel, onNotices }: Props) {
  return <header>
    <h1>{title}</h1>
    <span className="badge mode"><ShieldCheck />{preview && "示例数据 · "}{readOnly ? "只读模式" : "预览模式"}</span>
    <div className="spacer" />
    <button className="quiet" onClick={onNotices}><BookOpen />第三方许可</button>
    <button disabled={!busy} onClick={cancel} title={monitor ? "停止轮询" : "停止等待并忽略本次结果"}><Square />取消</button>
    <button className="primary" disabled={busy && !monitor} onClick={scan}>
      <RefreshCw className={busy && !monitor ? "spin" : ""} />{monitor ? busy ? "刷新" : "恢复监控" : busy ? "扫描中" : "重新扫描"}
    </button>
  </header>
}
