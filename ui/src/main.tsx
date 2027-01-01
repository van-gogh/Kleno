// SPDX-License-Identifier: GPL-3.0-or-later
import { lazy, Suspense, useEffect, useMemo, useRef, useState } from "react"
import { createRoot } from "react-dom/client"
import { Archive, ClipboardCheck, Eraser } from "lucide-react"
import { Sidebar, menu } from "./components/Sidebar"
import { TopBar } from "./components/TopBar"
import { NoticesModal } from "./components/NoticesModal"
import { ConfirmDrawer } from "./components/ConfirmDrawer"
import { QuarantineDrawer } from "./components/QuarantineDrawer"
import { Empty, Risk } from "./components/Controls"
import { application, bytes, candidate, eligible, startup } from "./components/review"
import { cleanExample, diskExample, startupExample, uninstallExample } from "./components/examples"
import { ipc, preview } from "./lib/ipc"
import type { AppInfo, ModuleKind, CleanScanSnapshot, DiskScanSnapshot, StartupScanSnapshot, UninstallScanSnapshot } from "./types/kleno"
import { CleanPage } from "./pages/CleanPage"
import { UninstallPage } from "./pages/UninstallPage"
import { DiskPage } from "./pages/DiskPage"
import { StartupPage } from "./pages/StartupPage"
import "./styles.css"

const MonitorPage = lazy(() => import("./pages/MonitorPage").then(m => ({ default:m.MonitorPage })))

interface Snapshots {
  clean?: CleanScanSnapshot
  uninstall?: UninstallScanSnapshot
  disk?: DiskScanSnapshot
  startup?: StartupScanSnapshot
}

const scans = {
  clean: async () => {
    const data = await ipc.scanClean()
    return preview && !data.candidates.length ? cleanExample() : data
  },
  uninstall: async () => {
    const data = await ipc.scanUninstall()
    return preview && !data.apps.length ? uninstallExample() : data
  },
  disk: async () => {
    const data = await ipc.scanDisk()
    return preview && !data.nodes.length ? diskExample() : data
  },
  startup: async () => {
    const data = await ipc.scanStartup()
    return preview && !data.items.length && !data.suggestions.length ? startupExample() : data
  },
}

function catalog(data: Snapshots) {
  const apps = new Map(data.uninstall?.apps.map(a => [a.id, application(a)]))
  return eligible([
    ...data.clean?.candidates.map(c => candidate(c)) ?? [],
    ...apps.values(),
    ...data.uninstall?.leftovers.map(l => candidate(l.candidate,
      apps.has(l.appId) ? apps.get(l.appId)?.reason : "未匹配应用")) ?? [],
    ...data.startup?.items.map(startup) ?? [],
  ])
}

function App() {
  const [active, setActive] = useState<ModuleKind>("clean")
  const [panel, setPanel] = useState<"notices" | "quarantine" | "confirm" | null>(null)
  const [info, setInfo] = useState<AppInfo>()
  const [data, setData] = useState<Snapshots>({})
  const [selected, setSelected] = useState(new Set<string>())
  const [busy, setBusy] = useState(false)
  const [status, setStatus] = useState("")
  const [refresh, setRefresh] = useState(0)
  const request = useRef(0)
  const readOnly = info?.readOnly !== false
  const available = useMemo(() => catalog(data), [data])
  const items = [...selected].flatMap(id => available.get(id) ?? [])
  const total = (field: "allocatedBytes" | "logicalBytes") => bytes(items.reduce((s,i) => s + i[field], 0))
  function toggle(id: string) {
    if (!available.has(id)) return
    setSelected(prev => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }
  const selection = { selected, available, toggle }

  async function scan(page: ModuleKind) {
    const token = ++request.current
    setBusy(true)
    setStatus("")
    if (page === "monitor") { setRefresh(n => n + 1); return }
    try {
      const result = await scans[page]()
      if (request.current !== token) return
      const next = { ...data, [page]:result }
      const valid = catalog(next)
      setSelected(ids => new Set([...ids].filter(id => valid.has(id))))
      setData(next)
    } catch {
      if (request.current === token) setStatus("扫描失败，请重新扫描。" + (data[page] ? "当前显示上次结果。" : ""))
    } finally {
      if (request.current === token) setBusy(false)
    }
  }
  useEffect(() => {
    void ipc.getAppInfo().then(setInfo, () => setInfo(undefined))
    void scan("clean")
  }, [])
  function navigate(page: ModuleKind) {
    if (page === active) return
    request.current++
    setActive(page)
    setStatus("")
    setBusy(false)
    if (page === "monitor" || !data[page]) void scan(page)
  }
  function cancel() {
    request.current++
    setBusy(false)
    if (active !== "monitor") setStatus("已取消等待，本次扫描结果将被忽略。")
  }
  const close = () => setPanel(null)
  return <div className="shell">
    <Sidebar active={active} onChange={navigate} version={info?.version} />
    <TopBar title={menu[active].label} readOnly={readOnly} monitor={active === "monitor"}
      busy={busy} scan={() => scan(active)} cancel={cancel} onNotices={() => setPanel("notices")} />
    <main>
      {status && <div role="status">{status}</div>}
      {active !== "monitor" && !data[active] && <Empty>{busy ? "正在扫描…" : "暂无扫描结果"}</Empty>}
      {active === "clean" && data.clean && <CleanPage data={data.clean} selection={selection} />}
      {active === "uninstall" && data.uninstall && <UninstallPage data={data.uninstall} selection={selection} />}
      {active === "disk" && data.disk && <DiskPage key={data.disk.generation} data={data.disk} />}
      {active === "monitor" && <Suspense fallback={<Empty>加载监控…</Empty>}>
        <MonitorPage running={busy} refresh={refresh} /></Suspense>}
      {active === "startup" && data.startup && <StartupPage data={data.startup} selection={selection}
        clean={() => navigate("clean")} />}
    </main>
    <footer>
      <b aria-live="polite">已选 {items.length} 项</b>
      {(["low","medium","high"] as const).map(r => <Risk key={r} risk={r} count={items.filter(i => i.risk === r).length} />)}
      <div className="totals"><span>实占 <b>{total("allocatedBytes")}</b></span>
        <span>逻辑 <b>{total("logicalBytes")}</b></span></div>
      <div className="spacer" />
      <button className="quiet" disabled={!items.length} onClick={() => setSelected(new Set())}><Eraser />清空勾选</button>
      <button onClick={() => setPanel("quarantine")}><Archive />恢复仓</button>
      <button className="primary" disabled={!items.length} onClick={() => setPanel("confirm")}>
        <ClipboardCheck />核对跨页清单</button>
    </footer>
    {panel === "notices" && <NoticesModal onClose={close} />}
    {panel === "quarantine" && <QuarantineDrawer readOnly={readOnly} onClose={close} />}
    {panel === "confirm" && <ConfirmDrawer items={items} remove={toggle} readOnly={readOnly} onClose={close} />}
  </div>
}

createRoot(document.getElementById("root")!).render(<App />)
