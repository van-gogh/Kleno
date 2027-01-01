// SPDX-License-Identifier: GPL-3.0-or-later
import { lazy, Suspense, useEffect, useLayoutEffect, useRef, useState } from "react"
import { createRoot } from "react-dom/client"
import { TopBar, pages, type Page, type PanelName } from "./components/TopBar"
import { NoticesModal, About } from "./components/NoticesModal"
import { ConfirmDrawer } from "./components/ConfirmDrawer"
import { QuarantineDrawer } from "./components/QuarantineDrawer"
import { useSnapshots, type Source } from "./components/useSnapshots"
import { ipc } from "./lib/ipc"
import type { AppInfo } from "./types/kleno"
import { CleanPage } from "./pages/CleanPage"
import { SoftwarePage } from "./pages/SoftwarePage"
import { OptimizePage } from "./pages/OptimizePage"
import { DiskPage } from "./pages/DiskPage"

const MonitorPage = lazy(() => import("./pages/MonitorPage"))
const themes = ["clean","software","optimize","disk","monitor"]
const title = () => [...document.querySelectorAll<HTMLElement>(".page:not([hidden]) h1")].find(h => h.offsetWidth)
function App() {
  const [page,setPage] = useState<Page>("清理")
  const [prior,setPrior] = useState<Page>()
  const [segment,setSegment] = useState<"uninstall"|"startup">("uninstall")
  const [panel,open] = useState<PanelName>()
  const [info,setInfo] = useState<AppInfo>()
  const [detail,setDetail] = useState(false)
  const [returnTo,setReturnTo] = useState(false)
  const { source,selection } = useSnapshots()
  const clean = source("clean")
  const accepted = useRef<number>(undefined)
  const full = page==="清理" && detail && clean.status !== "busy" && (!panel || accepted.current===clean.version)
  const keyboard = useRef(false)
  const focusBack = useRef<HTMLElement | null>(null)
  const active = page==="清理" ? clean : page==="软件" ? source(segment) :
    page==="优化" ? source("startup","optimize") : page==="分析" ? source("disk") : undefined
  useEffect(() => { void ipc.getAppInfo().then(setInfo,() => setInfo(undefined)) },[])
  useLayoutEffect(() => {
    if (!keyboard.current) title()?.focus()
    keyboard.current = false
  },[page])
  useEffect(() => {
    if (panel || page!=="清理" || clean.status!=="done" || accepted.current===clean.version) return
    accepted.current = clean.version
    setDetail(true)
  },[clean.version,clean.status,panel,page])
  function navigate(next:Page,viaKey=false,tab?:typeof segment) {
    if (page===next && (!tab || tab===segment)) return
    active?.stop()
    if (next!==page) {
      if (page==="清理") setDetail(false)
      keyboard.current = viaKey
      setPrior(page)
      setPage(next)
    }
    if (tab) setSegment(tab)
    const target:Source | undefined = next==="软件" ? tab ?? segment : next==="分析" ? "disk" : undefined
    if (target && !source(target).status) source(target).run()
  }
  function show(p:PanelName) {
    focusBack.current = document.activeElement as HTMLElement
    open(p)
  }
  function close() {
    open(undefined)
    const el = focusBack.current
    if (el && el.offsetWidth && !el.matches(":disabled")) el.focus()
    else title()?.focus()
  }
  function shortcuts(e:KeyboardEvent) {
    if (e.defaultPrevented || e.isComposing || panel) return
    if (e.ctrlKey && e.key.toLowerCase()==="f") {
      const input = [...document.querySelectorAll<HTMLInputElement>('input[type="search"]')].find(i => i.offsetWidth)
      if (input) { e.preventDefault(); input.select() }
    }
    if (e.key!=="Escape") return
    const log = document.querySelector<HTMLDetailsElement>(".page:not([hidden]) details[open]:not(.choice)")
    if (log) { log.open=false; log.querySelector("summary")?.focus(); return }
    const drop = document.querySelector<HTMLDetailsElement>("details.choice[open]")
    if (drop) { drop.open=false; drop.querySelector("summary")?.focus(); return }
    if (active?.status==="busy") { active.stop(); return }
    const inline = [...document.querySelectorAll<HTMLButtonElement>('[data-detail][aria-expanded="true"]')]
      .find(el => el.offsetWidth)
    if (inline) { inline.click(); inline.focus(); return }
    if (full) setDetail(false)
  }
  useEffect(() => {
    // A second pointer press during the stage swap can leave focus on the document.
    window.addEventListener("keydown",shortcuts)
    return () => window.removeEventListener("keydown",shortcuts)
  })
  const theme = (p:Page) => themes[pages.indexOf(p)]
  return <div className={"shell"+(full?" full":"")}>
    {prior && <div className={"sky "+theme(prior)}/>}
    <div key={page} className={"sky "+theme(page)+(prior?" in":"")} onAnimationEnd={() => setPrior(undefined)}/>
    <button className="skip" onClick={() => title()?.focus()}>跳至主内容</button>
    {!full && <TopBar page={page} count={selection.items.length} go={navigate} open={show}/>}
    <main>
      <div className="page" hidden={page!=="清理"}>
        <CleanPage scan={clean} selection={selection} full={full} setFull={setDetail} confirm={() => show("confirm")}/>
      </div>
      <div className="page" hidden={page!=="软件"}>
        <h1 tabIndex={-1} className="sr">软件</h1>
        <SoftwarePage segment={segment} change={t => navigate("软件",false,t)} selection={selection}
          uninstall={source("uninstall")} startup={source("startup")}/>
      </div>
      <div className="page" hidden={page!=="优化"}>
        <OptimizePage scan={source("startup","optimize")} viewing={returnTo} setViewing={setReturnTo}
          go={to => navigate(to,false,to==="软件"?"startup":undefined)}/>
      </div>
      <div className="page" hidden={page!=="分析"}>
        <h1 tabIndex={-1} className="sr">分析</h1>
        <DiskPage scan={source("disk")}/>
      </div>
      {page==="状态" && <div className="page"><h1 tabIndex={-1} className="sr">状态</h1>
        <Suspense fallback={<p role="status">载入采样视图…</p>}><MonitorPage/></Suspense></div>}
    </main>
    {panel==="confirm" && <ConfirmDrawer selection={selection} onClose={close}/>}
    {panel==="quarantine" && <QuarantineDrawer onClose={close}/>}
    {panel==="notices" && <NoticesModal onClose={close}/>}
    {panel==="about" && <About info={info} onClose={close}/>}
  </div>
}
createRoot(document.getElementById("root")!).render(<App/>)
