// SPDX-License-Identifier: GPL-3.0-or-later
import { lazy, Suspense, useEffect, useLayoutEffect, useRef, useState } from "react"
import { createRoot } from "react-dom/client"
import { Brand, TopBar, pages, type Page, type PanelName } from "./components/TopBar"
import { NoticesModal, About } from "./components/NoticesModal"
import { ConfirmDrawer } from "./components/ConfirmDrawer"
import { QuarantineDrawer } from "./components/QuarantineDrawer"
import { useSnapshots, type Source } from "./components/useSnapshots"
import { ipc } from "./lib/ipc"
import { SettingsPage, tabs } from "./pages/SettingsPage"
import { SessionContext, type Intent, type Receipt } from "./components/Session"
import { Operation } from "./components/Operation"
import type { Jump } from "./pages/SoftwarePage"
import type { AppInfo, SettingsView } from "./types/kleno"
import { CleanPage } from "./pages/CleanPage"
import { SoftwarePage } from "./pages/SoftwarePage"
import { OptimizePage } from "./pages/OptimizePage"
import { DiskPage } from "./pages/DiskPage"

const MonitorPage = lazy(() => import("./pages/MonitorPage"))
const themes = ["clean","software","optimize","disk","monitor"]
const title = () => [...document.querySelectorAll<HTMLElement>(".page:not([hidden]) h1")].find(h => h.offsetWidth)
function App({initial,host}:{initial?:SettingsView,host?:AppInfo}) {
  const [settings,configure]=useState(initial)
  const [page,setPage] = useState<Page>(initial?tabs[initial.general.startTab]??"清理":"清理")
  const [jump,locate]=useState<Jump>()
  const [target,plan]=useState<Intent>()
  const [receipts,record]=useState<Receipt[]>([])
  const [sample,sampled]=useState<number>()
  const [system,motion]=useState(()=>matchMedia("(prefers-reduced-motion:reduce)").matches)
  const reduced=system||settings?.general.motion==="reduce"
  const [inactive,rest]=useState(!document.hasFocus()||document.hidden)
  const [prior,setPrior] = useState<Page>()
  const [segment,setSegment] = useState<"uninstall"|"startup">("uninstall")
  const [panel,open] = useState<PanelName>()
  const [info,setInfo] = useState<AppInfo|undefined>(host)
  const [detail,setDetail] = useState(false)
  const [returnTo,setReturnTo] = useState(false)
  const { source,selection,invalidate,elapsed } = useSnapshots()
  const clean = source("clean")
  const accepted = useRef<number>(undefined)
  const full = page==="清理" && detail && clean.status !== "busy" && (!panel || accepted.current===clean.version)
  const keyboard = useRef(false)
  const focusBack = useRef<HTMLElement | null>(null)
  const active = page==="清理" ? clean : page==="软件" ? source(segment) :
    page==="优化" ? source("startup","optimize") : page==="分析" ? source("disk") : undefined
  useEffect(()=>{
    if(page==="软件" || page==="分析")active?.run()
    const media=matchMedia("(prefers-reduced-motion:reduce)")
    const update=()=>motion(media.matches)
    function focus(){rest(!document.hasFocus()||document.hidden)}
    media.addEventListener("change",update)
    window.addEventListener("focus",focus)
    window.addEventListener("blur",focus)
    document.addEventListener("visibilitychange",focus)
    return ()=>{
      media.removeEventListener("change",update)
      window.removeEventListener("focus",focus)
      window.removeEventListener("blur",focus)
      document.removeEventListener("visibilitychange",focus)
    }
  },[])
  useEffect(()=>{if(reduced||inactive)setPrior(undefined)},[reduced,inactive])
  async function apply(saved:SettingsView){
    configure(saved)
    invalidate(saved.invalidatedSources)
    if(saved.general.readOnly)selection.clear()
    setInfo(undefined)
    const next=await ipc.getAppInfo().catch(()=>undefined)
    setInfo(next)
    if(next?.policyRevision!==info?.policyRevision && !saved.invalidatedSources.length)invalidate(["all"])
  }
  function save(r:Receipt){
    record(prev=>[r,...prev])
    invalidate(r.report.invalidatedSources)
  }
  useLayoutEffect(() => {
    if (!keyboard.current && !jump) title()?.focus({preventScroll:true})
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
    if(active?.warning)active.dismiss()
    if(page==="软件")locate(undefined)
    if (next!==page) {
      if (page==="清理") setDetail(false)
      keyboard.current = viaKey
      setPrior(reduced||inactive?undefined:page)
      setPage(next)
    }
    if (tab) setSegment(tab)
    const target:Source | undefined = next==="软件" ? tab ?? segment : next==="分析" ? "disk" : undefined
    if (target && !source(target).status) source(target).run()
  }
  function show(p:PanelName) {
    focusBack.current = p==="settings" ? document.querySelector<HTMLElement>(".brand>button") : document.activeElement as HTMLElement
    open(p)
  }
  function close() {
    open(undefined)
    const el = focusBack.current
    if (el && el.offsetWidth && !el.matches(":disabled")) el.focus({preventScroll:true})
    else title()?.focus({preventScroll:true})
  }
  function shortcuts(e:KeyboardEvent) {
    if (e.defaultPrevented || e.isComposing || panel || target || document.querySelector("dialog[open]")) return
    if(e.ctrlKey && e.key===","){e.preventDefault();show("settings");return}
    if(e.key==="Escape" && e.repeat)return
    if (e.ctrlKey && e.key.toLowerCase()==="f") {
      const input = [...document.querySelectorAll<HTMLInputElement>('input[type="search"]')].find(i => i.offsetWidth && !i.closest("[inert]"))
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
  return <SessionContext.Provider value={{info,settings,reduced,plan,invalidate,receipts}}>
    <div data-theme={theme(page)} className={["shell",full?"full":"",reduced?"reduce":"",inactive?"inactive":"",settings?.general.density].join(" ")}>
    {prior && <div className={"sky "+theme(prior)}/>}
    <div key={page} className={"sky "+theme(page)+(prior?" in":"")} onAnimationEnd={() => setPrior(undefined)}/>
    <button className="skip" onClick={() => title()?.focus()}>跳至主内容</button>
    {full?<Brand count={selection.items.length} open={show}/>:<TopBar page={page} count={selection.items.length} go={navigate} open={show}/>}
    <main>
      <div className="page" hidden={page!=="清理"}>
        <CleanPage scan={clean} selection={selection} full={full} setFull={setDetail} confirm={() => show("confirm")}/>
      </div>
      <div className="page" hidden={page!=="软件"}>
        <h1 tabIndex={-1} className="sr">软件</h1>
        <SoftwarePage jump={jump} segment={segment} change={t => navigate("软件",false,t)} selection={selection}
          uninstall={source("uninstall")} startup={source("startup")}/>
      </div>
      <div className="page" hidden={page!=="优化"}>
        <OptimizePage scan={source("startup","optimize")} viewing={returnTo} setViewing={setReturnTo}
          go={(to,ids) => {
            const origin=document.activeElement as HTMLElement
            const snapshot=source("startup").data
            if(ids && snapshot)locate({generation:snapshot.generation,ids,back:()=>{
              navigate("优化")
              requestAnimationFrame(()=>origin.focus({preventScroll:true}))
            }})
            navigate(to,false,to==="软件"?"startup":undefined)
          }}/>
      </div>
      <div className="page" hidden={page!=="分析"}>
        <h1 tabIndex={-1} className="sr">分析</h1>
        <DiskPage scan={source("disk")}/>
      </div>
      {page==="状态" && <div className="page"><h1 tabIndex={-1} className="sr">状态</h1>
        <Suspense fallback={<div className="monitor-page" role="status" aria-label="载入采样视图">
          <div className="metrics">{Array.from({length:8},(_,i)=><div className="metric" key={i}/>)}</div>
        </div>}><MonitorPage covered={panel==="settings"} sample={sampled}/></Suspense></div>}
    </main>
    {panel==="confirm" && <ConfirmDrawer selection={selection} onClose={close}/>}
    {panel==="quarantine" && <QuarantineDrawer onClose={close}/>}
    {panel==="notices" && <NoticesModal onClose={close}/>}
    {panel==="about" && <About info={info} onClose={close}/>}
    {panel==="settings" && <SettingsPage apps={source("uninstall").stale?undefined:source("uninstall").data}
      apply={apply} elapsed={elapsed} sample={sample} onClose={vault=>vault?open("quarantine"):close()}/>}
    {target && <Operation target={target} save={save} onClose={()=>plan(undefined)}
      recovery={()=>{plan(undefined);open("quarantine")}}/>}
  </div></SessionContext.Provider>
}
void Promise.all([ipc.getSettings().catch(()=>undefined),ipc.getAppInfo().catch(()=>undefined)]).then(([initial,host])=>{
  createRoot(document.getElementById("root")!).render(<App initial={initial} host={host}/>)
})
