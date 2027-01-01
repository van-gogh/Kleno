// SPDX-License-Identifier: GPL-3.0-or-later
import { useState } from "react"
import { createRoot } from "react-dom/client"
import { Sidebar } from "./components/Sidebar"
import { TopBar } from "./components/TopBar"
import { NoticesModal } from "./components/NoticesModal"
import { QuarantineDrawer } from "./components/QuarantineDrawer"
import type { ModuleKind } from "./types/kleno"
import { CleanPage } from "./pages/CleanPage"
import { UninstallPage } from "./pages/UninstallPage"
import { DiskPage } from "./pages/DiskPage"
import { MonitorPage } from "./pages/MonitorPage"
import { StartupPage } from "./pages/StartupPage"
import "./styles.css"

const pages = {
  clean: CleanPage,
  uninstall: UninstallPage,
  disk: DiskPage,
  monitor: MonitorPage,
  startup: StartupPage,
}

function App() {
  const [active, setActive] = useState<ModuleKind>("clean")
  const [panel, setPanel] = useState<"notices" | "quarantine" | null>(null)
  const Page = pages[active]
  return <div className="grid min-h-screen grid-cols-[210px_1fr]">
    <Sidebar active={active} onChange={setActive} onQuarantine={() => setPanel("quarantine")} />
    <div>
      <TopBar onNotices={() => setPanel("notices")} />
      <main><Page /></main>
    </div>
    {panel === "notices" && <NoticesModal onClose={() => setPanel(null)} />}
    {panel === "quarantine" && <QuarantineDrawer onClose={() => setPanel(null)} />}
  </div>
}

createRoot(document.getElementById("root")!).render(<App />)
