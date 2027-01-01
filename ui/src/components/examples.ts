// SPDX-License-Identifier: GPL-3.0-or-later
import type {
  CandidateItem, CleanScanSnapshot, DiskNode, DiskScanSnapshot, MonitorSnapshot, StartupScanSnapshot, UninstallScanSnapshot,
} from "../types/kleno"

// Browser preview only. These identifiers never reach desktop IPC.
const MB = 1024 ** 2
function size(mb: number) {
  const logicalBytes = Math.round(mb * MB)
  return { logicalBytes, allocatedBytes: Math.ceil(logicalBytes / 4096) * 4096,
    reclaimableBytes: logicalBytes, hardLinkCount: 1, isCloudPlaceholder: false, isReparsePoint: false }
}

export function cleanExample(): CleanScanSnapshot {
  const categories = ["临时文件","浏览器缓存","软件缓存","开发缓存","构建产物","隐私痕迹"]
  const rows: [string, string, number, number, CandidateItem["risk"]][] = [
    ["用户临时文件","系统和应用运行时生成的临时数据",0,834,"low"],
    ["Microsoft Edge","网页图片与脚本缓存",1,624,"low"],
    ["应用缩略图","文件资源管理器的图片预览",2,228,"low"],
    ["npm 缓存","安装依赖时下载的软件包",3,1450,"medium"],
    ["Rust target","本地编译输出，需重新构建",4,2590,"medium"],
    ["最近访问记录","资源管理器中的历史记录",5,1.3,"high"],
    ["Windows Installer","组件修复与卸载所需的文件",2,763,"protected"],
    ["Google Chrome","本地网页资源缓存",1,416,"low"],
    ["Visual Studio Code","扩展与编辑器缓存",2,193,"low"],
    ["Gradle","构建依赖的本地副本",3,904,"medium"],
  ]
  const candidates: CandidateItem[] = rows.map(([displayName, evidence, ,mb,risk], i) => ({
    id: "clean"+i, module:"clean", displayName, displayPath: "C:\\Demo\\" + displayName, risk,
    size: { ...size(mb), reclaimableBytes: risk === "protected" ? 0 : size(mb).logicalBytes },
    selected:false, reversibility: risk === "protected" ? "readOnly" : "quarantine",
    requiresAdmin: i === 6, protectedReason: risk === "protected" ? "系统组件受保护" : null,
    evidence:[evidence], ruleVersion:"v1",
  }))
  return { generation:0, candidates, categories:categories.map((title,i) => {
    const list = candidates.filter((_,j) => rows[j][2] === i)
    return { title, id:["temp","browser","app","packages","build","privacy"][i], candidateIds:list.map(c => c.id), reclaimableBytes:list.reduce((s,c) => s+c.size.reclaimableBytes,0) }
  }) }
}

export function uninstallExample(): UninstallScanSnapshot {
  const apps: UninstallScanSnapshot["apps"] = ["Visual Studio Code","PowerToys","Ubuntu (WSL)","Portable Tools","照片"].map((name,i) => ({
    id:"app"+i, name, publisher:["Microsoft","Microsoft","Canonical",null,"Microsoft"][i],
    version:["1.96","0.86","24.04",null,"2.0"][i], installLocation:"C:\\Demo\\"+name,
    source:(["win32Registry","msi","storeMsix","unregistered","storeMsix"] as const)[i],
    wsl:i === 2 ? "distroData" : "none", size:size([958,482,706,240,135][i]), requiresAdmin:i===1, protectedReason:null,
  }))
  for (const [name,publisher,version,mb] of [
    ["Affinity Photo","Serif","2.5",1280],["Obsidian","Obsidian","1.8",352],
    ["Firefox","Mozilla","134",283],["Blender","Blender Foundation","4.3",864],
    ["VLC media player","VideoLAN","3.0",174],
  ] as const) apps.push({ ...apps[0], id:"app"+apps.length, name, publisher, version,
    installLocation:"C:\\Demo\\"+name, size:size(mb) })
  return { generation:0, apps, leftovers:[{ appId:"app0", candidate:{
    ...cleanExample().candidates[8], module:"uninstall", id:"left0", displayName:"Code 用户缓存",
    displayPath:"C:\\Demo\\AppData\\Code\\Cache", evidence:["目录与产品名匹配","发布商一致"],
  } }, { appId:"app2", candidate:{
    ...cleanExample().candidates[1], module:"uninstall", id:"left2", displayName:"发行版目录",
    displayPath:"C:\\Demo\\Ubuntu", evidence:["与发行版安装位置关联"],
  } }] }
}

export function startupExample(): StartupScanSnapshot {
  const items: StartupScanSnapshot["items"] = ["云盘同步","更新助手","便签","系统维护","邮件"].map((name,i) => ({
    name, id:"start"+i, source:(["hkcuRun","hklmRun","startupFolder","scheduledTask","storeTask"] as const)[i],
    enabled:i!==2, publisher:"Demo", displayCommand:"C:\\Demo\\" + name + ".exe", requiresAdmin:i===1,
    controlState:i===2?"disabledByKleno":i===3?"taskEnabled":i===4?"unknown":"configured", backupId:i===2?"backup2":null, canToggle:i===0,
    protectedReason:i===3 ? "系统维护任务受保护" : null,
  }))
  return { generation:0, items, suggestions:[
    { id:"start0",targetIds:["start0"],title:"按需启动云盘",description:"减少登录时的网络与磁盘活动",risk:"medium",evidence:["同步将延后"] },
    { id:"cache",targetIds:[],title:"检查应用缓存",description:"回收临时文件占用",risk:"low",evidence:[] },
  ] }
}

export function diskExample(): DiskScanSnapshot {
  const nodes: DiskNode[] = []
  const folders = ["Downloads","Documents","Projects","Pictures","Video","Music","Apps","Temp"]
  for (const [index, folder] of folders.entries()) {
    const path = "C:\\Demo\\" + folder
    const files = Array.from({length: 106}, (_,i) => {
      const extension = ["zip","pdf","dll","png","mp4","mp3","exe","bin"][(i + index) % 8]
      const name = folder+"-"+(i+1)+"."+extension
      const s = size((folder.length ** 2) * 8 / (i + 1))
      if (i%3) s.reclaimableBytes = 0
      return { id:name, name, path:path+"\\"+name, parentId:folder, isDirectory:false, canReveal:false, size:s }
    })
    const total = size(0)
    for (const f of files) {
      total.logicalBytes += f.size.logicalBytes
      total.allocatedBytes += f.size.allocatedBytes
      total.reclaimableBytes += f.size.reclaimableBytes
    }
    nodes.push({ name:folder, path, id:folder, isDirectory:true, canReveal:false, parentId:null, size:total }, ...files)
  }
  return { generation:0,nodes,rects:[] }
}

export function monitorExample(): MonitorSnapshot {
  const now = Math.floor(Date.now()/1000)
  const wave = (t: number) => 30 + 11*Math.cos(t/6) + 6*Math.sin(t*2) + 7*Math.sin(t/2)
  return {
    samples:Array.from({length:121}, (_,i) => {
      const t = now - 120 + i
      return { timestampMs:t*1000, cpuPercent:wave(t), memoryUsedBytes:MB*(8100+wave(t/8)*100),
        memoryTotalBytes:MB*16384,diskReadBytesPerSec:MB*wave(t/3),diskWriteBytesPerSec:MB*wave(t)/3,
        networkRxBytesPerSec:MB*wave(t/2)/5,networkTxBytesPerSec:MB*wave(t/4)/8 }
    }),
    processes:["Code","msedge","explorer","SearchHost","RuntimeBroker","dwm","System","Kleno","Notes","Terminal","ShellHost","Search","Cloud","Mail","Clock","TextInputHost","Photos","Music","Settings","Demo"].map((name,i) => ({
      pid:452+i*972,name:name+".exe",cpuPercent:wave(now+i)/(i+3),memoryBytes:MB*(504-i*24),
      executablePath:"C:\\Demo\\"+name+".exe",
    })),
  }
}
