// SPDX-License-Identifier: GPL-3.0-or-later
import { useLayoutEffect, useRef } from "react"
import { init, use } from "echarts/core"
import { CanvasRenderer } from "echarts/renderers"
import { LineChart, BarChart } from "echarts/charts"
import { GridComponent } from "echarts/components"
import type { TelemetryPoint } from "../types/kleno"
import { series } from "./telemetry"

use([CanvasRenderer,LineChart,BarChart,GridComponent])
export function Trend({ points,field,color }: {
  points:TelemetryPoint[],field:keyof TelemetryPoint,color:string
}) {
  const ref = useRef<HTMLDivElement>(null)
  const chart = useRef<ReturnType<typeof init>>(null)
  useLayoutEffect(() => {
    const el=ref.current!
    if (!document.createElement("canvas").getContext("2d")) return
    const graph=init(el)
    chart.current=graph
    const observer=new ResizeObserver(() => graph.resize())
    observer.observe(el)
    return () => { observer.disconnect(); graph.dispose() }
  },[])
  useLayoutEffect(() => {
    const cpu=field==="cpuPercent"
    const end=points.at(-1)?.timestampMs ?? 0
    const data=series(cpu?points.slice(-24):points,field)
    chart.current?.setOption({
      animation:false,grid:{top:2,left:0,right:0,bottom:2},
      xAxis:{type:"time",show:false,min:end-(cpu?23500:120000),max:end+(cpu?500:0)},
      yAxis:{type:"value",show:false,min:0,max:cpu?100:undefined},
      series:[{type:cpu?"bar":"line",data,color,silent:true,barMaxWidth:8,
        itemStyle:{borderRadius:[2,2,0,0]},lineStyle:{width:1.6},areaStyle:{opacity:.1},
        showSymbol:true,symbol:"circle",symbolSize:(_:unknown,p:{dataIndex:number}) =>
          data[p.dataIndex-1]?.[1]==null && data[p.dataIndex+1]?.[1]==null?4:0}],
    })
  },[points,field,color])
  return <div aria-hidden="true" className="trend" ref={ref}/>
}
