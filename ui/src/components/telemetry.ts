// SPDX-License-Identifier: GPL-3.0-or-later
import type { TelemetryPoint } from "../types/kleno"

export function mergeSamples(before:TelemetryPoint[], incoming:TelemetryPoint[]) {
  const unique = new Map([...before,...incoming].filter(p => Number.isFinite(p.timestampMs)).map(p => [p.timestampMs,p]))
  const points = [...unique.values()].sort((a,b) => a.timestampMs-b.timestampMs)
  const end = points.at(-1)?.timestampMs ?? 0
  return points.filter(p => p.timestampMs>end-120000).slice(-120)
}

export function series(points:TelemetryPoint[], field:keyof TelemetryPoint) {
  const data:[number,number|null][] = []
  for (const p of points) {
    const last = data.at(-1)
    if (last && p.timestampMs-last[0]>1800) data.push([last[0]+1000,null])
    data.push([p.timestampMs,Number.isFinite(p[field])?p[field]:null])
  }
  return data
}
