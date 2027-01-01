// SPDX-License-Identifier: GPL-3.0-or-later
import { createContext, useContext } from "react"
import type { AppInfo, ItemRef, PlanReview, ExecutionReport, SettingsView } from "../types/kleno"

export type Receipt = { plan:PlanReview, report:ExecutionReport }
export type Intent = { kind:"restore"|"purge"|"rollback", item:ItemRef } |
  { kind:"regular"|"highRisk"|"uninstall", items:ItemRef[] } | { kind:"receipt", receipt:Receipt }
export type Session = {
  info?:AppInfo
  settings?:SettingsView
  reduced:boolean
  plan:(target:Intent)=>void
  invalidate:(sources:string[])=>void
  receipts:Receipt[]
}
export const SessionContext = createContext<Session | null>(null)
export const useSession = () => useContext(SessionContext)!
