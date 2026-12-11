import {
  buildRound,
  buildSeedState,
  createReport,
  type CreateReportInput,
  type CreateReportResult,
  type ForensicPageState,
  type ForensicState,
  type PublishedReport,
} from '@/domain/forensic'

// 与业务清单的 localStorage 分开存放，避免覆盖既有模块数据。
const STORAGE_KEY = 'load-timeline:forensic'

function clone<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T
}

let cache: ForensicState | null = null

interface StorageLike {
  getItem(key: string): string | null
  setItem(key: string, value: string): void
}

function resolveStorage(): StorageLike | null {
  if (typeof window !== 'undefined' && window.localStorage) return window.localStorage
  return null
}

function readState(): ForensicState {
  const storage = resolveStorage()
  if (!storage) {
    cache = cache ?? buildSeedState()
    return cache
  }
  const raw = storage.getItem(STORAGE_KEY)
  if (!raw) {
    const seeded = buildSeedState()
    storage.setItem(STORAGE_KEY, JSON.stringify(seeded))
    return seeded
  }
  try {
    return JSON.parse(raw) as ForensicState
  } catch {
    const seeded = buildSeedState()
    storage.setItem(STORAGE_KEY, JSON.stringify(seeded))
    return seeded
  }
}

export function forensicState(): ForensicState {
  if (cache === null) {
    cache = readState()
  }
  return cache
}

function persist(): void {
  if (cache === null) return
  const storage = resolveStorage()
  storage?.setItem(STORAGE_KEY, JSON.stringify(cache))
}

export function resetForensic(): ForensicState {
  cache = buildSeedState()
  persist()
  return clone(cache)
}

export function forensicStorageKey(): string {
  return STORAGE_KEY
}

function findPage(state: ForensicState, pageKey: string): ForensicPageState {
  const page = state.pages.find((item) => item.config.pageKey === pageKey)
  if (!page) throw new Error(`未登记取证页面 ${pageKey}`)
  return page
}

export interface LoadRoundResult {
  ok: boolean
  message: string
  newRequests: number
}

/**
 * 追加一轮真实加载。
 * 连续十轮（计划轮数）实际加载结束后页面关闭，再开报告/下载不会新增请求；
 * 补权后的复核必须显式另开一轮，不受关闭状态限制。
 */
export function loadNextRound(pageKey: string, opts: { reopen?: boolean } = {}): LoadRoundResult {
  const state = forensicState()
  const page = findPage(state, pageKey)
  const completedRounds = state.rounds.filter((round) => round.pageKey === pageKey).length
  if (page.loadingClosed && !opts.reopen) {
    return {
      ok: false,
      message: `「${page.config.pageName}」连续 ${page.config.plannedRounds} 轮实际加载已结束，再开报告或下载不会新增脚本请求；如需复核请显式另开一轮。`,
      newRequests: 0,
    }
  }
  const roundNo = completedRounds + 1
  const observedAt = new Date()
  const round = buildRound(state, pageKey, roundNo, observedAt)
  state.rounds.push(round)
  if (opts.reopen) {
    page.loadingClosed = false
  } else if (roundNo >= page.config.plannedRounds) {
    page.loadingClosed = true
  }
  persist()
  return {
    ok: true,
    message: `第 ${roundNo} 轮加载完成，浏览器实际发出 ${round.requestCount} 笔脚本请求，其中缺证 ${round.missingCount} 笔。`,
    newRequests: round.requestCount,
  }
}

/**
 * 模拟另一环境补权：为指定入口补上 Timing-Allow-Origin。
 * 只影响此后另开的轮次；已出具报告的证据快照不会被改写。
 */
export function grantTimingPermission(pageKey: string, entranceKey: string): { ok: boolean; message: string } {
  const state = forensicState()
  const page = findPage(state, pageKey)
  const entrance = page.config.entrances.find((item) => item.entranceKey === entranceKey)
  if (!entrance) return { ok: false, message: `页面 ${page.config.pageName} 下没有入口 ${entranceKey}` }
  entrance.timingAllowed = true
  entrance.taoHeader = 'Timing-Allow-Origin: *（已补权）'
  persist()
  return { ok: true, message: `「${entrance.entranceName}」已在另一环境补齐详细计时权限，下一轮加载将取得可信计时。` }
}

export function issueReport(input: CreateReportInput): CreateReportResult {
  const state = forensicState()
  const result = createReport(state, input)
  if (result.ok && result.report) {
    state.reports.push(result.report)
    persist()
  }
  return result
}

export function listReports(): PublishedReport[] {
  return [...forensicState().reports].sort((a, b) => b.id - a.id)
}

export function getReport(reportId: number): PublishedReport | undefined {
  return forensicState().reports.find((report) => report.id === reportId)
}
