/**
 * 浏览器资源计时取证（Resource Timing 取证）领域逻辑。
 *
 * 建模 PerformanceResourceTiming 的关键事实：
 * - 跨源脚本若没有 Timing-Allow-Origin 授权，资源本身可以加载成功（HTTP 200），
 *   但 responseStart、transferSize 等详细计时字段被浏览器清零且不可核实，
 *   这类「缺证零」不得计入详细计时统计。
 * - 同源或已授权跨源请求取得完整计时，其中真实测到的 0（例如连接复用导致
 *   secureConnectionStart=0、304 缓存导致 transferSize=0）属于「实测零」，照常计入统计。
 * - 缺证请求仍然是浏览器实际发出的请求，必须计入实际请求数，
 *   但不能仅凭该轮加载成功就给出详细计时通过结论。
 * 本文件全部为纯函数，持久化由 data/forensic-store.ts 负责。
 */

// ========== 计时字段 ==========

export type TimingFieldKey =
  | 'domainLookupStart'
  | 'domainLookupEnd'
  | 'connectStart'
  | 'connectEnd'
  | 'secureConnectionStart'
  | 'requestStart'
  | 'responseStart'
  | 'responseEnd'
  | 'transferSize'
  | 'encodedBodySize'
  | 'decodedBodySize'
  | 'duration'

export const TIMING_FIELDS: { key: TimingFieldKey; label: string; unit: string }[] = [
  { key: 'domainLookupStart', label: 'DNS查询起点', unit: 'ms' },
  { key: 'domainLookupEnd', label: 'DNS查询终点', unit: 'ms' },
  { key: 'connectStart', label: 'TCP起点', unit: 'ms' },
  { key: 'connectEnd', label: 'TCP终点', unit: 'ms' },
  { key: 'secureConnectionStart', label: 'TLS起点', unit: 'ms' },
  { key: 'requestStart', label: '请求起点', unit: 'ms' },
  { key: 'responseStart', label: '响应起始', unit: 'ms' },
  { key: 'responseEnd', label: '响应终点', unit: 'ms' },
  { key: 'transferSize', label: '传输量', unit: '字节' },
  { key: 'encodedBodySize', label: '编码体积', unit: '字节' },
  { key: 'decodedBodySize', label: '解码体积', unit: '字节' },
  { key: 'duration', label: '总耗时', unit: 'ms' },
]

export const ALL_TIMING_KEYS: TimingFieldKey[] = TIMING_FIELDS.map((item) => item.key)

const FIELD_LABEL_MAP: Record<TimingFieldKey, string> = Object.fromEntries(
  TIMING_FIELDS.map((item) => [item.key, item.label]),
) as Record<TimingFieldKey, string>

export function fieldLabel(key: TimingFieldKey): string {
  return FIELD_LABEL_MAP[key] ?? key
}

// ========== 证据与轮次 ==========

export interface TimingEvidence {
  /** 证据编号，例如 RT-0001 */
  evidenceRef: string
  id: number
  roundNo: number
  pageKey: string
  pageName: string
  entranceKey: string
  entranceName: string
  scriptName: string
  scriptUrl: string
  initiatorType: 'script'
  crossOrigin: boolean
  /** 资源本身是否加载成功（与计时权限相互独立） */
  loadOk: boolean
  httpStatus: number
  /** 浏览器是否给出该请求的详细计时权限（同源或 Timing-Allow-Origin 放行） */
  timingAllowed: boolean
  /** 请求开始时刻（相对观察起点，毫秒），无计时权限时浏览器仍暴露 startTime，可用于核对时序 */
  startTimeMs: number
  /** 详细计时字段；无权限时为空对象，对应字段在浏览器里表现为 0 但不可核实 */
  timing: Partial<Record<TimingFieldKey, number>>
  /** 缺证字段：无权限时为全部计时字段 */
  missingFields: TimingFieldKey[]
  observedAt: string
  note: string
}

export interface ForensicRound {
  id: number
  roundNo: number
  pageKey: string
  pageName: string
  observedAt: string
  requestCount: number
  evidencedCount: number
  missingCount: number
  evidences: TimingEvidence[]
}

export interface ForensicScriptConfig {
  scriptName: string
  scriptUrl: string
  crossOrigin: boolean
}

export interface ForensicEntranceConfig {
  entranceKey: string
  entranceName: string
  origin: string
  timingAllowed: boolean
  taoHeader: string
  scripts: ForensicScriptConfig[]
}

export interface ForensicPageConfig {
  pageKey: string
  pageName: string
  plannedRounds: number
  scriptsPerRound: number
  entrances: ForensicEntranceConfig[]
}

export interface ForensicPageState {
  config: ForensicPageConfig
  /** 连续加载是否已结束；结束后再开报告/下载都不得新增脚本请求 */
  loadingClosed: boolean
  /** 连续加载结束后新增的脚本请求数，按规则恒为 0 */
  newRequestsAfterClose: number
}

export type ReportStatus = '已发布' | '保留中'
export type ReportVerdict = '可复核通过' | '限定范围通过' | '证据不足不予通过'

export interface MissingFieldSummaryItem {
  evidenceRef: string
  pageName: string
  entranceName: string
  scriptUrl: string
  missingFields: string[]
}

export interface PublishedReport {
  id: number
  reportNo: string
  title: string
  status: ReportStatus
  verdict: ReportVerdict
  publishedAt: string
  pageKeys: string[]
  entranceKeys: string[]
  /** 报告覆盖的轮次访问 id（按原访问固化）；为空表示覆盖全部轮次 */
  roundIds: number[]
  roundSummary: string
  totalRequests: number
  evidencedRequests: number
  missingRequests: number
  conclusion: string
  scopeNote: string
  /** 发布时刻的逐入口覆盖结论 */
  coverage: EntranceCoverage[]
  /** 原访问证据快照：报告出具后权限再变化，旧报告仍按这份快照复核 */
  evidenceSnapshot: TimingEvidence[]
  missingFieldSummary: MissingFieldSummaryItem[]
}

export interface ForensicState {
  version: 1
  pages: ForensicPageState[]
  rounds: ForensicRound[]
  reports: PublishedReport[]
  counters: { round: number; evidence: number; report: number }
}

// ========== 实测零 / 缺证零判定 ==========

/** 有计时权限且字段真实测到 0：实测零，可计入统计。 */
export function isMeasuredZero(evidence: TimingEvidence, key: TimingFieldKey): boolean {
  return evidence.timingAllowed && Object.prototype.hasOwnProperty.call(evidence.timing, key) && evidence.timing[key] === 0
}

/** 无详细计时权限，浏览器把字段清零：缺证零，不可核实，不得计入统计。 */
export function isUnverifiableZero(evidence: TimingEvidence, key: TimingFieldKey): boolean {
  return !evidence.timingAllowed && evidence.missingFields.includes(key)
}

/** 展示用值：缺证字段返回 null，由界面标注「0（无权限，不可核实）」。 */
export function displayValue(evidence: TimingEvidence, key: TimingFieldKey): number | null {
  if (!evidence.timingAllowed) return null
  return evidence.timing[key] ?? null
}

// ========== 统计（只含有证请求，实测零计入，缺证零排除） ==========

export interface VerifiedTimingStats {
  /** 纳入统计的有证请求数；缺证请求一律不纳入 */
  sampleCount: number
  avgDnsMs: number
  avgConnectMs: number
  avgTtfbMs: number
  avgDurationMs: number
  totalTransferSize: number
  /** 有证请求中实测为 0 的字段次数（实测零仍被计入） */
  measuredZeroCount: number
  /** 被排除的缺证零字段次数 */
  excludedUnverifiableZeroCount: number
}

export function summarizeTiming(evidences: TimingEvidence[]): VerifiedTimingStats {
  const empty: VerifiedTimingStats = {
    sampleCount: 0,
    avgDnsMs: 0,
    avgConnectMs: 0,
    avgTtfbMs: 0,
    avgDurationMs: 0,
    totalTransferSize: 0,
    measuredZeroCount: 0,
    excludedUnverifiableZeroCount: 0,
  }
  const verified = evidences.filter((item) => item.timingAllowed)
  if (verified.length === 0) {
    empty.excludedUnverifiableZeroCount = evidences.reduce(
      (sum, item) => sum + (item.timingAllowed ? 0 : item.missingFields.length),
      0,
    )
    return empty
  }
  let dnsSum = 0
  let connectSum = 0
  let ttfbSum = 0
  let durationSum = 0
  let transferSum = 0
  let measuredZeroCount = 0
  for (const evidence of verified) {
    const t = evidence.timing
    dnsSum += (t.domainLookupEnd ?? 0) - (t.domainLookupStart ?? 0)
    connectSum += (t.connectEnd ?? 0) - (t.connectStart ?? 0)
    ttfbSum += (t.responseStart ?? 0) - (t.requestStart ?? 0)
    durationSum += t.duration ?? 0
    transferSum += t.transferSize ?? 0
    for (const key of ALL_TIMING_KEYS) {
      if (isMeasuredZero(evidence, key)) measuredZeroCount += 1
    }
  }
  const round2 = (value: number) => Math.round(value * 100) / 100
  return {
    sampleCount: verified.length,
    avgDnsMs: round2(dnsSum / verified.length),
    avgConnectMs: round2(connectSum / verified.length),
    avgTtfbMs: round2(ttfbSum / verified.length),
    avgDurationMs: round2(durationSum / verified.length),
    totalTransferSize: transferSum,
    measuredZeroCount,
    excludedUnverifiableZeroCount: evidences.reduce(
      (sum, item) => sum + (item.timingAllowed ? 0 : item.missingFields.length),
      0,
    ),
  }
}

// ========== 入口覆盖 ==========

export interface EntranceCoverage {
  pageKey: string
  pageName: string
  entranceKey: string
  entranceName: string
  /** 实际请求数：缺证请求同样计入 */
  totalRequests: number
  /** 取得可信详细计时的请求数 */
  evidencedRequests: number
  /** 缺详细计时证据的请求数 */
  missingRequests: number
  coveragePercent: number
  /** 该入口全部实际请求都有证才可复核通过；只要有一条缺证就不能通过 */
  pass: boolean
  stats: VerifiedTimingStats
}

export function evidencesOfEntrance(state: ForensicState, entranceKey: string): TimingEvidence[] {
  const result: TimingEvidence[] = []
  for (const round of state.rounds) {
    for (const evidence of round.evidences) {
      if (evidence.entranceKey === entranceKey) result.push(evidence)
    }
  }
  return result
}

export interface CoverageScope {
  entranceKeys: string[]
  /** 限定轮次访问；不传则覆盖全部轮次 */
  roundIds?: number[]
}

/** 在指定证据集合上计算逐入口覆盖，便于报告按原访问复核。 */
export function buildCoverageFromEvidences(evidences: TimingEvidence[], state: ForensicState): EntranceCoverage[] {
  const grouped = new Map<string, TimingEvidence[]>()
  for (const evidence of evidences) {
    const list = grouped.get(evidence.entranceKey) ?? []
    list.push(evidence)
    grouped.set(evidence.entranceKey, list)
  }
  const result: EntranceCoverage[] = []
  for (const page of state.pages) {
    for (const entrance of page.config.entrances) {
      const list = grouped.get(entrance.entranceKey)
      if (!list) continue
      const missing = list.filter((item) => !item.timingAllowed).length
      const total = list.length
      result.push({
        pageKey: page.config.pageKey,
        pageName: page.config.pageName,
        entranceKey: entrance.entranceKey,
        entranceName: entrance.entranceName,
        totalRequests: total,
        evidencedRequests: total - missing,
        missingRequests: missing,
        coveragePercent: total === 0 ? 0 : Math.round(((total - missing) / total) * 1000) / 10,
        pass: total > 0 && missing === 0,
        stats: summarizeTiming(list),
      })
    }
  }
  return result
}

export function buildCoverage(state: ForensicState, entranceKeys?: string[], roundIds?: number[]): EntranceCoverage[] {
  const roundIdSet = roundIds && roundIds.length > 0 ? new Set(roundIds) : null
  const scoped: TimingEvidence[] = []
  for (const round of state.rounds) {
    if (roundIdSet && !roundIdSet.has(round.id)) continue
    for (const evidence of round.evidences) {
      if (entranceKeys && !entranceKeys.includes(evidence.entranceKey)) continue
      scoped.push(evidence)
    }
  }
  return buildCoverageFromEvidences(scoped, state)
}

export interface PageSummary {
  pageKey: string
  pageName: string
  loadingClosed: boolean
  plannedRounds: number
  actualRounds: number
  totalRequests: number
  evidencedRequests: number
  missingRequests: number
  newRequestsAfterClose: number
}

export function summarizePages(state: ForensicState): PageSummary[] {
  return state.pages.map((page) => {
    const rounds = state.rounds.filter((round) => round.pageKey === page.config.pageKey)
    const total = rounds.reduce((sum, round) => sum + round.requestCount, 0)
    const missing = rounds.reduce((sum, round) => sum + round.missingCount, 0)
    return {
      pageKey: page.config.pageKey,
      pageName: page.config.pageName,
      loadingClosed: page.loadingClosed,
      plannedRounds: page.config.plannedRounds,
      actualRounds: rounds.length,
      totalRequests: total,
      evidencedRequests: total - missing,
      missingRequests: missing,
      newRequestsAfterClose: page.newRequestsAfterClose,
    }
  })
}

// ========== 报告发布规则 ==========

export interface ReportDraftResult {
  ok: boolean
  message: string
  coverage: EntranceCoverage[]
  blockedEntrances: EntranceCoverage[]
}

/** 发布前校验：选定范围内只要有入口存在缺证请求，就禁止把该范围整体标记为通过。 */
export function evaluatePublishScope(state: ForensicState, scope: CoverageScope): ReportDraftResult {
  if (scope.entranceKeys.length === 0) {
    return { ok: false, message: '请先选择需要出具结论的入口（脚本证据范围）', coverage: [], blockedEntrances: [] }
  }
  const coverage = buildCoverage(state, scope.entranceKeys, scope.roundIds)
  const scopeTotal = coverage.reduce((sum, item) => sum + item.totalRequests, 0)
  if (scopeTotal === 0) {
    return { ok: false, message: '选定范围在该原访问下没有任何实际请求，无法出具结论。', coverage, blockedEntrances: [] }
  }
  const blocked = coverage.filter((item) => !item.pass)
  if (blocked.length > 0) {
    const names = blocked.map((item) => `${item.pageName}·${item.entranceName}（缺证${item.missingRequests}笔）`).join('、')
    return {
      ok: false,
      message: `不能把缺证入口与已证实入口一起显示为已通过：${names}。可缩小范围只发布已证实入口，或保留材料待补测后另开一轮。`,
      coverage,
      blockedEntrances: blocked,
    }
  }
  return { ok: true, message: '选定范围内每笔请求均有可信详细计时，可出具可复核结论。', coverage, blockedEntrances: [] }
}

export interface CreateReportInput {
  title: string
  entranceKeys: string[]
  /** 限定原访问轮次；空数组表示选定入口的全部轮次 */
  roundIds: number[]
  mode: 'publish' | 'hold'
}

export interface CreateReportResult {
  ok: boolean
  message: string
  report?: PublishedReport
}

export function createReport(state: ForensicState, input: CreateReportInput): CreateReportResult {
  const roundIdSet = input.roundIds.length > 0 ? new Set(input.roundIds) : null
  const selectedRefs = new Set(input.entranceKeys)
  const snapshot: TimingEvidence[] = []
  for (const round of [...state.rounds].sort((a, b) => a.roundNo - b.roundNo || a.id - b.id)) {
    if (roundIdSet && !roundIdSet.has(round.id)) continue
    for (const evidence of round.evidences) {
      if (selectedRefs.has(evidence.entranceKey)) snapshot.push(structuredCloneLike(evidence))
    }
  }
  const selectedCoverage = buildCoverageFromEvidences(snapshot, state)
  const missingSummary: MissingFieldSummaryItem[] = snapshot
    .filter((item) => !item.timingAllowed)
    .map((item) => ({
      evidenceRef: item.evidenceRef,
      pageName: item.pageName,
      entranceName: item.entranceName,
      scriptUrl: item.scriptUrl,
      missingFields: item.missingFields.map(fieldLabel),
    }))

  const total = snapshot.length
  const missing = snapshot.filter((item) => !item.timingAllowed).length
  if (total === 0) {
    return { ok: false, message: '选定入口与轮次范围内没有任何实际请求，没有可发布或可保留的材料。' }
  }
  const pageKeys = Array.from(new Set(selectedCoverage.map((item) => item.pageKey)))
  const roundIds = Array.from(new Set(snapshot.map((item) => item.roundNo))).sort((a, b) => a - b)
  const roundSummary = roundIds.length ? `第 ${roundIds[0]}–${roundIds[roundIds.length - 1]} 轮` : '无轮次'

  // 范围说明：同页面未纳入的入口或轮次要显式列出，防止读者误以为整页都已通过。
  const excluded: string[] = []
  for (const page of state.pages) {
    if (!pageKeys.includes(page.config.pageKey)) continue
    for (const entrance of page.config.entrances) {
      if (!selectedRefs.has(entrance.entranceKey)) {
        excluded.push(`${page.config.pageName}·${entrance.entranceName}`)
      }
    }
  }
  const excludedRounds: string[] = []
  if (roundIdSet) {
    for (const round of state.rounds) {
      if (!roundIdSet.has(round.id) && round.evidences.some((item) => selectedRefs.has(item.entranceKey))) {
        excludedRounds.push(`${round.pageName}第${round.roundNo}轮`)
      }
    }
  }
  const scopeParts: string[] = []
  if (excluded.length > 0) scopeParts.push(`未覆盖入口：${excluded.join('、')}`)
  if (excludedRounds.length > 0) scopeParts.push(`未覆盖原访问：${excludedRounds.join('、')}`)
  const scopeNote =
    scopeParts.length > 0
      ? `本报告结论仅覆盖选定入口与轮次，${scopeParts.join('；')}；未覆盖部分不得援引本报告的通过结论。`
      : '本报告覆盖选定入口的全部实际请求。'

  state.counters.report += 1
  const id = state.counters.report
  const reportNo = `FR-${String(id).padStart(4, '0')}`

  if (input.mode === 'publish') {
    const check = evaluatePublishScope(state, { entranceKeys: input.entranceKeys, roundIds: input.roundIds })
    if (!check.ok) {
      return { ok: false, message: check.message }
    }
    const narrow = excluded.length > 0 || excludedRounds.length > 0
    const verdict: ReportVerdict = narrow ? '限定范围通过' : '可复核通过'
    const conclusion =
      narrow
        ? `选定 ${selectedCoverage.length} 个入口的 ${total} 笔实际请求逐笔具备可信详细计时，限定范围内可复核通过；范围外部分不在本报告内。`
        : `选定 ${selectedCoverage.length} 个入口共 ${total} 笔实际请求逐笔具备可信详细计时，可复核通过。`
    return {
      ok: true,
      message: '报告已发布，证据快照已固化，后续权限变化不影响本报告。',
      report: {
        id,
        reportNo,
        title: input.title,
        status: '已发布',
        verdict,
        publishedAt: new Date().toISOString(),
        pageKeys,
        entranceKeys: [...input.entranceKeys],
        roundIds: input.roundIds ? [...input.roundIds] : [],
        roundSummary,
        totalRequests: total,
        evidencedRequests: total - missing,
        missingRequests: missing,
        conclusion,
        scopeNote,
        coverage: selectedCoverage,
        evidenceSnapshot: snapshot,
        missingFieldSummary: missingSummary,
      },
    }
  }

  // 保留材料：不产出通过结论，等待补测后另开一轮再发。
  return {
    ok: true,
    message: '材料已保留为待补测状态，未出具任何通过结论；补测完成后可另行发布。',
    report: {
      id,
      reportNo,
      title: input.title,
      status: '保留中',
      verdict: '证据不足不予通过',
      publishedAt: new Date().toISOString(),
      pageKeys,
      entranceKeys: [...input.entranceKeys],
      roundIds: input.roundIds ? [...input.roundIds] : [],
      roundSummary,
      totalRequests: total,
      evidencedRequests: total - missing,
      missingRequests: missing,
      conclusion: `范围内 ${total} 笔实际请求中有 ${missing} 笔缺少详细计时证据，暂不出具通过结论，待补齐 Timing-Allow-Origin 权限后另开一轮复核。`,
      scopeNote,
      coverage: selectedCoverage,
      evidenceSnapshot: snapshot,
      missingFieldSummary: missingSummary,
    },
  }
}

// 结构化克隆的兼容写法（证据均为可 JSON 序列化的数据）。
function structuredCloneLike<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T
}

// ========== CSV 导出（缺证项必须逐笔可见） ==========

function csvCell(value: unknown): string {
  const text = value === null || value === undefined ? '' : String(value)
  const safe = /^[=+@-]/.test(text) ? `'${text}` : text
  return `"${safe.replace(/"/g, '""')}"`
}

const CSV_BASE_COLUMNS = [
  '证据编号', '轮次', '页面', '入口', '脚本名称', '请求URL', '跨源', '加载结果', 'HTTP状态',
  '详细计时权限', '开始时刻(ms)', '零值是否可核实', '缺失字段', '观测时刻', '附注',
]

export function evidenceCsv(evidences: TimingEvidence[]): string {
  const header = [...CSV_BASE_COLUMNS, ...TIMING_FIELDS.map((item) => `${item.label}(${item.unit})`)]
  const lines = [header.map(csvCell).join(',')]
  const sorted = [...evidences].sort((a, b) => a.roundNo - b.roundNo || a.startTimeMs - b.startTimeMs || a.id - b.id)
  for (const evidence of sorted) {
    const base = [
      evidence.evidenceRef,
      evidence.roundNo,
      evidence.pageName,
      evidence.entranceName,
      evidence.scriptName,
      evidence.scriptUrl,
      evidence.crossOrigin ? '是' : '否',
      evidence.loadOk ? '成功' : '失败',
      evidence.httpStatus,
      evidence.timingAllowed ? '是' : '否',
      evidence.startTimeMs,
      evidence.timingAllowed ? '是' : '否（浏览器清零，缺证零不可核实）',
      evidence.missingFields.map(fieldLabel).join('|'),
      evidence.observedAt,
      evidence.note,
    ]
    const timingValues = ALL_TIMING_KEYS.map((key) => {
      if (evidence.timingAllowed) return evidence.timing[key] ?? ''
      // 与浏览器表现保持一致：无权限字段为 0，但通过「详细计时权限/零值是否可核实/缺失字段」三列标明不可核实
      return 0
    })
    lines.push([...base, ...timingValues].map(csvCell).join(','))
  }
  return `﻿${lines.join('\n')}`
}

export function coverageCsv(coverages: EntranceCoverage[]): string {
  const header = [
    '页面', '入口', '实际请求数', '有证请求数', '缺证请求数', '证据覆盖率(%)', '逐入口结论',
    '统计样本数(仅有证)', 'DNS均值(ms)', 'TCP均值(ms)', 'TTFB均值(ms)', '总耗时均值(ms)',
    '传输量合计(字节)', '实测零字段次数', '排除的缺证零字段次数',
  ]
  const lines = [header.map(csvCell).join(',')]
  for (const item of coverages) {
    lines.push([
      item.pageName,
      item.entranceName,
      item.totalRequests,
      item.evidencedRequests,
      item.missingRequests,
      item.coveragePercent,
      item.pass ? '可复核通过' : '证据不足不予通过',
      item.stats.sampleCount,
      item.stats.avgDnsMs,
      item.stats.avgConnectMs,
      item.stats.avgTtfbMs,
      item.stats.avgDurationMs,
      item.stats.totalTransferSize,
      item.stats.measuredZeroCount,
      item.stats.excludedUnverifiableZeroCount,
    ].map(csvCell).join(','))
  }
  return `﻿${lines.join('\n')}`
}

// ========== 场景播种：连续十轮 × 三份脚本 + 多来源复核 ==========

const BASE_TIME = Date.parse('2026-12-11T09:00:00.000Z')

function buildAllowedTiming(roundNo: number, offsetMs: number, variant: number): {
  timing: Partial<Record<TimingFieldKey, number>>
  note: string
} {
  const dns = 6 + ((roundNo * 3 + variant) % 11)
  const connect = 10 + ((roundNo * 5 + variant) % 14)
  const tls = roundNo === 1 ? 18 + (variant % 6) : 0 // 后续轮次连接复用，TLS 起点实测为 0
  const requestStart = offsetMs + 4
  const responseStart = requestStart + 24 + ((roundNo * 7 + variant) % 30)
  const responseEnd = responseStart + 6 + (variant % 5)
  const duration = responseEnd - offsetMs
  // 第 7 轮同源入口安排一次 304：传输量实测为 0，属于有证实测零。
  const cached = variant === 0 && roundNo === 7
  const transferSize = cached ? 0 : 2048 + ((roundNo * 137 + variant * 509) % 6144)
  const encodedBodySize = cached ? 0 : transferSize - 128
  const decodedBodySize = cached ? 0 : encodedBodySize + 256
  return {
    timing: {
      domainLookupStart: offsetMs,
      domainLookupEnd: offsetMs + dns,
      connectStart: offsetMs + dns,
      connectEnd: offsetMs + dns + connect,
      secureConnectionStart: tls === 0 ? 0 : offsetMs + dns + 2,
      requestStart,
      responseStart,
      responseEnd,
      transferSize,
      encodedBodySize,
      decodedBodySize,
      duration,
    },
    note: cached
      ? '命中缓存(304)，传输量与体积实测为0，属有证实测零，照常计入统计'
      : tls === 0
        ? '连接复用，TLS起点实测为0（有证实测零）'
        : '同源/已授权跨源，详细计时完整',
  }
}

export function buildSeedState(): ForensicState {
  const pages: ForensicPageState[] = [
    {
      config: {
        pageKey: 'page-dns',
        pageName: 'DNS解析清单页',
        plannedRounds: 10,
        scriptsPerRound: 3,
        entrances: [
          {
            entranceKey: 'dns-origin',
            entranceName: '甲入口·同源脚本',
            origin: 'https://workbench.local',
            timingAllowed: true,
            taoHeader: '(同源，天然有权限)',
            scripts: [{ scriptName: 'dns-observer-a.js', scriptUrl: '/assets/forensic/dns-observer-a.js', crossOrigin: false }],
          },
          {
            entranceKey: 'dns-cdn',
            entranceName: '乙入口·跨源CDN脚本',
            origin: 'https://cdn.forensic.example.net',
            timingAllowed: false,
            taoHeader: '未返回 Timing-Allow-Origin',
            scripts: [{ scriptName: 'dns-observer-b.js', scriptUrl: 'https://cdn.forensic.example.net/dns-observer-b.js', crossOrigin: true }],
          },
          {
            entranceKey: 'dns-metrics',
            entranceName: '丙入口·已授权跨源脚本',
            origin: 'https://metrics.forensic.example.org',
            timingAllowed: true,
            taoHeader: 'Timing-Allow-Origin: *',
            scripts: [{ scriptName: 'dns-observer-c.js', scriptUrl: 'https://metrics.forensic.example.org/dns-observer-c.js', crossOrigin: true }],
          },
        ],
      },
      loadingClosed: true,
      newRequestsAfterClose: 0,
    },
    {
      config: {
        pageKey: 'page-review',
        pageName: '多来源复核页',
        plannedRounds: 1,
        scriptsPerRound: 3,
        entrances: [
          {
            entranceKey: 'rv-alpha',
            entranceName: '甲入口·可信计时来源',
            origin: 'https://workbench.local',
            timingAllowed: true,
            taoHeader: '(同源，天然有权限)',
            scripts: [
              { scriptName: 'rv-alpha.js', scriptUrl: '/assets/forensic/rv-alpha.js', crossOrigin: false },
              { scriptName: 'rv-alpha-extra.js', scriptUrl: '/assets/forensic/rv-alpha-extra.js', crossOrigin: false },
            ],
          },
          {
            entranceKey: 'rv-beta',
            entranceName: '乙入口·合作方来源',
            origin: 'https://partner.forensic.example.net',
            timingAllowed: false,
            taoHeader: '未返回 Timing-Allow-Origin',
            scripts: [
              { scriptName: 'rv-beta-opaque.js', scriptUrl: 'https://partner.forensic.example.net/rv-beta-opaque.js', crossOrigin: true },
            ],
          },
        ],
      },
      loadingClosed: true,
      newRequestsAfterClose: 0,
    },
  ]

  const state: ForensicState = { version: 1, pages, rounds: [], reports: [], counters: { round: 0, evidence: 0, report: 0 } }

  // DNS 解析清单页：连续十轮，每轮三份脚本，共 30 次实际请求。
  for (let roundNo = 1; roundNo <= 10; roundNo += 1) {
    state.rounds.push(buildRound(state, 'page-dns', roundNo, new Date(BASE_TIME + (roundNo - 1) * 5 * 60 * 1000)))
  }
  // 多来源复核页：第一轮里甲入口有证，乙入口有一条跨源成功请求缺详细证据。
  const reviewRound = buildRound(state, 'page-review', 1, new Date(BASE_TIME + 50 * 60 * 1000))
  state.rounds.push(reviewRound)

  // 场景内置两份办理结果：发布人实际只办理一次发报告——
  // 1) 限定范围发布：仅甲入口可复核通过；2) 甲乙合并材料保留待补测，绝不出具双双通过。
  const published = createReport(state, {
    title: '多来源复核·甲入口计时取证报告（首轮原访问）',
    entranceKeys: ['rv-alpha'],
    roundIds: [reviewRound.id],
    mode: 'publish',
  })
  if (published.report) state.reports.push(published.report)
  const held = createReport(state, {
    title: '多来源复核·甲乙合并材料（乙入口待补测，保留中）',
    entranceKeys: ['rv-alpha', 'rv-beta'],
    roundIds: [reviewRound.id],
    mode: 'hold',
  })
  if (held.report) state.reports.push(held.report)
  return state
}

/** 按页面当前权限配置构建一轮实测；权限翻转后新轮次自然取得新证据，旧轮次证据保持原样。 */
export function buildRound(state: ForensicState, pageKey: string, roundNo: number, observedAt: Date): ForensicRound {
  const page = state.pages.find((item) => item.config.pageKey === pageKey)
  if (!page) throw new Error(`未登记取证页面 ${pageKey}`)
  const evidences: TimingEvidence[] = []
  let offset = 0
  let variant = 0
  for (const entrance of page.config.entrances) {
    for (const script of entrance.scripts) {
      state.counters.evidence += 1
      const id = state.counters.evidence
      const startTimeMs = (roundNo - 1) * 1200 + offset
      const allowed = entrance.timingAllowed
      const built = allowed ? buildAllowedTiming(roundNo, startTimeMs, variant) : null
      evidences.push({
        evidenceRef: `RT-${String(id).padStart(4, '0')}`,
        id,
        roundNo,
        pageKey: page.config.pageKey,
        pageName: page.config.pageName,
        entranceKey: entrance.entranceKey,
        entranceName: entrance.entranceName,
        scriptName: script.scriptName,
        scriptUrl: script.scriptUrl,
        initiatorType: 'script',
        crossOrigin: script.crossOrigin,
        loadOk: true,
        httpStatus: 200,
        timingAllowed: allowed,
        startTimeMs,
        timing: built ? built.timing : {},
        missingFields: allowed ? [] : [...ALL_TIMING_KEYS],
        observedAt: observedAt.toISOString(),
        note: built ? built.note : '跨源加载成功但无详细计时权限，响应起始/传输量等字段被浏览器清零（缺证零，不可核实）',
      })
      offset += 320
      variant += 1
    }
  }
  state.counters.round += 1
  return {
    id: state.counters.round,
    roundNo,
    pageKey,
    pageName: page.config.pageName,
    observedAt: observedAt.toISOString(),
    requestCount: evidences.length,
    evidencedCount: evidences.filter((item) => item.timingAllowed).length,
    missingCount: evidences.filter((item) => !item.timingAllowed).length,
    evidences,
  }
}
