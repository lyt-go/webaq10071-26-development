<template>
  <section class="page forensic-page" data-testid="forensic-page">
    <header class="page-head">
      <div>
        <h2>浏览器资源计时取证</h2>
        <p class="page-desc">
          按 PerformanceResourceTiming 逐笔固化脚本请求证据：缺证零（无 Timing-Allow-Origin 的跨源清零）不可计入详细计时统计，
          有证实测零照常计入；缺证请求计入实际请求数但不能取得详细计时通过结论。
          <RouterLink to="/dns" data-testid="back-to-dns">返回 DNS 解析清单</RouterLink>
        </p>
      </div>
      <div class="page-actions">
        <button class="btn" type="button" data-testid="download-evidence" @click="downloadEvidence">下载逐笔计时证据CSV</button>
        <button class="btn" type="button" data-testid="download-coverage" @click="downloadCoverage">下载入口覆盖CSV</button>
        <button class="btn" type="button" data-testid="reset-forensic" @click="resetAll">重置取证场景</button>
      </div>
    </header>

    <div class="tab-row" role="tablist">
      <button
        v-for="page in view.pages"
        :key="page.config.pageKey"
        class="btn"
        :class="{ primary: activePageKey === page.config.pageKey }"
        type="button"
        role="tab"
        :aria-selected="activePageKey === page.config.pageKey"
        :data-testid="`tab-${page.config.pageKey}`"
        @click="switchPage(page.config.pageKey)"
      >
        {{ page.config.pageName }}
      </button>
    </div>

    <!-- 页面加载事实 -->
    <div class="stat-row" :data-testid="`stats-${activePageKey}`">
      <article class="stat-card">
        <span class="stat-label">计划轮次 / 实际轮次</span>
        <strong class="stat-value" data-testid="round-count">{{ activePage.config.plannedRounds }} / {{ activePageSummary.actualRounds }}</strong>
      </article>
      <article class="stat-card">
        <span class="stat-label">实际请求总数（含缺证请求）</span>
        <strong class="stat-value" data-testid="total-requests">{{ activePageSummary.totalRequests }}</strong>
      </article>
      <article class="stat-card">
        <span class="stat-label">有可信详细计时</span>
        <strong class="stat-value pass-tag" data-testid="evidenced-requests">{{ activePageSummary.evidencedRequests }}</strong>
      </article>
      <article class="stat-card">
        <span class="stat-label">缺详细计时证据</span>
        <strong class="stat-value fail-tag" data-testid="missing-requests">{{ activePageSummary.missingRequests }}</strong>
      </article>
      <article class="stat-card">
        <span class="stat-label">连续加载结束后新增脚本请求</span>
        <strong class="stat-value" data-testid="new-after-close">{{ activePageSummary.newRequestsAfterClose }}</strong>
      </article>
    </div>

    <p v-if="activePage.loadingClosed" class="tr-summary" data-testid="closed-banner">
      连续 {{ activePage.config.plannedRounds }} 轮实际加载已结束。此后再开报告或下载，浏览器对这些脚本新增的请求为
      <strong>0</strong>（本页已记录新增 {{ activePage.newRequestsAfterClose }} 笔）；复核须显式「另开一轮」。
    </p>

    <div class="page-actions" style="margin-bottom: 12px;">
      <button
        class="btn primary"
        type="button"
        data-testid="load-round"
        :disabled="activePage.loadingClosed"
        :title="activePage.loadingClosed ? '连续加载已结束，报告/下载不新增请求；复核请用另开一轮' : ''"
        @click="loadRound(false)"
      >
        再加载一轮（模拟浏览器实际请求）
      </button>
      <button class="btn" type="button" data-testid="reopen-round" @click="loadRound(true)">
        补权后另开一轮复核
      </button>
      <span v-if="actionMessage" class="page-desc" data-testid="action-message">{{ actionMessage }}</span>
    </div>

    <!-- 入口权限与覆盖 -->
    <h3>入口证据覆盖（按选定脚本的证据覆盖范围出具结论）</h3>
    <table class="data-table" :data-testid="`coverage-table-${activePageKey}`">
      <thead>
        <tr>
          <th>选择</th>
          <th>入口（来源）</th>
          <th>计时权限</th>
          <th>实际请求</th>
          <th>有证请求</th>
          <th>缺证请求</th>
          <th>覆盖率</th>
          <th>统计样本（仅有证）</th>
          <th>TTFB均值</th>
          <th>结论</th>
          <th>权限操作</th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="row in activeCoverage" :key="row.entranceKey" :data-testid="`coverage-row-${row.entranceKey}`">
          <td><input type="checkbox" :value="row.entranceKey" v-model="selectedEntrances" :data-testid="`select-${row.entranceKey}`" /></td>
          <td>{{ row.entranceName }}<br /><span class="page-desc">{{ entranceOrigin(row.entranceKey) }}</span></td>
          <td>
            <span :class="entranceAllowed(row.entranceKey) ? 'pass-tag' : 'fail-tag'" :data-testid="`permission-${row.entranceKey}`">
              {{ entranceAllowed(row.entranceKey) ? '已授权' : '无详细计时权限' }}
            </span>
          </td>
          <td data-testid="coverage-total">{{ row.totalRequests }}</td>
          <td data-testid="coverage-evidenced">{{ row.evidencedRequests }}</td>
          <td data-testid="coverage-missing">{{ row.missingRequests }}</td>
          <td>{{ row.coveragePercent }}%</td>
          <td>{{ row.stats.sampleCount }}</td>
          <td>{{ row.stats.sampleCount ? row.stats.avgTtfbMs : '—' }} ms</td>
          <td>
            <span :class="row.pass ? 'pass-tag' : 'fail-tag'" :data-testid="`verdict-${row.entranceKey}`">
              {{ row.pass ? '可复核通过' : '证据不足不予通过' }}
            </span>
          </td>
          <td>
            <button
              v-if="!entranceAllowed(row.entranceKey)"
              class="link"
              type="button"
              :data-testid="`grant-${row.entranceKey}`"
              @click="grant(row.entranceKey)"
            >
              模拟另一环境补 Timing-Allow-Origin
            </button>
            <span v-else class="page-desc">{{ entranceTao(row.entranceKey) }}</span>
          </td>
        </tr>
      </tbody>
    </table>
    <p class="page-desc" style="margin: 6px 0 12px;">
      规则：缺证请求计入实际请求数；覆盖率必须 100% 才能给「可复核通过」。详细计时统计只采用有证样本，
      其中实测零（如连接复用 TLS 起点 0、304 传输量 0）照常计入；无权限的缺证零一律排除。
    </p>

    <!-- 发布报告 -->
    <div class="modal" style="position: static; width: 100%; margin-bottom: 16px;" data-testid="publish-panel">
      <h3 style="margin-top: 0;">发布取证报告</h3>
      <label class="create-field">
        <span>报告标题</span>
        <input v-model="reportTitle" data-testid="report-title" placeholder="给本次发报告起个标题" />
      </label>
      <div class="filter-bar" style="margin-bottom: 8px;">
        <label class="filter-item">
          <span>限定原访问轮次（不选则覆盖所选入口全部轮次）</span>
          <select v-model="selectedRoundId" data-testid="report-round-select">
            <option :value="0">全部轮次</option>
            <option v-for="round in activeRounds" :key="round.id" :value="round.id">
              第{{ round.roundNo }}轮（{{ round.requestCount }}笔，缺证{{ round.missingCount }}笔，{{ round.observedAt }}）
            </option>
          </select>
        </label>
      </div>
      <p class="page-desc" data-testid="publish-check">
        已选入口 {{ selectedEntrances.length }} 个，{{ scopeText }}
      </p>
      <p v-if="publishBlocked" class="error-text" data-testid="publish-blocked">{{ publishMessage }}</p>
      <div class="page-actions">
        <button class="btn primary" type="button" data-testid="publish-report" @click="issue('publish')">
          按选定范围发布通过结论
        </button>
        <button class="btn" type="button" data-testid="hold-report" @click="issue('hold')">
          保留本次材料（待补测，不出通过结论）
        </button>
      </div>
    </div>

    <!-- 轮次与逐笔证据 -->
    <h3>逐轮请求与逐笔计时证据</h3>
    <div class="filter-bar">
      <label class="filter-item">
        <span>只看证据状态</span>
        <select v-model="evidenceFilter" data-testid="evidence-filter">
          <option value="all">全部请求</option>
          <option value="missing">仅缺证请求</option>
          <option value="evidenced">仅有证请求</option>
          <option value="measuredZero">含实测零的有证请求</option>
        </select>
      </label>
      <label class="filter-item">
        <span>按脚本URL检索</span>
        <input v-model="evidenceKeyword" data-testid="evidence-keyword" placeholder="脚本URL关键字" />
      </label>
    </div>
    <div v-for="round in activeRounds" :key="round.id" class="round-block" :data-testid="`round-${round.roundNo}`">
      <h4 style="margin: 10px 0 6px;">
        第 {{ round.roundNo }} 轮 · {{ round.observedAt }} ·
        实际请求 {{ round.requestCount }} 笔（有证 {{ round.evidencedCount }} / 缺证 {{ round.missingCount }}）
      </h4>
      <div class="table-scroll">
        <table class="data-table evidence-table">
          <thead>
            <tr>
              <th>证据编号</th>
              <th>入口 / 脚本</th>
              <th>跨源</th>
              <th>加载</th>
              <th>计时权限</th>
              <th v-for="col in timingColumns" :key="col.key">{{ col.label }}<br />({{ col.unit }})</th>
              <th>缺失字段 / 附注</th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="evidence in filterEvidences(round.evidences)"
              :key="evidence.id"
              :data-testid="`evidence-row-${evidence.id}`"
              :data-missing="String(!evidence.timingAllowed)"
            >
              <td>{{ evidence.evidenceRef }}</td>
              <td>
                {{ evidence.entranceName }}<br />
                <span class="page-desc">{{ evidence.scriptUrl }}</span>
              </td>
              <td>{{ evidence.crossOrigin ? '是' : '否' }}</td>
              <td>
                {{ evidence.loadOk ? '成功' : '失败' }}（HTTP {{ evidence.httpStatus }}）
              </td>
              <td>
                <span :class="evidence.timingAllowed ? 'pass-tag' : 'fail-tag'" :data-testid="`allowed-${evidence.id}`">
                  {{ evidence.timingAllowed ? '有' : '无（字段清零不可核实）' }}
                </span>
              </td>
              <td v-for="col in timingColumns" :key="col.key" :data-testid="`cell-${evidence.id}-${col.key}`">
                <template v-if="evidence.timingAllowed">{{ evidence.timing[col.key] }}</template>
                <template v-else><span class="fail-tag">0 缺证</span></template>
              </td>
              <td>
                <span v-if="!evidence.timingAllowed" class="fail-tag" :data-testid="`missing-fields-${evidence.id}`">
                  {{ evidence.missingFields.length }} 个字段缺失
                </span>
                <span v-else-if="hasMeasuredZero(evidence)" class="warn-tag">含实测零（可计入统计）</span>
                <span v-else class="page-desc">完整</span>
                <br /><span class="page-desc">{{ evidence.note }}</span>
              </td>
            </tr>
            <tr v-if="filterEvidences(round.evidences).length === 0">
              <td :colspan="6 + timingColumns.length" class="empty-state">当前筛选无匹配请求</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <!-- 已发布/保留报告 -->
    <h3>已出具报告（旧报告按原访问固化，权限变化不改写）</h3>
    <table class="data-table" data-testid="report-table">
      <thead>
        <tr>
          <th>报告编号</th>
          <th>标题</th>
          <th>状态</th>
          <th>结论</th>
          <th>轮次</th>
          <th>请求/有证/缺证</th>
          <th>出具时刻</th>
          <th>操作</th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="report in reports" :key="report.id" :data-testid="`report-row-${report.id}`">
          <td>{{ report.reportNo }}</td>
          <td>{{ report.title }}</td>
          <td>
            <span :class="report.status === '已发布' ? 'pass-tag' : 'warn-tag'">{{ report.status }}</span>
          </td>
          <td>
            <span :class="report.verdict === '证据不足不予通过' ? 'fail-tag' : 'pass-tag'" :data-testid="`report-verdict-${report.id}`">
              {{ report.verdict }}
            </span>
          </td>
          <td>{{ report.roundSummary }}</td>
          <td>{{ report.totalRequests }} / {{ report.evidencedRequests }} / {{ report.missingRequests }}</td>
          <td>{{ report.publishedAt }}</td>
          <td class="row-actions">
            <button class="link" type="button" :data-testid="`toggle-report-${report.id}`" @click="toggleReport(report.id)">
              {{ expandedReportId === report.id ? '收起原访问核对' : '按原访问核对' }}
            </button>
            <button class="link" type="button" :data-testid="`download-report-${report.id}`" @click="downloadReport(report.id)">
              下载报告JSON
            </button>
            <button class="link" type="button" :data-testid="`download-report-csv-${report.id}`" @click="downloadReportCsv(report.id)">
              下载快照证据CSV
            </button>
          </td>
        </tr>
      </tbody>
    </table>

    <div v-if="expandedReport" class="modal" style="position: static; width: 100%; margin-top: 12px;" :data-testid="`report-detail-${expandedReport.id}`">
      <h4 style="margin-top: 0;">{{ expandedReport.reportNo }} · 原访问证据复核</h4>
      <p class="page-desc">{{ expandedReport.conclusion }}</p>
      <p class="page-desc">{{ expandedReport.scopeNote }}</p>
      <table class="data-table" v-if="expandedReport.missingFieldSummary.length">
        <thead>
          <tr><th>缺证证据</th><th>页面</th><th>入口</th><th>脚本URL</th><th>当时缺失字段</th></tr>
        </thead>
        <tbody>
          <tr v-for="item in expandedReport.missingFieldSummary" :key="item.evidenceRef" :data-testid="`old-missing-${item.evidenceRef}`">
            <td>{{ item.evidenceRef }}</td>
            <td>{{ item.pageName }}</td>
            <td>{{ item.entranceName }}</td>
            <td>{{ item.scriptUrl }}</td>
            <td>{{ item.missingFields.join('、') }}</td>
          </tr>
        </tbody>
      </table>
      <p v-else class="pass-tag">该报告快照内不存在缺证字段。</p>
      <div class="table-scroll" style="margin-top: 8px;">
        <table class="data-table evidence-table">
          <thead>
            <tr>
              <th>证据编号</th><th>轮次</th><th>入口</th><th>脚本URL</th>
              <th>计时权限</th>
              <th v-for="col in timingColumns" :key="col.key">{{ col.label }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="evidence in expandedReport.evidenceSnapshot" :key="evidence.id" :data-testid="`snapshot-row-${evidence.id}`">
              <td>{{ evidence.evidenceRef }}</td>
              <td>{{ evidence.roundNo }}</td>
              <td>{{ evidence.entranceName }}</td>
              <td>{{ evidence.scriptUrl }}</td>
              <td>
                <span :class="evidence.timingAllowed ? 'pass-tag' : 'fail-tag'">
                  {{ evidence.timingAllowed ? '有' : '无（原访问缺证）' }}
                </span>
              </td>
              <td v-for="col in timingColumns" :key="col.key">
                <template v-if="evidence.timingAllowed">{{ evidence.timing[col.key] }}</template>
                <template v-else><span class="fail-tag">0 缺证</span></template>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  </section>
</template>

<script setup lang="ts">
import { computed, ref } from 'vue'

import {
  downloadForensicCoverageCsv,
  downloadForensicEvidenceCsv,
  downloadForensicReport,
  downloadForensicReportEvidenceCsv,
} from '@/api/local-service'
import {
  TIMING_FIELDS,
  buildCoverage,
  evaluatePublishScope,
  isMeasuredZero,
  summarizePages,
  type EntranceCoverage,
  type ForensicState,
  type TimingEvidence,
  type TimingFieldKey,
} from '@/domain/forensic'
import {
  forensicState,
  grantTimingPermission,
  issueReport,
  listReports,
  loadNextRound,
  resetForensic,
} from '@/data/forensic-store'
import type { PublishedReport } from '@/domain/forensic'

// 深拷贝持久层状态作为视图状态：所有操作后重新拉取，保证与 localStorage 一致。
const view = ref<ForensicState>(JSON.parse(JSON.stringify(forensicState())))
const reports = ref<PublishedReport[]>(listReports())
const activePageKey = ref(view.value.pages[0]?.config.pageKey ?? '')
const selectedEntrances = ref<string[]>([])
const selectedRoundId = ref(0)
const reportTitle = ref('')
const actionMessage = ref('')
const evidenceFilter = ref<'all' | 'missing' | 'evidenced' | 'measuredZero'>('all')
const evidenceKeyword = ref('')
const expandedReportId = ref<number | null>(null)

const timingColumns = TIMING_FIELDS

function reload(): void {
  view.value = JSON.parse(JSON.stringify(forensicState()))
  reports.value = listReports()
}

function switchPage(pageKey: string): void {
  if (pageKey === activePageKey.value) return
  activePageKey.value = pageKey
  // 跨页面切换必须清空范围选择，防止把别的页面轮次 id 误带进报告。
  selectedEntrances.value = []
  selectedRoundId.value = 0
  expandedReportId.value = null
}

const activePage = computed(
  () => view.value.pages.find((page) => page.config.pageKey === activePageKey.value) ?? view.value.pages[0],
)

const activePageSummary = computed(() => {
  const summaries = summarizePages(view.value)
  return summaries.find((item) => item.pageKey === activePageKey.value) ?? summaries[0]
})

const activeRounds = computed(() =>
  view.value.rounds
    .filter((round) => round.pageKey === activePageKey.value)
    .sort((a, b) => a.roundNo - b.roundNo),
)

const activeCoverage = computed<EntranceCoverage[]>(() => {
  const keys = activePage.value.config.entrances.map((item) => item.entranceKey)
  return buildCoverage(view.value, keys)
})

function entranceOrigin(entranceKey: string): string {
  for (const page of view.value.pages) {
    const hit = page.config.entrances.find((item) => item.entranceKey === entranceKey)
    if (hit) return `${hit.origin} · ${hit.taoHeader}`
  }
  return ''
}

function entranceAllowed(entranceKey: string): boolean {
  for (const page of view.value.pages) {
    const hit = page.config.entrances.find((item) => item.entranceKey === entranceKey)
    if (hit) return hit.timingAllowed
  }
  return false
}

function entranceTao(entranceKey: string): string {
  for (const page of view.value.pages) {
    const hit = page.config.entrances.find((item) => item.entranceKey === entranceKey)
    if (hit) return hit.taoHeader
  }
  return ''
}

function hasMeasuredZero(evidence: TimingEvidence): boolean {
  return (Object.keys(evidence.timing) as TimingFieldKey[]).some((key) => isMeasuredZero(evidence, key))
}

function filterEvidences(evidences: TimingEvidence[]): TimingEvidence[] {
  const keyword = evidenceKeyword.value.trim().toLowerCase()
  return evidences.filter((evidence) => {
    if (keyword && !evidence.scriptUrl.toLowerCase().includes(keyword)) return false
    if (evidenceFilter.value === 'missing') return !evidence.timingAllowed
    if (evidenceFilter.value === 'evidenced') return evidence.timingAllowed
    if (evidenceFilter.value === 'measuredZero') return evidence.timingAllowed && hasMeasuredZero(evidence)
    return true
  })
}

const scopeRoundIds = computed(() => (selectedRoundId.value ? [selectedRoundId.value] : []))

const publishEvaluation = computed(() =>
  evaluatePublishScope(view.value, { entranceKeys: selectedEntrances.value, roundIds: scopeRoundIds.value }),
)

const publishBlocked = computed(() => selectedEntrances.value.length > 0 && !publishEvaluation.value.ok)
const publishMessage = computed(() => publishEvaluation.value.message)

const scopeText = computed(() => {
  if (selectedEntrances.value.length === 0) return '尚未选择入口。'
  const roundText = selectedRoundId.value
    ? activeRounds.value.find((round) => round.id === selectedRoundId.value)
      ? `限定第${activeRounds.value.find((round) => round.id === selectedRoundId.value)?.roundNo}轮原访问，`
      : ''
    : '覆盖全部轮次，'
  return `${roundText}${publishEvaluation.value.message}`
})

function loadRound(reopen: boolean): void {
  const result = loadNextRound(activePageKey.value, { reopen })
  actionMessage.value = result.message
  reload()
}

function grant(entranceKey: string): void {
  const result = grantTimingPermission(activePageKey.value, entranceKey)
  actionMessage.value = result.message
  reload()
}

function issue(mode: 'publish' | 'hold'): void {
  if (!reportTitle.value.trim()) {
    actionMessage.value = '请先填写报告标题'
    return
  }
  const result = issueReport({
    title: reportTitle.value.trim(),
    entranceKeys: selectedEntrances.value,
    roundIds: scopeRoundIds.value,
    mode,
  })
  actionMessage.value = result.message
  if (result.ok) {
    reportTitle.value = ''
    reload()
  }
}

const expandedReport = computed(() =>
  expandedReportId.value === null ? null : reports.value.find((report) => report.id === expandedReportId.value) ?? null,
)

function toggleReport(id: number): void {
  expandedReportId.value = expandedReportId.value === id ? null : id
}

function downloadEvidence(): void {
  downloadForensicEvidenceCsv()
  actionMessage.value = '逐笔计时证据已下载：缺证请求逐笔列出，零值是否可核实与缺失字段均已标明。'
}

function downloadCoverage(): void {
  downloadForensicCoverageCsv()
  actionMessage.value = '入口覆盖已下载：实际请求数包含缺证请求，统计样本仅含有证请求。'
}

function downloadReport(id: number): void {
  downloadForensicReport(id)
}

function downloadReportCsv(id: number): void {
  downloadForensicReportEvidenceCsv(id)
}

function resetAll(): void {
  if (!confirm('确定重置计时取证场景为初始示例吗？已办理的报告与轮次将恢复为播种状态。')) return
  resetForensic()
  selectedEntrances.value = []
  selectedRoundId.value = 0
  expandedReportId.value = null
  actionMessage.value = '取证场景已重置。'
  reload()
}
</script>
