<template>
  <section class="page">
    <header class="page-head">
      <div>
        <h2>运营概览</h2>
        <p class="page-desc">汇总各业务模块的关键指标，先看总量再看异常。</p>
      </div>
      <div class="page-actions">
        <button class="btn" type="button" @click="refresh">重新统计</button>
        <button class="btn primary" type="button" @click="downloadJson">导出JSON</button>
        <button class="btn" type="button" @click="downloadCsv">导出CSV</button>
      </div>
    </header>
    <div class="stat-row">
      <article v-for="card in cards" :key="card.label" class="stat-card">
        <span class="stat-label">{{ card.label }}</span>
        <strong class="stat-value">{{ card.value }}</strong>
      </article>
    </div>
    <table class="data-table">
      <thead>
        <tr><th>业务模块</th><th>记录总数</th><th>待处理</th><th>异常量</th><th>健康度</th></tr>
      </thead>
      <tbody>
        <tr v-for="row in moduleRows" :key="row.name">
          <td>{{ row.name }}</td>
          <td>{{ row.created }}</td>
          <td>{{ row.pending }}</td>
          <td>{{ row.abnormal }}</td>
          <td>
            <span :class="healthClass(row)">{{ healthLabel(row) }}</span>
          </td>
        </tr>
      </tbody>
    </table>
    <h3 style="margin-top:24px;">浏览器资源计时取证概览</h3>
    <div class="stat-row" data-testid="forensic-overview">
      <article class="stat-card">
        <span class="stat-label">取证实际请求总数（含缺证请求）</span>
        <strong class="stat-value" data-testid="forensic-total">{{ forensicTotals.total }}</strong>
      </article>
      <article class="stat-card">
        <span class="stat-label">有可信详细计时</span>
        <strong class="stat-value pass-tag" data-testid="forensic-evidenced">{{ forensicTotals.evidenced }}</strong>
      </article>
      <article class="stat-card">
        <span class="stat-label">缺详细计时证据（旧概览下载查无此项）</span>
        <strong class="stat-value fail-tag" data-testid="forensic-missing">{{ forensicTotals.missing }}</strong>
      </article>
      <article class="stat-card">
        <span class="stat-label">连续加载结束后新增脚本请求</span>
        <strong class="stat-value" data-testid="forensic-new-after-close">{{ forensicTotals.newAfterClose }}</strong>
      </article>
    </div>
    <table class="data-table" v-if="forensicPageRows.length > 0">
      <thead>
        <tr><th>取证页面</th><th>实际轮次</th><th>实际请求</th><th>有证</th><th>缺证</th><th>加载状态</th></tr>
      </thead>
      <tbody>
        <tr v-for="row in forensicPageRows" :key="row.pageKey" :data-testid="`forensic-page-row-${row.pageKey}`">
          <td>{{ row.pageName }}</td>
          <td>{{ row.actualRounds }} / {{ row.plannedRounds }}</td>
          <td>{{ row.totalRequests }}</td>
          <td>{{ row.evidencedRequests }}</td>
          <td>{{ row.missingRequests }}</td>
          <td>
            <span :class="row.loadingClosed ? 'warn-tag' : 'pass-tag'">
              {{ row.loadingClosed ? `连续加载已结束（新增请求 ${row.newRequestsAfterClose}）` : '加载进行中' }}
            </span>
          </td>
        </tr>
      </tbody>
    </table>
    <div class="page-actions" style="margin: 12px 0;">
      <button class="btn" type="button" data-testid="overview-download-evidence" @click="downloadForensicEvidence">
        下载逐笔计时证据CSV（含缺证项）
      </button>
      <button class="btn" type="button" data-testid="overview-download-coverage" @click="downloadForensicCoverage">
        下载入口覆盖CSV
      </button>
      <RouterLink class="btn" to="/forensic">进入资源计时取证工作台</RouterLink>
    </div>
    <h3 style="margin-top:24px;">跨模块页面聚合</h3>
    <table class="data-table" v-if="pageAggregations.length > 0">
      <thead>
        <tr>
          <th>页面路径</th>
          <th>加载序列</th>
          <th>TTFB均值</th>
          <th>FCP均值</th>
          <th>LCP均值</th>
          <th>TTI均值</th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="agg in pageAggregations" :key="agg.pagePath">
          <td>{{ agg.pagePath }}</td>
          <td>{{ agg.timelineCount }}</td>
          <td>{{ agg.ttfbAvg }}ms</td>
          <td>{{ agg.fcpAvg }}ms</td>
          <td>{{ agg.lcpAvg }}ms</td>
          <td>{{ agg.ttiAvg }}ms</td>
        </tr>
      </tbody>
    </table>
    <footer class="page-foot">
      <span>数据保存在本机浏览器里，换浏览器或清缓存会回到示例数据</span>
    </footer>
  </section>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'

import {
  loadOverview,
  aggregateByPagePath,
  type PageLoadAggregation,
  downloadAllJson,
  downloadCrossModuleCsv,
  downloadForensicEvidenceCsv,
  downloadForensicCoverageCsv,
} from '@/api/local-service'
import type { OverviewResult } from '@/data/types'
import { summarizePages } from '@/domain/forensic'
import { forensicState } from '@/data/forensic-store'

const cards = ref<OverviewResult['cards']>([])
const moduleRows = ref<OverviewResult['modules']>([])
const pageAggregations = ref<PageLoadAggregation[]>([])

const forensicPageRows = computed(() => summarizePages(forensicState()))
const forensicTotals = computed(() => {
  const rows = forensicPageRows.value
  return {
    total: rows.reduce((sum, item) => sum + item.totalRequests, 0),
    evidenced: rows.reduce((sum, item) => sum + item.evidencedRequests, 0),
    missing: rows.reduce((sum, item) => sum + item.missingRequests, 0),
    newAfterClose: rows.reduce((sum, item) => sum + item.newRequestsAfterClose, 0),
  }
})

function downloadForensicEvidence() {
  try { downloadForensicEvidenceCsv() } catch { /* noop */ }
}

function downloadForensicCoverage() {
  try { downloadForensicCoverageCsv() } catch { /* noop */ }
}

function refresh() {
  const payload = loadOverview()
  cards.value = payload.cards
  moduleRows.value = payload.modules
  try {
    pageAggregations.value = aggregateByPagePath()
  } catch {
    pageAggregations.value = []
  }
}

function healthClass(row: { pending: number; abnormal: number }): string {
  if (row.abnormal > 0) return 'fail-tag'
  if (row.pending > 2) return 'warn-tag'
  return 'pass-tag'
}

function healthLabel(row: { pending: number; abnormal: number }): string {
  if (row.abnormal > 0) return '异常'
  if (row.pending > 2) return '待处理'
  return '正常'
}

function downloadJson() {
  try { downloadAllJson() } catch { /* noop */ }
}

function downloadCsv() {
  try { downloadCrossModuleCsv() } catch { /* noop */ }
}

onMounted(refresh)
</script>