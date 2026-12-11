/**
 * 资源计时取证领域规则验证（纯 node 运行，不依赖浏览器）。
 * 用 esbuild 把 TS 源码与 @ 别名打包后执行，断言覆盖任务陈述里的每一条规则。
 */
import { build, formatMessagesSync } from 'esbuild'
import { mkdirSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const here = dirname(fileURLToPath(import.meta.url))
const workdir = join(here, '.forensic-test-build')
rmSync(workdir, { recursive: true, force: true })
mkdirSync(workdir, { recursive: true })

// 内存版 localStorage，保证 forensic-store 在 node 下可运行且与浏览器语义一致。
const prelude = `
const memory = new Map();
globalThis.localStorage = {
  getItem: (k) => (memory.has(k) ? memory.get(k) : null),
  setItem: (k, v) => { memory.set(k, String(v)); },
  removeItem: (k) => { memory.delete(k); },
};
`

const result = await build({
  bundle: true,
  format: 'esm',
  platform: 'node',
  write: false,
  absWorkingDir: join(here, '..'),
  alias: { '@': join(here, '..', 'src') },
  banner: { js: prelude },
  stdin: {
    contents: `
      import assert from 'node:assert/strict'
      import {
        ALL_TIMING_KEYS,
        buildCoverage,
        buildRound,
        buildSeedState,
        createReport,
        evaluatePublishScope,
        evidenceCsv,
        isMeasuredZero,
        isUnverifiableZero,
        summarizeTiming,
        summarizePages,
      } from '@/domain/forensic'
      import {
        forensicState,
        grantTimingPermission,
        issueReport,
        listReports,
        loadNextRound,
        resetForensic,
        forensicStorageKey,
      } from '@/data/forensic-store'

      let passed = 0
      function check(name, fn) {
        fn()
        passed += 1
        console.log('  ✓ ' + name)
      }

      // ---------- 场景播种：连续十轮 × 三份脚本 = 30 次实际请求 ----------
      check('DNS页连续十轮、每轮三份脚本、共30次实际请求', () => {
        const state = buildSeedState()
        const dnsRounds = state.rounds.filter((r) => r.pageKey === 'page-dns')
        assert.equal(dnsRounds.length, 10)
        assert.ok(dnsRounds.every((r) => r.requestCount === 3))
        assert.equal(dnsRounds.reduce((s, r) => s + r.requestCount, 0), 30)
      })

      check('十轮里共有10笔跨源无权限请求，且全部加载成功但响应起始/传输量为0', () => {
        const state = buildSeedState()
        const dns = state.rounds.filter((r) => r.pageKey === 'page-dns').flatMap((r) => r.evidences)
        const opaque = dns.filter((e) => !e.timingAllowed)
        assert.equal(opaque.length, 10)
        assert.ok(opaque.every((e) => e.loadOk && e.httpStatus === 200 && e.crossOrigin))
        assert.ok(opaque.every((e) => e.missingFields.length === ALL_TIMING_KEYS.length))
        for (const e of opaque) {
          assert.equal(isUnverifiableZero(e, 'responseStart'), true)
          assert.equal(isUnverifiableZero(e, 'transferSize'), true)
          assert.equal(e.timing.responseStart, undefined)
          assert.equal(e.timing.transferSize, undefined)
        }
      })

      check('缺证请求计入实际请求数，但缺证零不计入详细计时统计', () => {
        const state = buildSeedState()
        const dns = state.rounds.filter((r) => r.pageKey === 'page-dns').flatMap((r) => r.evidences)
        const stats = summarizeTiming(dns)
        assert.equal(stats.sampleCount, 20) // 30 实际请求，仅 20 笔有证进入统计
        assert.ok(stats.excludedUnverifiableZeroCount === 10 * ALL_TIMING_KEYS.length)
        assert.ok(stats.avgTtfbMs > 0)
      })

      check('有证实测零（连接复用TLS起点0、304传输量0）仍计入统计', () => {
        const state = buildSeedState()
        const dns = state.rounds.filter((r) => r.pageKey === 'page-dns').flatMap((r) => r.evidences)
        const verified = dns.filter((e) => e.timingAllowed)
        const tlsZeros = verified.filter((e) => isMeasuredZero(e, 'secureConnectionStart'))
        assert.ok(tlsZeros.length > 0, '后续轮次连接复用应出现 TLS 起点实测零')
        const transferZeros = verified.filter((e) => isMeasuredZero(e, 'transferSize'))
        assert.ok(transferZeros.length >= 1, '第7轮同源304应出现传输量实测零')
        const stats = summarizeTiming(verified)
        assert.ok(stats.measuredZeroCount > 0)
        assert.equal(stats.sampleCount, verified.length) // 实测零请求不被剔除
      })

      check('逐笔证据CSV包含全部30+3笔请求且标明缺证零不可核实', () => {
        const state = buildSeedState()
        const csv = evidenceCsv(state.rounds.flatMap((r) => r.evidences))
        const lines = csv.trim().split('\\n')
        assert.equal(lines.length, 1 + 33) // 表头 + 30 + 复核页3
        assert.ok(csv.includes('缺证零不可核实'))
        const opaqueLines = lines.slice(1).filter((l) => l.includes('"否（浏览器清零，缺证零不可核实）"'))
        assert.equal(opaqueLines.length, 11) // DNS 10 + 复核页乙入口 1
      })

      // ---------- 多来源复核：甲有证、乙有一条跨源成功缺证 ----------
      check('复核页一轮3请求：甲入口2笔有证，乙入口1笔跨源成功但缺证', () => {
        const state = buildSeedState()
        const review = state.rounds.filter((r) => r.pageKey === 'page-review')
        assert.equal(review.length, 1)
        assert.equal(review[0].requestCount, 3)
        assert.equal(review[0].missingCount, 1)
        const coverage = buildCoverage(state, ['rv-alpha', 'rv-beta'])
        const alpha = coverage.find((c) => c.entranceKey === 'rv-alpha')
        const beta = coverage.find((c) => c.entranceKey === 'rv-beta')
        assert.equal(alpha.pass, true)
        assert.equal(alpha.totalRequests, 2)
        assert.equal(beta.pass, false)
        assert.equal(beta.totalRequests, 1)
        assert.equal(beta.missingRequests, 1)
      })

      check('甲乙一起发报告被拦截：不能把两个入口一起显示为已通过', () => {
        const state = buildSeedState()
        const reviewRound = state.rounds.find((r) => r.pageKey === 'page-review')
        const blocked = evaluatePublishScope(state, { entranceKeys: ['rv-alpha', 'rv-beta'], roundIds: [reviewRound.id] })
        assert.equal(blocked.ok, false)
        assert.ok(blocked.blockedEntrances.some((b) => b.entranceKey === 'rv-beta'))
        const result = createReport(state, {
          title: '试图合并通过', entranceKeys: ['rv-alpha', 'rv-beta'],
          roundIds: [reviewRound.id], mode: 'publish',
        })
        assert.equal(result.ok, false)
        assert.equal(result.report, undefined)
      })

      check('轮次与入口错配（该访问下零笔请求）不得出具任何结论', () => {
        const state = buildSeedState()
        const dnsRound = state.rounds.find((r) => r.pageKey === 'page-dns')
        // 复核页入口套 DNS 页轮次：范围里没有任何实际请求
        const empty = evaluatePublishScope(state, { entranceKeys: ['rv-alpha'], roundIds: [dnsRound.id] })
        assert.equal(empty.ok, false)
        const result = createReport(state, {
          title: '空范围', entranceKeys: ['rv-alpha'], roundIds: [dnsRound.id], mode: 'publish',
        })
        assert.equal(result.ok, false)
        assert.equal(result.report, undefined)
        const hold = createReport(state, {
          title: '空范围保留', entranceKeys: ['rv-alpha'], roundIds: [dnsRound.id], mode: 'hold',
        })
        assert.equal(hold.ok, false)
      })

      check('未选入口时发布被拦截', () => {
        const state = buildSeedState()
        const none = evaluatePublishScope(state, { entranceKeys: [] })
        assert.equal(none.ok, false)
      })

      check('只盖已证实的甲入口可发布可复核（限定范围通过）结论', () => {
        const state = buildSeedState()
        const reviewRound = state.rounds.find((r) => r.pageKey === 'page-review')
        const result = createReport(state, {
          title: '仅甲入口', entranceKeys: ['rv-alpha'],
          roundIds: [reviewRound.id], mode: 'publish',
        })
        assert.equal(result.ok, true)
        assert.equal(result.report.status, '已发布')
        assert.equal(result.report.verdict, '限定范围通过')
        assert.equal(result.report.totalRequests, 2)
        assert.equal(result.report.missingRequests, 0)
        assert.ok(result.report.scopeNote.includes('rv-beta') || result.report.scopeNote.includes('乙入口'))
      })

      check('甲乙合并材料可以保留，但保留件不出具通过结论', () => {
        const state = buildSeedState()
        const reviewRound = state.rounds.find((r) => r.pageKey === 'page-review')
        const result = createReport(state, {
          title: '保留待补测', entranceKeys: ['rv-alpha', 'rv-beta'],
          roundIds: [reviewRound.id], mode: 'hold',
        })
        assert.equal(result.ok, true)
        assert.equal(result.report.status, '保留中')
        assert.equal(result.report.verdict, '证据不足不予通过')
        assert.equal(result.report.missingRequests, 1)
      })

      check('播种状态自带两份办理结果（甲限定发布 + 合并保留），无双双通过', () => {
        const state = buildSeedState()
        assert.equal(state.reports.length, 2)
        assert.ok(state.reports.every((r) => !(r.verdict === '可复核通过' && r.entranceKeys.includes('rv-beta'))))
        const bothPass = state.reports.some((r) =>
          r.status === '已发布' && r.entranceKeys.includes('rv-alpha') && r.entranceKeys.includes('rv-beta'))
        assert.equal(bothPass, false)
      })

      // ---------- 补权 → 另开一轮 → 旧报告按原访问仍可核对 ----------
      check('补权后另开一轮取得可信计时；旧报告快照仍保留当时缺证字段', () => {
        const state = buildSeedState()
        const reviewRound = state.rounds.find((r) => r.pageKey === 'page-review')
        const oldReport = state.reports.find((r) => r.entranceKeys.includes('rv-beta') && r.status === '保留中')
        const oldOpaque = oldReport.evidenceSnapshot.find((e) => !e.timingAllowed)
        assert.ok(oldOpaque)
        assert.equal(oldOpaque.missingFields.length, ALL_TIMING_KEYS.length)

        // 模拟另一环境补权
        const page = state.pages.find((p) => p.config.pageKey === 'page-review')
        const beta = page.config.entrances.find((e) => e.entranceKey === 'rv-beta')
        beta.timingAllowed = true
        beta.taoHeader = 'Timing-Allow-Origin: *（已补权）'
        const round2 = buildRound(state, 'page-review', 2, new Date())
        state.rounds.push(round2)
        assert.equal(round2.missingCount, 0)
        assert.ok(round2.evidences.every((e) => e.timingAllowed))

        // 旧报告快照没有被补权改写
        const stillOpaque = oldReport.evidenceSnapshot.find((e) => e.id === oldOpaque.id)
        assert.equal(stillOpaque.timingAllowed, false)
        assert.equal(stillOpaque.missingFields.length, ALL_TIMING_KEYS.length)

        // 新一轮乙入口可单独发布通过
        const result = createReport(state, {
          title: '补权后乙入口复核', entranceKeys: ['rv-beta'],
          roundIds: [round2.id], mode: 'publish',
        })
        assert.equal(result.ok, true)
        assert.equal(result.report.verdict, '限定范围通过')
        assert.equal(result.report.totalRequests, 1)
        assert.equal(result.report.missingRequests, 0)
      })

      // ---------- 连续加载结束后零新增请求 ----------
      check('连续十轮结束后再加载被拒绝，新增请求为0；报告/下载不触发新请求', () => {
        const state = buildSeedState()
        const dnsPage = state.pages.find((p) => p.config.pageKey === 'page-dns')
        assert.equal(dnsPage.loadingClosed, true)
        const before = state.rounds.filter((r) => r.pageKey === 'page-dns').length
        // 直接用 store 验证关闭状态拦截
        const storeState = forensicState()
        const dnsStore = storeState.pages.find((p) => p.config.pageKey === 'page-dns')
        assert.equal(dnsStore.loadingClosed, true)
        const blocked = loadNextRound('page-dns')
        assert.equal(blocked.ok, false)
        assert.equal(blocked.newRequests, 0)
        const after = forensicState().rounds.filter((r) => r.pageKey === 'page-dns').length
        assert.equal(after, before)
      })

      check('另开一轮复核不受关闭状态限制，且不改变历史轮次证据', () => {
        const before = forensicState().rounds.filter((r) => r.pageKey === 'page-dns').flatMap((r) => r.evidences).length
        const result = loadNextRound('page-dns', { reopen: true })
        assert.equal(result.ok, true)
        assert.ok(result.newRequests > 0)
        const after = forensicState().rounds.filter((r) => r.pageKey === 'page-dns').flatMap((r) => r.evidences).length
        assert.equal(after, before + result.newRequests)
      })

      // ---------- store 持久化与办理流程 ----------
      check('取证数据独立持久化于 load-timeline:forensic，不污染业务清单键', () => {
        assert.equal(forensicStorageKey(), 'load-timeline:forensic')
        resetForensic()
        const state = forensicState()
        assert.equal(state.rounds.filter((r) => r.pageKey === 'page-dns').length, 10)
      })

      check('store 办理一次发报告：选甲乙发布被拒、只选甲可发布、合并可保留', () => {
        resetForensic()
        const state = forensicState()
        const reviewRound = state.rounds.find((r) => r.pageKey === 'page-review')
        const rejected = issueReport({
          title: '越权合并', entranceKeys: ['rv-alpha', 'rv-beta'], roundIds: [reviewRound.id], mode: 'publish',
        })
        assert.equal(rejected.ok, false)
        const onlyAlpha = issueReport({
          title: '甲入口结论', entranceKeys: ['rv-alpha'], roundIds: [reviewRound.id], mode: 'publish',
        })
        assert.equal(onlyAlpha.ok, true)
        const hold = issueReport({
          title: '合并保留', entranceKeys: ['rv-alpha', 'rv-beta'], roundIds: [reviewRound.id], mode: 'hold',
        })
        assert.equal(hold.ok, true)
        const reports = listReports()
        assert.ok(reports.some((r) => r.reportNo === onlyAlpha.report.reportNo))
      })

      check('补权后第二轮在 store 全链路里可发布，且旧报告仍显示缺证', () => {
        resetForensic()
        const old = listReports().find((r) => r.status === '保留中')
        assert.ok(old.missingFieldSummary.length === 1)
        grantTimingPermission('page-review', 'rv-beta')
        const reopened = loadNextRound('page-review', { reopen: true })
        assert.equal(reopened.ok, true)
        const state = forensicState()
        const newRound = state.rounds.filter((r) => r.pageKey === 'page-review').sort((a, b) => b.roundNo - a.roundNo)[0]
        const pass = issueReport({
          title: '补权复核通过', entranceKeys: ['rv-beta'], roundIds: [newRound.id], mode: 'publish',
        })
        assert.equal(pass.ok, true)
        // 旧报告内容不变
        const oldAgain = listReports().find((r) => r.id === old.id)
        assert.equal(oldAgain.missingFieldSummary.length, 1)
        assert.equal(oldAgain.evidenceSnapshot.find((e) => !e.timingAllowed).missingFields.length, ALL_TIMING_KEYS.length)
      })

      check('页面汇总：DNS 30笔(缺10)、复核页3笔(缺1)、关闭后新增均为0', () => {
        resetForensic()
        const summaries = summarizePages(forensicState())
        const dns = summaries.find((s) => s.pageKey === 'page-dns')
        const review = summaries.find((s) => s.pageKey === 'page-review')
        assert.deepEqual(
          { total: dns.totalRequests, missing: dns.missingRequests, evidenced: dns.evidencedRequests, after: dns.newRequestsAfterClose },
          { total: 30, missing: 10, evidenced: 20, after: 0 },
        )
        assert.deepEqual(
          { total: review.totalRequests, missing: review.missingRequests, evidenced: review.evidencedRequests },
          { total: 3, missing: 1, evidenced: 2 },
        )
      })

      console.log('\\n全部 ' + passed + ' 项取证规则验证通过')
    `,
  },
})

for (const warning of result.warnings) {
  console.warn(formatMessagesSync([warning]))
}
const bundled = result.outputFiles[0].text
const bundledPath = join(workdir, 'bundle.mjs')
writeFileSync(bundledPath, bundled)

await import(pathToFileURL(bundledPath).href)
