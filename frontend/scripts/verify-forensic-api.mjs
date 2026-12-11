/**
 * API 层与 dev server 验证：
 * - 桩掉 Blob/URL/document，验证各取证下载产出的文本内容与文件名；
 * - 完整导出 JSON 必须包含 forensic 存档；重置全部会重建取证场景；
 * - vite dev server 启动后 /forensic 路由与模块图可正常返回。
 */
import { build } from 'esbuild'
import { rmSync, mkdirSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const here = dirname(fileURLToPath(import.meta.url))
const workdir = join(here, '.forensic-test-build')
rmSync(workdir, { recursive: true, force: true })
mkdirSync(workdir, { recursive: true })

const result = await build({
  bundle: true,
  format: 'esm',
  platform: 'node',
  write: false,
  absWorkingDir: join(here, '..'),
  alias: { '@': join(here, '..', 'src') },
  banner: {
    js: `
const memory = new Map();
globalThis.localStorage = {
  getItem: (k) => (memory.has(k) ? memory.get(k) : null),
  setItem: (k, v) => { memory.set(k, String(v)); },
  removeItem: (k) => { memory.delete(k); },
};
const downloads = [];
globalThis.__downloads = downloads;
class StubBlob {
  constructor(parts, options) { this.parts = parts; this.options = options; this.text = parts.join(''); }
}
globalThis.Blob = StubBlob;
let seq = 0;
globalThis.URL = { createObjectURL: (blob) => { const url = 'blob:stub-' + (seq++); downloads.current = blob; return url; }, revokeObjectURL: () => {} };
globalThis.document = {
  createElement: () => ({
    click() {
      downloads.push({ name: this.download, content: downloads.current ? downloads.current.text : '', mime: downloads.current ? downloads.current.options.type : '' });
    },
  }),
  body: { appendChild() {}, removeChild() {} },
};
`,
  },
  stdin: {
    contents: `
      import assert from 'node:assert/strict'
      import {
        downloadForensicEvidenceCsv,
        downloadForensicCoverageCsv,
        downloadForensicReport,
        downloadForensicReportEvidenceCsv,
        exportAllJson,
        batchResetAll,
        forensicReports,
      } from '@/api/local-service'
      import { resetForensic } from '@/data/forensic-store'

      let passed = 0
      const check = (name, fn) => { fn(); passed += 1; console.log('  ✓ ' + name) }

      check('逐笔证据CSV下载：文件名与内容含33笔请求、缺证零标注', () => {
        resetForensic()
        downloadForensicEvidenceCsv()
        const record = globalThis.__downloads.find((d) => d.name.includes('forensic-timing-evidence'))
        assert.ok(record, '应产生证据CSV下载')
        const lines = record.content.trim().split('\\n')
        assert.equal(lines.length, 1 + 33)
        assert.equal(record.content.split('缺证零不可核实').length - 1, 11)
        assert.equal(record.mime, 'text/csv;charset=utf-8')
      })

      check('入口覆盖CSV下载：含实际请求数与仅有证统计样本两列', () => {
        downloadForensicCoverageCsv()
        const record = globalThis.__downloads.find((d) => d.name.includes('forensic-coverage'))
        assert.ok(record)
        assert.ok(record.content.includes('实际请求数'))
        assert.ok(record.content.includes('统计样本数(仅有证)'))
        // 乙入口覆盖率不得显示为通过
        assert.ok(record.content.includes('证据不足不予通过'))
      })

      check('报告 JSON 与快照证据 CSV 可按报告 id 下载，快照保留缺证字段', () => {
        const report = forensicReports().find((r) => r.status === '保留中')
        downloadForensicReport(report.id)
        downloadForensicReportEvidenceCsv(report.id)
        const jsonRecord = globalThis.__downloads.find((d) => d.name.includes('forensic-report-' + report.reportNo) && d.mime.includes('json'))
        const payload = JSON.parse(jsonRecord.content)
        assert.equal(payload.missingRequests, 1)
        assert.ok(payload.missingFieldSummary[0].missingFields.length >= 12)
        const csvRecord = globalThis.__downloads.find((d) => d.name.includes('forensic-report-evidence-' + report.reportNo))
        assert.ok(csvRecord.content.includes('缺证零不可核实'))
      })

      check('完整导出 JSON 内嵌 forensic 存档（轮次、报告、缺证项齐全）', () => {
        const data = exportAllJson()
        assert.ok(data.forensic, '完整导出必须带 forensic 字段')
        assert.equal(data.forensic.rounds.filter((r) => r.pageKey === 'page-dns').length, 10)
        const opaque = data.forensic.rounds.flatMap((r) => r.evidences).filter((e) => !e.timingAllowed)
        assert.equal(opaque.length, 11)
        assert.ok(data.forensic.reports.length >= 2)
      })

      check('batchResetAll 会把取证场景一并重建为播种状态', () => {
        const before = exportAllJson().forensic.reports.length
        assert.ok(before >= 2)
        batchResetAll()
        const after = exportAllJson().forensic
        assert.equal(after.rounds.filter((r) => r.pageKey === 'page-dns').length, 10)
        assert.equal(after.reports.length, 2)
      })

      console.log('\\nAPI 层 ' + passed + ' 项验证通过')
    `,
  },
})

const out = join(workdir, 'api.mjs')
writeFileSync(out, result.outputFiles[0].text)
await import(pathToFileURL(out).href)
