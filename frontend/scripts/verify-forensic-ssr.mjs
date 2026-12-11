/**
 * 组件级冒烟：借助 vite 的 SSR 加载能力把 SFC 真实编译并渲染成 HTML，
 * 验证 ForensicView / Overview 的模板绑定、计算属性与 store 在运行期不抛错，
 * 并核对关键事实出现在页面上。
 */
import { createServer } from 'vite'
import { createSSRApp, h } from 'vue'
import { renderToString } from '@vue/server-renderer'
import assert from 'node:assert/strict'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const here = dirname(fileURLToPath(import.meta.url))
const root = join(here, '..')

// node 下的内存 localStorage。
const memory = new Map()
globalThis.localStorage = {
  getItem: (k) => (memory.has(k) ? memory.get(k) : null),
  setItem: (k, v) => {
    memory.set(k, String(v))
  },
  removeItem: (k) => {
    memory.delete(k)
  },
  clear: () => memory.clear(),
  key: () => null,
  length: 0,
}

const vite = await createServer({
  root,
  logLevel: 'error',
  server: { middlewareMode: true },
  appType: 'custom',
})

try {
  const [{ default: ForensicView }, { default: Overview }] = await Promise.all([
    vite.ssrLoadModule('/src/views/ForensicView.vue'),
    vite.ssrLoadModule('/src/views/Overview.vue'),
  ])

  const LinkStub = {
    name: 'RouterLink',
    props: ['to'],
    setup: (props, { slots }) => () => h('a', { href: props.to }, slots.default?.()),
  }

  async function render(component) {
    const app = createSSRApp({ render: () => h(component) })
    app.component('RouterLink', LinkStub)
    app.config.globalProperties.$route = { path: '/forensic' }
    return renderToString(app)
  }

  const forensicHtml = await render(ForensicView)
  const overviewHtml = await render(Overview)

  const mustContain = [
    ['forensic 标题', forensicHtml, '浏览器资源计时取证'],
    ['30 实际请求', forensicHtml, '30'],
    ['缺证数量 10', forensicHtml, '10'],
    ['关闭后零新增指标', forensicHtml, '连续加载结束后新增脚本请求'],
    ['缺证零标签', forensicHtml, '0 缺证'],
    ['实测零标签', forensicHtml, '实测零'],
    ['报告编号 FR-0001', forensicHtml, 'FR-0001'],
    ['保留中状态', forensicHtml, '保留中'],
    ['种子报告不予通过结论', forensicHtml, '证据不足不予通过'],
    ['概览缺证卡片', overviewHtml, '缺详细计时证据'],
    ['概览取证请求总数 33', overviewHtml, '33'],
    ['概览取证下载入口', overviewHtml, '下载逐笔计时证据CSV（含缺证项）'],
  ]
  for (const [name, html, text] of mustContain) {
    assert.ok(html.includes(text), `${name} 未找到文本: ${text}`)
    console.log('  ✓ ' + name)
  }
  console.log(`\n组件 SSR 冒烟全部通过（ForensicView ${forensicHtml.length} 字符 / Overview ${overviewHtml.length} 字符）`)
} finally {
  await vite.close()
}
