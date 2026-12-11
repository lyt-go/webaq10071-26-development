# 加载时序图

登记页面加载时序剖面，记录首次加载至交互就绪的完整资源序列。

界面使用 Vue 3 + Vite + TypeScript。业务数据由
`frontend/src/data/` 下的本地数据层提供：首次打开用示例数据播种，之后的登记、筛选与状态流转
结果都持久化在浏览器 `localStorage` 里，刷新或重开浏览器都还在。dev server 已关掉自动打开页面，
启动后按终端打印的地址手工打开。

浏览器资源计时取证的数据独立存放在 `load-timeline:forensic` 键下，与业务清单的
`load-timeline:entries` 互不覆盖；想只重置取证场景，在取证工作台点「重置取证场景」，或调用
`resetForensic()`。

## 目录结构

```text
.
├── frontend/                 Vue 3 + Vite + TypeScript 前端（唯一运行单元）
│   ├── src/views/WorkbenchView.vue|tsx  全部模块共享工作台
│   ├── src/domain/           每个模块独立数据计算与状态逻辑
│   ├── src/api/local-service.ts   本地数据服务：列表、筛选、动作流转、导出
│   ├── src/data/             模块元数据 / 示例数据 / localStorage 持久化
│   └── vite.config.ts        dev server 配置（open: false，无 /api 代理）
├── .gitignore
└── docker-compose.yml
```

## 启动

```bash
cd frontend
npm ci
npm run dev
```

前端默认监听 `http://127.0.0.1:5173/`，dev server 不会自动打开浏览器，需要自己访问。

生产构建：

```bash
cd frontend
npm run build
```

## 业务模块

| 模块 | 目录 | 业务对象 | 主要字段 |
| --- | --- | --- | --- |
| 加载序列 | `timeline` | 加载序列 | 页面路径、起始时刻、就绪时刻 |
| DNS解析 | `dns` | DNS解析 | 解析域名、解析耗时、返回地址 |
| 资源计时取证 | `forensic`（独立工作台 `/forensic`） | 脚本请求计时证据 | 轮次、入口、计时权限、逐笔计时字段、缺失字段 |
| TCP连接 | `tcp` | TCP连接 | 目标地址、握手耗时、复用标记 |
| TLS握手 | `ssl` | TLS握手 | 证书域名、协议版本、握手耗时 |
| 首字节时间 | `ttfb` | 首字节时间 | 请求URL、TTFB毫秒、服务响应 |
| 首次绘制 | `fcp` | 首次绘制 | 绘制元素、绘制时刻、屏幕占比 |
| 最大绘制 | `lcp` | 最大绘制 | 元素标签、呈现时刻、加载来源 |
| 首次输入 | `fid` | 首次输入 | 事件类型、输入延迟、处理耗时 |
| 交互就绪 | `tti` | 交互就绪 | 就绪时刻、长任务数、阻塞因素 |
| 慢资源 | `slow` | 慢资源 | 资源路径、加载耗时、阻塞影响 |
| 加载优先级 | `priority` | 加载优先级 | 资源路径、请求优先级、获取次序 |
| 阻塞清单 | `block` | 阻塞清单 | 阻塞资源、阻塞类型、阻塞时长 |
| 渲染阶段 | `render` | 渲染阶段 | 阶段名称、开始时刻、结束时刻 |
| 内存回收 | `gc` | 内存回收 | 回收类型、回收时刻、释放体积 |
| 事件处理 | `event` | 事件处理 | 事件类型、捕获时间、处理耗时 |
| 聚合分析 | `summary` | 聚合分析 | 页面路径、采样次数、中位耗时 |
| 阈值监控 | `threshold` | 阈值监控 | 指标名称、预设阈值、达标判定 |
| 导出报告 | `export` | 导出报告 | 报告格式、覆盖日期、生成时刻 |

## 约定

- 所有模块共享 `frontend/src/views/WorkbenchView.vue|tsx`，读写统一走
  `frontend/src/api/local-service.ts`。
- 字段、状态、动作与流转目标集中在 `frontend/src/data/modules.ts`；示例数据在
  `frontend/src/data/seed.ts`。
- 状态流转由 `local-service.ts` 统一落盘，模块级字段校验和动作规则在
  `frontend/src/domain/<模块>.ts`，共享页面不写业务判断。
- 想回到初始数据：清掉浏览器里 `load-timeline:entries` 这一项，或调用 `resetModule(模块)`。

## 浏览器资源计时取证（/forensic）

取证工作台不并入 `modules.ts` 的通用清单，独立实现在
`src/domain/forensic.ts`（纯领域规则）、`src/data/forensic-store.ts`（localStorage 持久化）、
`src/views/ForensicView.vue`（页面）。它按 PerformanceResourceTiming 的语义固化每一笔脚本请求证据。

内置场景：DNS 解析清单页连续十轮、每轮加载三份脚本，共 30 笔实际请求，其中 10 笔跨源加载
（HTTP 200 成功）因无 `Timing-Allow-Origin` 而拿不到详细计时；另有多来源复核页，甲入口已取得
可信计时、乙入口有一笔跨源成功请求缺详细证据。规则如下：

- **缺证零 vs 实测零**：无详细计时权限时浏览器把 `responseStart`、`transferSize` 等字段清零，
  这类缺证零不可核实，不计入详细计时统计；有证请求中真实测到的 0（连接复用的 TLS 起点 0、
  304 的传输量 0）是实测零，照常计入统计。
- **实际请求数**：缺证请求是浏览器实际发出的请求，计入实际请求数与覆盖率分母，但不能凭加载
  成功取得详细计时通过结论；覆盖率必须 100% 才显示「可复核通过」。
- **发布边界**：一次发报告只能按选定入口/轮次的证据覆盖范围出结论。甲有证可明示限定范围通过；
  甲乙合并材料可保留待补测，系统会拦截把缺证入口与已证实入口一起标记通过的操作。
- **补权与旧报告**：在另一环境补齐权限后须「另开一轮」复核，新轮次取得新证据；已出具报告固化
  发布时的证据快照与缺证字段清单，权限变化不改写旧报告，仍能按原访问核对当时缺了什么。
- **零新增请求**：连续十轮实际加载结束后，再开报告或下载不产生新脚本请求（页面记录的「加载
  结束后新增」恒为 0），普通「再加载一轮」会被拒绝，只有显式「另开一轮」可追加复核。
- **下载核对**：逐笔计时证据 CSV 列出全部请求（含缺证项），并用「详细计时权限 / 零值是否可
  核实 / 缺失字段」三列标明每笔证据；入口覆盖 CSV 区分实际请求数与仅有证的统计样本；单份报告
  可下载 JSON 与快照证据 CSV。运营概览页也新增了缺证统计，修复旧概览下载查不到缺证项的问题。

验证脚本（无需浏览器，node 直接运行）：

```bash
cd frontend
npm run verify            # 依次跑领域规则、SSR 冒烟、API/下载三套验证
npm run verify:forensic   # 19 项领域规则（场景计数、零值判定、发布拦截、补权复核等）
```
