# SRC 资产收集项目：后端/前端批判性审计与编排、基线打新复盘

审计日期：2026-12-23  
审计对象：`D:\file_src\targets_get\src_targetsGet` 当前工作树（含未提交的前端改动）  
审计视角：SRC/众测资产收集、持续变更发现（打新）、单机/小团队服务  
验证基线：`python -m pytest -q`，74 项全部通过（2.87s）

---

## 0. 结论先行

这个项目的方向是对的：把 ICP、子域、URL/JS、证书、落点、探活串成可重跑流水线，并用“资产库存”而不是日志流作为前端主界面。代码分层清楚，缓存、队列、快照、路径校验、去重和 HTML 转义都有实际实现，明显不是玩具脚本。

但它当前最核心的承诺——“基线打新，发现新资产”——还不成立为可靠产品能力。主要问题不是某一个采集器，而是**基线语义不完整**：

1. 任何一次跑次（包括只跑部分阶段、dry-run、`keep_going` 下带失败阶段的跑次）都会写 `snapshot.json`，下一轮又只按文件修改时间选“最近快照”。一次局部成功或半失败跑次，就能污染下一轮基线。
2. 打新二次分析只接收“新增主机名”，并在排序前直接按输入顺序截断；新增 URL、端口、证书没有定向富化路径。高价值的新 `admin/api` 主机可能被低价值主机挤掉。
3. 缓存不是内容完备的：`step 6` 只哈希 `host_pool.txt`，却还消费 `resolved.jsonl`、证书阶段的 IP/端口映射文件；源码指纹又漏了多个会影响结果的模块。上游证据变了，下游仍可能直接跳过。
4. 前端在配置 `STEP8_TOKEN` 后连不上自己家的 API；服务端强制 token，前端请求封装完全不发送 token。VPS 部署路径与 UI 实现互相矛盾。
5. 前端/后端还有若干真实的一致性问题：活动任务可被同名 `force` 跑次复用目录；目标台账存在并发丢更新；`catchall` 会把整站 SPA 壳全部隐藏；库存超过 3000 条时静默截断；日志轮询在内存日志裁剪后会卡死。

**判断：** 作为“采集脚本编排 + 本地工作台”，可用；作为“可靠基线与新增资产发现系统”，必须先修基线完整性、缓存一致性和任务身份隔离，再谈扩源和界面。否则资产越多，误报“打新”和漏报会越严重。

---

## 1. 项目实际架构与数据流

### 1.1 代码地图

| 层 | 文件 | 职责 |
|---|---|---|
| API/工作台 | `desk/api_server.py` | FastAPI、单 worker 队列、每日调度、启动恢复、库存/日志/产物接口 |
| 编排 | `desk/pipeline.py` | 阶段波次、缓存判定、输入哈希、子进程调用、快照写入 |
| 采集器 | `collectors/icp.py`、`subdomains.py`、`urls.py`、`certs.py`、`landing.py`、`probe.py` | ICP、子域、URL/JS、证书/测绘、落点、探活分桶 |
| 公共能力 | `common/*.py` | 去重/归一、排序截断、HTTP 质量、JS/sourcemap、快照、打新、运行时、网络防护 |
| 台账 | `desk/targets_store.py` | 目标台账与调度配置 JSON |
| 前端 | `desk/web/index.html`、`app.js`、`styles.css` | 无构建静态页，资产库存、扫描任务、添加目标 |
| 测试 | `tests/` | 74 项 Python 单测；无 JS 测试、无编排端到端测试 |

### 1.2 实际执行波次

`Pipeline.run()` 的真实顺序（不是 `DEPS` 配置驱动）：

```text
输入（entities / roots / targets）
  └─ Wave1  12 ICP ──► roots.txt
  └─ Wave2  3 子域  ∥  3b URL/JS ──► subdomains / urls / hosts_from_urljs
  └─ Wave2.5 3bjs：对子域 + URL 主机再跑一轮 JS-only
  └─ Wave3  45 证书/测绘 ──► hosts/ips/ports
            45js：对证书/测绘新增主机补 JS/sourcemap
  └─ Wave4  merge：主机池/URL 池，排序、配额截断
  └─ Wave5  6 落点：IP/CDN/端口，ip2host 回灌 host_pool/url_pool
  └─ Wave6  daxin：首次建基线；后续找新增主机，探活 + JS/map，回灌池
  └─ Wave7  7 探活：httpx + 质量分层 + 分桶
  └─ 结束：写 snapshot.json / diff.json / summary.json
```

前端只消费 `/api/runs/{id}/inventory` 和 `/api/runs` 等接口，不直接读文件夹；这层抽象是好的。

### 1.3 编排值得保留的设计

- 功能目录 + 旧 `step_*` 目录兼容，历史数据可读。
- 子域和 URL/JS 正交并行，避免所有阶段串行拖长。
- `input_hash` + `step_meta.json` 支持重复跑跳过；`--force` 可打破缓存。
- 单 worker 串行执行 deep 任务，避免多个任务同时打 ICP 限流文件。
- 队列落盘 + 启动恢复，重启后会重排未完成跑次。
- `common/runtime.atomic_write_json` 用临时文件 + `os.replace`，Windows 下读共享打开，避免半截 JSON。
- 前端渲染基本都走 `esc()`，未发现直接的 DOM XSS 入口。

这些不是装饰，是这个项目应该继续保留的骨架。

---

## 2. 详细工作编排审计

### 2.1 `DEPS` 是死配置，真实依赖硬编码在 `run()`

`desk/pipeline.py:64-75` 定义了 `DEPS`，全仓只有这一处出现，没有任何执行器读取它。真实顺序在 `desk/pipeline.py:1194-1235` 手写。以后新增阶段时，很容易出现“依赖表写了、执行器没改”或反过来的漂移。

**建议：** 要么让执行器从依赖表拓扑排序，要么删掉 `DEPS`。当前体量下，删掉更诚实；手工波次 + 明确注释即可。

### 2.2 并行波次没有全局速率预算

Wave2 同时运行：

- `3` 子域：deep 档带 `--active`，会做主动 DNS 枚举；
- `3b` URL/JS：`katana -jc` + 历史 URL + JS 抽取，直接向目标发请求。

单步内部有限速参数，但编排层没有“整个 run 共享的 QPS/并发预算”。deep 档 `step7` 又是 `--rate-limit 40`，并且每天定时任务对所有 `daily` 目标逐条跑完整 deep。对单目标小范围可用；目标一多，峰值流量和第三方源额度都不可控。

**建议：** 增加运行级 token bucket（按域名/第三方源分别计数），把 `step3_active`、`step3b`、`step7` 的并发都纳入；每日任务区分“全量基线周任务”和“轻量增量日任务”。

### 2.3 缓存判定不验证产物是否还在

`_should_skip_cached()`（`desk/pipeline.py:315-328`）只看：

- `step_meta.json` 存在；
- `status == ok`；
- `input_hash` 一致。

完全不检查 `outputs` 里声明的产物是否存在、是否为空。典型事故：手工清理了某个阶段的输出目录，或磁盘异常导致文件丢失，但 `step_meta.json` 还在。下一轮编排会打印 `cache hit → skip`，下游拿到空输入，用户却看到“已完成”。

**建议：** 缓存命中前校验 `meta["outputs"]` 的文件存在且大小/行数合理；输出缺失则视为 miss。

### 2.4 步骤 7 的入口配额与“首页保底”容易造成语义误解

`step_merge` 给 URL 池留首页配额，但 `step_7` 读取 `url_pool` 后，只有在 `len(urls) < max_urls` 时才补主机首页（`desk/pipeline.py:1113-1132`）。如果 merge 阶段 URL 池已经被路径占满，新增主机首页仍可能进不了最终探活集；而 `host_pool` 里的主机只出现在库存的“未探测/无响应”里。

这个设计在“优先业务路径”上说得通，但对“新增主机必须至少被探一次”的打新目标是冲突的。建议把“新主机首页保底”做成硬约束，而不是剩余配额补丁。

### 2.5 `analyze_new_hosts` 串行抓取，深打新会拖慢整条队列

`common/daxin.py:143-263` 对新增主机是顺序 `for` 循环，每台先探首页，再抓 JS，再抓 sourcemap；没有线程池。`daxin` 默认 cap 40/80，最坏情况是几十台 × 多次超时（每次 10s）。单 worker 队列下，一个慢目标会阻塞后面所有目标。

**建议：** 用有界线程池/信号量并发，保留每主机串行、跨主机并行；或者把 daxin 拆成独立队列任务，不占用主采集 worker。

### 2.6 共享临时文件会破坏并发隔离

`collectors/urls.py:379` 和 `collectors/urls.py:551` 使用固定路径：

- `collectors/out_verify/_httpx_in.txt`
- `collectors/out_verify/_katana_seeds.txt`

API 单 worker 下同一时刻只有一条 pipeline，问题不暴露；但命令行并发、多个 uvicorn worker、或以后把队列拆成多进程时，两个 URL 采集任务会互相覆盖种子文件，爬到另一个目标的 URL。当前“单 worker”是隐含前提，代码没有强制。

**建议：** 所有临时文件放进本次 run 的 outdir（如 `outdir/3b/_tmp/`），禁止 collector 写共享目录。

### 2.7 测试覆盖缺口

74 项测试集中在去重、排名、质量分类、Shodan 解析、路径安全、部分快照逻辑。以下高风险路径没有测试：

- `Pipeline.run()` 的波次顺序、缓存命中/失效、失败续跑；
- 快照完整性与基线选择；
- `api_server` 的 token 校验、队列恢复、取消竞态；
- 前端 `api()` 的 token 头、日志 offset、库存截断提示。

---

## 3. “基线打新”语义审计

### 3.1 设计意图（应保留）

当前实现想表达的是：

1. 首次收集只建立基线，不做“新增”判断；
2. 后续同目标跑次，与该目标最近一次快照比较；
3. 差异覆盖主机、证书主机、主机端口、URL、存活 URL、可展示 URL；
4. 对新增主机再探活（含 40x），并补 JS/sourcemap；
5. 新增结果回灌 host/url 池，供步骤 7 继续探活。

这个方向是正确的：**打新不是漏洞扫描，而是“覆盖面变化 + 新资产优先验证”**。

### 3.2 但当前“基线”不是可信基线

#### 问题 A：任何跑次都写快照，局部跑次也会成为下一轮基线

`Pipeline.run()` 在计算完步骤状态后无条件调用 `write_snapshot_and_diff()`（`desk/pipeline.py:1237-1257`），即使：

- 只传了 `--only` / `--skip` / `--from-step` / `--targets`；
- `dry_run=true`；
- `keep_going=true` 下某阶段失败，state 最终为 `failed`；
- 某数据源降级，state 为 `degraded`；
- 当前跑次只覆盖部分阶段或部分产物。

而 `find_prev_snapshot()`（`common/snapshot.py:156-174`）只按 `snapshot.json` 的 mtime 选最新，且只比较 `target_key`，不检查该快照是否来自完整跑次、是否失败、是否降级、是否同一 profile/配额。

**可复现的后果：** 先有一次完整基线（hosts 含 2 个主机），再做一次只跑步骤 7 的局部跑次，其 `host_pool_all.txt` 为空或只剩少量主机，但 snapshot 仍会写出 `hosts=[]`。下一轮完整收集时，`find_prev_snapshot()` 会选中这个 mtime 更新的局部快照，把全部旧主机都判成“新增”，产生大规模误报；反向情况则会漏报。

**最小修复：**

- `write_snapshot_and_diff` 只在“完整采集跑次”且 `status in {ok, degraded}` 且没有 `only/skip/from_step/targets/dry_run` 时写 `snapshot.json`；
- 局部跑次只写 `diff_partial.json`，不进入基线候选；
- snapshot 增加 `complete_scope`、`profile`、`max_hosts/max_urls`、各阶段状态、源覆盖清单；
- `find_prev_snapshot` 过滤掉不完整/失败/不同 scope 的快照，再按 `captured_at`（而非 mtime）选最新。

#### 问题 B：源失败/降级会制造“消失再出现”的假打新

如果上一轮某外部源临时 429/超时，当前 `host_pool_all` 不含该源的历史主机，但快照仍被写为完整基线。下一轮源恢复，这些旧主机会被当成新增。当前 snapshot 没有记录“哪个源这轮没覆盖到”，无法区分：

- 资产真的下线/移除；
- 这轮根本没查到。

**最小修复：** snapshot 记录每阶段/每源 `status` 和 `input_count`；diff 只对“本轮覆盖到的源”做集合差，未覆盖源沿用上次已知集合并标记 `coverage_gap`。

#### 问题 C：基线只按 target_key 关联，scope 变化无法表达

`run_target_key()` 由 entities/roots 文本决定。只要 target.json 里的 key 不变，哪怕本轮 ICP 扩出了新根域、或人工改了 scope，仍会和旧快照比较。scope 本身没有版本号，也没有 in/out 裁决状态。

**最小修复：** 单独存 `scope_version/scope_hash` 和每条资产的 `scope_status`；scope 变化时保留旧资产但标记 `scope_changed`，不要简单当作“新增”。

### 3.3 打新富化只覆盖新增主机，且截断前不排序

`new_hosts_against_baseline()` 返回的是 `host_pool_all` 里的顺序差集；`step_daxin` 直接 `newcomers[:cap]` 传给 `analyze_new_hosts()`（`desk/pipeline.py:1041-1050`）。没有调用 `rank_hosts()`，也没有按高价值标签（admin/api/sso/login 等）、URL 证据、新端口、证书错误等排序。

后果：如果一次新增 200 个主机，cap=40，排在前面的是子域源顺序中的低价值主机，后面的 `new-admin`、`new-api` 根本不会被二次分析。即使它们后来进入 step7，也没有定向 JS/map 富化。

同时，新增 URL、新增端口、新增证书只在 diff 中计数，没有对应的“新增即验证”流程：

- 新增 URL 只靠全量 step7 和全局 `max_urls` 配额；
- 新增端口只出现在 host_ports diff；
- 新增证书只出现在 cert_hosts diff。

**建议：**

1. `newcomers = rank_hosts(newcomers, url_hosts=..., new_hosts=set(newcomers))[:cap]`；
2. diff 之后按类型生成待验队列：new_host / new_url / new_port / new_cert / new_live，各自有优先级；
3. 打新结果写入 `daxin/summary.json` 时带上排序依据和被截断列表，UI 能显示“因配额未分析”。

### 3.4 建议的新基线模型

不要把 snapshot 做成一个“字符串集合大杂烩”。建议结构：

```json
{
  "snapshot_version": 2,
  "target_key": "r:example.com",
  "run_id": "20261223_...",
  "captured_at": "2026-12-23T03:00:00Z",
  "complete_scope": true,
  "profile": "deep",
  "scope_hash": "sha256:...",
  "collector_fingerprint": "sha256:...",
  "coverage": {
    "stages": {"3": "ok", "3b": "degraded", "45": "ok", "6": "ok", "7": "ok"},
    "sources": {"crtsh": "ok", "shodan": "timeout", "rapiddns": "ok"}
  },
  "assets": {
    "hosts": {
      "a.example.com": {
        "first_seen": "2026-12-01T...",
        "last_seen": "2026-12-23T...",
        "sources": ["crtsh", "js_hosts"],
        "scope_status": "in_scope",
        "evidence": ["cert_san", "dns_a"]
      }
    },
    "urls": {},
    "host_ports": {},
    "certs": {}
  }
}
```

基线选择规则：

- 只选 `complete_scope=true` 且 `scope_hash` 相同的最近快照；
- 如果最新候选来自 `degraded`，保留其可用字段，但缺失源不参与“删除”判断；
- diff 输出分类：`new` / `reappeared` / `changed` / `removed` / `unreachable` / `coverage_gap`；
- 打新队列按价值排序后再受 cap 限制。

---

## 4. 代码审计发现（按严重度）

> 每项都给出具体触发场景、影响和最小修复。行号以当前工作树为准。

### Must fix

#### 1. 局部/失败跑次污染基线

- **位置：** `desk/pipeline.py:1237-1257`，`common/snapshot.py:156-174`
- **触发：** 对同一目标先跑完整收集，再跑 `only=probe` / `dry_run` / `keep_going` 下有阶段失败的跑次。
- **后果：** 下一轮把局部快照当完整基线，旧资产被判成新增，或真实新资产被漏掉。直接破坏“基线打新”。
- **修复：** 只允许完整跑次写基线；快照带完整性/覆盖信息；选基线时过滤并优先按 `captured_at`。

#### 2. 打新主机未排序即截断，新增 URL/端口/证书无定向验证

- **位置：** `desk/pipeline.py:1041-1050`，`common/daxin.py:143-153`
- **触发：** 新增主机数量 > `daxin_max_hosts`（deep 档 80/standard 40）。
- **后果：** 高价值 `new-admin/new-api` 可能排在低价值主机之后被截掉；新增 URL/端口/证书只出现在 diff 计数里。
- **修复：** 用 `rank_hosts` 排序后再 cap；按资产类型拆待验队列；记录截断清单。

#### 3. 前端完全不发送 STEP8_TOKEN，VPS 部署 UI 不可用

- **位置：** `desk/api_server.py:118-124`，`desk/web/app.js:49-61`
- **触发：** 按 `desk/README.md` 在 `STEP8_HOST=0.0.0.0` 时设置 `STEP8_TOKEN`。
- **后果：** 浏览器加载静态页成功，但 `/api/health`、`/api/runs` 等全部 401；界面显示“API 未连接”，无法操作。
- **修复：** 前端增加 token 输入/保存（建议 `sessionStorage` 或同源 HttpOnly Cookie），`api()` 自动附带 `X-Step8-Token` 头；同步处理 401 跳登录态。避免把 token 放 query。

#### 4. 同名 `force` 跑次可复用正在执行的任务目录

- **位置：** `desk/api_server.py:815-827`、`desk/api_server.py:406-444`
- **触发：** `POST /api/runs` 传 `run_name=demo, force=true` 两次，第一次仍在排队/运行。
- **后果：** 两次任务共享同一 `outdir`、同一 `_runs[run_id]`、同一 `_pending_cfg[run_id]`；输入文件、日志、状态、阶段目录互相覆盖，队列出现重复 id。
- **修复：** `run_id` 只要存在于 `_runs` 或 `_queue_order` 就拒绝复用；`force` 只允许用于已结束且显式确认的历史跑次，或者强制生成新 id。

#### 5. 缓存输入不完整，源码指纹漏依赖

- **位置：** `desk/pipeline.py:262-282`、`desk/pipeline.py:930-938`
- **触发：** 改变 `common/ip2host.py`/`common/shodan_client.py` 等未在指纹中的模块；或只更新 `45` 阶段的 `ips.txt`/`host_ports.txt`/`resolved.jsonl`，而 `host_pool.txt` 不变。
- **后果：** `step 6` 继续 `cache hit → skip`，使用旧 IP/端口/反查结果；上游证据变化被静默忽略。
- **修复：** 将实际消费的所有输入文件加入 `inputs_hash`；对 `common/*.py` + `collectors/*.py` 统一做源码内容哈希；把工具版本/关键环境配置纳入 fingerprint；缓存命中前校验 outputs 存在。

#### 6. 目标台账并发丢更新

- **位置：** `desk/targets_store.py:144-210`
- **触发：** FastAPI 同步接口在线程池并发执行 `upsert_target`/`update_target` 的同时，调度线程/队列线程执行 `mark_target_run`。
- **后果：** 两边都读取旧 `targets.json`，各自保存；后写者覆盖先写者。表现为：刚改的 `daily/profile/name` 被覆盖，或新加的目标丢失。
- **修复：** 在 `targets_store` 内加模块级 `RLock`，把所有 load-modify-save 包在锁内；更稳妥是改成单写者或带版本号的 compare-and-swap。

#### 7. `catchall` 规则会误杀整站 SPA/同壳站点

- **位置：** `common/http_classify.py:320-349`，调用顺序 `collectors/probe.py:718-719`
- **触发：** 同一 host 下 ≥4 个 URL 返回相同的 `(status, content_length, title)`，占比 ≥45%。
- **后果：** 根路径、真实业务页也可能全部被标成 `catchall`，`live=false`、`display_eligible=false`；前端默认“只看可测站点”时整站消失，库存 KPI 的“可测/确认存活”同步偏低。
- **实测：** 构造 4 条 Vue SPA 页面（均 200、长度 1316、标题相同），`classify_row` 后再 `mark_catchall`，4 条全部变为 `bucket=catchall, quality_state=catchall, display_eligible=False, live=False`。
- **修复：** 用“随机不存在路径”做动态对照，并比较正文哈希；`/` 首页永不判 catchall；`spa_shell` 优先级高于 catchall；catchall 最多标 `candidate`，不要删除根入口。

### Should fix

#### 8. 后端与前端对“库存完整性”的信息不对称

- **位置：** `desk/api_server.py:1315`，`desk/web/app.js:154-168`、`309-329`
- **触发：** 目标资产超过 3000 条。
- **后果：** API 静默返回 `assets[:3000]`，没有 `truncated` 标记；前端表格只在这 3000 条里搜索、分页，KPI 却显示全量 `hosts_inventory`。用户会以为已经看全，实际部分资产永远搜不到。
- **修复：** 服务端分页/按过滤条件查询；返回 `total_assets`、`returned_assets`、`truncated`；前端在截断时明确提示，筛选下沉到后端。

#### 9. `dry_run` 仍会真实发网络请求

- **位置：** `desk/pipeline.py:395-396`、`754-760`、`1044-1050`
- **触发：** `dry_run=true` 且走到 `45js` 或 `daxin`。
- **后果：** `_run_py` 虽然是 dry-run，但 `analyze_new_hosts()` 是直接 Python 调用，会真实请求目标并写 `summary.json`。用户以为“只看不跑”，实际已产生流量和外部副作用。
- **修复：** `Pipeline` 顶层统一检查 `dry_run`，对直接调用路径也短路；或者 dry-run 只输出计划命令，不进入分析与写产物。

#### 10. 日志轮询在内存裁剪后停更，且可能重复追加

- **位置：** `desk/api_server.py:219-221`，`desk/web/app.js:560-571`、`595-601`
- **触发：** 单个任务日志超过 4000 行；或 `/api/runs/{id}/logs` 响应超过 2 秒导致两次 `setInterval` 回调重叠。
- **后果：** 服务端把内存日志裁到 3000 行后，前端 `logOffset` 仍是 4000，之后 `logs.slice(4000)` 一直为空，日志面板冻结；重叠回调会用同一 offset 取两次，重复追加同一批行。
- **修复：** 日志接口返回 `reset`/最新 offset 或改为游标（行号+run 内序号）；前端检测 `total < offset` 时归零；用 `setTimeout` 串行轮询或在途标志防重入。

#### 11. 取消排队任务与 dispatcher 存在竞态

- **位置：** `desk/api_server.py:153-169`、`884-922`
- **触发：** dispatcher 已 `get()` 到 run_id、释放锁准备调用 `_run_one()` 的间隙，用户取消该 queued 任务。
- **后果：** 取消接口看到状态仍是 `queued`，将任务标 `cancelled`；随后 `_run_one()` 无条件写 `running` 并真正执行。用户收到“已取消”，任务却跑起来。
- **修复：** `_run_one()` 开始前在锁内二次检查状态；取消与出队使用同一状态机；`cancelled` 为终态不可覆盖。

#### 12. 调度时区不校验，失败目标当天不再重试

- **位置：** `desk/targets_store.py:127-141`，`common/runtime.py:128-135`，`desk/api_server.py:583-601`
- **触发：** 用户在前端输入非法时区（如拼写错误）；或每日调度中某个目标 `_start_target_run` 抛异常。
- **后果：** 非法时区被静默落到 UTC，用户以为按本地时间跑；某个目标入队失败会被 catch 吞掉，随后仍把 `last_trigger_date` 设为当天，失败目标要等到明天。
- **修复：** 保存时用 `ZoneInfo` 校验，非法直接 400；逐目标记录失败原因，只有全部成功或明确确认后才推进日期；提供当天重试入口。

#### 13. 反向代理部署下本地信任边界失效

- **位置：** `desk/api_server.py:110-125`
- **触发：** 应用绑定 `127.0.0.1`、未设 token，但前置 Nginx/Caddy 对外暴露并把请求反代到回环。
- **后果：** `request.client.host` 是 `127.0.0.1`，`allow_remote` 为 false，所有 API 都被当作本机请求放行。外网用户可创建任务、读产物。
- **修复：** 不能只看 socket peer。若存在 `X-Forwarded-*`/`Forwarded` 且启用代理模式，要求 token；或者始终要求 token（即使回环），仅对明确 `STEP8_TRUST_LOOPBACK=1` 的本机调试放行。

#### 14. 共享临时文件破坏多进程/并发隔离（次级并发风险）

- **位置：** `collectors/urls.py:379`、`collectors/urls.py:551`
- **触发：** 两个 `urls.py` 同时运行（CLI 并行、多 worker、或未来任务并发）。
- **后果：** `_httpx_in.txt`、`_katana_seeds.txt` 互相覆盖，可能把 A 目标的种子交给 B 目标爬取。
- **修复：** 临时文件放本次 outdir；或用 `tempfile` 唯一路径并清理。

### Nice to have

#### 15. 清理死代码与未使用配置

- `desk/pipeline.py:64-75` 的 `DEPS` 从未被读取；
- `desk/dedupe.py` 没有调用方，属于兼容壳；
- `_fingerprint` 还把它列入依赖文件，增加无意义失效。
- **建议：** 删除或真正接线；保留一份“阶段契约”文档即可。

#### 16. API 的 `only/skip/from_step` 与 CLI canonical 规则不一致

- **位置：** `desk/api_server.py:856-857` 直接使用原始字符串，CLI 的 `parse_args` 会走 `canonical_stage()`（`desk/pipeline.py:1328-1330`）。
- **后果：** API 传 `only=landing`（README 示例里的功能名）时不会被映射为内部 `6`，任务可能空跑/跳过。
- **修复：** API 同样调用 `canonical_stage()` 并校验未知阶段返回 400。

---

## 5. 前端专项意见

1. **先修 token 链路**，否则所有 VPS 功能都不可用。
2. **库存截断必须显式可见**。当前 KPI 与表格口径不一致，是“看起来全、实际不全”的典型误导。
3. **日志轮询改为串行 + 可重置游标**，并处理 `document.hidden` 恢复后的补拉。
4. **补上撤销/失败反馈**：`targetList` 的 checkbox/“再收集”请求失败时没有回滚 UI，也没有错误提示。
5. **`runSelect` 只拿到最近 50 个跑次**（API `list_runs` 末尾 `[:50]`，`desk/api_server.py:796`），老跑次无法从下拉框选到。若要长期留档，需要分页或按目标筛选。
6. **渲染层安全目前是好的**：表格、抽屉、卡片都用了 `esc()`，未发现直接注入；后续新增字段继续坚持这一习惯。

---

## 6. 修复顺序建议（可直接排期）

### P0：先让“基线打新”可信

1. 基线快照只由完整跑次写；增加 completeness/coverage/scope_hash；
2. `find_prev_snapshot` 过滤不完整/不同 scope，按 captured_at 选；源未覆盖不判删除；
3. 打新主机按 `rank_hosts` 排序后再 cap；补充 new_url/new_port/new_cert 定向验证队列；
4. 缓存：补全 step6 输入哈希、全量源码指纹、输出存在性校验；
5. 修 `catchall` 误杀（SPA 首页保底 + 随机路径对照）。

### P1：服务与任务身份

6. 前端 token 支持；
7. 禁止活动 run_id 复用；
8. `targets_store` 加锁；
9. 修取消竞态、日志 offset/轮询、`dry_run` 短路；
10. 修反向代理信任与调度时区校验。

### P2：体验与治理

11. 库存服务端分页/截断提示；
12. 明确 `only/skip/from_step` API 规范；
13. 删除 `DEPS`/dedupe 兼容壳；
14. 增加 pipeline 端到端、API token、并发台账、快照完整性测试；
15. 把每资产 source/evidence/scope 落入库存，支持“为什么它在表里”的追溯。

---

## 7. 验证记录

- `python -m pytest -q` → **74 passed in 2.87s**。
- 手工复现 `mark_catchall` 误杀 SPA：4 条同壳 200 页面全部被判 `catchall / display_eligible=false / live=false`。
- 手工复现快照选择：`find_prev_snapshot()` 在完整旧快照与空主机新快照并存时，选中的是 mtime 更新的空快照。
- 代码级确认：前端 `desk/web/` 目录无 `token`/`step8` 字符串；`api()` 只发 `fetch(path, opts)`，不附加认证头。

---

## 8. 未检查/未覆盖范围

- 未读取 `data/.env` 内容，未审计真实第三方 API key 的权限与额度。
- 未对 `collectors/certs.py`、`landing.py`、`icp.py` 的每个外部 API 解析分支逐行审计；本次重点放在编排、快照、缓存、API 与前端主链。
- 未运行真实 deep 全流程（会对外发起采集并有配额消耗），因此没有端到端网络实测。
- 未做浏览器自动化 E2E/可访问性实测；前端结论基于静态代码审计与接口契约对照。
- 未逐篇全文精读 100 份外部资料；外部资料以检索摘要和官方文档为筛选依据，详见配套调研文档。

---

## 9. 外部资料对本项目的直接映射

配套文档：`docs/research/asset-collection-100-sources.md`。

最值得立刻吸收的 6 条外部经验：

1. **基线不是“最新一次跑完的结果”，而是“范围明确、覆盖已知、可解释的清单”**（DedSec、Shifter、hakluke）。
2. **多源覆盖必须带 source health；源失败不能制造删除/新增**（DedSec 的 churn vs change、Field Guides 的多源合并）。
3. **增量先排序再截断，按资产类型分流**（Bug Bounty Playbook 的 target ranking、ASM 持续监控资料）。
4. **JS/API 发现要覆盖懒加载 chunk、source map 与动态 XHR，不能只看首页引用的 JS**（JSMon、Intigriti、mmartin）。当前项目静态抽取已覆盖部分，但没有 headless 渲染，动态路由是盲区。
5. **资产清单必须有证据/归属/scope 状态**（OWASP WSTG、HackTricks、ARWAD、国内 SRC 实践）。当前快照只有字符串集合，溯源能力不足。
6. **编排系统要共享速率预算、隔离运行目录、验证产物再缓存**（reNgine/reconFTW/BBOT 架构资料）。当前单 worker 默认掩盖了部分并发问题，架构上应主动隔离。

---

## 10. 2026-12-23 修复记录

已在当前工作树处理以下问题：

- **基线完整性**：snapshot 增加 `complete_scope`、`pipeline_status`、`profile`、`scope_hash`、`coverage`；只有 `status=ok` 且没有 `only/skip/from_step/targets/dry_run` 的完整跑次写 `snapshot.json`，其余写 `partial_snapshot.json`；`find_prev_snapshot` 只选完整且同 profile scope 的快照，并按 `captured_at` 排序；snapshot 的 URL 基线改用未截断的 `url_pool_all.txt`。
- **打新排序与分类**：`step_daxin` 对新增主机先 `rank_hosts` 再按 cap 截断，`45js` 同样排序；输出 `change_queue.json`，区分 new_hosts、new_urls、new_host_ports、new_cert_hosts 和未分析主机；前端打新面板展示分类计数与截断数。
- **缓存输入完整性**：`step 6` 的缓存输入纳入 `roots.txt`、`resolved.jsonl` 和全部 `45` 阶段 extra 文件；源码指纹覆盖 `common/*.py`、`collectors/*.py`、词表和内置指纹文件，并纳入 profile 有效参数；缓存命中前校验声明的产物存在；缓存命中时保留原 outputs 元数据。
- **前端 token**：新增 API Token 输入（sessionStorage），所有 `/api/*` 请求自动附带 `X-Step8-Token`；401 时自动展开输入并提示。
- **run_id 隔离**：同名 `force` 跑次若处于 queued/running（内存或磁盘状态）返回 409；非 force 的同名冲突继续自动加后缀；创建任务整段加锁，消除并发抢同名窗口。
- **前端重点展示**：后端按 admin/api/login/auth_wall 和主机高价值标签计算 `priority`，排序时优先并把 priority 放到截断前；前端新增“重点资产”KPI、“只看重点”筛选、行内重点徽章和侧栏字段。

验证：FastAPI 环境 `D:\env_minconda3\python.exe -m pytest -q` → **82 passed**；`node --check desk/web/app.js` 通过；`py_compile` 通过。  
尚未处理：目标台账加锁、库存 3000 条分页、dry-run 直连网络、日志轮询、取消竞态、调度时区、反向代理信任、共享临时文件等非本次五项范围的问题。
