# plat（平台面收集）功能与工作流接入审计 + 冒烟测试记录

审计日期：2026-12-23  
范围：`collectors/platforms.py`、`common/platform_extract.py`、编排接入、API 库存接入、测试  
结论：主链已接通，五项来源在可控数据下都能产出资产；但当前有 1 个可导致进程卡死/内存爆发的实现缺陷、1 个真实出现过的不可靠失败路径，以及若干可观测性和安全加固项，不能判为“完全无问题”。

---

## 1. 功能定位与编排接入

新增 `plat` 阶段负责从协作/文档平台收集 scoped 主机与 URL，并只记录泄露类型：

- GitHub 代码搜索 + raw 文件片段
- Gitee issues + README
- Postman public search + collection
- SwaggerHub specs
- 由前序文本种出的 Apifox 文档

### 编排链路

- `desk/pipeline.py`
  - `STEP_SCRIPTS["plat"] = collectors/platforms.py`
  - `STAGE_SEQ = 12,3,3b,plat,3bjs,45,45js,merge,6,daxin,7`
  - Wave2：`3 ∥ 3b ∥ plat` 并行
  - `merge` 读取 `platforms/hosts.txt`，`urls.txt` 进入 URL 证据池
  - `step_plat` 记录 `hosts/urls/summary` 产物，失败按 `keep_going` 传播
- `common/layout.py`
  - `plat -> platforms`，支持 `platform/platforms` 别名
- `common/progress.py`
  - 阶段名称“代码与文档平台收集”，权重 8，进度顺序包含 `plat`
- `desk/api_server.py`
  - 库存读取 `platforms/hosts.txt`、`urls.txt`
  - `_plat_index()` 汇总 `platform_sources` 和 `evidence_url`
- profile
  - quick：关闭
  - standard：GitHub + Gitee + Postman
  - deep：再开 SwaggerHub + Apifox

### 接入评估

**通过：**
- quick/standard/deep 开关与文档一致；
- `plat` 有独立目录、缓存输入、指纹、步骤元数据和失败状态；
- 平台主机能进入 `host_pool_all`，平台 URL 能进入 `url_pool_all`；
- 平台来源和证据链接能进入库存资产字段；
- 首次只跑 `plat` 不会错误写完整基线（写 `partial_snapshot.json`）；
- GitHub 缺 token 只跳过该源，不中断其他源。

**风险点：**
- `merge_host_files()` 用 `p.name` 统计来源，`platforms/hosts.txt` 与 `certs/hosts.txt` 同名，`merge.json` 的来源计数会互相覆盖（最终主机池数据不丢，但审计账本失真）。
- 平台阶段与 `3 / 3b` 并行，未共享全局第三方速率预算；平台内部有 sleep，但多域/多任务下仍可能放大额度消耗。

---

## 2. 关键发现

### Must fix

#### 1. OpenAPI path 展开是 2^N 组合爆炸，可能卡死或 OOM

- **位置：** `common/platform_extract.py:257-282`
- **问题：** `openapi_hosts_and_urls()` 对每个 path 都遍历 `list(urls)` 并把 `prefix + path` 继续追加回 `urls`。前面的 path 生成的 URL 又会在后续 path 中继续参与拼接。
- **实测：**

```text
paths=5  -> urls=33
paths=10 -> urls=1025
paths=15 -> urls=32769
```

`20` 个 path 将达到约 100 万条 URL，`30` 个 path 约 10 亿条。SwaggerHub 是 deep 默认开启项，一个包含几十个 path 的正常规范就足以拖垮 `plat` 阶段。
- **影响：** `plat` 阶段超时/内存暴涨，整条 deep 流水线被拖住，甚至进程被杀。
- **最小修复：** 先固定前缀列表，再逐个 path 只追加一次：

```python
prefixes = list(urls)
for path in paths:
    if isinstance(path, str) and path.startswith("/"):
        for prefix in prefixes:
            urls.append(prefix.rstrip("/") + path)
```

同时给单个 spec 的 path 数和最终 URL 数设上限。

#### 2. 单个 HTTP 非 200 就 break，整个来源不再尝试后续查询

- **位置：** `collectors/platforms.py:330-334`（Gitee）、`442-443`（Postman fallback）、`513-520`（Postman）、`598-602`（SwaggerHub）
- **问题：** 任一 query 返回非 200 后直接 `break`，剩余根域/主体/分页都不再尝试；没有重试，也没有区分“本 query 无结果”和“瞬时网络/接口失败”。
- **实测：** 第一次实时冒烟中，Postman 搜索返回 `postman_http_404`，该来源直接 `degraded`；同一环境下稍后单独再跑 Postman，搜索成功并取回 27 条结果。
- **影响：** 一次瞬时 404/429/5xx 就丢掉整个平台来源的覆盖，deep 基线可能漏资产，且 `degraded` 不进入基线，可能造成下一轮“补打新”的噪声。
- **最小修复：** 对 5xx/429/超时做 2–3 次退避重试；单个 query 失败后 `continue` 下一个 query，而不是 `break`；最后按“至少一个 query 成功”决定来源状态。

### Should fix

#### 3. `merge.json` 来源统计发生同名覆盖

- **位置：** `common/assets.py:130-144`、`desk/pipeline.py:931-940`
- **问题：** `merge_host_files()` 使用 `per[p.name]` 作为来源 key；`platforms/hosts.txt` 和 `certs/hosts.txt` 都叫 `hosts.txt`，后一个覆盖前一个的计数。
- **实测：** 同时放入 `platforms/hosts.txt=plat.acme.test` 和 `certs/hosts.txt=cert.acme.test`，`merged/merge.json` 的 `sources` 只有 `roots.txt:1`、`hosts.txt:1`，两个 hosts.txt 的 2 条来源统计合并成 1 条。最终 `host_pool_all.txt` 仍包含两台主机。
- **影响：** 资产本身不丢，但增量审计、面板来源统计和排障会误判。
- **最小修复：** 使用相对路径或 `parent/name` 作为 key，例如 `platforms/hosts.txt`、`certs/hosts.txt`。

#### 4. SwaggerHub 返回的 spec URL 未做域名约束，存在 SSRF 面

- **位置：** `common/platform_extract.py:240-254`、`collectors/platforms.py:610-618`
- **问题：** `swaggerhub_spec_urls()` 只按 `type` 取 `url`，随后直接交给 `http_request()` 请求；没有限制目标 host 必须是 `swaggerhub.com`/`smartbear.com`，也不校验重定向后的最终 host。
- **影响：** 如果公开 SwaggerHub 索引数据中混入内网或元数据地址，采集器会在本机网络上下文发起请求。
- **最小修复：** 只接受 `https://api.swaggerhub.com/...` 或明确白名单域名；禁用跨 host 重定向，或在每次重定向前检查 host。

#### 5. 测试覆盖不足，成功路径主要靠手写 smoke 覆盖

- **位置：** `tests/test_platforms.py`
- **现状：** 自动化测试覆盖了范围过滤、泄露类型、缺 token、Gitee issue 成功路径；没有覆盖：
  - Postman 搜索/collection 成功路径；
  - SwaggerHub spec URL 解析；
  - Apifox 文档种子提取与抓取；
  - OpenAPI path 展开的规模上限；
  - `step_plat` + `merge` 的编排级测试。
- **影响：** 本次发现的 2^N 爆炸和无重试问题都没有测试兜底。
- **最小修复：** 把下面的 mocked smoke 场景固化成 `tests/test_platforms.py` 用例，并对 OpenAPI 展开断言 `len(urls)` 不超过 path 数线性增长。

### Nice to have

- Gitee 的 `access_token` 放在 URL query（`collectors/platforms.py:326-328`），会进入代理/访问日志；优先使用请求头。
- `platforms.py` 无参数运行时默认开 GitHub/Gitee/Postman、但 SwaggerHub/Apifox 默认关，CLI 帮助未说明这种“默认组合”；建议在 help 和 README 明确，或统一由显式 flags 控制。
- `summary.status` 在“来源均空但无失败”时可能是 `ok`；建议在 UI/汇总中把 `empty` 与 `ok` 区分展示，避免把“无发现”读成“已充分覆盖”。

---

## 3. 冒烟测试记录

### 3.1 全量自动化测试

```powershell
D:\env_minconda3\python.exe -m pytest -q
```

结果：**89 passed**（包含 `tests/test_platforms.py`）。

### 3.2 CLI 实时冒烟：全部来源，假根域

```powershell
D:\env_minconda3\python.exe collectors\platforms.py ^
  -f <tmp>\roots.txt -o <tmp>\out ^
  --github --gitee --postman --swaggerhub --apifox ^
  --github-queries 1 --raw-files 0 --postman-collections 1 ^
  --gitee-pages 1 --swagger-specs 1 --apifox-docs 1
```

结果：

- `github`：缺 token，跳过；
- `gitee`：1 页，0 主机；
- `postman`：首次 `postman_http_404`，来源 degraded；
- `swaggerhub`：0 主机；
- `apifox`：无公开文档种子；
- 汇总：`status=degraded, hosts=0, urls=0`，退出码 0；
- 产物：`hosts.txt`、`urls.txt`、`by_source.json`、`summary.json`、`evidence.jsonl` 等均生成。

> 该次 Postman 404 暴露了“无重试 + 首个失败即 break”的真实问题；随后单独重跑 Postman 成功，说明更可能是瞬时接口失败，而不是代码路径完全不可用。

### 3.3 CLI 实时冒烟：仅 Postman

```powershell
D:\env_minconda3\python.exe collectors\platforms.py ^
  -f <tmp>\roots.txt -o <tmp>\out ^
  --postman --postman-collections 1
```

结果：

- Postman 搜索成功；
- `hosts=0, urls=0, collections=1, rejected=76`；
- `source_health.postman.status=empty`，汇总 `status=ok`；
- 验证了搜索、结果解析、collection 抓取、范围过滤写盘链路可运行。

### 3.4 编排级冒烟：只跑 plat + merge

```powershell
D:\env_minconda3\python.exe desk\pipeline.py ^
  --roots <tmp>\roots.txt --only plat ^
  -o <tmp>\run --profile standard --force --keep-going
```

结果：

- `plat`：`status=ok`，耗时约 5.82s；
- `merge`：`status=ok`；
- `pipeline_state` 中 `plat` 和 `merge` 均记录产物；
- 只跑 `plat` 时 `platforms/hosts.txt`、`urls.txt`、`summary.json` 正常落盘；
- 因为 `only=plat`，最终写的是 `partial_snapshot.json`，没有误写完整基线；
- 这次没有发现资产（假根域），但验证了编排、缓存元数据、合并和快照写入链。

### 3.5 全来源 mocked smoke：成功路径

用临时 Python 脚本把 `platforms.http_request` 替换成固定响应，模拟：

- GitHub code search + raw 文件；
- Gitee issue；
- Postman search + collection；
- SwaggerHub specs + OpenAPI spec；
- Apifox 文档页；
- 所有来源都返回范围内主机。

结果：

```text
status=ok hosts=6 urls=10 leaks=1
source_health:
  github ok
  gitee ok
  postman ok
  swaggerhub ok
  apifox ok
hosts: api.acme.test, portal.acme.test, gitee.acme.test, pm.acme.test, spec.acme.test, docs.acme.test
leaks: {"hint":"bearer", ...}  # 只保留类型和证据链接
```

说明五个来源的成功路径都能抽取、过滤、去重、写盘，泄露轨未落明文。

### 3.6 平台输出进入合并池

在临时 run 中手工放入：

- `platforms/hosts.txt = api.acme.test`
- `platforms/urls.txt = https://api.acme.test/v1/users`

执行 `Pipeline.step_merge()`，结果：

```text
host_pool_all: acme.test, api.acme.test
url_pool_all: https://api.acme.test/v1/users, https://api.acme.test/, https://acme.test/
```

验证 `plat` 主机/URL 确实进入后续落点与探活输入池。

### 3.7 库存索引接口

调用 `api_server._plat_index()` 读取临时 `platforms/by_source.json` 与 `evidence.jsonl`，返回：

```text
{'api.acme.test': ['github', 'postman'], 'pm.acme.test': ['postman']}
{'api.acme.test': 'https://github.com/a/b', 'pm.acme.test': 'https://postman.com/x'}
```

说明平台来源和证据链接能正确映射到库存资产。

### 3.8 编译与 CLI 检查

```powershell
D:\env_minconda3\python.exe -m py_compile ^
  collectors/platforms.py common/platform_extract.py ^
  desk/pipeline.py common/progress.py common/layout.py
```

通过；`platforms.py --help` 正常输出参数列表。

---

## 4. 最终判断

- **主线编排接入：基本正确。** profile、波次、merge、库存字段、进度和目录布局都已接通；平台输出能进入主机/URL 池。
- **五个来源实现：在 mocked 响应下全部可用。** GitHub 缺 token 的降级行为也符合文档。
- **不能判定“无问题”。** 需要先修：
  1. `openapi_hosts_and_urls()` 的 2^N 展开；
  2. 平台 HTTP 失败重试与单 query 失败不中断整个来源；
  3. 建议顺手修 merge 来源统计同名覆盖和 SwaggerHub URL 白名单；
  4. 将 mocked smoke 固化为测试。
- **实时依赖仍受外部 API 影响。** Postman 私有搜索接口、Gitee 公共接口和 SwaggerHub 的可用性会波动，应保留 source_health 并让失败可重试，而不是把一次 404 当成全源结束。
