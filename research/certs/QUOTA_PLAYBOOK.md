# 步骤 4–5：目标冻结 + 测绘限额优化手册

> 证据来源：GitHub 重新筛选（≥100 仓）+ README 策略命中 + 高星仓（uncover / AsamF / ThunderSearch / xl-search / fine / Deadpool / fofa_viewer / koko-moni / fofaEX 等）。  
> **硬约束：本阶段目标信息只从测绘平台 API/导出获取，不拿子域工具、DNS 爆破、端口扫描、JS 爬虫冒充本阶段产出。**

---

## 1. 步骤 4–5 目标（冻结）

方法论对齐后，本阶段只回答两件事，且**答案字段必须来自测绘平台返回**：

| 步骤 | 目标 | 测绘侧做法 | 要落盘的字段（来自平台） |
|------|------|------------|-------------------------|
| **4 证书组织名回捞** | 用组织名/证书关键字把「只挂在证书上的资产」捞回来 | 对每个根域 + 每个组织名发 `domain` ∪ `cert`（或引擎等价方言） | host / ip / port / cert 相关字段 / 引擎 / 查询式 |
| **5 网络空间测绘面** | 补非 Web 端口、标题、证书面、IP 面（相对纯 DNS 子域清单） | 同一批查询的结果面；可多引擎并集 | ip、port、title、banner/product（若有）、cert_cn/ssl、protocol |

### 输入（可来自前序，但不算本阶段「产出源」）

- 根域列表（步骤 1–2 / 3）
- 组织名列表（步骤 1–2、或前序 TLS 抽出的 O —— **只用于生成查询式**）
- 可选：平台 Web 控制台已导出的 CSV（导入旁路，仍属测绘数据）

### 明确不做（避免烧积分、避免串阶段）

- 不重跑步骤 3 被动子域主干（subfinder 等同质 FOFA `domain`）
- 不大字典爆破 / 纯端口扫描 / JS·URL 爬虫
- 不叠 AsamF + InfoSearchAll + uncover 同 key 同语法
- 不把 crt.sh / tlsx 结果当成「步骤 5 测绘面」主产出（它们可喂组织名，不是测绘平台数据面）

### 推荐查询式（按引擎方言翻译）

```
# 概念层（实现时按 FOFA/Hunter/Quake/ZoomEye/DayDayMap 方言展开）
Q_domain(root)  = domain="root" | domain.root="root" | ...
Q_cert(org)     = cert="org"    | cert.subject.cn=... | ssl:"org" | ...
默认：每个 root 跑 Q_domain；每个 org 跑 Q_cert
超大集团：按子公司/品牌切开 org，禁止一次超大 cert 网
```

DayDayMap 实测备忘：`cert="组织名"` 可用；`cert.subject.org` 等会员字段不当默认。

---

## 2. 限额优化总表（最大化整理）

原则：**少打 → 均摊 → 稳住 → 旁路 → 记账**。没有破解平台硬限额的银弹。

### A. 账号与额度层

| ID | 策略 | 做法 | 高星/优质借鉴 | 对本阶段 |
|----|------|------|---------------|----------|
| A1 | 多 Key 池（随机/轮询） | 同引擎多 key，请求级切换 | **uncover**（多 key + random） | 默认：env/`provider-config` 挂多 key |
| A2 | 查余额再选 Key | info/积分接口，跳过空账 | **AsamF**、**ThunderSearch**、**xl-search**、fine、AutoHunter、HunterApi、NoMoney、xTools | 有 info 且不贵时开启；Hunter info 可能扣分则慎用 |
| A3 | 额度加权 + 失败冷却 | 按剩余分加权；429/额度错误进冷却队列 | **xl-search**（keypool/冷却/轮询） | 账号池 ≥3 时升级；状态落盘 |
| A4 | 会员档感知截断 | 按注册/会员上限截 `page_size`/最大条数 | **AsamF**（Quake 等档位） | 配置表：引擎→档位→硬顶 |

### B. 速率与稳定性

| ID | 策略 | 做法 | 高星/优质借鉴 | 对本阶段 |
|----|------|------|---------------|----------|
| B1 | 分引擎限速 | 每引擎独立 QPS/token bucket | **uncover**（rate-limit） | 必开；DayDayMap 防 2004 |
| B2 | 重试 + 退避 | 429/5xx 指数退避；额度错换 key | uncover、GoFOFA、shepherd、octox | 必开 |
| B3 | 并发上限 | 引擎内串行或小并发，跨引擎可控并行 | uncover / 多数 CLI | 默认单引擎串行查询式 |

### C. 查询面控量（最省积分）

| ID | 策略 | 做法 | 高星/优质借鉴 | 对本阶段 |
|----|------|------|---------------|----------|
| C1 | 小 limit / 可控分页 | 默认只拉一页或 N 条；显式加深 | uncover、**fofa_viewer**、Glass、AsamF、GoFOFA | 默认 `limit` 小；打新/深挖另开 |
| C2 | 查询去重账本 | 相同引擎+语法不重复打；跨轮 diff | ARL/平台型常见 + 本仓库记账 | **必做** `queries.json` + 命中缓存 |
| C3 | 与步骤 3 分工 | 子域阶段已打过的纯 `domain=` 本步跳过或降权 | 冗余文档结论 | 步骤 4–5 **优先 `cert=`/组织名/非 DNS 面** |
| C4 | 大查询拆小 | 超大 org/集团按子公司、品牌、时间切开 | 方法论 + DESIGN | 结果爆炸或扣费猛时强制拆 |
| C5 | 字段/语法降级 | 会员字段（如 DDM `cert.subject.org`）不当默认 | DayDayMap 实测 | 免费/标准语法优先 |

### D. 时间维与旁路

| ID | 策略 | 做法 | 高星/优质借鉴 | 对本阶段 |
|----|------|------|---------------|----------|
| D1 | 定时低频拉新 | cron 增量，不一次扫满日额度 | **koko-moni**、Deadpool、ARL-Next、AutoHunter | 持续监控模式；首轮全量另参 |
| D2 | 控制台导出导入 | Web 导 CSV → 工具导入再加工 | **fofaEX**、fine、Space_view、Deadpool、NoMoney | 大批量/抠 API 时优先 |
| D3 | 多引擎数据面并集 | 同资产不同平台语法换面，**禁止同 key 同语法叠客户端** | uncover 单出口；勿叠 AsamF+InfoSearchAll | **1× uncover** 为唯一 mapping_B |

### E. 本阶段禁止的「假优化」

| 禁止项 | 原因 |
|--------|------|
| 叠多个测绘 GUI/聚合客户端 | 同 key 打多遍，加速耗尽 |
| 用 crt.sh/tlsx 结果冒充测绘面 | 数据面不同；违反「只从测绘平台取本阶段目标信息」 |
| 无账本狂翻页 | 积分无意义消耗 |
| 会员语法当默认 | 触发 2003/超额，空烧 |

---

## 3. 推荐落地栈（借鉴高星仓，收束到可维护）

```
输入: roots[] + orgs[]（orgs 仅用于拼查询）
        │
        ▼
  查询式生成（方言表）──► 查询账本去重（C2/C3）
        │
        ▼
  ┌─ 有 API key ─┐              ┌─ 无 key / 省额度 ─┐
  │ 1× uncover   │              │ 平台导出 CSV 导入  │
  │ A1+B1+B2+C1  │              │ （D2，仍是测绘数据）│
  └──────┬───────┘              └─────────┬─────────┘
         │                                │
         └──────────── 并集 ──────────────┘
                      │
                      ▼
         只保留测绘字段: ip/port/host/title/cert* + engine + query
                      │
                      ▼
         输出: uncover.jsonl / ip_ports / hosts + summary
```

| 能力 | 采用谁的思路 | 实现位置 |
|------|--------------|----------|
| 统一多引擎出口 | **uncover**（3k+★） | `step45_collect --uncover` |
| 多 key / 限速 / 重试 | uncover provider-config | 环境变量 + 配置文件 |
| 余额选 key（可选增强） | AsamF / xl-search / ThunderSearch | 后续 `key_pool` 模块 |
| 小 limit | uncover `-l` + fofa_viewer 习惯 | 默认参数 |
| 定时摊额度 | koko-moni / Deadpool | 外层调度，不进默认一次性全扫 |
| 导入旁路 | fofaEX / fine | `--import-csv`（待补） |
| 单平台深挖 | 官方 SDK（shodan-python / ZoomEye-python / censys-python） | 仅缺 uncover 引擎时 |

---

## 4. 默认运行策略（省额度优先）

1. **引擎**：有 key 才开；推荐 `daydaymap` / `fofa` / `hunter` / `quake` 按持有情况子集，不默认全开。  
2. **查询**：`Q_cert(org)` 优先于重复 `Q_domain`（若步骤 3 已打过 domain）。  
3. **limit**：首轮小；`summary` 显示「是否触顶」再决定加深。  
4. **账本**：`(engine, query)` 命中则跳过；结果 JSONL 可复用。  
5. **错误**：2003 会员字段 → 降级语法；2004/429 → 冷却换 key，不狂重试。  
6. **产出校验**：每条资产必须带 `source=mapping_engine`；拒绝把 CT/TLS 行写入步骤 5 主表。

---

## 5. 一句话

**步骤 4–5 = 只用测绘平台，用 `domain`∪`cert` 把组织名网与 IP:端口/标题/证书面捞全；限额优化 = 少打、均摊、限速、账本、能导入就不实时打；主干只留 uncover，精品仓的多 key/余额/导入/定时当插件能力吸收，不整仓叠客户端。**
