# 步骤7 vs 优秀开源：差距对照

结论先说：**P0 已闭环**（unknown_tech 补指纹 + 截图验证 + httpx favicon 归并）。  
流水线组装与归类仍有优势；深度规则库、画廊报告、变更检测相对开源仍有差距，但不阻塞步骤目标。

---

## 1. 总览

| 维度 | 相对优秀开源 | 说明 |
|------|--------------|------|
| 探活+tech 元数据 | **持平（直接调用 httpx）** | 能力上限 = 本机 httpx |
| 限速 / 不叠工具 | **更好或持平** | 默认 rate-limit；禁止三套指纹/截图 |
| 归类分桶 | **略好于裸 httpx** | login/admin/api/auth_wall/unknown_tech |
| 截图画廊 / 报告 UI | **仍落后** | 截图已验证落盘；无 gowitness report serve |
| 国产指纹补全 | **P0 已接线** | `--ehole-gap`：ehole.exe 或内置 finger；仅扫 unknown_tech |
| favicon 归并 | **P0 已接线** | 优先 httpx `-favicon`；空则回退手拉 |
| 截图变更检测 | **未做** | reconftw 有 SHA256 对比 |
| CMS 专项分流 | **未做** | 博客建议 wpscan 等后置，我们只分到 cms 桶 |
| WAF 识别 | **未做** | wafw00f 未接入 |
| 页面类型模型 | **未用** | 新版 httpx 有 page-type-model，未开 |

---

## 2. 逐项对比

### 2.1 vs projectdiscovery/httpx（主干）

| 能力 | httpx 本体 | 我们 step7 |
|------|------------|------------|
| -td / title / status / server | ✅ | ✅ 已用 |
| -screenshot / -favicon | ✅ | ✅ `--screenshot` / `--favicon-group` |
| -rate-limit | ✅ | ✅ 默认 40，可调 |
| JSONL 全字段 | ✅ | ✅ |
| 归类分桶文件 | ❌ | ✅ `buckets/*.txt` |

### 2.2 vs sensepost/gowitness（截图）

| 能力 | gowitness | 我们 |
|------|-----------|------|
| 批量截图 | ✅ | ✅ httpx `-ss` + system Chrome（已验证） |
| 本地报告站 / SQLite | ✅ | ❌ |
| 本仓库验证 | — | 货拉拉 P0：`screenshot_pngs=14` |

### 2.3 vs EHole / WhatWeb（指纹深度）

| 能力 | 优秀开源 | 我们 |
|------|----------|------|
| 规则深度 | EHole 全库 / whatweb -a3 | 内置精简规则；可放 `bin/finger.json` 或 `ehole.exe` |
| 仅补 unknown | 平台常全量叠 | ✅ `--ehole-gap` 只打 unknown_tech |
| 本机安装 | 需二进制 | 当前环境 GitHub SSL 拉不了 release → 走 builtin；有 exe 自动优先 |

### 2.4 vs FavFreak

| 能力 | FavFreak | 我们 |
|------|----------|------|
| mmh3 | ✅ | ✅ 走 httpx `-favicon`（Shodan 兼容 mmh3） |
| Shodan 联动 | ✅ | ❌ |

### 2.5 vs reconftw（平台）

完整度仍高于我们；我们胜在单步可嵌入、默认克制。P1 可做截图 SHA256 变更。

---

## 3. 货拉拉实测（P0 复测 `out_huolala_p0`）

| 指标 | 结果 |
|------|------|
| 20 URL → live | 14 |
| 分桶 | auth_wall 6 / login 3 / unknown_tech 3 / api 1 / other 1 |
| gap-fill | unknown 4→补中 1（`act.huolala.cn`→webpack），引擎 `builtin_finger+httpx_irr` |
| 截图 | **14 PNG**（`screenshots/screenshot/<host>/...`） |
| favicon | 1 组 mmh3 `-1445658960`，覆盖 6 个 host |

剩余 3 个 unknown（404/极短 body）属无有效指纹面，不是接线失败。

---

## 4. 优先级（更新）

| 优先级 | 项 | 状态 |
|--------|----|------|
| P0 | unknown_tech 补指纹 | **已做** `--ehole-gap` |
| P0 | 截图路径验证 | **已做** 货拉拉 14 PNG |
| P0/P1 | httpx `-favicon` 归并 | **已做** `--favicon-group` |
| P1 | 截图 SHA256 变更检测 | 未做 |
| P2 | wafw00f / cms→wpscan 清单 | 未做 |
| 不做 | 重造 whatweb / 三套截图 | — |

---

## 5. 一句话

- **P0 缺口已补**：补指纹接线、截图落盘、favicon 归并可复现。  
- **仍不必追齐平台**：下一步若继续，优先截图变更检测与完整 `finger.json`/`ehole.exe` 本地落盘（当前 SSL 限制下载）。
