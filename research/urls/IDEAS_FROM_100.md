# 从 100 个 GitHub 开源提炼的优秀思路 → 步骤 3b

目录：`catalog_100.json`（星数经**内置浏览器 GitHub 登录态**同域 fetch 回填，100/100）。

## 角色分布（选型用，不全部接入）

| 角色 | 数量 | 本步态度 |
|------|------|----------|
| hist_url | 7 | 主干选 1 |
| crawl / crawl_js | 13 | 爬虫主干 1；页面抽链外冗 |
| js_parse | 7 | 可选 1 |
| alive | 4 | httpx 作种子 |
| url_util | 7 | 内置归一即可 |
| param / fuzz_url | 14 | **默认关**（后置） |
| code_search | 7 | 可选外冗 |
| platform | 7 | 只抄流水线思路 |
| overlap_subdomain | 8 | 不重跑步骤 3 |
| dict / side | 26 | 侧车 |

## 优秀思路（已采纳）

| 来源 | 思路 | 落地 |
|------|------|------|
| **six2dez/reconftw** (~8.4k) | `urlchecks`：被动 ∪ katana ∪ JSA → urless/uro；先活站再爬 | hist→httpx→katana；canonicalize |
| **projectdiscovery/katana** (~18k) | `-jc`；depth≈3；`-iqp/-aff/-pc` | 默认开启 |
| **lc/gau** (~5.2k) | 多源被动；失败要兜底 | retries；稀疏 CDX 并集；**禁用 `--fp`**（本机空结果） |
| **projectdiscovery/httpx** (~10.7k) | 探活列表喂爬虫 | `--live` / 自动 httpx；hist 主机扩种子 |
| **s0md3v/uro** / **xnl-h4ck3r/urless** | 去追踪参数再去重 | 内置 `TRACKING_PARAMS` |
| **BishopFox/jsluice** (~2k) | AST 抽 URL/密钥 | deep 默认 `--jsluice`；缺二进制 → degraded |
| **Threezh1/JSFinder** / **SubDomainizer** | JS/页面抽主机回灌 | `hosts_from_urljs.txt` |

## 明确不学

1. gau + waymore + urlfinder **三被动全开**
2. 未探活就对海量子域全量 katana
3. 本步叠 subfinder/amass/ffuf 当第二套子域/爆破
4. 默认开 gf/dalfox/sqlmap（漏洞向后置）

## 主干冻结

```
roots
  → hist: gau（稀疏则 ∪ CDX）
  → hosts(from hist) ∪ www ∪ seeds → httpx 活站
  → katana -jc -iqp -aff -pc -d 3
  → jsluice AST（deep 默认；优先 app/main/chunk）
  → 内置 js_extract
  → canonicalize → urls.txt + hosts_from_urljs.txt
```

自动化：`step3b_collect.py`
