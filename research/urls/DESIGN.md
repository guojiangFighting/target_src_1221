# 步骤 3b：URL / JS / 页面内发现

## 编号（不是 5.5）

| 说法 | 是否采用 |
|------|----------|
| 步骤 5.5（接在测绘后） | **否** — 会误排到证书/测绘之后 |
| **步骤 3b**（与步骤 3 子域并行） | **是** — 对齐 workflow「页面/JS 与爆破并行」与方法论 fast path：`subfinder + gau` 同时跑 |
| 存活后再爬一轮 JS | 可选第二趟，仍属 3b，不是新大步 |

步骤 4–5 仍是：证书组织名回捞 + 测绘平台取数。本步产出可回灌子域池，**不替代测绘**。

## 目标 I/O

**输入**

- 根域列表（必选）
- 可选：已探活 URL/主机（加强爬虫覆盖）
- 可选：范围后缀过滤（默认落在输入根域下）

**输出（本步主表）**

- `urls.txt` — 历史 ∪ 爬取 URL（去重）
- `hosts_from_urljs.txt` — 从 URL/页面抽出的主机（回灌步骤 3）
- `by_source.json` — 分源记账
- `summary.json`

**不做**：子域被动主干、测绘 API、目录大爆破（ffuf 默认关）、整仓 reconftw。

## 选型（目录 50，只接主干）

见 `out_verify/catalog_50.json`。

| 角色 | 主干 | 外冗 | 避免 |
|------|------|------|------|
| hist_url | **gau** 或 **urlfinder** 二选一 | wayback CDX 内置兜底 | gau+waymore+urlfinder 全开 |
| crawl | **katana** | gospider/hakrawler | 多爬虫叠满 |
| js_parse | **内置抽取**（默认）+ jsluice（有二进制时） | JSFinder / xnLinkFinder | 同派双开 |
| url_util | uro（可选） | unfurl | — |

## 流水线

```
roots[] (+ optional live URLs)
   ├─ hist: gau(+retries) / urlfinder / CDX；稀疏则 CDX 并集  → urls_hist
   ├─ crawl: hist主机∪www∪seeds → httpx → katana -jc -iqp -aff -pc (d=3)
   └─ js: 内置抽取 HTML/JS 接口与隐藏域（默认）+ jsluice（可选） → urls_js
              │
              ▼
        归一去噪去重 → urls.txt
        extract hosts → hosts_from_urljs.txt（整表输出；与步骤3的 diff 滞后不做）
```

**冻结：** 跨步骤 / known-hosts / 打新等一切 **diff** 操作滞后，本步不实现。
