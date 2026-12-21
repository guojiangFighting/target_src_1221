# 高星开源对本步的做法 → 可优化提示

对照对象（高星/主流流水线）：

| 项目 | Stars 量级 | 本步相关做法 |
|------|------------|--------------|
| **six2dez/reconftw** | ~7k+ | `urlchecks`：被动 urlfinder/waymore + 主动 katana + JSA；再 `urless` 去重、`gf` 分类、`JS_SUB_EXTRACT` 回灌子域 |
| **projectdiscovery/katana** | ~18k | 主动爬；`-jc` 跟 JS；可选 headless；与 httpx 种子衔接 |
| **lc/gau** | ~5k | 多源被动 URL（Wayback/OTX/CC/URLScan） |
| **xnl-h4ck3r/waymore** | ~3k | 被动更全但更重；reconftw 常与 urlfinder 二选一/限条 |
| **BishopFox/jsluice** / **xnLinkFinder** | ~2k | JS 抽端点/密钥 |
| **s0md3v/uro** | ~2k | URL 归一去重（去噪参数） |
| **tomnomnom/gf** | 常用 | 按 xss/sqli/ssrf… 模式拆 URL（后置，非发现主干） |

## 本仓库 step3b 已对齐

- 被动 ∪ 主动两派（gau + katana），同派不叠满  
- 从 URL 抽主机回灌（`hosts_from_urljs.txt`）  
- 无工具时 CDX 兜底  

## 建议你确认是否纳入的优化（按性价比）

### P0 — 强烈建议（reconftw/PD 标配，改动小）

1. **先 httpx 出活站再 katana**  
   现在用根域硬拼 `https://root/`；高星流水线是：子域 → httpx → 只爬存活。  
   → 输入增加 `--live-hosts`（步骤3/探活产物），无活站则浅爬或不爬。

2. **katana 打开 JS 相关开关**  
   社区常用：`-jc`（crawl JS）、可选 `-aff`。  
   → 默认加 `-jc`，可配置；你已看到 `static.huolala.cn` 的 js/css 由此出来。

3. **URL 归一去重（uro 或内置）**  
   reconftw 用 urless/uro，避免 `?utm_*=` 炸列表。  
   → 可选依赖 uro，或内置：去 fragment、排序 query、丢常见追踪参数。

### P1 — 值得做（提升回灌与可用性）

4. **JS 主机回灌开关（对齐 `JS_SUB_EXTRACT`）**  
   从 crawl/JS URL 抽 hostname → 解析（dnsx）→ 新子域进步骤3池。  
   → 你已有 hosts 文件；可再输出 `new_hosts_vs_step3.txt` diff。

5. **按扩展名拆分（对齐 URL_EXT）**  
   分出 `.js` / `.json` / `.pdf` / 图片等，便于只把 JS 喂 jsluice。  
   → `urls_by_ext/js.txt` 等。

6. **被动限流与超时**  
   reconftw：`WAYMORE_LIMIT`、`WAYMORE_TIMEOUT`。  
   → 已有 `--hist-limit`；给 gau 加超时/provider 子集（如只要 wayback）避免挂死。

### P2 — 可选（SRC 资产收集够用即可，漏洞向后置）

7. **gf 模式分类** — 偏漏洞狩猎，不是资产清单必需。  
8. **waymore 替代/加深被动** — 与 gau 同派，仅在 gau 不够时换，勿双开。  
9. **katana headless** — SPA 站点才需要；默认 off（reconftw 也是）。  
10. **github-endpoints** — 代码侧端点，作外冗。

## 明确不要学的

- gau + waymore + urlfinder **三件被动全开**（冗余文档已否）  
- 把 ffuf/gobuster 默认塞进 3b（那是内容爆破，另步）  
- 未探活就对海量子域全量 katana（费带宽、易封）

## P0 落地状态（已做）

1. **活站种子**：`--live` 优先；否则对根域/`--seeds` 跑 **httpx**，再 katana；`--no-root-crawl` 可禁止无活站回退。  
2. **katana 默认 `-jc`**：`--no-jc` 可关。  
3. **内置归一去噪**：丢 `utm_*`/gclid/fbclid/`sources` 等，query 排序后去重（不强制依赖 uro）。顺带 **sane_host** 过滤超长噪声主机。

## 同功能差距实测（探针 `huolala.cn`，2026-12-16）

对照：gau 裸跑、Wayback CDX、katana 根域浅爬 vs hist 扩种子深爬。

| 变体 | URLs（scoped） | Hosts | 说明 |
|------|----------------|-------|------|
| demo_p0（旧记账） | 120 合计 | 22 | hist 仅 53，属欠采/当日波动 |
| gau 裸跑 / collect_hist | ~4500–4600 | ~105–106 | 正常应有量级 |
| CDX 内置 | ~4538 | 104 | 与 gau 主机几乎重合，3s 级 |
| katana 根域 d2 -jc（旧默认） | 1152 | 28 | 只爬根/www/static |
| katana 根域 d3 -jc -iqp -aff -pc | 1921 | 34 | +8 hosts |
| **katana hist活站种子 + 同上** | **5077** | **89** | **相对旧根域爬 +61 hosts / +3936 urls** |

结论：同功能最大差距不在「再叠一个被动工具」，而在 **未把 hist/子域活站喂给 katana**。gau `--fp` / 显式 `--providers` 在本机曾落到 **0 条**，禁止默认开启。

### P0.5 已落地

4. hist → 抽主机（`--max-hist-live`，默认 60）→ httpx → katana 种子；`--no-hist-seeds` 可关。  
5. katana 默认 `depth=3`，并开 `-iqp -aff -pc`（可用 `--no-iqp/--no-aff/--no-pc` 关）。  
6. gau 加 `--retries 2 --timeout 60`；结果稀疏（&lt;200）时 **CDX 并集**兜底。

## P1 是否有必要（分析结论）

| 项 | 结论 | 理由 |
|----|------|------|
| **4. 与步骤3主机 diff → 纯新增子域** | **滞后，现在不做** | 用户裁定：所有 diff 类操作一律后置。回灌先整表输出 `hosts_from_urljs.txt`，差集/打新 diff 等统一放到后续阶段。 |
| **5. 按扩展名拆分（urls_by_ext/js.txt）** | **暂缓，除非开 jsluice** | 资产清单主需求是 urls+hosts；拆扩展名主要为喂 JS 分析。未默认开 jsluice 时收益低。 |
| **6. gau 超时/provider 子集** | **可选稳定性小刀（与 diff 无关）** | 被动源易慢；限 provider/超时属稳定项。按需再做，不与 diff 绑在一起。 |

**冻结：** 任何 `diff` / `known-hosts` 差集 / 跨步骤打新对比 → **全部滞后，当前步骤 3b 不实现。**

**P2（gf/waymore/headless）**：SRC 资产收集默认仍不必。

## 一句话

高星流水线前半（活站 → 被动∪katana(-jc) → 归一去重）P0 已对齐；**diff 类能力一律后置**。
