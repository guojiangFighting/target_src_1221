# 步骤 6 专项调研：扫描限速 × CDN/真实 IP

基于 `catalog_100.json`（100 仓，星数已回填）+ 平台/引擎 README/文档交叉核对。  
聚焦两个问题：**扫描频率过高**、**CDN 干扰真实源站确认**。

---

## 一、高星仓怎么解决「扫太快」

| 思路簇 | 代表仓库（catalog / 关联） | 做法 | 对我们的启示 |
|--------|---------------------------|------|--------------|
| A. 显式包/秒上限 | naabu (~6.4k)、masscan (~26k)、zmap (~6.5k)、BBOT portscan | `rate`/`--rate`/`modules.portscan.rate`（BBOT 默认约 300 pps；naabu 默认 1000，本地需下调） | 强制 `--max-rate` / naabu `-rate`，禁止默认高速 |
| B. Timing / 重试保守 | nmap (~14k)、reconftw | `-T2`/`-T3`、`--max-retries 2`、`--open`；reconftw `PORTSCAN_ACTIVE_OPTIONS` | 慢扫模板默认 T2 + max-rate，不要 T4/T5 |
| C. 分档战术 | osmedeus (~6.7k)、rengine (~9k) | gently/default/aggressive 线程档；rengine `port_scan.rate_limit: 150` | 提供「更慢」开关（T1/max-rate10/host-delay） |
| D. 自适应退避 | reconftw、BBOT | 遇 429/503/`Retry-After` 自动降速；API key 轮换 | HTTP 侧可跟；nmap 侧用固定低速更稳 |
| E. 被动优先 | naabu `-passive`、smap、reconftw `PORTSCAN_PASSIVE`、rengine `passive` | 先 Shodan/InternetDB，再决定是否主动扫 | **默认不开主动端口扫**；有测绘结果再扫 |
| F. 两段式 | 社区共识 / caon.io 等 | 快扫找开端口 → 仅对开端口慢 nmap `-sV` | 本步只做「候选源站 × top-ports」；服务识别后置 |
| G. 可关模块 | osmedeus `-x portscan`、BBOT 模块开关 | 端口阶段可整段跳过 | `--scan-ports` 显式开启 |
| H. 并行调度控并发 | Interlace (~1.3k)、osmedeus foreach threads | 控目标并发而非堆引擎 | `batch-size=1` + `host-delay` |
| I. 反面教材 | Sudomy nmap `-T4`、masscan 默认可拉到极高 | 老框架偏激进 | **不学 T4/无上限 rate** |

**共识结论（限速）**  
1. 主动端口扫描必须可关，且默认关或极保守。  
2. 只留一个端口引擎；本地环境把 rate 压到百级 pps 以下。  
3. 被动端口（Shodan/InternetDB）优先于主动 nmap。  
4. 扫完再识别，不要「全端口 + -sV」一次打满。

---

## 二、高星仓怎么解决「CDN ≠ 真实 IP」

### 2.1 过滤层（不要把边缘当源站扫）

| 思路簇 | 代表 | 做法 | 启示 |
|--------|------|------|------|
| IP 段 / ASN / CIDR 库 | cdncheck (~1k)、naabu `-ec`、BBOT `cdn`/`waf` tag | 匹配 CDN/WAF 段；cloud 段通常不单独当 CDN 排 | cdncheck 必选，但**命中才确认 CDN，未命中≠源站** |
| CDN 上少扫端口 | naabu `-exclude-cdn`、BBOT `cdn_port_filter`（默认只留 80/443） | 边缘只保留 web 口或直接丢掉非 80/443 | 对 `cdn_*` **默认不扫**（比「只扫 80/443」更严，适合 SRC） |
| 禁止对 CDN 扩 C 段 | reconftw / Mars / 平台共识 | CDN IP 不进网段扩展 | C 段仅从 `candidate_origin` 生成 |
| CNAME / Wappalyzer 补信号 | cdncheck `other.go` CNAME 表 | 段库漏标时用 CNAME 关键字补 | 多信号：`cdn_confirmed` / `cdn_suspect` |
| 共享主机可疑 | Sudomy vHost 分组、多子域同 IP | 同 IP 挂大量主机 → 疑似共享/边缘 | `shared-threshold` → `cdn_suspect` |
| Cloudflare 专用检查 | Sudomy `-cF` | 先滤 CF 再对剩余做 nmap | 过滤先于扫描 |

### 2.2 源站发现层（「找真实 IP」≠「cdncheck 取反」）

| 思路簇 | 代表 | 做法 | 启示 |
|--------|------|------|------|
| 证书测绘 + 内容校验 | CloudFlair (~3k) | Censys 证书找候选 IP → Host 访问 → HTML 比对 | 候选必须**主动校验**，不能只靠解析 |
| Favicon / 测绘 pivot | fav-up (~1.2k)、reconftw FAVICON | mmh3 → Shodan `http.favicon.hash` | 可选侧车；需 API，不进默认主干 |
| Host/SNI + 相似度 | hakoriginfinder | 对候选 IP 带原 Host 请求，Levenshtein 比对 | 有候选列表时再做；**禁止对整段 CDN C 盲扫** |
| 被动历史 / 邮件旁路 | HackTricks 共识、Revelar/whereorigin 类 | 历史 DNS、CT、MX/SPF、未代理子域 | 步骤 6 标记候选；深度挖源可后置 |
| 被动端口不碰边缘 | smap / naabu passive | 不主动打 CDN | 与限速思路合流 |

**共识结论（真实 IP）**  
1. **cdncheck 未命中 ≠ 真实源站**（漏标、云主机、代理 fake-ip 都很常见）。  
2. 流水线应输出置信度分级，而不是布尔 `real/cdn`。  
3. 找源站 = 多源候选 + Host/内容/证书校验；不是对「非 CDN」扫端口。  
4. 对 CDN 扩 C 段 / 全端口 = 扫别人的边缘，噪音大且易越界。

---

## 三、按 catalog 角色对照（100 仓怎么「贡献」这两题）

| role | 数量 | 与限速/CDN 的关系 |
|------|------|-------------------|
| resolve (11) | dnsx/massdns/puredns… | 提供 A/AAAA/**CNAME** 给多信号分级；不负责扫端口 |
| cdn (10) | cdncheck、wafw00f、CloudFlair、htrace、takeover 系… | **过滤/挖源**；takeover 仓不做源站主干 |
| asn_net (11) | asnmap、metabigor、mapcidr、HostHunter、hakip2host… | 只对候选源站扩段；IP→主机 OSINT 侧车 |
| port (15) | naabu/masscan/RustScan/nmap/gogo/kscan/zmap… | **只选一个引擎 + 强制 rate**；masscan/RustScan/zmap 默认过猛，不进 SRC 默认 |
| alive (24) | httpx/nuclei/ffuf… | httpx `-rate-limit`；对本步仅「开端口后可选探活」 |
| platform (14) | reconftw、BBOT、rengine、osmedeus、Sudomy、Mars… | 定流水线哲学：滤 CDN → 限速扫 / 可关端口 / 被动优先 |
| ip_intel (15) | fav-up、ipinfo、shodan、uncover… | 被动/测绘补源站线索，不替代分级 |

重叠子域/爬虫仓（subfinder、katana、gau…）对本题无新解法 → 明确 **avoid 重跑**。

---

## 四、冻结采纳（写入 step6 行为）

| # | 采纳 | 不采纳 |
|---|------|--------|
| 1 | 默认 **不** `--scan-ports`；`--profile classify\|gentle\|standard` | 默认 naabu rate=1000 / nmap -T4 |
| 2 | 开启时：T2 + max-rate≤30（硬顶 100）+ batch=1 + host-delay | masscan+naabu+RustScan 叠扫 |
| 3 | 多信号分级 + 可选 `verified_origin`（TLS SAN） | `ips_real = 全部非 cdncheck` |
| 4 | 只扫 + 只扩 C：verified 优先否则 candidate | CDN/suspect 默认进端口与 C 段 |
| 5 | 198.18/私网 → untrusted | 代理 fake-ip 当源站 |
| 6 | gentle：InternetDB 被动端口 + SAN 校验 | 本步默认挖源站全自动盲扫 C 段 |

### 启发式决策树（已实现）

```
解析 → fake/private? → untrusted
     → cdncheck? → cdn_confirmed
     → CNAME/共享IP? → cdn_suspect
     → else → candidate_origin
         → (gentle+) InternetDB 被动端口 + hostnames
         → (gentle+) TLS SNI/SAN 命中? → verified_origin
         → (standard) 限速主动扫 verified∪candidate
```

---

## 五、证据锚点（便于复查）

- reconftw：`CDN_IP` + `CDN_BYPASS` + `PORTSCAN_PASSIVE` + adaptive rate  
- BBOT 3.1：`cdn_port_filter` 默认开；`portscan.rate`；429 sleep  
- naabu：`-rate`、`-exclude-cdn`（CDN 仅 80/443）、本地需降速说明  
- rengine：`port_scan.rate_limit: 150` + naabu  
- osmedeus：`scan_tactic.gently` + 可 `-x` 掉端口模块  
- cdncheck：CIDR/ASN/URL + CNAME 表；库本身不做「源站证明」  
- CloudFlair / fav-up / hakoriginfinder：候选 → **校验** 才算源站  
- Sudomy：`-cF` 后再 nmap（方向对），但 `-T4` 过猛（限速反面）
