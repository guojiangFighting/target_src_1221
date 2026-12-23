# 资产收集 / 外部攻击面发现：100 份优质公开资料调研

调研日期：2026-12-23  
范围：外部资产发现、子域/证书、ASN/IP、云资产、URL 爬取、JS/API、指纹探活、持续监控、编排与边界资产面  
资料构成：以技术博客、实践指南、方法论手册为主；含少量官方文档、项目架构文档和工具仓库（均标注类型）。  
使用方式：这份清单是“索引型调研”，不是 100 篇全文精读笔记。筛选依据是标题/检索摘要/页面结构和少量交叉核对；每条给出可直接带回项目的价值点。对应审计结论见 `docs/audit-2026-12-23-backend-frontend.md`。

---

## 0. 100 份资料共同指向的 8 条结论

1. **先定范围，再发现资产。** 资产归属证据（证书 O/CN、ICP、CSP、页面 title、ASN、收购关系）必须先于主动探测；同根域不等于同一授权范围。
2. **被动源是覆盖底座，主动源是验证层。** CT、被动 DNS、归档、测绘索引负责扩面；DNS 解析、HTTP 探活、端口扫描负责确认“现在还在不在”。
3. **基线必须记录覆盖与完整性。** 源超时、阶段失败、局部跑次都不能被当成“资产删除”，也不能成为下一轮对比基线。
4. **新增资产要分层。** 新主机、新 URL、新端口、新证书、新归属、新指纹是不同变更类型；优先级不同，不能只算一个总数。
5. **JS 是资产面的高密度入口。** 懒加载 chunk、source map、运行时配置、API base、隐藏域名往往比首页链接更有价值；仅抓首页会漏掉动态路由。
6. **探活不等于可测。** 需要 WAF、泛解析、软 404、SPA 壳、默认页、协议错误等质量层，否则“存活数”会把噪声当成果。
7. **持续监控的核心是差异语义。** 要区分 new / reappeared / changed / unreachable / removed / coverage_gap；只做两个字符串集合相减会产生大量假打新。
8. **编排要可复现。** 输入哈希、产物校验、运行隔离、共享速率预算、断点续跑，比多塞几个工具更重要。

---

## 1. 方法论、范围与资产盘点（1–10）

| # | 资料 | 类型 | 值得带回项目的点 |
|---|---|---|---|
| 1 | [OWASP WSTG：Attack Surface Identification](https://wstg.owasp.org/latest/05-Information_Gathering/04-Attack_Surface_Identification/) | 官方指南 | 把“资产发现”定义为攻击面识别流程，覆盖 DNS、vhost、证书、端口和被动情报；适合做项目阶段契约的基准。 |
| 2 | [ProjectDiscovery：Reconnaissance 102 – Subdomain Enumeration](https://projectdiscovery.io/blog/recon-series-2) | 博客 | 系统区分被动/主动子域枚举、数据源与常见坑；适合校验项目的 3/3b 阶段边界。 |
| 3 | [YesWeHack：Subdomain enumeration – expand attack surfaces](https://www.yeswehack.com/learn-bug-bounty/subdomain-enumeration-expand-attack-surface) | 博客 | 强调“名单不是暴露面”，必须把子域结果转成可验证的存活资产；对应项目“host_pool → step6/7”的验证链。 |
| 4 | [chs.us：Recon – Asset Discovery & Attack Surface Mapping](https://chs.us/guides/recon/) | 指南 | 从 scope intake 到资产发现的完整清单，适合补项目缺失的 scope verdict 与来源记录。 |
| 5 | [Offensity：Just another Recon Guide](https://www.offensity.com/en/blog/just-another-recon-guide-pentesters-and-bug-bounty-hunters/) | 博客 | 经典 recon 工作流，工具链覆盖子域、DNS、端口、内容发现；可对照项目 stage 划分是否缺环。 |
| 6 | [The Pentest Company：External attack surface recon playbook](https://thepentestcompany.com/blog/external-attack-surface-recon) | 博客 | 把外部攻击面拆成域名、证书、ASN、云与端口，多源合并后再验证；与项目“先窄后宽、合并再扫”一致。 |
| 7 | [HackTricks：外部侦察方法论（中文）](https://hacktricks.wiki/zh/generic-methodologies-and-resources/external-recon-methodology/index.html) | 手册 | 从母公司、收购、ASN、反查 WHOIS、Shodan 递归发现资产；提示项目不能只靠根域输入。 |
| 8 | [FreeBuf：SRC 信息收集基础向 – ARWAD 方案](https://www.freebuf.com/articles/sectool/335745.html) | 中文博客 | ARWAD 把 whois、DNS、收购、子域、排序、接管、IP、端口排成流程；是项目 DAG 的业务原型之一。 |
| 9 | [长亭百川云：攻防视角下的信息收集](https://rivers.chaitin.cn/blog/cq94iep0lnechd243ev0) | 中文博客 | 把收集结果分为“直接可用/间接可用/未来可用”，强调攻击面连接；对应项目应保留资产证据与状态，而非只有字符串。 |
| 10 | [先知社区：红队信息收集到打点](https://xz.aliyun.com/news/10560) | 中文博客 | 企业结构、子公司、App/公众号/小程序、ICP 反查与批量检测的完整中文实践；提醒项目资产类型不应只停在 Web 主机。 |

---

## 2. 子域、被动 DNS 与证书透明（11–20）

| # | 资料 | 类型 | 值得带回项目的点 |
|---|---|---|---|
| 11 | [CEEYU：Subdomain enumeration tools and techniques](https://www.ceeyu.io/resources/blog/subdomain-enumeration-tools-and-techniques) | 博客 | 汇总 CT、搜索引擎、DNS 聚合与子域枚举工具，适合作为项目多源合并的覆盖检查表。 |
| 12 | [Vaadata：Subdomain Enumeration Techniques and Tools](https://www.vaadata.com/en/blog/subdomain-enumeration-techniques-and-tools/) | 博客 | 对 passive/active 技术与工具做分类，适合评估项目各源是否正交、是否重复消耗配额。 |
| 13 | [Jason Jacobs：A Guide to Subdomain Enumeration](https://www.jason-jacobs.dev/passive-and-active-subdomain-enumeration-methods) | 博客 | 从被动到主动的入门级完整链路；适合校验项目 quick/standard/deep 三档是否符合成本梯度。 |
| 14 | [0xffsec Handbook：Subdomain Enumeration](https://0xffsec.com/handbook/information-gathering/subdomain-enumeration/) | 手册 | 汇总 Amass/CT/字典/解析验证的操作细节；可直接对照项目 subfinder+dnsx 的缺项。 |
| 15 | [Field Guides：Subdomain enumeration, passive](https://nrshafi.github.io/field-guides/recon/phases/02-passive-subdomains/) | 指南 | 把“被动子域”拆成输入、来源、输出与去重，强调被动结果包含死名；对应项目 snapshot 不应把被动名当已存活。 |
| 16 | [freeCodeCamp：How to Discover Hidden Subdomains](https://www.freecodecamp.org/news/how-to-discover-hidden-subdomains-as-an-ethical-hacker/) | 教程 | 以 crt.sh 为主线的实操；适合做 CT 源异常（404/限流/重复）时的验证思路。 |
| 17 | [Control Plane Labs：How to find every subdomain with CT logs](https://controlplanelabs.com/posts/ct-logs-subdomain-enumeration/) | 博客 | 解释 CT 索引查询边界和验证步骤，提醒“CT 命中 ≠ 存活”；对应项目 45 阶段 hosts 到 6/7 的交接。 |
| 18 | [HackBlue：Finding subdomains through CT logs](https://hackblue.org/learn/certificate-transparency-subdomain-discovery) | 教程 | 从证书 SAN 提取、去重到解析验证的四步法；可作为 cert-host 去重与 scope 过滤的依据。 |
| 19 | [SudoSecurity：DNS and Certificate Transparency](https://sudosecurity.org/learn/osint-investigations/dns-and-cert-transparency) | 指南 | 说明 CT 的 RFC 背景、索引与历史价值；帮助项目区分“证书历史名”与“当前 DNS 名”。 |
| 20 | [codenote：Detecting Unknown Subdomains with Cert Spotter](https://codenote.net/en/posts/certificate-transparency-subdomain-detection/) | 博客 | 用 Cert Spotter 做未知子域检测；对应项目 `certs.py` 的配额、分页、去重与来源追踪问题。 |

---

## 3. ASN、IP 段与网络空间测绘（21–30）

| # | 资料 | 类型 | 值得带回项目的点 |
|---|---|---|---|
| 21 | [ProjectDiscovery：Introducing ASNMap](https://projectdiscovery.io/blog/asnmap) | 博客 | 从组织名/ASN 取 CIDR 的完整动机与用法；提示项目在 ICP/子域之外应有 IP 资产入口。 |
| 22 | [ofjaaah：ASN recon with BGP](https://ofjaaah.com/en/blog/asn-e-bgp-recon) | 博客 | 从公司名到 ASN、前缀再到活主机的链路，强调先验证范围；适合补项目的 ASN 阶段设计。 |
| 23 | [Cyber Unfolded：Recon using ASN](https://cyberunfolded.in/blog/recon-using-asn) | 博客 | 介绍 bgp.he.net、asnmap、CIDR 展开与后续扫描；对应项目 6 阶段 ip2host 的上游缺口。 |
| 24 | [Micah VanDeusen：IP Range Enumeration](https://micahvandeusen.com/attack-surface-enumeration/ip/) | 博客 | 讨论 ASN、RIR、云厂商 IP 归属与枚举边界；提醒项目不要把 CDN 边缘 IP 当自有资产。 |
| 25 | [Bug Bounty Playbook：ASN Mapping](https://bugbounty.info/Recon/ASN-Mapping) | 指南 | 把 ASN 映射和 DNS 枚举并列，指出纯 DNS 会漏掉无域名服务；与项目的 host-first 模型形成对照。 |
| 26 | [Pentest-Tools：Beyond passive and active – modern network reconnaissance](https://pentest-tools.com/blog/modern-network-reconnaissance) | 博客 | 批评“被动/主动”二分法，提出混合发现思路；适合项目做 source health 与层级标记。 |
| 27 | [0xd33r：ASN Enumeration and Reconnaissance Techniques](https://0xd33r.com/article/2024/as-enumeration-techniques) | 博客 | 从 BGPView、RIR、whois 到 nmap 的操作链；可补项目 `landing/certs` 对 ASN/IP 证据的断点。 |
| 28 | [SecByte：BGPView](https://learn.secbyte.org/tools/bgpview) | 工具指南 | 说明 BGPView 的 ASN/prefix/peer 视角；适合作为项目外部 IP 归属验证的来源之一。 |
| 29 | [Praetorian：pius](https://github.com/praetorian-inc/pius) | 项目文档 | 多阶段 org→ASN→CIDR 发现，覆盖 RIR/BGP/云；对项目“企业名输入”比单一 icpcli 更完整。 |
| 30 | [OffSec：asn – rapid OSINT lookups on ASNs](https://www.offsecblog.com/2026/10/asn-for-rapid-osint-lookups-on-asns.html) | 博客 | 用 ASN、prefix、RPKI 与 IP 类型做快速 OSINT；可补项目 ip2host 的所有权/类型判断。 |

---

## 4. 云资产与对象存储（31–40）

| # | 资料 | 类型 | 值得带回项目的点 |
|---|---|---|---|
| 31 | [FortWatch：Public S3 Buckets & Cloud Storage Leaks](https://fortwatch.ai/blog/public-cloud-buckets-s3-gcs-azure-leak-data) | 博客 | 被动索引 + 主动枚举的组合；说明 bucket 发现也可以从 CT/证书派生，项目可把云标识纳入 JS/cert 抽取。 |
| 32 | [BIPI：Cloud Storage Bucket Recon](https://bipi.in/blog/cloud-storage-bucket-recon-fix) | 博客 | bucket 命名、签名 URL、接管三类风险；提示项目当前的“资产库存”缺少 storage 资源类型。 |
| 33 | [Field Guides：Cloud assets](https://nrshafi.github.io/field-guides/recon/phases/15-cloud/) | 指南 | 把云资产阶段明确为发现—归属—匿名访问验证；与项目“发现后只探 HTTP”的模型不同。 |
| 34 | [Red Tradecraft：Object storage discovery runbook](https://red.tymyrddin.eu/docs/grounds/cloud/runbooks/s3-discovery.html) | Runbook | 对象存储枚举的操作手册，含 S3/Azure/GCS 命名与验证；适合作为后续云阶段模板。 |
| 35 | [BadOption：Cloud storage – never fails to surprise](https://badoption.eu/blog/2024/02/20/buckets.html) | 博客 | 真实案例中的 bucket 与凭据暴露；提醒项目不要只收集域名，还要收集 URL 中的云资源标识。 |
| 36 | [Bug Bounty Playbook：Cloud Range Discovery](https://bugbounty.info/Recon/Cloud-Range-Discovery) | 指南 | 从 DNS/CSP/JS 发现云资源，再做匿名访问验证；可直接映射到项目 `js_extract` 的扩展点。 |
| 37 | [CyberSecurity Writeups：Cloud Bucket Enumeration](https://cybersecwriteups.com/cloud-bucket-enumeration-in-vapt-red-teaming/) | 博客 | 枚举思路与常见误报；适合给项目补“云资源证据等级”。 |
| 38 | [0x1RIS：Cloud Assets](https://ox1ris.cloud/docs/offsec/reconnaissance/analysis/cloud-assets/) | 手册 | 从 DNS、CNAME、JS、CSP 推导云资产的清单；与项目主机/URL 池可做匹配。 |
| 39 | [Adil Sadqi：Exposed Buckets – passive discovery of S3/GCS/Azure Blob](https://www.asadqi.com/exposed-buckets-how-s3-gcs-and-azure-blob-are-passively-discovered-and-exploited-5d6c/) | 博客 | 通过 CT/子域被动发现对象存储，强调不触碰目标；适合项目的“被动优先”阶段。 |
| 40 | [阿里云：自动探测梳理互联网暴露资产–资产发现](https://help.aliyun.com/zh/security-center/user-guide/attack-surface-asset-discovery) | 官方文档 | 定义云上资产、影子资产与归属状态，并说明未确认资产为何不进入后续扫描；可直接对应项目的 scope_status 设计。 |

---

## 5. URL、爬虫与历史归档（41–50）

| # | 资料 | 类型 | 值得带回项目的点 |
|---|---|---|---|
| 41 | [NotHoly：URL harvesting for recon](https://notholy.com/en/blog/crawling-and-url-harvesting-for-recon) | 博客 | 把归档源与实时爬虫分开讲，强调去重/过滤；对应项目 `urls.py` 的 hist+crawl 合并逻辑。 |
| 42 | [ProjectDiscovery：Reconnaissance 104 – Expanded Scanning](https://projectdiscovery.io/blog/reconnaissance-series-4) | 博客 | 对比 gau/katana 等扩展扫描工具，适合评估项目 3b 工具选择与覆盖。 |
| 43 | [ofjaaah：Crawling and wayback URLs](https://ofjaaah.com/en/blog/recon-crawling-urls-historicas) | 博客 | 归档 URL、参数与旧接口的价值；对应项目“历史 URL 召回”的收益来源。 |
| 44 | [Field Guides：URL and endpoint discovery](https://nrshafi.github.io/field-guides/recon/phases/08-urls/) | 指南 | 把 URL 阶段拆成 passive/active 和 scope check；适合给项目 `urls` 增加来源字段。 |
| 45 | [Nikhil Sankhla：Recon-to-Report workflow](https://nikhilsec.com/blog/bug-bounty-toolkit-and-workflow) | 博客 | 从 scope 到 report 的完整流水线，包含 URL 发现与后续分层；可对照项目阶段遗漏。 |
| 46 | [Bug Bounty Playbook：Wayback Mining](https://bugbounty.info/Recon/Wayback-Mining) | 指南 | 旧 URL、旧 JS、旧参数为何仍然有效；提示项目归档结果应保留 first_seen/last_seen。 |
| 47 | [ProjectDiscovery：Introducing Katana](https://projectdiscovery.io/blog/introducing-katana-the-best-cli-web-crawler) | 博客 | Katana 的 JS 爬取、headless 与被动模式；项目目前没有 `-hl`，动态路由是盲区。 |
| 48 | [Trickster Dev：Katana web crawler](https://www.trickster.dev/post/katana-web-crawler-for-offensive-security-and-web-exploration/) | 博客 | 深入讲 Katana 两种抓取模式；可直接优化项目 `collectors/urls.py` 的 crawl 参数。 |
| 49 | [caon.io：Spidering](https://caon.io/recon/spider/) | 博客 | 现代 SPA 的普通爬虫与 headless 差异，给出 katana 参数示例；与项目“只 `-jc` 不渲染”形成改进建议。 |
| 50 | [jadu101：Endpoints Discovery](https://jadu101.github.io/Bug_Bounty/Methodology/6-Endpoints-Discovery) | 博客 | 把 wayback/gau/katana 实际串成端点发现流程；适合验证项目 3b 的输入顺序。 |

---

## 6. JavaScript、API 与 Source Map（51–60）

| # | 资料 | 类型 | 值得带回项目的点 |
|---|---|---|---|
| 51 | [Dana Epp：Detecting API endpoints and source code with JS Miner](https://danaepp.com/detecting-api-endpoints-and-source-code-with-js-miner) | 博客 | 用 source map 还原前端工程与 API；对应项目 `common/sourcemap.py` 的验证点（Content-Type、version=3）。 |
| 52 | [BIPI：JS File Analysis for Bug Bounty](https://bipi.in/blog/js-file-analysis-endpoints-secrets-dom-sinks) | 博客 | 全量 JS、懒加载 chunk、source map、端点和 secret 的完整路径；直接可补项目“只抽首页脚本”的不足。 |
| 53 | [BBLabs：Client-side JavaScript analysis](https://bblabs.es/en/academy/basico/client-side-javascript-analysis) | 教程 | 从包中发现端点、密钥、source map，给出 npx 工具链；适合项目后续增加 AST/反混淆。 |
| 54 | [JSMon：How to Find Hidden API Endpoints in Webpack Bundles](https://blogs.jsmon.sh/how-to-find-hidden-api-endpoints-in-webpack-bundles/) | 博客 | 从 webpack 分片抽路由，按敏感词、版本、域名排序；对应项目 rank_urls 的“价值排序后再截断”。 |
| 55 | [black3dm0nd：The Frontend Ships to Everyone](https://black3dm0nd.com/research/js-frontend-recon-secrets/) | 博客 | 讲 lazy chunk、config、source map 与隐藏域；强调前端包是“后端接口地图”。 |
| 56 | [Bug Bounty Playbook：JavaScript Analysis](https://bugbounty.info/Recon/JavaScript-Analysis) | 指南 | 从抓取到提取端点/子域/密钥的工作流；适合作为项目 JS 阶段的检查表。 |
| 57 | [rarecoil：SPA source code recovery by un-webpacking source maps](https://medium.com/@rarecoil/spa-source-code-recovery-by-un-webpacking-source-maps-ef830fc2351d) | 博客 | 深入 source map 的 sources/content 与工程结构还原；可指导项目 `extract_from_sourcemap` 的覆盖面。 |
| 58 | [RedAmon：JS Recon – Find Secrets and Endpoints in JavaScript](https://www.redamon.org/docs/js-reconnaissance) | 文档 | 覆盖 source map 注释解析、默认路径探测、端点/secret 抽取；提醒项目 source map 只在真实 JSON/version=3 时计入。 |
| 59 | [Intigriti：Testing JavaScript files for bug bounty hunters](https://www.intigriti.com/researchers/blog/hacking-tools/testing-javascript-files-for-bug-bounty-hunters) | 博客 | 从 JS 中枚举接口和参数，并强调“页面引用≠实际可调用”；适合项目增加 evidence 字段。 |
| 60 | [Martín Martín：The first ten minutes on a new JavaScript bundle](https://mmartin.me/blog/first-ten-minutes-javascript-bundle) | 博客 | 拿到 bundle 后的实战分析顺序；可作为项目后续人工/自动 triage 流程模板。 |

---

## 7. HTTP 探活、指纹与质量治理（61–70）

| # | 资料 | 类型 | 值得带回项目的点 |
|---|---|---|---|
| 61 | [BIPI：HTTP Fingerprinting for Bug Bounty](https://bipi.in/blog/http-fingerprinting-tech-stack-triage) | 博客 | 用 httpx/指纹把大量主机分层；对应项目 `probe.py` 的 tech/bucket 设计。 |
| 62 | [RingSafe：httpx ProjectDiscovery Guide](https://ringsafe.in/httpx/) | 博客 | httpx 参数、JSON 输出、TLS/CDN/指纹，适合检查项目 httpx 调用是否充分利用字段。 |
| 63 | [The Cyber Aryan：HTTPX – Zero to Hero](https://thecyberaryan.github.io/blog/httpx.html) | 博客 | 从存活到 favicon/ASN 的完整参数示例；可直接补项目 probe 的 favicon/TLS 细节。 |
| 64 | [Bug Bounty Playbook：Tech Fingerprinting](https://bugbounty.info/Recon/Tech-Fingerprinting) | 指南 | 指纹是 triage，不是漏洞结论；与项目“hostname 仅作 candidate”原则一致。 |
| 65 | [HighOnCoffee：httpx Cheat Sheet](https://highon.coffee/blog/httpx-cheat-sheet/) | 工具速查 | 常用参数速查，适合团队统一 httpx 命令行口径。 |
| 66 | [caon.io：Probing](https://caon.io/recon/probing/) | 博客 | 探活时一次拿全 status/title/tech/ip/cname/favicon；对应项目 `run_httpx` 的字段完整性检查。 |
| 67 | [Fagun：Using Favicon Hashes for OSINT Reconnaissance](https://fagun18.medium.com/using-favicon-hashes-for-osint-reconnaissanc-cefcb8c4ddca) | 博客 | favicon mmh3 反查相关资产；项目已有 favicon 字段，但只做分组，可进一步做跨源 pivot。 |
| 68 | [Toolsura：Technology Fingerprinting Explained](https://www.toolsura.com/blog/technology-fingerprinting-for-developers/) | 博客 | 解释 header/cookie/HTML/favicon 信号与误报；适合给项目 quality 层补指纹置信度。 |
| 69 | [Starlog：httpx – HTTP Reconnaissance that scales](https://starlog.is/articles/cybersecurity/projectdiscovery-httpx) | 博客 | 讨论 httpx 的规模、限制与“不要当服务跑”；提醒项目对 httpx 子进程要有超时和资源上限。 |
| 70 | [Asif’s Notes：httpx](https://notes.asifnawazminhas.com/tools/web-enumeration/httpx/) | 指南 | 从输入到输出、常见陷阱的手册；适合做项目 step7 的参数审计。 |

---

## 8. 持续监控、基线与变更检测（71–80）

| # | 资料 | 类型 | 值得带回项目的点 |
|---|---|---|---|
| 71 | [Shifter：How to Run Continuous External Attack Surface Monitoring](https://shifter.io/blog/continuous-external-attack-surface-monitoring) | 博客 | 明确“监控 ≠ 评估”，持续监控要有可执行的时间窗；对应项目 daily deep 的成本问题。 |
| 72 | [DedSec：Attack-surface change detection – diffing discovery runs](https://dedsecops.com/blog/attack-surface-change-detection-diffing-discovery-runs/) | 博客 | 直接讨论资产身份、churn 与“消失/不可达”的区分，是本次基线审计最重要的外部参照。 |
| 73 | [hakluke：Enterprise-grade attack-surface monitoring with open source](https://hakluke.com/how-to-achieve-enterprise-grade-attack-surface-monitoring-with-open-source-software) | 博客 | 用开源工具搭持续监控、差异告警，提醒“每天至少一次”与通知闭环；对应项目 daily schedule。 |
| 74 | [Eyry：See your attack surface the moment it changes](https://www.eyry.io/blog/see-your-attack-surface-the-moment-it-changes) | 博客 | 新证书、新主机、新服务的实时信号；适合补项目“只按天定时”的时延。 |
| 75 | [Phenom：From Periodic Scans to Continuous Visibility](https://phenomsec.com/blog/attack-surface-management-from-periodic-scans-to-continuous-visibility/) | 博客 | 从周期性扫描到持续可见性的演进；提醒项目记录 last_seen/状态变化而非只存当前表。 |
| 76 | [Vectra：Attack surface monitoring explained](https://www.vectra.ai/topics/attack-surface-monitoring) | 指南 | 区分 discovery 与 monitoring，强调 change detection 层；对应项目 snapshot/diff 语义。 |
| 77 | [Yarsa Labs：Setup a Web Attack Surface Monitoring System](https://blog.yarsalabs.com/setup-a-web-attack-surface-monitoring-system/) | 博客 | 用 amass track + Slack 通知做变更；是项目可复用的最小持续监控模板。 |
| 78 | [Abhi HackZ：Recon Pipeline That Scales](https://abhihackz.com/blog/recon-pipeline-2026) | 博客 | 面向大规模目标的流水线设计，强调“谁先看到新主机”；对应项目排队与扩源策略。 |
| 79 | [Censys：Continuous Attack Surface Management](https://censys.com/blog/continuous-attack-surface-management-with-censys/) | 博客 | 从周期性发现转向持续监测，说明索引新鲜度与变更告警；适合评估项目第三方源时效。 |
| 80 | [Black Lantern Security：BLS Attack Surface Management](https://blog.blacklanternsecurity.com/p/announcing-blss-attack-surface-management) | 博客 | 把“新资产”与“已有资产的新漏洞”分开；对应项目应把 diff 与漏洞验证分层。 |

---

## 9. 编排、框架与可复现流水线（81–90）

| # | 资料 | 类型 | 值得带回项目的点 |
|---|---|---|---|
| 81 | [ProjectDiscovery：Building a Fast One-Shot Recon Script](https://projectdiscovery.io/blog/building-one-shot-recon) | 博客 | 从企业名到根域、子域、端口、HTTP 的单次流程；对应项目“添加目标默认 deep”的业务入口。 |
| 82 | [reNgine：How reNgine works](https://rengine.wiki/developers/architecture/) | 架构文档 | FastAPI + SvelteKit + Celery + PostgreSQL/Redis 的职责划分；可对照项目单进程队列的扩展边界。 |
| 83 | [reconFTW：Architecture](https://github.com/six2dez/reconftw/blob/main/docs/ARCHITECTURE.md) | 架构文档 | 模块化 bash 编排、阶段依赖与配置分层；适合检视项目 `DEPS`/波次是否应显式化。 |
| 84 | [reconFTW：Concepts & Architecture](https://docs.reconftw.com/understanding-reconftw/concepts) | 文档 | 统一输入输出、去重、断点续跑、分布式扩展；对应项目缓存与队列的设计目标。 |
| 85 | [reconFTW：Reconnaissance Methodology Deep Dive](https://docs.reconftw.com/understanding-reconftw/recon-methodology) | 文档 | 解释“为什么先 OSINT 再主动”，与项目 12→3/3b 的顺序可对照。 |
| 86 | [BBOT：Core Architecture](https://deepwiki.com/blacklanternsecurity/bbot/2-core-architecture) | 架构解读 | 事件驱动、发现反馈扫描；对应项目“JS/证书新主机回灌”的反馈环设计。 |
| 87 | [Field Guides：Automation and frameworks](https://nrshafi.github.io/field-guides/recon/operations/automation/) | 指南 | 比较 reconFTW/BBOT/Osmedeus/Axiom 的定位与成本；适合项目决定“单机串行”还是“分布式”。 |
| 88 | [faun.dev：BBOT vs reconFTW](https://faun.dev/toolbox/bbot-vs-reconftw/) | 对比文章 | 对比递归扫描与阶段编排两种范式；可帮助项目明确自己是“编排器”不是“扫描器集合”。 |
| 89 | [Starlog：reconFTW – 50-Tool Recon Pipeline](https://starlog.is/articles/cybersecurity/six2dez-reconftw/) | 博客 | 把工具链接成 pipeline 的工程经验，强调每步输出成为下一步输入；对应项目“阶段契约”。 |
| 90 | [OSINTBench：reNgine Review](https://osintbench.com/tools/rengine-automated-web-recon-framework/) | 评测 | 扫描引擎由 YAML 定义阶段；与项目 `PROFILES` 硬编码形成对照，可考虑配置化。 |

---

## 10. 边界资产面：vhost/SNI、CDN 源站、移动端与 GitHub（91–100）

| # | 资料 | 类型 | 值得带回项目的点 |
|---|---|---|---|
| 91 | [cirosec：Fuzzing vhosts with SNI(tch)](https://cirosec.de/en/news/fuzzing-vhosts-with-snitch/) | 博客 | TLS 握手阶段的 SNI fuzz 能发现 HTTP Host 枚举漏掉的 vhost；提示项目 `ip2host` 只做 HTTP/证书层的边界。 |
| 92 | [Trickest：Where Cloudflare Origin IPs Leak](https://trickest.com/blog/cloudflare-bypass-discover-ip-addresses-aws) | 博客 | 源站 IP 泄露渠道与验证方法；项目已有 `origin_verify`，可对照其候选源与验证强度。 |
| 93 | [RedAmon：VHost and SNI Enumeration](https://www.redamon.org/docs/vhost-and-sni-enumeration) | 文档 | 无 DNS 的网关 vhost 发现方法；正好对应项目 `common/ip2host` 与“IP+Host+SNI”需求。 |
| 94 | [Intigriti：Shodan & Censys for beginners](https://www.intigriti.com/researchers/blog/hacking-tools/complete-guide-to-finding-more-vulnerabilities-with-shodan-and-censys) | 博客 | 用 org/net/ssl/hostname 等语法做资产归属查询；对应项目 Shodan 源的查询精度与配额。 |
| 95 | [pwndeck：Shodan, Censys and FOFA – mapping attack surface](https://pwndeck.com/en/blog/shodan-censys-attack-surface) | 博客 | 三种测绘引擎的运算符与 pivot 思路；适合给项目 `uncover`/Shodan 阶段补查询模板。 |
| 96 | [OWASP MASTG-TECH-0022：Android 网络通信信息收集](https://mas.owasp.org/MASTG/techniques/android/MASTG-TECH-0022/) | 官方文档 | 说明如何从 APK 静态提取域名/URL/端点作为移动资产入口；对应项目移动端只登记、不做包内提取的缺口。 |
| 97 | [BHIND：APK URL Extraction – Evidence, Limits, Analysis](https://bhind.ai/company/blog/apk-url-not-proof-of-network-use/) | 博客 | 强调 APK 字符串命中不等于真实网络调用；适合项目给移动端发现结果加证据等级。 |
| 98 | [Field Guides：Mobile recon](https://nrshafi.github.io/field-guides/recon/vol2/mobile/) | 指南 | APK/IPA 静态分析作为 Web 资产补充，先定 scope 再调用；对应项目 AppInfoScanner 类能力可后置。 |
| 99 | [Suvendu Dash：GitHub Recon for Bug Bounty](https://learn.suvendudash.com/github-recon-bug-bounty/) | 博客 | 组织仓库、成员、历史提交中的域名/密钥；提示项目“根域之外”的代码托管资产面。 |
| 100 | [RedHunt Labs：Awesome Asset Discovery](https://github.com/redhuntlabs/Awesome-Asset-Discovery) | 资源清单 | 资产发现工具/资料总目录，可用于后续扩源选型；也是本次调研的二次校验入口。 |

---

## 11. 与本项目最相关的 10 条落地建议

| 外部共识 | 本项目对应改动 |
|---|---|
| 基线要带覆盖完整性 | 快照增加 complete_scope / coverage / scope_hash；局部跑次不入基线（见审计发现 1） |
| 源失败不能当资产删除 | diff 对未覆盖源不判 removed，标 coverage_gap |
| 新资产先排序再截断 | 打新主机 `rank_hosts` 后 cap；输出 truncated 清单（发现 2） |
| 新资产按类型拆队列 | new_host/new_url/new_port/new_cert/new_live 分开 triage |
| 缓存必须覆盖全部输入 | step6 哈希 resolved/extra_*；源码内容哈希（发现 5） |
| 运行隔离 | 固定 `out_verify/_*.txt` 改到 outdir（发现 14） |
| 任务身份不可复用 | 活动 run_id 拒绝 force 复用（发现 4） |
| UI 与 API 认证一致 | 前端补 token 头（发现 3） |
| 质量过滤不能吞掉入口 | catchall 加随机路径对照，首页保底（发现 7） |
| 库存必须可追溯 | 每资产存 sources/evidence/scope_status/first_seen/last_seen |

---

## 12. 调研限制

- 资料以英文技术博客和中文安全社区文章为主，少量官方文档/项目架构页已标注；没有把厂商营销页当成技术结论。
- 检索结果中存在日期较新、来源权威性一般的页面；表中优先选择了方法完整、可操作、与项目强相关的条目，但不代表对其全部内容做背书。
- 未逐篇全文阅读 100 篇；价值点为基于检索摘要与页面结构的筛选判断。真正落地前，建议对 P0 相关条目（尤其是第 72、75、76、82–88、47–55 条）做全文精读与二次核对。
