# 从 100 个 GitHub 开源提炼 → 步骤 6

目录：`catalog_100.json`（星数经内置浏览器登录态回填）。  
专项（限速 × CDN/真实 IP）：见 **`IDEAS_RATE_CDN.md`**。

## 优秀思路（已采纳）

| 来源 | 思路 | 落地 |
|------|------|------|
| reconftw / BBOT / Mars 等平台共识 | **先 CDN 分流，再端口**；CDN 不进 C 段 | 多信号分级后只扫/扩 `candidate_origin` |
| projectdiscovery/cdncheck | IP 段+CNAME 识别 CDN/WAF；**未命中≠源站** | 必选过滤；配合 CNAME/共享 IP → suspect |
| naabu / BBOT | `-exclude-cdn` / `cdn_port_filter`：边缘少扫或不扫 | 默认对 CDN **整段跳过端口** |
| naabu / masscan / rengine / reconftw | 显式 `rate` / adaptive / 被动优先 | 默认关扫描；开则 T2+max-rate+host-delay |
| CloudFlair / fav-up / hakoriginfinder | 候选 IP 必须 Host/内容/证书**校验** | 标记为后续侧车；本步不盲扫 C 段当源站 |
| dnsx | A/AAAA/CNAME JSON | 解析主干 |
| asnmap / metabigor | ASN 扩展单独开关 | `--asn` 且仅候选种子 |
| httpx | 对开放端口探活 + rate-limit | `--httpx` 可选 |

## 明确不学

1. masscan + naabu + RustScan + nmap 全开  
2. 对 CDN IP 扫整段 C / 全端口  
3. 把「cdncheck 未命中」直接写成真实源站  
4. 默认 `-T4` / rate≥1000（本地 SRC 场景）  
5. 本步重跑 subfinder / katana / uncover
