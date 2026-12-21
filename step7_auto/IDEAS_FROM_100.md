# 从 100 仓 + 优质博客提炼 → 步骤 7

目录：`catalog_100.json`。博客见同文件 `blogs` 字段。

## 优秀思路（已采纳）

| 来源 | 思路 | 落地 |
|------|------|------|
| reconftw / Pentest Book / defektive | **httpx 一次**拿 status/title/tech/server | `httpx -td -title -sc -web-server -json` + 限速 |
| 方法论冗余页 / Sudomy | 截图工具同质，**只嵌一个** | `--screenshot` + `--shot-engine httpx\|gowitness` |
| 冗余页 / EHole 生态 | 指纹主库 + **未识别补库** | 分桶 `unknown_tech`；EHole 可选后置 |
| FavFreak / fav-up | favicon 哈希与标题正交 | `--favicon-group` |
| Bug Bounty Playbook | 按 tech 优先 CMS/后台 | buckets: cms/admin/login/api/auth_wall/other |
| reconftw | 截图可哈希做变更检测 | 落盘 screenshots/（后续可加 hash） |
| 博客共识 | aquatone 已归档 | 不新选 aquatone |

## 明确不学

1. whatweb + webanalyze + httpx `-td` 对同一批 URL 全开  
2. gowitness + EyeWitness + aquatone 三套截图  
3. 本步跑全量 nuclei CVE / ffuf 目录爆破  
4. 本步重跑 subfinder / katana

## 优质博客（takeaway）

1. [HTTP Probing & Screenshots](https://defektive.github.io/docs/pentest-handbook/recon/http-probing-and-screenshots/) — 探活元数据 → 截图画廊分桶  
2. [Tech Fingerprinting](https://bugbounty.info/Recon/Tech-Fingerprinting) — `-td` 首轮；CDN 污染指纹  
3. [reconFTW Web Analysis](https://docs.reconftw.com/modules/web-analysis) — flags 固化、限速、截图变更  
4. [Pentest Book · Webs recon](https://www.pentest-book.com/recon/webs-recon) — httpx + gowitness 最短路径  
5. [Bug bounty recon workflow](https://hackmd.io/9Koh9dJwRtWqieoVMOX6XA) — 指纹后 CMS 分流专项，不在本步全开  
