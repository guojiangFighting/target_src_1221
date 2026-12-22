# 步骤 1–2 自动化：主体 → 备案根域名 / APP / 小程序

## 实跑选型结论

同探针「北京百度网讯科技有限公司」（2026-12-14）：

| 工具 | 可跑？ | web | app | mapp | 备注 |
|------|--------|-----|-----|------|------|
| imxw/icp-query-go (`icpcli`) | 是 | 312 | 146 | 150 | CLI，适合脚本 |
| HG-ha/ICP_Query (`ymicp`) | 是 | 312 | 146 | 150 | 本地 API，覆盖相同 |
| SocialSisterYi/icpquery 1.3.0 | 否 | — | — | — | 验证码字段与现网不匹配 |
| Verisign RDAP | 是但无用 | 1 | — | — | 只有注册商，无主办单位 |
| ENScan / IEyes | 未复现 | — | — | — | 需企业库 Cookie |

自动化默认选 **icpcli**（完整、可翻页、无 Cookie）。`ymicp` 作等价备用引擎。

## 用法

```text
# 编辑主体名单（必须是工商全称）
copy entities.example.txt entities.txt

# 默认引擎 icpcli，拉 web + app + mapp
python step12_collect.py -f entities.txt -o out

# 只要根域名
python step12_collect.py -f entities.txt -o out --types web

# 改用本地 ymicp（先另开终端启动 bin\icpApi-rs.exe）
python step12_collect.py -f entities.txt -o out --engine ymicp
```

输出：

- `roots.txt` — 备案网站根域名
- `apps.txt` / `miniprograms.txt` / `quickapps.txt` — 备案名称（不是接口域名）
- `assets.csv` — 汇总表
- `raw.json` / `summary.json` — 原始与统计

## 注意

1. 翻页以接口返回的 `pages` / `total` 为准，不要用 `hasNextPage`。
2. APP/小程序备案只有名称；包内域名需另做解包（不在本工具范围）。
3. 控股子公司名单不会从 ICP 自动展开，请先准备好 `entities.txt`。

## 创宇盾 / 限流（已写进代码）

高频或同出口连打会出现：

- `当前访问已被创宇盾拦截`
- `打码失败… invalid character '<'`（token 接口返回了 HTML 拦截页）

这不是偶发解析错误。`step12_collect.py` 会：

1. 用 `ChuanyuShieldError` 识别上述文案；
2. 把上次请求时间、上次拦截时间写到 `.icp_rate_state.json`；
3. **每次发请求前**确认：距上次请求 ≥ `--min-interval`（默认 12s），若曾被拦则距上次拦截 ≥ `--waf-cooldown`（默认 300s，对齐 ICP_Query 约 5 分钟）；不够就先睡满再发；
4. 命中拦截后按冷却重试，次数由 `--waf-retries` 控制（默认 3）。

开源侧同类做法：HG-ha/ICP_Query（IPv6/隧道代理 + 拦截 IP 拉黑约 5 分钟）、ICPQuery-MCP（约 5 次/分钟 + `ICP_PROXY_TUNNEL`）。有代理时请配 ymicp/`icpcli` 的 proxy，单靠冷却只能缓解不能根治。
