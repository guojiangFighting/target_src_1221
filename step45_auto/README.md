# 步骤 4–5 自动化：证书组织名回捞 + 测绘

## 范围

- **做（目标信息只从测绘平台取）**：用根域/组织名生成 `domain` ∪ `cert` 查询，从 FOFA/Hunter/Quake/… 拉取 host/ip/port/title/cert 面。
- **输入可来自前序**：组织名可由 tlsx/步骤1–2 提供（仅拼查询）；平台 CSV 导入仍算测绘数据。
- **不做**：步骤 3 被动子域主干、大字典、JS/URL、叠多个测绘客户端；不以 crt.sh/tlsx 冒充本阶段测绘产出。
- **限额手册**：见 [`QUOTA_PLAYBOOK.md`](QUOTA_PLAYBOOK.md) 与 `../src-asset-step45-quota-playbook.html`。

## 调研结论（100 工具 + 实跑）

详见 `../src-asset-step45-verified.html` 与 `out_verify/summary.json`。

| 角色 | 取舍 |
|------|------|
| mapping_B | **1× uncover**，不堆 AsamF/InfoSearchAll/dddd |
| tls_live | **tlsx** 抽 `subject_org` / SAN（与 CT 正交） |
| ct_A | **crt.sh** 无 key 兜底 |
| mapping_A | 单平台 SDK 不默认接入；有专用 key 再开 uncover 引擎 |
| overlap_subdomain | 步骤 3 已覆盖，本步不重跑 |
| platform / gui | 只验角色，不整仓 |

探针 `huolala.cn` 实测：`tlsx` 得到组织名 **深圳货拉拉科技有限公司**；`uncover` 无 key 时明确 `requires keys`。

## 用法

```bash
# 半程（无测绘 key 也可）：tlsx + crt.sh
python step45_collect.py -d huolala.cn -o out_huolala

# 默认 --engines auto：有 SHODAN_API_KEY 就走 Shodan 原生查询
# key 放 step8_auto/.env 或环境变量，不要写进仓库
# 省额度：缓存 → 每根域 1 次 DNS → count 跳过空搜 → search 第 1 页 → 免费 host 补端口
python step45_collect.py -d huolala.cn -o out_huolala --uncover

# DayDayMap / FOFA 等：配置对应 key 后
python step45_collect.py -d huolala.cn -o out_huolala --uncover --engines fofa,hunter,quake

# 根域文件 + 已知组织名 + 已探活主机
python step45_collect.py -f roots.txt --orgs orgs.txt --hosts hosts.txt -o out --uncover
```

## 依赖

```bash
go install -v github.com/projectdiscovery/tlsx/cmd/tlsx@latest
go install -v github.com/projectdiscovery/uncover/cmd/uncover@latest
# 可选
go install -v github.com/projectdiscovery/cdncheck/cmd/cdncheck@latest
```

Windows 也可把二进制放到本目录 `bin/`。

## 输出

- `orgs.txt` — 组织名（含 tlsx 抽取）
- `queries.json` — 各引擎查询式
- `tlsx.jsonl` / `crtsh` 合并进 `by_source.json`
- `uncover.jsonl` — 每引擎每查询记账（含缺 key 原因）
- `shodan.json` / `shodan_dns_hosts.txt` / `ips.txt` / `ip_ports.txt` / `ip_hosts.json` / `host_ports.txt` — Shodan DNS 子域、主机、IP、端口，供步骤 6 回灌
- `hosts.txt` / `summary.json`

## Shodan 额度

| 接口 | 扣费 | 用途 |
|------|------|------|
| `/dns/domain/{domain}` | 1 credit/页 | 扩根域子域 |
| `/shodan/host/count` | 免费 | 跳过 0 命中搜索 |
| `/shodan/host/search` | 带 filter 时 1 credit/页 | 只拉第 1 页 IP/端口 |
| `/shodan/host/{ip}?minify=true` | 免费 | 补全该 IP 全部端口 |

默认本次预算 36、保留 8 credit、缓存 7 天；组织名 `ssl:"org"` 默认关闭。可用 `--shodan-budget` / `--shodan-cache-hours` / `--shodan-org-search` 调整。
