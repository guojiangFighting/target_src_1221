# 步骤 6：IP、CDN、网段、端口

**输入**：主机列表（步骤 3 / 3b 的子域或 hosts）  
**输出**：`ips_all.txt` / `ips_cdn.txt` / `ips_real.txt` / `nets_c_real.txt` / `ports.txt` / `ip_hosts.json`

## 启发式档位

| profile | 做什么 |
|---------|--------|
| `classify`（默认） | 解析 + CDN 多信号分级 |
| `gentle` | + InternetDB 被动端口 + TLS SAN 源站校验 + IP 反查 |
| `standard` | + 限速主动扫（仅 verified/candidate） |

```bash
python3 collectors/landing.py -f hosts.txt -o out
python3 collectors/landing.py -f hosts.txt -o out --profile gentle --roots-file roots.txt
python3 collectors/landing.py -f hosts.txt -o out --profile standard --top-ports 20

# 手动组合
python3 collectors/landing.py -f hosts.txt -o out --verify-origin --passive-ports --ip2host
python3 collectors/landing.py -f hosts.txt -o out --scan-ports --nmap-timing T1 --max-rate 10 --host-delay 5
```

反查输出：`hosts_from_ip.txt`（同根域）/ `hosts_related.txt`（邻居）/ `ip2host.json`。

## 关键改动

1. **端口默认关闭**；`max-rate` 硬顶 100、`top-ports` 硬顶 100。
2. **多信号分级** + 可选 `verified_origin`（TLS SAN，非「cdncheck 取反」）。
3. **被动优先**（InternetDB）；主动扫只打 verified/candidate；CDN 不进 C 段。
4. **真实 IP 反查**：InternetDB / TLS SAN / PTR → 同根域回灌；CDN IP 不反查。

## 依赖

| 工具 | 必须 | 说明 |
|------|------|------|
| dnsx / cdncheck | 建议 | 已放 `bin/` |
| naabu 或 nmap | 仅 `--scan-ports` | 无 naabu 时用限速 nmap |
| httpx / asnmap | 可选 | |

## 文档

- 设计：`DESIGN.md`
- 100 仓：`catalog_100.json`
- 思路：`IDEAS_FROM_100.md`
- **限速 × CDN/真实 IP 专项**：`IDEAS_RATE_CDN.md`
