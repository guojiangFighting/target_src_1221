# 步骤 6：IP、CDN、网段、端口

## 范围

| 做 | 不做 |
|----|------|
| 主机→IP 解析（dnsx） | 步骤 3 被动子域主干 |
| CDN/WAF 分流（cdncheck） | 步骤 3b URL/JS 爬虫 |
| 非 CDN IP 端口扫描（单引擎） | masscan+naabu+RustScan 全开 |
| 可选 httpx 探活开放端口 | 对 CDN IP 扫 C 段（默认禁止） |
| 可选 ASN/网段扩展（asnmap） | 测绘 API（属步骤 4–5） |

## 启发式流水线

```
hosts[]
  → dnsx（A/AAAA/CNAME）
  → 多信号分级：
       untrusted         = fake-ip/私网
       cdn_confirmed     = cdncheck
       cdn_suspect       = CNAME线索 / 共享IP
       candidate_origin  = 其余（仍未证实）
  → --verify-origin / profile gentle|standard：
       TLS SNI+SAN 命中 → verified_origin
  → --passive-ports：InternetDB（不发 SYN）
  → --ip2host（gentle/standard 默认开）：
       仅 verified∪candidate
       InternetDB hostnames ∪ TLS SAN/CN ∪ PTR
       同根域 → hosts_from_ip；其余 → hosts_related
       新主机再 dnsx 一轮（不再二次反查）
  → --scan-ports / profile standard：
       仅 verified∪candidate，T2 + max-rate≤100
  → C 段：verified 优先，否则 candidate；CDN 禁止
```

调研依据：`IDEAS_RATE_CDN.md`。

## 选型冻结（100 仓调研）

见 `catalog_100.json` / `IDEAS_FROM_100.md`。
