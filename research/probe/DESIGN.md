# 步骤 7 设计

## 范围

| 做 | 不做 |
|----|------|
| 探活 URL 的指纹（tech/title/status/server） | 子域枚举 / URL 爬取（3/3b） |
| 单一截图引擎 | 三套截图并跑 |
| 按关键字/tech 归类分桶 | 全量漏洞扫描 / 目录爆破 |

## 流水线

```
targets (URL 或 host)
  → 补全 http/https（可关）
  → httpx -td -title -sc -web-server -json（rate-limit）
  → classify → buckets/{cms,admin,login,api,auth_wall,unknown_tech,other}.txt
  → optional screenshot（httpx -ss | gowitness）
  → optional favicon group
```

## 选型冻结

- **指纹主干**：httpx（内置 Wappalyzer 数据集）  
- **截图**：httpx `-screenshot` 默认；有 gowitness 可换  
- **归类**：规则分桶，不依赖第二指纹器  
- **外冗（可选）**：FavFreak 维；EHole 仅打 `unknown_tech`

依据：`IDEAS_FROM_100.md`、`catalog_100.json`。
