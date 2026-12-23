# 步骤8 启发式编排

目标：把 1–7 串成可重跑流水线，**不重造各步能力**，只做 DAG、去重、缓存、前端。

## 从 100 仓 / 平台学到的编排原则

| 原则 | 来源 | 落地 |
|------|------|------|
| 先窄后宽、合并再扫 | reconftw / BBOT | 子域∪URL主机∪测绘主机 → 一次 host_pool 再进 step6 |
| 同质步骤不并行叠打 | 本仓库冗余页 | step3 只跑被动主干；不叠 amass |
| 正交步骤可并行 | BBOT / rengine engines | **step3 ∥ step3b ∥ plat**（都吃 roots） |
| 贵步骤可跳过 | reconftw resume | `input_hash` 未变且 `status=ok` → skip |
| 反馈环有界 | 文章「JS 回灌」 | 3b 主机并入 pool；**默认不二次全量 3b** |
| 限速留给单步 | step6/7 设计 | 编排层不放大 rate；只传 profile |
| 产物契约稳定 | 各步 summary.json | 编排只认约定文件名 |

## 推荐 DAG

```
entities ──► [12 ICP] ──► roots
                              ├─► [3 子域] ────────┐
                              ├─► [3b URL/JS] ─────┤
                              └─► [plat 代码/文档] ┤
                                                   ▼
                              roots + hosts3 ─► [45 证/测绘]
                                                   │
                         merge(dedupe) ◄────────────┘
                              │
                              ▼
                         host_pool.txt
                              │
                              ▼
                         [6 IP/CDN/端口] ──► live_urls
                              │                    │
                              └──────┬─────────────┘
                                     ▼
                              [7 指纹/截图/分桶]
```

## 三档 profile

| profile | 12 | 3 | 3b | plat | 45 | 6 | 7 |
|---------|----|---|----|------|----|---|---|
| quick | web | 被动 | 关 | 关 | 关 | classify | 无截图 |
| standard | web+app+mapp | 被动+resolve | 浅爬 | GitHub+Gitee+Postman | tlsx/crt（无 uncover） | gentle | ehole-gap |
| deep | 全类型 | +active | 深爬+jc | +SwaggerHub+Apifox | +uncover | standard | shot+favicon+ehole |

## 去重规则

1. **host**：小写、去尾点、去默认端口、丢 IP 字面量重复键  
2. **URL**：去 fragment、统一小写 host、压掉多余 `/`  
3. **跨步**：写入 `merged/host_pool.txt` 前统一走同一函数  
4. **可重跑**：每步 `step_meta.json` 记 `input_hash`；`--force` 才重算

## 明确不做

- 编排层再包一层 nuclei / 目录爆破  
- 为「看起来全」并行跑多个子域工具  
- 无边界的 3b→3→3b 死循环  
