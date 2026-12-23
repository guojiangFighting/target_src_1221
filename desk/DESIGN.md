# 编排设计

## 职责

编排采集阶段：**DAG + 去重合并 + 可重跑缓存 + 前端控制台**。采集逻辑留在 `collectors/`。`plat` 与步骤 3 / 3b 并行，quick 关闭，standard 开 GitHub+Gitee+GitLab+GitCode+Sourcegraph+grep.app+Postman，deep 再开 SwaggerHub，并跟进 Apifox / ApiPost / ShowDoc / Eolink 等公开文档。泄露轨只记类型和证据链接。

## 契约

| 阶段 | 脚本 | 产物目录 | 关键输入 | 关键输出 |
|------|------|----------|----------|----------|
| 12 / icp | `collectors/icp.py` | `icp/` | entities.txt | roots.txt |
| 3 / subdomains | `collectors/subdomains.py` | `subdomains/` | roots.txt | subdomains.txt |
| 3b / urls | `collectors/urls.py` | `urls/` | roots | urls.txt / hosts_from_urljs.txt |
| plat / platforms | `collectors/platforms.py` | `platforms/` | roots + entities | hosts.txt / urls.txt / evidence.jsonl |
| 45 / certs | `collectors/certs.py` | `certs/` | roots + hosts | hosts.txt / orgs.txt |
| merge | 编排内置 | `merged/` | 上列主机文件（含 platforms/hosts.txt） | `merged/host_pool.txt` |
| 6 / landing | `collectors/landing.py` | `landing/` | host_pool | live_urls / ip_classify |
| daxin | 编排内置 | `daxin/` | 新主机 | summary / JS |
| 7 / probe | `collectors/probe.py` | `probe/` | live_urls ∪ url_pool | classify / buckets |

历史跑次仍可能是 `step_12`、`step_3`、`step_45` 等目录。读取走 `common.layout.stage_dir()`，优先功能目录，缺失时回落到旧目录。

## 可重跑

每阶段目录含 `step_meta.json` 和 `input_hash`。输入文件未变且 `status=ok` → skip；`--force` 打破缓存。

## 前端

`desk/api_server.py`（FastAPI :8788）+ `desk/web/` 控制台：启跑、DAG 状态、日志、产物预览。
