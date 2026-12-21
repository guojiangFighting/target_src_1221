# 步骤8 设计

## 职责

编排步骤 1–7：**DAG + 去重合并 + 可重跑缓存 + 前端控制台**。不重实现各步采集逻辑。

## 契约

| 步骤 | 脚本 | 关键输入 | 关键输出 |
|------|------|----------|----------|
| 12 | `step12_auto/step12_collect.py` | entities.txt | roots.txt |
| 3 | `step3_auto/step3_collect.py` | roots.txt | subdomains.txt |
| 3b | `step3b_urljs_auto/step3b_collect.py` | roots | urls.txt / hosts_from_urljs.txt |
| 45 | `step45_auto/step45_collect.py` | roots + hosts | hosts.txt / orgs.txt |
| merge | 编排内置 | 上列主机文件 | `merged/host_pool.txt` |
| 6 | `step6_auto/step6_collect.py` | host_pool | live_urls / ip_classify |
| 7 | `step7_auto/step7_collect.py` | live_urls ∪ url_pool | classify / buckets |

## 可重跑

每步目录 `step_<id>/step_meta.json` 含 `input_hash`。输入文件未变且 `status=ok` → skip；`--force` 打破缓存。

## 前端

`api_server.py`（FastAPI :8788）+ `web/` 控制台：启跑、DAG 状态、日志、产物预览。
