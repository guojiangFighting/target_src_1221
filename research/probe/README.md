# 步骤 7：探活后指纹、截图、归类

**输入**：URL 或主机列表（步骤 3b live / 步骤 6 开放端口 URL）  
**输出**：`httpx.jsonl` / `classify.json` / `live_urls.txt` / `buckets/*.txt` / 可选 `screenshots/`、`gap_fill/`、`favicon_groups.json`

## 用法

```powershell
# 指纹 + 归类（推荐日常）
python step7_collect.py -f urls_or_hosts.txt -o out --rate-limit 40

# P0：unknown_tech 补指纹 + 截图 + favicon
python step7_collect.py -f urls.txt -o out --ehole-gap --screenshot --favicon-group

# 仅补指纹（内置 finger_builtin.json；有 bin/ehole.exe 或 bin/finger.json 则优先）
python step7_collect.py -f urls.txt -o out --ehole-gap --finger-file path\to\finger.json
```

## 依赖

| 工具 | 必须 | 说明 |
|------|------|------|
| httpx | 是 | `bin/httpx.exe` |
| Chrome | 截图时 | httpx `-system-chrome` |
| ehole | 可选 | `bin/ehole.exe`；无则用内置规则 + httpx `-irr` |
| finger.json | 可选 | `bin/finger.json` 覆盖内置精简库 |

安装 EHole（本机 GitHub 易因代理 fake-ip/`198.18` 导致 SSL 失败时用）：

```powershell
powershell -ExecutionPolicy Bypass -File step7_auto\install_ehole.ps1
```
| gowitness | 可选 | `--shot-engine gowitness` |

## 文档

- `DESIGN.md` / `IDEAS_FROM_100.md` / `GAP_VS_OSS.md` / `catalog_100.json`
