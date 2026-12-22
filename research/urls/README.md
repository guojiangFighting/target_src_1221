# 步骤 3b：URL / JS / 页面内发现

**编号：3b（与步骤 3 子域并行），不是步骤 5.5。**

步骤 4–5 仍是证书组织名回捞 + 测绘平台取数；本步从历史库/爬虫/JS 抽 URL 与新主机，回灌子域池。

## 范围

- **做**：历史 URL（gau / urlfinder / CDX 兜底）∪ katana 爬虫 ∪ 内置 JS 抽取（接口/隐藏域）∪ jsluice AST（deep 默认开）
- **不做**：叠满 gau+waymore+urlfinder；子域被动主干；测绘 API；默认目录爆破

**100 开源目录**：`catalog_100.json`（浏览器登录态回填星数）  
**思路提炼**：`IDEAS_FROM_100.md` · 设计：`DESIGN.md` · 验证：`verify_step3b.py`

## 用法（含 P0 / P0.5）

```bash
# 推荐：已有探活列表直接作爬虫种子
python step3b_collect.py -d huolala.cn --live live_urls.txt -o out_verify/run

# 无 --live：gau/历史主机 → httpx 探活 → katana（默认 -jc -iqp -aff -pc，depth=3）
python step3b_collect.py -d huolala.cn --seeds candidates.txt -o out_verify/run

# 只要历史库
python step3b_collect.py -d huolala.cn --no-crawl -o out_verify/run

# 对照旧行为：不用 hist 扩种子 + 浅爬
python step3b_collect.py -d huolala.cn --no-hist-seeds --crawl-depth 2 --no-iqp --no-aff --no-pc -o out_verify/run_legacy

# 同功能差距对照
python compare_peers.py -d huolala.cn -o out_verify/gap_compare
```

P0：活站种子 → katana `-jc` → URL 归一去噪。  
P0.5（探针实测）：hist 主机扩种子、katana depth3+iqp/aff/pc、gau 稀疏时 CDX 并集。详见 `OPTIMIZE_FROM_OSS.md`。

## 依赖（可选安装）

```bash
go install -v github.com/lc/gau/v2/cmd/gau@latest
go install -v github.com/projectdiscovery/urlfinder/cmd/urlfinder@latest
go install -v github.com/projectdiscovery/katana/cmd/katana@latest
go install -v github.com/BishopFox/jsluice/cmd/jsluice@latest
```

无二进制时：历史库自动走 Wayback CDX 内置兜底。

## 输出

- `urls.txt` — 去重 URL（含 JS 抽出的接口）
- `hosts_from_urljs.txt` — 抽主机（回灌步骤 3）
- `js_api_urls.txt` / `js_hosts.txt` / `js_urls.txt` — JS 抽取产物
- `by_source.json` / `summary.json` / `js_extract.json`
