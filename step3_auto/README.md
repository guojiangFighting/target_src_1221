# 步骤 3 自动化：根域名 → 子域（被动并集 ∪ 可选主动补洞）

## 为什么这一步「同类最多、冗余最卷」？

**不完全是「有的被动、有的主动」这么简单。** 卷主要发生在**被动工具之间**：

| 轴 | 事实 | 自动化含义 |
|----|------|------------|
| 被动工具互叠 | subfinder / amass / OneForAll / assetfinder / Sublist3r 都在打 CT、DNS 数据集、VT、搜索引擎等**同一批数据面** | 再叠 4 个同类聚合器收益递减，配额浪费大 |
| 被动 vs 主动 | 主动是字典/置换后打 DNS，补被动没见过的名字 | **正交**，该做，但别用 4 个爆破器并行 |
| 主动内部 | massdns / puredns / ksubdomain / altdns 是**职责切片**（引擎 / 泛解析治理 / 置换），不是多源并查 | 各选一个串起来 |

仓库 `src-asset-step-redundancy.html` 的结论：被动选 **1 个 B 类主干**（subfinder）+ **2～3 个互补 A**（crt.sh 兜底、Chaos、国内测绘/GitHub）；主动走 **被动并集 → 置换 → 爆破 → 泛解析过滤**。

## 本工具怎么「用更全」

默认流水线（避免同质堆叠）：

1. **被动主干**：`subfinder`（工具内已多源）；找不到则跳过并警告  
2. **证书兜底**：内置 `crt.sh` JSON（不依赖 ctfr 二进制）  
3. **免费被动补丁**：HackerTarget / AlienVault OTX（无 key；失败可忽略）  
4. **合并去重**，按来源记账（可看重叠率）  
5. **可选解析**：`dnsx`（有则跑；用于存活线索，不是再挖名字）  
6. **可选主动补洞**：小字典前缀 + `dnsx` 解析（默认关；`--active` 打开）

**反模式（本工具故意不做）**：同时跑 subfinder + amass + OneForAll + assetfinder。

## 用法

```text
# 接步骤 2 的 roots.txt
python step3_collect.py -f ..\step12_auto\out_huolala\roots.txt -o out_huolala

# 只要主域（测单域）
python step3_collect.py -d huolala.cn -o out_one

# 打开小字典主动补洞 + 解析
python step3_collect.py -f roots.txt -o out --active --resolve

# 指定外部二进制目录（默认 ./bin 与 PATH）
python step3_collect.py -f roots.txt -o out --bin-dir bin
```

输出：

- `subdomains.txt` — 去重后全部子域  
- `by_source.json` — 每个来源各自贡献  
- `overlap.json` — 两两重叠与「仅某源独有」统计（验证冗余）  
- `resolved.jsonl` / `resolved.txt` — 可选 dnsx 结果  
- `summary.json`

## 依赖

| 组件 | 必须？ | 说明 |
|------|--------|------|
| Python 3.10+ | 是 | 标准库即可跑 crt.sh / OTX / HackerTarget |
| subfinder | 建议 | 被动主干；放到 `bin/` 或 PATH |
| dnsx | 可选 | `--resolve` / `--active` 需要 |

安装示例（Go 版本够新时）：

```text
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest
```

也可从 ProjectDiscovery Release 下载 windows_amd64 包解压到 `step3_auto/bin/`。
