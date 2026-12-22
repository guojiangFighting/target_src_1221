# 步骤 4–5 自动化：调研思路与开发边界

> **限额与目标冻结详见 [`QUOTA_PLAYBOOK.md`](QUOTA_PLAYBOOK.md)**（策略全表 + 高星仓借鉴 + 只从测绘平台取数）。

## 范围

方法论 / 冗余文档对齐后：

- **步骤 4**：证书组织名回捞（`domain` ∪ `cert="组织名"`）—— **目标资产只从测绘平台返回**
- **步骤 5**：网络空间测绘面（非 Web 端口、标题、证书字段、IP）—— **同上，仅测绘平台数据面**

组织名/根域可来自步骤 1–3 或 tlsx（仅作**查询输入**）；crt.sh/tlsx **不**充当本阶段测绘产出源。

**不做进本模块**：步骤 3 被动子域主干、大字典爆破、纯端口扫描、JS/URL 爬虫；不叠多个测绘客户端同 key 重打。

探针默认：`huolala.cn` + 组织名线索（货拉拉 / Huolala 等）。

## 100 工具怎么分（开发只认角色，不认仓库数）

| 角色 | 含义 | 开发取舍 |
|------|------|----------|
| `mapping_B` | 多引擎统一出口 | **主干候选：uncover** |
| `mapping_A` | 单平台 SDK/CLI | 不堆；缺引擎时再补 A |
| `ct_A` | CT/证书库（查库） | **crt.sh 内置兜底**；与步骤 3 CT 同源，这里侧重 org/cert 查询账本 |
| `tls_live` | 主动抓 TLS SAN/CN/O | **tlsx（或 httpx TLS 字段）**；与 CT 正交 |
| `cert_graph` | SAN 图扩展 | 可选增强，非默认 |
| `favicon_hash` | 图标哈希回测绘 | 可选；依赖已探活站 |
| `asn_net` | ASN/CDN/IP 反查 | 证书回捞后的裁剪侧车；可后置 |
| `overlap_subdomain` | 子域工具内嵌测绘 | **不重复跑**；步骤 3 已分工 |
| `platform` / `gui_plugin` | 平台/插件 | 验证角色即可，不当 CLI 主干 |

## 冗余结论（先于写代码）

1. 测绘引擎之间是**不同数据面**（值得并），但**客户端之间高度同质**（uncover vs AsamF vs InfoSearchAll 再叠 = 同 key 打多遍）。
2. CT 查库（crt.sh）vs 主动 TLS（tlsx）正交 → 都留。
3. subfinder 已开 FOFA 时，步骤 4–5 的 uncover 应专注 **`cert=` / 组织名 / 非 DNS 语法`**，避免同查询重打。
4. 平台型仓库验证「有测绘模块」即可，不整仓接入。

## 拟开发主干（待执行验证后冻结）

```
输入: 根域列表 + 组织名列表（可来自步骤1–2 / 证书抽取）
  ├─ A. 查询式生成: domain="x" | cert="org" | ssl:"x"（按引擎方言）
  ├─ B. uncover（有 key）多引擎
  ├─ C. crt.sh / 免费 CT 兜底（无 key 也可）
  ├─ D. 可选 tlsx：对步骤3存活主机抽 SAN/O，反哺组织名
  └─ 输出: hosts/ip/port/title/cert_cn + source + query
```

默认不开：大而全平台、GUI 插件、与步骤 3 同质的被动聚合器。

## DayDayMap 实跑验证（huolala.cn）

- Key 可用；走 `uncover -e daydaymap` 或直连 API。
- **可用语法**：`domain=` / `domain.root=` / `cert="组织名"` / `cert.subject.cn=`  
- **会员字段（2003）**：`cert.subject.org` / `cert.org` / `org.name` / `icp.name` —— 不要当默认路径。
- **增益**：`cert="深圳货拉拉科技有限公司"`（tlsx 抽出）相对 `domain` 有大量 **独有 IP / ip:port**；主机名仍主要来自 domain 查询。
- 配置：环境变量 `DAYDAYMAP_API_KEY`（勿提交仓库）。细节见 `out_verify/daydaymap_huolala/FINAL_VERDICT.json`。
