# SRC 资产收集台

按功能编排备案、子域、链接、协作平台、证书、落点、打新和探活。运行数据在 `data/`，外部工具在 `tools/bin/`。本仓库按 Linux 运行。

## 目录

| 目录 | 作用 |
|------|------|
| `desk/` | 编排、队列、Asset Desk |
| `collectors/` | 各阶段采集脚本 |
| `common/` | 去重、快照、进度、布局、测绘客户端 |
| `data/` | 目标台账、调度、跑次产物、密钥 |
| `tools/bin/` | icpcli / subfinder / httpx 等 Linux 二进制 |
| `research/` | 历史对比实验，不进入主链路 |
| `tests/` | 回归测试 |
| `scripts/install_linux.sh` | 安装系统包、Python 依赖和采集工具 |

新跑次产物目录：`icp`、`subdomains`、`urls`、`platforms`、`certs`、`certs_js`、`landing`、`daxin`、`probe`。读取历史跑次时仍识别旧的 `step_*` 目录。

内部编排继续使用阶段号 `12 / 3 / 3b / plat / 3bjs / 45 / 45js / 6 / 7`，CLI 同时接受功能名，例如 `--only certs,landing` 或 `--only platforms`。标准档收集 GitHub、Gitee、GitLab、GitCode、Sourcegraph、grep.app、Postman；深度档再补 SwaggerHub，并跟进已发现的 Apifox / ApiPost / ShowDoc / Eolink / Stoplight / ReadMe 公开文档。GitHub 代码搜索需要 `GITHUB_TOKEN`，GitCode 搜索需要 `GITCODE_TOKEN`；未配置时只跳过对应源，不中断整条流水线。密钥清单见下方。

## 密钥

把真实值写进 `data/.env`，不要提交。未配置的源会跳过或降级，基线仍可完成。

| 用途 | 变量 | 是否必须 | 怎么拿 |
|------|------|----------|--------|
| GitHub 代码搜索 | `GITHUB_TOKEN` 或 `GITHUB_TOKENS` | 要跑 GitHub 时必须 | GitHub → Settings → Developer settings → Personal access tokens。classic 勾 `public_repo` |
| Gitee issue 搜索 | `GITEE_TOKEN` | 建议填写 | Gitee → 设置 → 私人令牌。勾 `user_info`、`projects`、`issues` |
| GitLab 代码搜索 | `GITLAB_TOKEN` | 公开项目搜索可不填；blob 搜索必须 | GitLab → Preferences → Access Tokens。勾 `read_api` |
| GitCode / AtomGit | `GITCODE_TOKEN` 或 `ATOMGIT_TOKEN` | 要跑 GitCode 时必须 | GitCode / AtomGit → 个人设置 → 访问令牌 |
| ShowDoc 站内搜索 | `SHOWDOC_TOKEN` | 公开文档页可不填 | ShowDoc 个人设置里的 API / user_token |
| Postman / SwaggerHub / Sourcegraph / grep.app / Apifox / ApiPost / Eolink | 无 | 不需要 | 走公开搜索或公开文档链接 |
| FOFA | `FOFA_EMAIL` + `FOFA_KEY` | 要跑 FOFA 时必须 | FOFA 个人中心 API |
| Shodan | `SHODAN_API_KEY` | 要跑 Shodan 时必须 | Shodan Account |
| DayDayMap | `DAYDAYMAP_API_KEY` | 要跑 DayDayMap 时必须 | DayDayMap 控制台 |
| Hunter 鹰图 | `HUNTER_API_KEY` | 要跑 Hunter 时必须 | 鹰图个人中心 API-KEY |
| 360 Quake | `QUAKE_TOKEN` | 要跑 Quake 时必须 | Quake 个人中心 Token |
| ZoomEye | `ZOOMEYE_API_KEY`，可选 `ZOOMEYE_HOST` | 要跑 ZoomEye 时必须 | ZoomEye 个人中心。国内可用 `zoomeye.org`，境外默认 `zoomeye.hk` |
| Censys | `CENSYS_API_ID` + `CENSYS_API_SECRET` | 要跑 Censys 时必须 | Censys Search API credentials |
| ProjectDiscovery | `PDCP_API_KEY` | 可选 | Chaos / PDCP |

测绘引擎在 deep 档按已配置 key 自动启用。Bitbucket 已取消匿名全球公开库搜索，公开代码由 Sourcegraph / grep.app 覆盖。YApi / Rap2 多为自建站，只有收集过程中出现公开链接时才能跟进。

## 安装

```bash
sudo bash scripts/install_linux.sh
```

脚本会：

- 安装 `postgresql`、`nmap`、`libpcap-dev` 等系统包
- 安装 `requirements.txt` 中的 Python 依赖
- 用 Go 把采集工具装到 `tools/bin/`
- 编译 `icpcli`，并准备系统 PostgreSQL 库 `src_targets`

## 启动

测试阶段默认只监听 `127.0.0.1:8788`。

```bash
python3 desk/api_server.py
```

结果以 PostgreSQL 为权威存储。Desk 启动时会确保本机库可用并执行 schema migrate；`DATABASE_URL` 写在 `data/.env`，示例见 `data/.env.example`。默认使用系统 PostgreSQL（`127.0.0.1:5432`）。日志、截图和外部工具临时 list 仍留在跑次目录。

## CLI

```bash
python3 desk/pipeline.py --roots roots.txt -o data/runs/demo --profile deep
```

## 文档

- `desk/DESIGN.md` — 阶段契约
- `desk/README.md` — 工作台说明
