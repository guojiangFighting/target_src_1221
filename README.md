# SRC 资产收集台

按功能编排备案、子域、链接、协作平台、证书、落点、打新和探活。运行数据在 `data/`，外部工具在 `tools/bin/`。

## 目录

| 目录 | 作用 |
|------|------|
| `desk/` | 编排、队列、Asset Desk |
| `collectors/` | 各阶段采集脚本 |
| `common/` | 去重、快照、进度、布局、测绘客户端 |
| `data/` | 目标台账、调度、跑次产物、密钥 |
| `tools/bin/` | icpcli / subfinder / httpx 等二进制 |
| `research/` | 历史对比实验，不进入主链路 |
| `tests/` | 回归测试 |

新跑次产物目录：`icp`、`subdomains`、`urls`、`platforms`、`certs`、`certs_js`、`landing`、`daxin`、`probe`。读取历史跑次时仍识别旧的 `step_*` 目录。

内部编排继续使用阶段号 `12 / 3 / 3b / plat / 3bjs / 45 / 45js / 6 / 7`，CLI 同时接受功能名，例如 `--only certs,landing` 或 `--only platforms`。标准档收集 GitHub、Gitee、Postman 公开资产；深度档再补 SwaggerHub 与已发现的 Apifox 文档。GitHub 代码搜索需要 `GITHUB_TOKEN`，未配置时只跳过 GitHub，不中断整条流水线。

## 启动

测试阶段默认只监听 `127.0.0.1:8788`。

```bash
python desk/api_server.py
```

结果以 PostgreSQL 为权威存储。Desk 启动时会确保本机库可用并执行 schema migrate；`DATABASE_URL` 写在 `data/.env`，示例见 `data/.env.example`。日志、截图和外部工具临时 list 仍留在跑次目录。

## CLI

```bash
python desk/pipeline.py --roots roots.txt -o data/runs/demo --profile deep
```

## 文档

- `desk/DESIGN.md` — 阶段契约
- `desk/README.md` — 工作台说明
