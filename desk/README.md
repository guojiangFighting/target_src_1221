# Asset Desk：编排 · 队列 · 资产工作台

把备案、子域、链接、协作平台、证书、落点、打新和探活串成流水线，并提供库存优先的前端。

## 前端

- **资产库存**：KPI、分桶 chip、可搜表、右侧详情抽屉
- **资产详情**：点选表格行后在右侧查看字段
- **扫描任务**：排队/历史 + 日志
- **添加目标**：公司全称或根域，默认 deep 初步收集
- **每日增量**：前端可设时刻/时区，对比同目标上次收集

测试阶段默认只监听 `127.0.0.1`。迁 VPS 时用环境变量，不要改代码里的回环默认值。

```bash
python3 desk/api_server.py
# http://127.0.0.1:8788
```

启动需要 PostgreSQL。库存、基线和打新对比读库；跑次日志和临时工具文件仍在 `data/runs/`。首次运行前执行 `sudo bash scripts/install_linux.sh`。

VPS 预留：

- 复制 `data/.env.example` 为 `data/.env`
- `STEP8_HOST=0.0.0.0` 时必须设 `STEP8_TOKEN`
- 采集工具放在 `tools/bin/` 或 PATH
- 可用 `desk/deploy/asset-desk.service`，`Restart=always`；队列落盘，重启后续跑

## CLI

```bash
python3 desk/pipeline.py --roots roots.txt -o data/runs/demo --profile deep
```

## 文档

- `IDEAS_ORCH.md` — 编排启发式
- `IDEAS_FRONTEND.md` — 前端启发式
- `DESIGN.md` — 契约
