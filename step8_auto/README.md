# 步骤 8：编排 · 队列 · 资产工作台

把步骤 1–7 串成流水线，并提供 **Asset Desk** 前端（库存优先）。

## 前端（v2）

对标 reNgine / OASM / Radar：

- **资产库存**：KPI、分桶 chip、可搜表、右侧详情抽屉  
- **截图画廊**：步骤7 screenshot 缩略图 + lightbox  
- **扫描任务**：排队/历史 + 日志  
- **添加目标**：公司全称或根域，默认 deep 初步收集  
- **每日增量**：前端可设时刻/时区，对比同目标上次收集  

测试阶段默认只监听 `127.0.0.1`。迁 VPS 时用环境变量，不要改代码里的回环默认值。

```bash
cd step8_auto
python api_server.py
# http://127.0.0.1:8788
```

VPS 预留：

- 复制 `.env.example` 为 `.env`
- `STEP8_HOST=0.0.0.0` 时必须设 `STEP8_TOKEN`
- 把 Linux 版工具放到各步骤 `bin/`（无 `.exe` 后缀）或 PATH
- 可用 `deploy/asset-desk.service`，`Restart=always`；队列落盘，重启后续跑

## CLI

```bash
python pipeline.py --roots roots.txt -o runs/demo --profile deep
```

## 文档

- `IDEAS_ORCH.md` — 编排启发式  
- `IDEAS_FRONTEND.md` — 前端启发式  
- `DESIGN.md` — 契约  
