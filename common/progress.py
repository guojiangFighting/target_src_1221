#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""任务进度：用业务术语描述，不暴露内部步骤编号。"""
from __future__ import annotations

from typing import Any

STAGE_ORDER = ["12", "3", "3b", "plat", "3bjs", "45", "45js", "merge", "6", "daxin", "7"]

STAGE_LABEL = {
    "12": "备案根域与应用名单",
    "3": "子域名收集",
    "3b": "历史链接与页面爬取",
    "plat": "代码与文档平台收集",
    "3bjs": "JS 接口与隐藏域名",
    "45": "证书与测绘扩面",
    "45js": "证书新主机 JS 分析",
    "merge": "资产去重合并",
    "6": "主机落点、反查与源站确认",
    "daxin": "打新可达性与 JS 分析",
    "7": "网站探活与指纹分类",
}

STAGE_WEIGHT = {
    "12": 8,
    "3": 11,
    "3b": 11,
    "plat": 8,
    "3bjs": 6,
    "45": 8,
    "45js": 6,
    "merge": 6,
    "6": 12,
    "daxin": 10,
    "7": 14,
}

DONE_STATUSES = {"ok", "degraded", "failed", "skipped"}


def stage_label(sid: str) -> str:
    return STAGE_LABEL.get(sid, "资产收集")


def build_progress(state: dict[str, Any] | None) -> dict[str, Any]:
    data = state or {}
    steps = data.get("steps") or {}
    active = [str(x) for x in (data.get("active") or []) if x]
    status = str(data.get("status") or "unknown")
    done_weight = 0
    stages: list[dict[str, Any]] = []
    for sid in STAGE_ORDER:
        info = steps.get(sid) or {}
        st = str(info.get("status") or "")
        skipped = bool(info.get("skipped"))
        weight = STAGE_WEIGHT[sid]
        if sid in active:
            phase = "running"
            done_weight += weight * 0.45
        elif st in DONE_STATUSES or skipped:
            phase = "skipped" if skipped else st or "ok"
            done_weight += weight
        elif not info and status in {"ok", "degraded", "failed", "cancelled"}:
            phase = "skipped"
            skipped = True
            done_weight += weight
        else:
            phase = "pending"
        stages.append(
            {
                "id": sid,
                "label": stage_label(sid),
                "status": phase,
            }
        )
    if status in ("ok", "degraded"):
        percent = 100
        current = "收集完成，已汇总资产增量"
    elif status == "failed":
        percent = min(99, int(done_weight))
        current = "收集中断"
    elif status == "queued":
        percent = 0
        current = "排队等待执行"
    elif status == "cancelled":
        percent = int(done_weight)
        current = "任务已取消"
    else:
        percent = min(99, max(1, int(done_weight))) if (steps or active) else 1
        labels = [stage_label(s) for s in STAGE_ORDER if s in active]
        if labels:
            current = "正在" + "、".join(labels)
        elif steps:
            current = "准备下一阶段收集"
        else:
            current = "正在启动资产收集"
    return {
        "status": status,
        "percent": percent,
        "current": current,
        "active": [stage_label(s) for s in STAGE_ORDER if s in active],
        "stages": stages,
    }
