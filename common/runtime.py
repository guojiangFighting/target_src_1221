#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""运行时配置：测试机默认本机回环，VPS 用环境变量切换。"""
from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

WORKSPACE = Path(__file__).resolve().parents[1]
DEFAULT_DATA = WORKSPACE / "step8_auto"


def env_str(name: str, default: str = "") -> str:
    return (os.environ.get(name) or default).strip()


def data_dir() -> Path:
    raw = env_str("STEP8_DATA")
    path = Path(raw).expanduser() if raw else DEFAULT_DATA
    path.mkdir(parents=True, exist_ok=True)
    return path


def runs_dir() -> Path:
    raw = env_str("STEP8_RUNS")
    path = Path(raw).expanduser() if raw else data_dir() / "runs"
    path.mkdir(parents=True, exist_ok=True)
    return path


def bind_host() -> str:
    return env_str("STEP8_HOST", "127.0.0.1") or "127.0.0.1"


def bind_port() -> int:
    try:
        return int(env_str("STEP8_PORT", "8788") or "8788")
    except ValueError:
        return 8788


def api_token() -> str:
    return env_str("STEP8_TOKEN")


def is_loopback_host(host: str) -> bool:
    return host in {"127.0.0.1", "::1", "localhost"}


def require_safe_bind() -> None:
    """非本机监听必须带 token，避免测试配置原样拷到 VPS 后裸奔。"""
    host = bind_host()
    if not is_loopback_host(host) and not api_token():
        raise RuntimeError(
            "STEP8_HOST 不是本机回环时必须设置 STEP8_TOKEN；"
            "测试阶段请保持 127.0.0.1。"
        )


def tz_name() -> str:
    env = env_str("STEP8_TZ")
    if env:
        return env
    sched = data_dir() / "schedule.json"
    if sched.exists():
        try:
            data = json.loads(sched.read_text(encoding="utf-8"))
            name = str((data or {}).get("timezone") or "").strip()
            if name:
                return name
        except Exception:  # noqa: BLE001
            pass
    return "Asia/Shanghai"


def local_tz():
    name = tz_name()
    try:
        return ZoneInfo(name)
    except ZoneInfoNotFoundError:
        if name in {"Asia/Shanghai", "Asia/Chongqing", "PRC"}:
            return timezone(timedelta(hours=8))
        return timezone.utc


def now_local() -> datetime:
    return datetime.now(local_tz())


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(path)


def atomic_write_json(path: Path, data: Any) -> None:
    atomic_write_text(path, json.dumps(data, ensure_ascii=False, indent=2))
