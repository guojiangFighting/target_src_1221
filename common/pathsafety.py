#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""本机 API 路径安全。"""
from __future__ import annotations

import re
from pathlib import Path

RUN_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,79}$")


def safe_run_name(name: str) -> str | None:
    s = (name or "").strip()
    if not s:
        return ""
    if RUN_NAME_RE.match(s):
        return s
    return None


def is_within(base: Path, target: Path) -> bool:
    try:
        target.resolve().relative_to(base.resolve())
        return True
    except ValueError:
        return False
