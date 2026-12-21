#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""跨平台工具查找：Windows 测试机与 Linux VPS 共用。

优先当前系统原生文件名，同时兜底另一种后缀，避免仓库里只有 .exe
或 VPS 上只有无后缀二进制时整段收集静默失败。
"""
from __future__ import annotations

import os
import shutil
from pathlib import Path


def candidate_names(name: str) -> list[str]:
    raw = (name or "").strip()
    if not raw:
        return []
    stem = raw[:-4] if raw.lower().endswith(".exe") else raw
    if os.name == "nt":
        ordered = [stem + ".exe", stem]
    else:
        ordered = [stem, stem + ".exe"]
    out: list[str] = []
    for item in ordered:
        if item not in out:
            out.append(item)
    return out


def which_tool(name: str, *bin_dirs: Path) -> Path | None:
    names = candidate_names(name)
    for base in bin_dirs:
        if not base:
            continue
        for fname in names:
            cand = Path(base) / fname
            if cand.exists():
                return cand
    for fname in names:
        found = shutil.which(fname)
        if found:
            return Path(found)
    return None
