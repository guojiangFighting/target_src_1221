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


def workspace_root() -> Path:
    return Path(__file__).resolve().parents[1]


def default_bin_dirs() -> list[Path]:
    root = workspace_root()
    dirs = [root / "tools" / "bin"]
    for legacy in (
        "collectors",
        "step12_auto",
        "step3_auto",
        "step3b_urljs_auto",
        "step45_auto",
        "step6_auto",
        "step7_auto",
    ):
        cand = root / legacy / "bin"
        if cand.exists():
            dirs.append(cand)
    return dirs


def which_tool(name: str, *bin_dirs: Path) -> Path | None:
    names = candidate_names(name)
    search = [Path(p) for p in bin_dirs if p] or default_bin_dirs()
    if bin_dirs:
        for extra in default_bin_dirs():
            if extra not in search:
                search.append(extra)
    for base in search:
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
