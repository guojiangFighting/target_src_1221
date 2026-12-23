#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Linux 工具查找：优先 tools/bin，再查 PATH。"""
from __future__ import annotations

import shutil
from pathlib import Path


def candidate_names(name: str) -> list[str]:
    raw = (name or "").strip()
    if not raw:
        return []
    stem = raw[:-4] if raw.lower().endswith(".exe") else raw
    return [stem]


def workspace_root() -> Path:
    return Path(__file__).resolve().parents[1]


def default_bin_dirs() -> list[Path]:
    root = workspace_root()
    dirs = [root / "tools" / "bin"]
    extra = root / "collectors" / "bin"
    if extra.exists():
        dirs.append(extra)
    return dirs


def is_python_httpx(path: Path) -> bool:
    """排除 pip 安装的 Python httpx，避免盖住 ProjectDiscovery 二进制。"""
    try:
        head = Path(path).read_bytes()[:96]
    except OSError:
        return False
    if head.startswith(b"#!") and b"python" in head.lower():
        return True
    text = str(path).lower()
    return "site-packages" in text or "/bin/httpx" in text and "python" in text


def which_tool(name: str, *bin_dirs: Path) -> Path | None:
    names = candidate_names(name)
    search = [Path(p) for p in bin_dirs if p] or default_bin_dirs()
    if bin_dirs:
        for extra in default_bin_dirs():
            if extra not in search:
                search.append(extra)
    found_paths: list[Path] = []
    for base in search:
        if not base:
            continue
        for fname in names:
            cand = Path(base) / fname
            if cand.exists():
                found_paths.append(cand)
    for fname in names:
        found = shutil.which(fname)
        if found:
            found_paths.append(Path(found))
    want_pd_httpx = (name or "").strip().lower() in {"httpx", "httpx.exe"}
    for cand in found_paths:
        if want_pd_httpx and is_python_httpx(cand):
            continue
        return cand
    return None
