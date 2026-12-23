#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""功能目录与历史 step_* 跑次目录的对照。新跑次只写功能名。"""
from __future__ import annotations

from pathlib import Path

# 内部阶段号仍给编排用；落盘目录用功能名。
STAGE_DIR = {
    "12": "icp",
    "3": "subdomains",
    "3b": "urls",
    "3bjs": "urls",
    "plat": "platforms",
    "45": "certs",
    "45js": "certs_js",
    "merge": "merged",
    "6": "landing",
    "daxin": "daxin",
    "7": "probe",
}

STAGE_DIR_LEGACY = {
    "12": "step_12",
    "3": "step_3",
    "3b": "step_3b",
    "3bjs": "step_3b",
    "45": "step_45",
    "45js": "step_45js",
    "merge": "merged",
    "6": "step_6",
    "daxin": "step_daxin",
    "7": "step_7",
}

STAGE_ALIASES = {
    "icp": "12",
    "subdomains": "3",
    "urls": "3b",
    "urls_js": "3bjs",
    "js": "3bjs",
    "platforms": "plat",
    "platform": "plat",
    "certs": "45",
    "certs_js": "45js",
    "cert": "45",
    "landing": "6",
    "probe": "7",
    "fingerprint": "7",
}


def canonical_stage(sid: str) -> str:
    raw = str(sid or "").strip()
    return STAGE_ALIASES.get(raw, raw)


def stage_dir(outdir: Path, sid: str) -> Path:
    """读历史跑次时兼容 step_*；新写入走功能目录。"""
    key = canonical_stage(sid)
    new = outdir / STAGE_DIR[key]
    legacy_name = STAGE_DIR_LEGACY.get(key)
    legacy = outdir / legacy_name if legacy_name else None
    if new.exists():
        return new
    if legacy is not None and legacy.exists():
        return legacy
    return new


def artifact(outdir: Path, sid: str, *parts: str) -> Path:
    return stage_dir(outdir, sid).joinpath(*parts)
