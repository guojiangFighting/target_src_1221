# -*- coding: utf-8 -*-
"""货拉拉案例：走 step12_collect 同一套创宇盾间隔逻辑。"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
ENTITIES = ROOT / "entities_huolala.txt"
OUT = ROOT / "out_huolala"


def main() -> int:
    ENTITIES.write_text("深圳货拉拉科技有限公司\n", encoding="utf-8")
    cmd = [
        sys.executable,
        str(ROOT / "step12_collect.py"),
        "-f",
        str(ENTITIES),
        "-o",
        str(OUT),
        "--engine",
        "ymicp",
        "--types",
        "web,app,mapp",
        "--min-interval",
        "12",
        "--waf-cooldown",
        "300",
        "--waf-retries",
        "3",
    ]
    print(" ".join(cmd), flush=True)
    return subprocess.call(cmd)


if __name__ == "__main__":
    raise SystemExit(main())
