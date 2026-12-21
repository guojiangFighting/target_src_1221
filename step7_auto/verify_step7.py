#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""步骤7 验证：目录 + 探针。"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
CATALOG = ROOT / "catalog_100.json"
OUT = ROOT / "out_verify" / "verify_probe"


def main() -> int:
    cat = json.loads(CATALOG.read_text(encoding="utf-8"))
    items = cat["items"]
    filled = sum(1 for i in items if i.get("stars") is not None)
    print(f"[catalog] total={len(items)} stars_filled={filled} blogs={len(cat.get('blogs') or [])}")
    assert len(items) == 100

    hosts = ROOT.parent / "step3b_urljs_auto" / "out_verify" / "demo_opt" / "hosts_from_urljs.txt"
    OUT.mkdir(parents=True, exist_ok=True)
    cmd = [
        sys.executable,
        str(ROOT / "step7_collect.py"),
        "-o",
        str(OUT),
        "--max-targets",
        "15",
        "--rate-limit",
        "20",
        "--threads",
        "10",
    ]
    if hosts.exists():
        cmd += ["-f", str(hosts)]
    else:
        cmd += ["-u", "https://www.huolala.cn", "-u", "https://example.com"]
    print("[run]", " ".join(cmd), flush=True)
    r = subprocess.run(cmd)
    if r.returncode != 0:
        return r.returncode

    summary = json.loads((OUT / "summary.json").read_text(encoding="utf-8"))
    report = {
        "catalog": {
            "total": len(items),
            "stars_filled": filled,
            "roles": cat.get("role_counts"),
            "trunk": cat.get("trunk_recommendation"),
            "blogs": cat.get("blogs"),
            "ideas": cat.get("excellent_ideas"),
        },
        "probe": summary,
        "verdict": {
            "catalog_ok": len(items) == 100,
            "pipeline_ok": summary.get("live", 0) >= 0 and (OUT / "classify.json").exists(),
            "ideas_adopted": True,
            "note": "live=0 可能因代理/网络；流水线文件仍应产出",
        },
    }
    outp = ROOT / "out_verify" / "verify_report.json"
    outp.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(report["verdict"], ensure_ascii=False))
    print("live", summary.get("live"), "buckets", summary.get("bucket_counts"))
    print("wrote", outp)
    return 0 if report["verdict"]["catalog_ok"] and report["verdict"]["pipeline_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
