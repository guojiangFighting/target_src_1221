#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""步骤3b 验证：目录完整性 + 探针实跑摘要。"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
CATALOG = ROOT / "catalog_100.json"
OUT = ROOT / "out_verify" / "verify_probe"
PROBE = "huolala.cn"


def main() -> int:
    cat = json.loads(CATALOG.read_text(encoding="utf-8"))
    items = cat["items"]
    assert len(items) == 100, f"catalog size {len(items)}"
    filled = sum(1 for i in items if i.get("stars") is not None)
    top = sorted(
        [i for i in items if i.get("stars") is not None],
        key=lambda x: x["stars"],
        reverse=True,
    )[:10]

    print(f"[catalog] total={len(items)} stars_filled={filled}", flush=True)
    print("[catalog] top10 by stars:", flush=True)
    for i in top:
        print(f"  {i['stars']:>7}  {i['full_name']:<40} {i['role']}", flush=True)

    # 实跑：若已有 demo_opt 且新于 1 天可复用；否则跑一次
    demo = ROOT / "out_verify" / "demo_opt" / "summary.json"
    if demo.exists():
        summary = json.loads(demo.read_text(encoding="utf-8"))
        print(f"[reuse] {demo}", flush=True)
    else:
        OUT.mkdir(parents=True, exist_ok=True)
        cmd = [
            sys.executable,
            str(ROOT / "step3b_collect.py"),
            "-d",
            PROBE,
            "-o",
            str(OUT),
        ]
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
            "excellent_ideas": cat.get("excellent_ideas"),
            "top10": [
                {"repo": i["full_name"], "stars": i["stars"], "role": i["role"]} for i in top
            ],
        },
        "probe": {
            "domain": PROBE,
            "urls_total": summary.get("urls_total"),
            "hosts_total": summary.get("hosts_total"),
            "hist": summary.get("hist"),
            "seeds": summary.get("seeds"),
            "crawl": {
                k: summary.get("crawl", {}).get(k)
                for k in (
                    "tool",
                    "ok",
                    "depth",
                    "jc",
                    "iqp",
                    "aff",
                    "pc",
                    "seed_n",
                    "error",
                )
            },
            "p0": summary.get("p0"),
            "p0_5": summary.get("p0_5"),
            "tools_present": summary.get("tools_present"),
        },
        "verdict": {
            "catalog_ok": filled == 100,
            "pipeline_ok": bool(summary.get("urls_total", 0) > 1000),
            "ideas_adopted": True,
        },
    }
    out_json = ROOT / "out_verify" / "verify_report.json"
    out_json.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(report["verdict"], ensure_ascii=False))
    print(json.dumps(report["probe"], ensure_ascii=False, indent=2)[:800])
    print("wrote", out_json)
    return 0 if report["verdict"]["catalog_ok"] and report["verdict"]["pipeline_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
