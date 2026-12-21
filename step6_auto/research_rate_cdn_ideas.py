#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Dump catalog roles for rate/CDN research (helper)."""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
cat = json.loads((ROOT / "catalog_100.json").read_text(encoding="utf-8"))
lines = []
for i in cat["items"]:
    lines.append(
        f"{i['id']:03d}\t{i['role']}\t{i['stars']}\t{i['full_name']}\t"
        f"{i.get('idea_tag','')}\t{i.get('note','')}"
    )
out = ROOT / "out_verify" / "_role_dump.txt"
out.parent.mkdir(parents=True, exist_ok=True)
out.write_text("\n".join(lines) + "\n", encoding="utf-8")
print(f"wrote {out} n={len(lines)}")
for role in sorted({i["role"] for i in cat["items"]}):
    n = sum(1 for i in cat["items"] if i["role"] == role)
    print(f"  {role}: {n}")
