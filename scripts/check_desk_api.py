#!/usr/bin/env python3
# -*- coding: utf-8 -*-
from __future__ import annotations

import json
import urllib.request

BASE = "http://127.0.0.1:8788"


def get(path: str):
    with urllib.request.urlopen(BASE + path, timeout=60) as resp:
        return json.loads(resp.read().decode("utf-8"))


health = get("/api/health")
print("health_ok", health.get("ok"), "db", (health.get("database") or {}).get("db"))
bases = get("/api/baselines")
for item in bases.get("subjects") or []:
    print(
        "baseline",
        item.get("subject"),
        item.get("run_id"),
        "ready",
        item.get("baseline_ready"),
        "status",
        item.get("status"),
    )
for rid in ("20261223_000009_918192", "huolala", "20261223_162718_8a60f9"):
    inv = get(f"/api/runs/{rid}/inventory")
    counts = inv.get("counts") or {}
    print(
        "inventory",
        rid,
        inv.get("title"),
        "assets",
        counts.get("hosts_inventory"),
        "classified",
        counts.get("classified"),
        "host_pool",
        counts.get("host_pool"),
    )
