#!/usr/bin/env python3
# -*- coding: utf-8 -*-
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "desk"))

from common.runtime import load_dotenv  # noqa: E402
from common import db  # noqa: E402

load_dotenv()
db.ensure_ready()

print("complete_baselines")
for row in db.list_complete_snapshots():
    print(row.get("run_id"), row.get("subject"), row.get("captured_at"), row.get("pipeline_status"))

for rid in ("20261223_000009_918192", "huolala", "20261223_162718_8a60f9"):
    run = db.get_run(rid) or {}
    snap = db.load_snapshot(rid) or {}
    print(
        "run",
        rid,
        "status",
        run.get("status"),
        "hosts",
        len(db.list_hosts(rid)),
        "pool",
        len(db.list_hosts(rid, in_pool=True)),
        "classify",
        len(db.list_classify(rid)),
        "complete",
        snap.get("complete_scope"),
        "pipe",
        snap.get("pipeline_status"),
    )
