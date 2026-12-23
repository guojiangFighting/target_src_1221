#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把现有 JSON 台账和 data/runs 历史跑次导入 PostgreSQL。"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "desk"))

from common.persist import import_existing_runs  # noqa: E402
from common.runtime import load_dotenv, runs_dir  # noqa: E402
from common import db  # noqa: E402
from targets_store import import_legacy_ledger, load_schedule, load_targets  # noqa: E402


def main() -> int:
    load_dotenv()
    db.ensure_ready()
    import_legacy_ledger()
    targets = load_targets()
    print("targets", len(targets))
    print("names", [t.get("name") for t in targets])
    sched = load_schedule()
    print("schedule", sched.get("time"), sched.get("enabled"))
    ids = import_existing_runs(runs_dir())
    print("imported", len(ids))
    print(",".join(ids))
    print("runs", db.fetch_val("SELECT COUNT(*) FROM runs"))
    print("hosts", db.fetch_val("SELECT COUNT(*) FROM hosts"))
    print("snaps", db.fetch_val("SELECT COUNT(*) FROM snapshots"))
    print(
        "complete",
        db.fetch_val(
            "SELECT COUNT(*) FROM snapshots WHERE complete_scope = TRUE AND pipeline_status = %s",
            ("ok",),
        ),
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
