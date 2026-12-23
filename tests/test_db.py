#!/usr/bin/env python3
# -*- coding: utf-8 -*-
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "desk"))

from common.runtime import load_dotenv  # noqa: E402

load_dotenv()

from common import db  # noqa: E402
from common.persist import persist_run_dir  # noqa: E402
from common.snapshot import write_snapshot_and_diff  # noqa: E402


def _db_ready() -> bool:
    if not db.database_url():
        return False
    try:
        db.reset_migrated_flag()
        db.ensure_ready()
        db.ping()
        return True
    except Exception:
        return False


@unittest.skipUnless(_db_ready(), "PostgreSQL is not available")
class SchemaAndStoreTests(unittest.TestCase):
    def test_migrate_creates_core_tables(self) -> None:
        rows = db.fetch_all(
            """
            SELECT tablename FROM pg_tables
            WHERE schemaname = 'public' AND tablename IN ('targets', 'runs', 'hosts', 'snapshots')
            """
        )
        names = {r["tablename"] for r in rows}
        self.assertEqual(names, {"targets", "runs", "hosts", "snapshots"})

    def test_host_url_upsert_and_sources(self) -> None:
        run_id = "test_db_upsert"
        db.execute("DELETE FROM runs WHERE run_id = %s", (run_id,))
        db.ensure_run(run_id, subject="unit", status="ok")
        db.upsert_hosts(run_id, ["WWW.Example.COM"], source="subdomain", stage="3")
        db.upsert_hosts(run_id, ["www.example.com"], source="plat", stage="plat", in_pool=True)
        db.upsert_urls(run_id, ["https://www.example.com/login"], source="urljs", stage="3b", in_pool=True)
        self.assertEqual(db.list_hosts(run_id, source="subdomain"), ["www.example.com"])
        self.assertEqual(db.list_hosts(run_id, in_pool=True), ["www.example.com"])
        self.assertEqual(db.list_urls(run_id, source="urljs"), ["https://www.example.com/login"])
        sources = db.host_source_map(run_id)
        self.assertEqual(sorted(sources["www.example.com"]), ["plat", "subdomain"])
        db.execute("DELETE FROM runs WHERE run_id = %s", (run_id,))

    def test_complete_snapshot_required_for_baseline(self) -> None:
        run_ok = "test_db_base_ok"
        run_partial = "test_db_base_partial"
        for rid in (run_ok, run_partial):
            db.execute("DELETE FROM runs WHERE run_id = %s", (rid,))
            db.ensure_run(rid, target_key="e:|r:unit.test", status="ok")
        db.save_snapshot(
            run_ok,
            {
                "run_id": run_ok,
                "target_key": "e:|r:unit.test",
                "scope_hash": "abc123",
                "complete_scope": True,
                "pipeline_status": "ok",
                "captured_at": "2026-12-23T00:00:00Z",
                "hosts": ["a.unit.test"],
            },
        )
        db.save_snapshot(
            run_partial,
            {
                "run_id": run_partial,
                "target_key": "e:|r:unit.test",
                "scope_hash": "abc123",
                "complete_scope": False,
                "pipeline_status": "degraded",
                "captured_at": "2026-12-23T01:00:00Z",
                "hosts": ["b.unit.test"],
            },
        )
        prev = db.find_prev_complete_snapshot(
            target_key="e:|r:unit.test",
            scope_hash="abc123",
            exclude_run_id="test_db_next",
        )
        self.assertIsNotNone(prev)
        self.assertEqual(prev["run_id"], run_ok)
        db.save_snapshot(
            run_partial,
            {
                "run_id": run_partial,
                "target_key": "e:|r:unit.test",
                "scope_hash": "abc123",
                "complete_scope": True,
                "pipeline_status": "degraded",
                "captured_at": "2026-12-23T02:00:00Z",
                "hosts": ["b.unit.test"],
            },
        )
        prev_degraded = db.find_prev_complete_snapshot(
            target_key="e:|r:unit.test",
            scope_hash="abc123",
            exclude_run_id="test_db_next",
        )
        self.assertIsNotNone(prev_degraded)
        self.assertEqual(prev_degraded["run_id"], run_partial)
        db.execute("DELETE FROM runs WHERE run_id = %s", (run_ok,))
        db.execute("DELETE FROM runs WHERE run_id = %s", (run_partial,))

    def test_import_run_dir_and_inventory_lists(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # persist_run_dir 可导入任意目录；正式 Desk 只对 data/runs 自动入库
            outdir = Path(tmp) / "import_run"
            (outdir / "merged").mkdir(parents=True)
            (outdir / "subdomains").mkdir()
            (outdir / "probe").mkdir()
            (outdir / "target.json").write_text(
                json.dumps({"name": "示例公司", "key": "e:示例公司|r:example.com", "entities": ["示例公司"]}),
                encoding="utf-8",
            )
            (outdir / "roots.txt").write_text("example.com\n", encoding="utf-8")
            (outdir / "subdomains" / "subdomains.txt").write_text("www.example.com\n", encoding="utf-8")
            (outdir / "merged" / "host_pool_all.txt").write_text("example.com\nwww.example.com\n", encoding="utf-8")
            (outdir / "merged" / "url_pool_all.txt").write_text("https://www.example.com/\n", encoding="utf-8")
            (outdir / "probe" / "classify.json").write_text(
                json.dumps([{"url": "https://www.example.com/", "host": "www.example.com", "live": True}]),
                encoding="utf-8",
            )
            (outdir / "pipeline_state.json").write_text(
                json.dumps({"status": "ok", "profile": "deep", "started_at": "2026-12-23T00:00:00Z"}),
                encoding="utf-8",
            )
            persist_run_dir(outdir, "import_run")
            self.assertIn("www.example.com", db.list_hosts("import_run", source="subdomain"))
            self.assertIn("www.example.com", db.list_hosts("import_run", in_pool=True))
            self.assertEqual(len(db.list_classify("import_run")), 1)
            db.execute("DELETE FROM runs WHERE run_id = %s", ("import_run",))


class FileSnapshotStillWorksWithoutDeskDb(unittest.TestCase):
    def test_temp_snapshot_does_not_require_live_query_shape(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            run = root / "local"
            (run / "merged").mkdir(parents=True)
            (run / "target.json").write_text(json.dumps({"key": "e:|r:local.test", "profile": "deep"}), encoding="utf-8")
            (run / "merged" / "host_pool_all.txt").write_text("a.local.test\n", encoding="utf-8")
            diff = write_snapshot_and_diff(run, root)
            self.assertTrue(diff["baseline_written"])
            self.assertTrue((run / "snapshot.json").exists())


if __name__ == "__main__":
    unittest.main()
