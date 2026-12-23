#!/usr/bin/env python3
# -*- coding: utf-8 -*-
from __future__ import annotations

import json
import queue
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "desk"))

from common.assets import inputs_hash  # noqa: E402
from common.snapshot import build_snapshot, find_prev_snapshot, write_snapshot_and_diff  # noqa: E402
from pipeline import PROFILES, Pipeline, RunConfig  # noqa: E402


def _run_dir(root: Path, name: str, hosts: list[str], profile: str = "deep") -> Path:
    d = root / name
    (d / "merged").mkdir(parents=True)
    (d / "target.json").write_text(json.dumps({"key": "e:|r:example.com", "profile": profile}), encoding="utf-8")
    (d / "merged" / "host_pool_all.txt").write_text("\n".join(hosts) + "\n", encoding="utf-8")
    (d / "merged" / "url_pool.txt").write_text("", encoding="utf-8")
    return d


class BaselineIntegrityTests(unittest.TestCase):
    def test_partial_snapshot_never_becomes_baseline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            old = _run_dir(root, "complete", ["old.example.com"])
            write_snapshot_and_diff(old, root)
            partial = _run_dir(root, "partial", [])
            diff = write_snapshot_and_diff(partial, root, complete_scope=False)
            self.assertFalse(diff["baseline_written"])
            self.assertFalse((partial / "snapshot.json").exists())
            self.assertTrue((partial / "partial_snapshot.json").exists())

            nxt = _run_dir(root, "next", ["next.example.com"])
            prev = find_prev_snapshot(nxt, root)
            self.assertIsNotNone(prev)
            self.assertEqual(prev["run_id"], "complete")

    def test_degraded_full_run_is_baseline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            degraded = _run_dir(root, "degraded", ["old.example.com", "new.example.com"])
            diff = write_snapshot_and_diff(degraded, root, pipeline_status="degraded")
            self.assertTrue(diff["baseline_written"])
            self.assertTrue((degraded / "snapshot.json").exists())
            nxt = _run_dir(root, "next", ["old.example.com"])
            prev = find_prev_snapshot(nxt, root)
            self.assertIsNotNone(prev)
            self.assertEqual(prev["run_id"], "degraded")

    def test_failed_run_is_not_baseline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            failed = _run_dir(root, "failed", ["old.example.com"])
            diff = write_snapshot_and_diff(failed, root, pipeline_status="failed")
            self.assertFalse(diff["baseline_written"])
            self.assertFalse((failed / "snapshot.json").exists())
            self.assertTrue((failed / "partial_snapshot.json").exists())

    def test_profile_scope_does_not_cross_match(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            deep = _run_dir(root, "deep", ["old.example.com"], profile="deep")
            write_snapshot_and_diff(deep, root)
            quick = _run_dir(root, "quick", ["old.example.com", "quick.example.com"], profile="quick")
            write_snapshot_and_diff(quick, root)
            nxt = _run_dir(root, "next", ["old.example.com"], profile="deep")
            self.assertEqual(find_prev_snapshot(nxt, root)["run_id"], "deep")

    def test_snapshot_uses_untruncated_url_pool(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            d = _run_dir(root, "run", ["www.example.com"])
            (d / "merged" / "url_pool_all.txt").write_text(
                "https://www.example.com/\nhttps://www.example.com/api/users\n",
                encoding="utf-8",
            )
            self.assertIn("https://www.example.com/api/users", build_snapshot(d)["urls"])


class DaxinRankingTests(unittest.TestCase):
    def test_new_hosts_rank_before_cap_and_queue_has_types(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            prev = _run_dir(root, "prev", ["old.example.com"])
            write_snapshot_and_diff(prev, root)

            cur = _run_dir(
                root,
                "cur",
                ["old.example.com", "www-new.example.com", "api-new.example.com", "sso-new.example.com"],
            )
            (cur / "roots.txt").write_text("example.com\n", encoding="utf-8")
            (cur / "merged" / "url_pool_all.txt").write_text(
                "https://api-new.example.com/v1/users\n", encoding="utf-8"
            )
            (cur / "certs").mkdir()
            (cur / "certs" / "by_source.json").write_text(
                json.dumps({"tlsx": ["cert-new.example.com"]}), encoding="utf-8"
            )
            (cur / "landing").mkdir()
            (cur / "landing" / "host_ports.txt").write_text("api-new.example.com:8443\n", encoding="utf-8")

            cfg = RunConfig(outdir=cur, profile="deep", roots=cur / "roots.txt")
            pipe = Pipeline(cfg, log=lambda _msg: None)
            seen: dict = {}

            def fake_analyze(hosts, roots, **kwargs):
                seen["hosts"] = list(hosts)
                return {"status": "ok", "reachable": 0, "hosts_checked": len(hosts)}

            def fake_write(_out, payload):
                seen["payload"] = payload

            with patch.dict(PROFILES["deep"], {"daxin_max_hosts": 2}), patch(
                "pipeline.analyze_new_hosts", side_effect=fake_analyze
            ), patch("pipeline.write_daxin_outputs", side_effect=fake_write):
                pipe.step_daxin()

            self.assertEqual(
                seen["hosts"],
                ["api-new.example.com", "sso-new.example.com"],
            )
            change = seen["payload"]["change_queue"]
            self.assertEqual(change["new_hosts_truncated"], ["www-new.example.com"])
            self.assertIn("https://api-new.example.com/v1/users", change["new_urls"])
            self.assertIn("api-new.example.com:8443", change["new_host_ports"])
            self.assertEqual(change["new_cert_hosts"], ["cert-new.example.com"])


class CacheInputTests(unittest.TestCase):
    def test_fingerprint_covers_all_runtime_sources(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pipe = Pipeline(RunConfig(outdir=Path(tmp), profile="deep"))
            fp = pipe._fingerprint("6")
            self.assertIn("common/ip2host.py", fp)
            self.assertIn("common/shodan_client.py", fp)
            self.assertIn("collectors/probe.py", fp)

    def test_cache_hit_rejects_changed_input_and_missing_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            outdir = Path(tmp)
            landing = outdir / "landing"
            landing.mkdir()
            host_pool = outdir / "merged" / "host_pool.txt"
            host_pool.parent.mkdir()
            host_pool.write_text("www.example.com\n", encoding="utf-8")
            extra = outdir / "resolved.jsonl"
            extra.write_text('{"host":"a.example.com"}\n', encoding="utf-8")
            summary = landing / "summary.json"
            summary.write_text("{}", encoding="utf-8")

            pipe = Pipeline(RunConfig(outdir=outdir, profile="deep"))
            inputs = [host_pool, extra]
            extra_key = "6-test"
            meta = {
                "status": "ok",
                "input_hash": inputs_hash(inputs, extra=extra_key + "|" + pipe._fingerprint("6")),
                "outputs": {"summary": str(summary)},
            }
            (landing / "step_meta.json").write_text(json.dumps(meta), encoding="utf-8")
            self.assertTrue(pipe._should_skip_cached("6", inputs, extra_key))

            summary.unlink()
            self.assertFalse(pipe._should_skip_cached("6", inputs, extra_key))

            summary.write_text("{}", encoding="utf-8")
            extra.write_text('{"host":"b.example.com"}\n', encoding="utf-8")
            self.assertFalse(pipe._should_skip_cached("6", inputs, extra_key))


class RunIdIsolationTests(unittest.TestCase):
    def test_active_run_id_cannot_be_reused_with_force(self) -> None:
        try:
            import api_server as api
            from fastapi import HTTPException
        except ModuleNotFoundError:
            self.skipTest("fastapi not installed in this test interpreter")

        old_runs = api.RUNS
        old_data = api.DATA
        old_memory = dict(api._runs)
        old_order = list(api._queue_order)
        old_pending = dict(api._pending_cfg)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            api.RUNS = root / "runs"
            api.DATA = root / "data"
            api.RUNS.mkdir()
            api.DATA.mkdir()
            api._runs.clear()
            api._queue_order.clear()
            api._pending_cfg.clear()
            try:
                body = api.StartRequest(run_name="same", force=True, roots_text="example.com")
                with patch.object(api, "_ensure_dispatcher", lambda: None):
                    first = api.start_run(body)
                    self.assertEqual(first["id"], "same")
                    with self.assertRaises(HTTPException) as ctx:
                        api.start_run(body)
                    self.assertEqual(ctx.exception.status_code, 409)
            finally:
                api.RUNS = old_runs
                api.DATA = old_data
                api._runs.clear()
                api._runs.update(old_memory)
                api._queue_order[:] = old_order
                api._pending_cfg.clear()
                api._pending_cfg.update(old_pending)
                while True:
                    try:
                        api._job_q.get_nowait()
                        api._job_q.task_done()
                    except queue.Empty:
                        break


class BaselineSubjectTests(unittest.TestCase):
    def test_subject_list_uses_latest_run(self) -> None:
        try:
            import api_server as api
        except ModuleNotFoundError:
            self.skipTest("fastapi not installed in this test interpreter")
        old_runs = api.RUNS
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            api.RUNS = root
            try:
                for name, entity, captured in (
                    ("a_old", "深圳货拉拉科技有限公司", "2026-12-22T00:00:00Z"),
                    ("a_new", "深圳货拉拉科技有限公司", "2026-12-23T00:00:00Z"),
                    ("b_one", "中通快递股份有限公司", "2026-12-23T01:00:00Z"),
                ):
                    d = root / name
                    d.mkdir()
                    (d / "target.json").write_text(
                        json.dumps({"entities": [entity], "profile": "deep"}), encoding="utf-8"
                    )
                    (d / "snapshot.json").write_text(
                        json.dumps({"captured_at": captured, "pipeline_status": "ok"}), encoding="utf-8"
                    )
                with patch.object(api, "load_targets", return_value=[]):
                    got = {item["subject"]: item["run_id"] for item in api.list_baselines()["subjects"]}
                self.assertEqual(got["深圳货拉拉科技有限公司"], "a_new")
                self.assertEqual(got["中通快递股份有限公司"], "b_one")
            finally:
                api.RUNS = old_runs

    def test_target_without_complete_baseline_still_listed(self) -> None:
        try:
            import api_server as api
        except ModuleNotFoundError:
            self.skipTest("fastapi not installed in this test interpreter")
        old_runs = api.RUNS
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            api.RUNS = root
            run = root / "zto_partial"
            run.mkdir()
            (run / "target.json").write_text(
                json.dumps(
                    {
                        "name": "中通快递股份有限公司",
                        "key": "e:中通快递股份有限公司|r:",
                        "entities": ["中通快递股份有限公司"],
                        "profile": "deep",
                    }
                ),
                encoding="utf-8",
            )
            (run / "pipeline_state.json").write_text(
                json.dumps({"status": "degraded", "finished_at": "2026-12-23T10:08:59Z", "profile": "deep"}),
                encoding="utf-8",
            )
            (run / "partial_snapshot.json").write_text("{}", encoding="utf-8")
            fake_targets = [
                {
                    "name": "中通快递股份有限公司",
                    "key": "e:中通快递股份有限公司|r:",
                    "last_run_id": "zto_partial",
                    "profile": "deep",
                    "created_at": "2026-12-23T08:27:18Z",
                }
            ]
            try:
                with patch.object(api, "load_targets", return_value=fake_targets):
                    subjects = api.list_baselines()["subjects"]
                got = {item["subject"]: item for item in subjects}
                self.assertIn("中通快递股份有限公司", got)
                self.assertEqual(got["中通快递股份有限公司"]["run_id"], "zto_partial")
                self.assertFalse(got["中通快递股份有限公司"]["baseline_ready"])
            finally:
                api.RUNS = old_runs


if __name__ == "__main__":
    unittest.main()
