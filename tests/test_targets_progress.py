#!/usr/bin/env python3
# -*- coding: utf-8 -*-
from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "desk"))

from common.bins import candidate_names, which_tool  # noqa: E402
from common.progress import STAGE_LABEL, build_progress  # noqa: E402
from common.runtime import atomic_write_json, read_text, require_safe_bind  # noqa: E402
from common.snapshot import run_target_key, write_snapshot_and_diff  # noqa: E402
from pipeline import PROFILES  # noqa: E402
from targets_store import parse_target_input, query_lines, target_key  # noqa: E402


class TargetParseTests(unittest.TestCase):
    def test_company_and_root(self) -> None:
        parsed = parse_target_input("深圳货拉拉科技有限公司\nhttps://www.huolala.cn/path")
        self.assertEqual(parsed["entities"], ["深圳货拉拉科技有限公司"])
        self.assertEqual(parsed["roots"], ["www.huolala.cn"])

    def test_root_only(self) -> None:
        parsed = parse_target_input("huolala.cn")
        self.assertEqual(parsed["entities"], [])
        self.assertEqual(parsed["roots"], ["huolala.cn"])

    def test_key_stable(self) -> None:
        a = target_key(["B公司", "A公司"], ["b.com", "a.com"])
        b = target_key(["A公司", "B公司"], ["a.com", "b.com"])
        self.assertEqual(a, b)

    def test_query_lines_keeps_each_subject(self) -> None:
        lines = query_lines("深圳货拉拉科技有限公司\n中通快递股份有限公司\n# skip\n深圳货拉拉科技有限公司")
        self.assertEqual(lines, ["深圳货拉拉科技有限公司", "中通快递股份有限公司"])


class DeepProfileTests(unittest.TestCase):
    def test_deep_enables_jsluice_and_ip2host(self) -> None:
        deep = PROFILES["deep"]
        self.assertTrue(deep.get("step3b_jsluice"))
        self.assertTrue(deep.get("step6_ip2host"))
        self.assertFalse(PROFILES["standard"].get("step3b_jsluice"))
        self.assertFalse(PROFILES["quick"].get("step3b_jsluice"))
        self.assertFalse(PROFILES["quick"].get("plat"))
        self.assertTrue(PROFILES["standard"].get("plat_github"))
        self.assertTrue(PROFILES["standard"].get("plat_gitee"))
        self.assertTrue(PROFILES["standard"].get("plat_postman"))
        self.assertTrue(PROFILES["standard"].get("plat_gitlab"))
        self.assertTrue(PROFILES["standard"].get("plat_sourcegraph"))
        self.assertTrue(PROFILES["standard"].get("plat_grepapp"))
        self.assertTrue(PROFILES["standard"].get("plat_gitcode"))
        self.assertFalse(PROFILES["standard"].get("plat_swaggerhub"))
        self.assertTrue(PROFILES["deep"].get("plat_swaggerhub"))
        self.assertTrue(PROFILES["deep"].get("plat_apifox"))


class ProgressTests(unittest.TestCase):
    def test_labels_are_business_terms(self) -> None:
        prog = build_progress(
            {
                "status": "running",
                "active": ["3", "3b"],
                "steps": {"12": {"status": "ok"}},
            }
        )
        self.assertIn("子域名收集", prog["current"])
        self.assertIn("历史链接与页面爬取", prog["current"])
        self.assertNotIn("step", prog["current"].lower())
        labels = [s["label"] for s in prog["stages"]]
        self.assertEqual(labels, list(STAGE_LABEL.values()))
        self.assertGreater(prog["percent"], 0)
        self.assertLess(prog["percent"], 100)

    def test_queued_copy(self) -> None:
        prog = build_progress({"status": "queued"})
        self.assertEqual(prog["percent"], 0)
        self.assertEqual(prog["current"], "排队等待执行")

    def test_finished_run_skips_missing_new_stage(self) -> None:
        prog = build_progress(
            {
                "status": "degraded",
                "steps": {
                    "12": {"status": "ok"},
                    "3": {"status": "ok"},
                    "3b": {"status": "ok"},
                    "3bjs": {"status": "ok"},
                    "45": {"status": "ok"},
                    "merge": {"status": "ok"},
                    "6": {"status": "ok"},
                    "7": {"status": "ok"},
                },
            }
        )
        by_id = {s["id"]: s["status"] for s in prog["stages"]}
        self.assertEqual(by_id.get("45js"), "skipped")
        self.assertEqual(prog["percent"], 100)


class SameTargetDiffTests(unittest.TestCase):
    def test_diff_skips_other_target(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            a1 = root / "run_a1"
            a2 = root / "run_a2"
            b1 = root / "run_b1"
            for p, host, key in (
                (a1, "a.example.com", "e:|r:example.com"),
                (b1, "other.test", "e:|r:other.test"),
                (a2, "a.example.com", "e:|r:example.com"),
            ):
                (p / "merged").mkdir(parents=True)
                (p / "merged" / "host_pool_all.txt").write_text(host + "\n", encoding="utf-8")
                (p / "merged" / "url_pool.txt").write_text("", encoding="utf-8")
                (p / "target.json").write_text(json.dumps({"key": key}), encoding="utf-8")
            write_snapshot_and_diff(a1, root)
            write_snapshot_and_diff(b1, root)
            (a2 / "merged" / "host_pool_all.txt").write_text("a.example.com\nb.example.com\n", encoding="utf-8")
            diff = write_snapshot_and_diff(a2, root)
            self.assertEqual(diff["prev_run"], "run_a1")
            self.assertEqual(diff["hosts"]["added"], ["b.example.com"])
            self.assertEqual(run_target_key(a2), "e:|r:example.com")


class BinLookupTests(unittest.TestCase):
    def test_linux_name_only(self) -> None:
        names = candidate_names("httpx")
        self.assertEqual(names, ["httpx"])
        self.assertEqual(candidate_names("httpx.exe"), ["httpx"])

    def test_finds_plain_binary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "dnsx").write_text("x", encoding="utf-8")
            found = which_tool("dnsx", d)
            self.assertIsNotNone(found)
            self.assertEqual(found.name, "dnsx")


class AtomicWriteTests(unittest.TestCase):
    def test_concurrent_readers_do_not_block_replace(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "pipeline_state.json"
            atomic_write_json(path, {"status": "queued"})
            stop = threading.Event()
            errors: list[str] = []

            def reader() -> None:
                while not stop.is_set():
                    try:
                        if path.exists():
                            read_text(path)
                    except Exception as exc:  # noqa: BLE001
                        errors.append(str(exc))

            threads = [threading.Thread(target=reader, daemon=True) for _ in range(4)]
            for t in threads:
                t.start()
            try:
                for i in range(30):
                    atomic_write_json(path, {"status": "running", "i": i})
            finally:
                stop.set()
                for t in threads:
                    t.join(timeout=1)
            data = json.loads(read_text(path))
            self.assertEqual(data["status"], "running")
            self.assertEqual(data["i"], 29)
            leftovers = list(Path(tmp).glob("*.tmp"))
            self.assertEqual(leftovers, [])


class BindSafetyTests(unittest.TestCase):
    def test_public_bind_requires_token(self) -> None:
        old_host = os.environ.get("STEP8_HOST")
        old_token = os.environ.get("STEP8_TOKEN")
        try:
            os.environ["STEP8_HOST"] = "0.0.0.0"
            os.environ.pop("STEP8_TOKEN", None)
            with self.assertRaises(RuntimeError):
                require_safe_bind()
            os.environ["STEP8_TOKEN"] = "test-token"
            require_safe_bind()
        finally:
            if old_host is None:
                os.environ.pop("STEP8_HOST", None)
            else:
                os.environ["STEP8_HOST"] = old_host
            if old_token is None:
                os.environ.pop("STEP8_TOKEN", None)
            else:
                os.environ["STEP8_TOKEN"] = old_token


if __name__ == "__main__":
    unittest.main()
