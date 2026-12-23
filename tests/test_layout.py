#!/usr/bin/env python3
# -*- coding: utf-8 -*-
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from common.layout import artifact, canonical_stage, stage_dir  # noqa: E402
from common.snapshot import build_snapshot  # noqa: E402


class LayoutTests(unittest.TestCase):
    def test_aliases_map_to_internal_ids(self) -> None:
        self.assertEqual(canonical_stage("icp"), "12")
        self.assertEqual(canonical_stage("certs"), "45")
        self.assertEqual(canonical_stage("probe"), "7")
        self.assertEqual(canonical_stage("3bjs"), "3bjs")
        self.assertEqual(canonical_stage("platforms"), "plat")
        self.assertEqual(canonical_stage("platform"), "plat")

    def test_new_run_uses_functional_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            self.assertEqual(stage_dir(out, "3").name, "subdomains")
            self.assertEqual(stage_dir(out, "45").name, "certs")
            self.assertEqual(stage_dir(out, "7").name, "probe")
            self.assertEqual(stage_dir(out, "plat").name, "platforms")
            self.assertEqual(artifact(out, "certs", "hosts.txt"), out / "certs" / "hosts.txt")

    def test_legacy_run_still_readable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            (out / "step_45").mkdir()
            (out / "step_45" / "hosts.txt").write_text("api.example.com\n", encoding="utf-8")
            (out / "step_45" / "by_source.json").write_text(
                '{"tlsx":["api.example.com"],"crtsh":[],"shodan":[]}',
                encoding="utf-8",
            )
            (out / "merged").mkdir()
            (out / "merged" / "host_pool.txt").write_text("api.example.com\n", encoding="utf-8")
            self.assertEqual(stage_dir(out, "45").name, "step_45")
            snap = build_snapshot(out)
            self.assertEqual(snap["cert_hosts"], ["api.example.com"])


if __name__ == "__main__":
    unittest.main()
