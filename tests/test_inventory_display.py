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


class InventoryDisplayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        try:
            import api_server as api  # noqa: F401
        except ModuleNotFoundError:
            raise unittest.SkipTest("fastapi not installed in this test interpreter")

    def test_icp_products_reads_apps_and_miniprograms(self) -> None:
        import api_server as api

        with tempfile.TemporaryDirectory() as tmp:
            outdir = Path(tmp)
            icp = outdir / "icp"
            icp.mkdir()
            (icp / "assets.csv").write_text(
                "entity,asset_type,value,licence\n"
                "深圳货拉拉科技有限公司,root_domain,huolala.cn,粤ICP备1号\n"
                "深圳货拉拉科技有限公司,app,货拉拉,\n"
                "深圳货拉拉科技有限公司,miniprogram,货拉拉搬家,\n",
                encoding="utf-8",
            )
            got = api.icp_products(outdir)
            self.assertEqual(got["apps"], ["货拉拉"])
            self.assertEqual(got["miniprograms"], ["货拉拉搬家"])
            self.assertEqual(got["source_label"], "备案 icpcli")
            self.assertEqual(got["entity_roots"]["深圳货拉拉科技有限公司"], ["huolala.cn"])

    def test_discovery_maps_keep_tool_and_site(self) -> None:
        import api_server as api

        with tempfile.TemporaryDirectory() as tmp:
            outdir = Path(tmp)
            (outdir / "roots.txt").write_text("huolala.cn\n", encoding="utf-8")
            sub = outdir / "subdomains"
            sub.mkdir()
            (sub / "by_source.json").write_text(
                json.dumps({"crtsh": ["api.huolala.cn"], "subfinder:crtname": ["www.huolala.cn"]}),
                encoding="utf-8",
            )
            (sub / "subdomains.txt").write_text("api.huolala.cn\nwww.huolala.cn\n", encoding="utf-8")
            hosts, _urls = api.file_discovery_maps(outdir)
            self.assertIn("root", hosts["huolala.cn"])
            self.assertIn("crtsh", hosts["api.huolala.cn"])
            self.assertIn("subfinder:crtname", hosts["www.huolala.cn"])
            self.assertIn("crt.sh", api.source_text(hosts["api.huolala.cn"]))
            self.assertIn("subfinder:crtname", api.source_text(hosts["www.huolala.cn"]))
            plat = outdir / "platforms"
            plat.mkdir()
            (plat / "by_source.json").write_text(
                json.dumps({"gitlab": ["open.huolala.cn"], "grepapp": ["api.huolala.cn"]}),
                encoding="utf-8",
            )
            (plat / "hosts.txt").write_text("open.huolala.cn\napi.huolala.cn\n", encoding="utf-8")
            hosts, _urls = api.file_discovery_maps(outdir)
            self.assertIn("GitLab", api.source_text(hosts["open.huolala.cn"]))
            self.assertIn("grep.app", api.source_text(hosts["api.huolala.cn"]))

    def test_entity_for_host_matches_longest_root(self) -> None:
        import api_server as api

        entity = api.entity_for_host(
            "api.huolala.cn",
            {"深圳货拉拉科技有限公司": ["huolala.cn"], "其他公司": ["example.com"]},
            ["深圳货拉拉科技有限公司", "其他公司"],
        )
        self.assertEqual(entity, "深圳货拉拉科技有限公司")


if __name__ == "__main__":
    unittest.main()
