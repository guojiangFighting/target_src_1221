#!/usr/bin/env python3
# -*- coding: utf-8 -*-
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "collectors"))

from common.platform_extract import (  # noqa: E402
    company_hit_has_scope,
    extract_apifox_urls,
    filter_scoped,
    github_raw_url,
    leak_hints,
)
from platforms import Collector  # noqa: E402


class ExtractTests(unittest.TestCase):
    def test_scope_and_noise_filter(self) -> None:
        scoped = filter_scoped(
            ["api.acme.test", "github.com", "evil.test", "cdn.acme.test"],
            ["https://api.acme.test/v1", "https://github.com/foo"],
            ["acme.test"],
        )
        self.assertEqual(scoped["hosts"], ["api.acme.test", "cdn.acme.test"])
        self.assertEqual(scoped["urls"], ["https://api.acme.test/v1"])
        reasons = {row["value"]: row["reason"] for row in scoped["rejected"]}
        self.assertEqual(reasons["github.com"], "noise")
        self.assertEqual(reasons["evil.test"], "out_of_scope")
        scoped_self = filter_scoped(["petstore.swagger.io"], ["https://petstore.swagger.io/v2"], ["petstore.swagger.io"])
        self.assertEqual(scoped_self["hosts"], ["petstore.swagger.io"])
        junk = filter_scoped(["chatcontroller.java", "logo.png"], [], ["acme.test"])
        self.assertEqual(junk["hosts"], [])

    def test_company_hit_requires_scoped_host(self) -> None:
        self.assertFalse(company_hit_has_scope("某公司内部讨论", ["acme.test"]))
        self.assertTrue(company_hit_has_scope("入口 https://sso.acme.test/login", ["acme.test"]))

    def test_leak_hints_keep_type_only(self) -> None:
        text = 'Authorization: Bearer abcdefghijklmnop\napi_key = "super-secret-value"'
        hints = leak_hints(text)
        self.assertIn("bearer", hints)
        self.assertIn("assignment", hints)
        dumped = json.dumps(hints)
        self.assertNotIn("abcdefghijklmnop", dumped)
        self.assertNotIn("super-secret-value", dumped)

    def test_github_raw_and_apifox_seed(self) -> None:
        self.assertEqual(
            github_raw_url("https://github.com/org/repo/blob/main/app.env"),
            "https://raw.githubusercontent.com/org/repo/main/app.env",
        )
        self.assertEqual(
            extract_apifox_urls("文档 https://demo.apifox.cn/doc-123"),
            ["https://demo.apifox.cn/doc-123"],
        )


class CollectorWriteTests(unittest.TestCase):
    def test_missing_github_token_skips_github_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            collector = Collector(
                ["acme.test"],
                [],
                out,
                enable_github=True,
                enable_gitee=False,
                enable_postman=False,
                enable_swaggerhub=False,
                enable_apifox=False,
                github_queries=2,
                raw_files=2,
                postman_collections=1,
                gitee_pages=1,
                swagger_specs=0,
                apifox_docs=0,
            )
            with patch.dict(os.environ, {"GITHUB_TOKEN": "", "GITHUB_TOKENS": ""}, clear=False):
                collector.tokens = []
                collector.run_github()
                collector.run_gitee()
                collector.run_postman()
                summary = collector.write()
            self.assertEqual(collector.source_health["github"]["status"], "skipped")
            self.assertEqual(collector.source_health["github"]["reason"], "missing_token")
            self.assertEqual(summary["status"], "skipped")

    def test_gitee_issue_extracts_scoped_host(self) -> None:
        issue = [
            {
                "title": "debug api.acme.test",
                "body": "see https://api.acme.test/health and token leak Authorization: Bearer abcdefghijklmnop",
                "html_url": "https://gitee.com/org/repo/issues/1",
                "repository": {"full_name": "org/repo"},
            }
        ]

        def fake_http(url, **_kwargs):
            if "search/issues" in url:
                return 200, {}, json.dumps(issue)
            if url.endswith("/readme") or "/readme?" in url:
                return 404, {}, ""
            return 404, {}, ""

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            collector = Collector(
                ["acme.test"],
                [],
                out,
                enable_github=False,
                enable_gitee=True,
                enable_postman=False,
                enable_swaggerhub=False,
                enable_apifox=False,
                github_queries=1,
                raw_files=0,
                postman_collections=0,
                gitee_pages=1,
                swagger_specs=0,
                apifox_docs=0,
            )
            with patch("platforms.http_request", side_effect=fake_http), patch("platforms.time.sleep"):
                collector.run_github()
                collector.run_gitee()
                summary = collector.write()
            self.assertEqual(summary["status"], "ok")
            self.assertIn("api.acme.test", (out / "hosts.txt").read_text(encoding="utf-8"))
            leaks = (out / "leaks.jsonl").read_text(encoding="utf-8")
            self.assertIn("bearer", leaks)
            self.assertNotIn("abcdefghijklmnop", leaks)
            evidence = (out / "evidence.jsonl").read_text(encoding="utf-8")
            self.assertIn("https://gitee.com/org/repo/issues/1", evidence)


if __name__ == "__main__":
    unittest.main()
