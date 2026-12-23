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
    extract_doc_urls,
    filter_scoped,
    github_raw_url,
    leak_hints,
    openapi_hosts_and_urls,
    parse_sourcegraph_stream,
    swaggerhub_spec_urls,
    swaggerhub_url_allowed,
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
        docs = extract_doc_urls(
            "见 https://docs.apipost.net/docs/detail/abc123 与 https://www.showdoc.com.cn/demo?page_id=9"
        )
        self.assertIn("https://docs.apipost.net/docs/detail/abc123", docs)
        self.assertIn("https://www.showdoc.com.cn/demo?page_id=9", docs)

    def test_openapi_expansion_is_bounded(self) -> None:
        spec = {
            "servers": [{"url": "https://api.acme.test"}],
            "paths": {f"/p{i}": {} for i in range(30)},
        }
        _hosts, urls = openapi_hosts_and_urls(spec)
        self.assertLessEqual(len(urls), 500)
        self.assertIn("https://api.acme.test/p0", urls)

    def test_swaggerhub_spec_url_whitelist(self) -> None:
        payload = {
            "apis": [
                {
                    "properties": [
                        {"type": "Swagger", "url": "https://api.swaggerhub.com/apis/acme/demo/1.0"},
                        {"type": "Swagger", "url": "https://evil.test/swagger.json"},
                    ]
                }
            ]
        }
        self.assertEqual(
            swaggerhub_spec_urls(payload),
            ["https://api.swaggerhub.com/apis/acme/demo/1.0"],
        )
        self.assertTrue(swaggerhub_url_allowed("https://api.swaggerhub.com/apis/x"))
        self.assertFalse(swaggerhub_url_allowed("https://evil.test/x"))

    def test_sourcegraph_stream_parse(self) -> None:
        body = (
            "event: matches\n"
            'data: [{"repository":"github.com/acme/app","path":"conf.env","lineMatches":[{"line":"API=https://api.acme.test"}]}]\n'
        )
        rows = parse_sourcegraph_stream(body)
        self.assertEqual(rows[0]["repository"], "github.com/acme/app")
        self.assertIn("api.acme.test", rows[0]["text"])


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

    def test_gitee_retries_502_then_succeeds(self) -> None:
        issue = [
            {
                "title": "debug api.acme.test",
                "body": "see https://api.acme.test/health",
                "html_url": "https://gitee.com/org/repo/issues/1",
                "repository": {"full_name": "org/repo"},
            }
        ]
        calls = {"n": 0}

        def fake_http(url, **_kwargs):
            if "search/issues" in url:
                calls["n"] += 1
                if calls["n"] == 1:
                    return 502, {}, "bad gateway"
                return 200, {}, json.dumps(issue)
            if "/readme" in url:
                return 404, {}, ""
            return 404, {}, ""

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            collector = Collector(
                ["acme.test"],
                ["Acme"],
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
                collector.run_gitee()
                summary = collector.write()
            self.assertGreaterEqual(calls["n"], 2)
            self.assertEqual(collector.source_health["gitee"]["status"], "ok")
            self.assertEqual(summary["status"], "ok")
            self.assertIn("api.acme.test", (out / "hosts.txt").read_text(encoding="utf-8"))

    def test_gitcode_missing_token_skips(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            collector = Collector(
                ["acme.test"],
                [],
                Path(tmp),
                enable_github=False,
                enable_gitee=False,
                enable_postman=False,
                enable_swaggerhub=False,
                enable_apifox=False,
                github_queries=1,
                raw_files=0,
                postman_collections=0,
                gitee_pages=1,
                swagger_specs=0,
                apifox_docs=0,
                enable_gitcode=True,
            )
            with patch.dict(os.environ, {"GITCODE_TOKEN": "", "ATOMGIT_TOKEN": ""}, clear=False):
                collector.run_gitcode()
            self.assertEqual(collector.source_health["gitcode"]["status"], "skipped")
            self.assertEqual(collector.source_health["gitcode"]["reason"], "missing_token")

    def test_gitlab_readme_extracts_scoped_host(self) -> None:
        projects = [
            {
                "id": 11,
                "path_with_namespace": "acme/app",
                "web_url": "https://gitlab.com/acme/app",
                "default_branch": "main",
                "description": "demo",
            }
        ]

        def fake_http(url, **_kwargs):
            if "/api/v4/projects?" in url:
                return 200, {}, json.dumps(projects)
            if "README.md/raw" in url:
                return 200, {}, "入口 https://api.acme.test/health"
            return 404, {}, ""

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            collector = Collector(
                ["acme.test"],
                [],
                out,
                enable_github=False,
                enable_gitee=False,
                enable_postman=False,
                enable_swaggerhub=False,
                enable_apifox=False,
                github_queries=1,
                raw_files=0,
                postman_collections=0,
                gitee_pages=1,
                swagger_specs=0,
                apifox_docs=0,
                enable_gitlab=True,
                gitlab_projects=4,
            )
            with patch("platforms.http_request", side_effect=fake_http), patch("platforms.time.sleep"):
                collector.run_gitlab()
                summary = collector.write()
            self.assertEqual(collector.source_health["gitlab"]["status"], "ok")
            self.assertEqual(summary["status"], "ok")
            self.assertIn("api.acme.test", (out / "hosts.txt").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
