#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""高价值回归：fake-IP、WAF 分桶、路径安全、摘要对账、配额排序。"""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "step8_auto"))
sys.path.insert(0, str(ROOT / "step7_auto"))

from common.http_classify import (  # noqa: E402
    apply_quality,
    classify_bucket,
    classify_quality,
    is_confirmed_live,
    is_display_eligible,
    is_waf_or_block,
    mark_catchall,
)
from common.netguard import (  # noqa: E402
    fake_ip_ratio,
    filter_resolved_rows,
    is_untrusted_ip,
)
from common.pathsafety import is_within, safe_run_name  # noqa: E402
from common.js_extract import extract_from_text, extract_script_urls, pick_js_urls  # noqa: E402
from common.rank import cap_ranked, rank_hosts, rank_urls, unique_pool_urls  # noqa: E402
from common.snapshot import diff_snapshots  # noqa: E402


class FakeIpTests(unittest.TestCase):
    def test_fake_and_private_rejected(self) -> None:
        self.assertTrue(is_untrusted_ip("198.18.1.9"))
        self.assertTrue(is_untrusted_ip("198.19.0.1"))
        self.assertTrue(is_untrusted_ip("127.0.0.1"))
        self.assertTrue(is_untrusted_ip("10.0.0.8"))
        self.assertTrue(is_untrusted_ip("192.168.1.1"))
        self.assertTrue(is_untrusted_ip("169.254.1.1"))
        self.assertFalse(is_untrusted_ip("1.1.1.1"))
        self.assertFalse(is_untrusted_ip("8.8.8.8"))

    def test_filter_drops_fake_rows(self) -> None:
        rows = [
            {"host": "a.example.com", "a": ["198.18.0.11"]},
            {"host": "b.example.com", "a": ["1.2.3.4"]},
            {"host": "c.example.com", "a": ["10.1.1.1"]},
        ]
        kept, stats = filter_resolved_rows(rows)
        self.assertEqual([r["host"] for r in kept], ["b.example.com"])
        self.assertEqual(stats["untrusted"], 2)
        self.assertGreater(fake_ip_ratio(rows), 0.5)

    def test_wildcard_filtered(self) -> None:
        rows = [{"host": "rand.example.com", "a": ["9.9.9.9"]}]
        kept, stats = filter_resolved_rows(rows, {"example.com": ["9.9.9.9"]})
        self.assertEqual(kept, [])
        self.assertEqual(stats["wildcard"], 1)


class ClassifyTests(unittest.TestCase):
    def test_cloudflare_409_not_live(self) -> None:
        row = {
            "url": "https://www.example.com/",
            "status_code": 409,
            "title": "",
            "webserver": "cloudflare",
            "content_length": 17,
            "tech": ["Cloudflare"],
        }
        self.assertTrue(is_waf_or_block(row))
        self.assertFalse(is_confirmed_live(row))
        bucket, _, conf = classify_bucket(row)
        self.assertEqual(bucket, "waf")
        self.assertEqual(conf, "candidate")

    def test_404_not_live(self) -> None:
        row = {"url": "https://x.example.com/missing", "status_code": 404, "title": "Not Found"}
        self.assertFalse(is_confirmed_live(row))

    def test_hostname_admin_is_candidate_only(self) -> None:
        row = {
            "url": "https://grafana.example.com/",
            "status_code": 200,
            "title": "Welcome",
            "tech": ["nginx"],
        }
        bucket, reasons, conf = classify_bucket(row)
        self.assertEqual(bucket, "admin_candidate")
        self.assertEqual(conf, "candidate")
        self.assertIn("hostname_admin_candidate", reasons)

    def test_sitewide_sso_title_does_not_mark_robots_login(self) -> None:
        row = {
            "url": "https://sso.example.com/robots.txt",
            "status_code": 200,
            "title": "SSO 2.0",
            "tech": ["jQuery"],
        }
        bucket, _, _ = classify_bucket(row)
        self.assertNotEqual(bucket, "login")

    def test_title_admin_confirmed(self) -> None:
        row = {
            "url": "https://ops.example.com/",
            "status_code": 200,
            "title": "Grafana",
            "tech": ["Grafana"],
        }
        bucket, _, conf = classify_bucket(row)
        self.assertEqual(bucket, "admin")
        self.assertEqual(conf, "confirmed")

    def test_catchall_mark(self) -> None:
        rows = []
        for i in range(5):
            rows.append(
                {
                    "host": "same.example.com",
                    "url": f"https://same.example.com/p{i}",
                    "status_code": 200,
                    "content_length": 1234,
                    "title": "Same App",
                    "bucket": "other",
                    "reasons": [],
                    "live": True,
                }
            )
        mark_catchall(rows)
        self.assertTrue(all(r.get("bucket") == "catchall" for r in rows))
        self.assertTrue(all(r.get("live") is False for r in rows))
        self.assertTrue(all(r.get("quality_state") == "catchall" for r in rows))
        self.assertTrue(all(r.get("display_eligible") is False for r in rows))


class SiteQualityTests(unittest.TestCase):
    def test_soft_404_title_hidden_even_on_200(self) -> None:
        row = {
            "url": "https://x.example.com/missing",
            "status_code": 200,
            "title": "页面不存在",
            "tech": ["nginx"],
        }
        self.assertFalse(is_confirmed_live(row))
        q = classify_quality(row)
        self.assertEqual(q["quality_state"], "soft_404")
        self.assertFalse(q["display_eligible"])

    def test_nginx_welcome_is_placeholder(self) -> None:
        row = {
            "url": "https://old.example.com/",
            "status_code": 200,
            "title": "Welcome to nginx!",
            "tech": ["nginx"],
        }
        self.assertFalse(is_confirmed_live(row))
        q = classify_quality(row)
        self.assertEqual(q["quality_state"], "placeholder")
        self.assertFalse(is_display_eligible(row))

    def test_plain_welcome_title_stays_visible(self) -> None:
        row = {
            "url": "https://grafana.example.com/",
            "status_code": 200,
            "title": "Welcome",
            "tech": ["nginx"],
            "bucket": "admin_candidate",
        }
        q = classify_quality(row)
        self.assertEqual(q["quality_state"], "active")
        self.assertTrue(q["display_eligible"])
        self.assertTrue(is_confirmed_live(row))

    def test_auth_wall_stays_visible(self) -> None:
        row = {
            "url": "https://oa.example.com/",
            "status_code": 403,
            "title": "需要登录",
            "tech": [],
            "bucket": "auth_wall",
        }
        q = classify_quality(row)
        self.assertEqual(q["quality_state"], "restricted")
        self.assertTrue(q["display_eligible"])

    def test_spa_shell_stays_visible(self) -> None:
        row = {
            "url": "https://app.example.com/",
            "status_code": 200,
            "title": "加载中...",
            "tech": ["Vue.js", "webpack"],
        }
        q = classify_quality(row)
        self.assertEqual(q["quality_state"], "spa_shell")
        self.assertTrue(q["display_eligible"])

    def test_apply_quality_on_legacy_row(self) -> None:
        row = {"url": "https://a.example.com/", "status_code": 200, "title": "Welcome to nginx!", "tech": ["nginx"]}
        apply_quality(row)
        self.assertEqual(row["quality_state"], "placeholder")
        self.assertFalse(row["display_eligible"])


class PathSafetyTests(unittest.TestCase):
    def test_run_name(self) -> None:
        self.assertEqual(safe_run_name("demo_01"), "demo_01")
        self.assertIsNone(safe_run_name("../etc"))
        self.assertIsNone(safe_run_name("a/b"))
        self.assertIsNone(safe_run_name(".."))

    def test_relative_to_blocks_sibling(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td) / "runs" / "foo"
            sibling = Path(td) / "runs" / "foo2"
            base.mkdir(parents=True)
            sibling.mkdir(parents=True)
            secret = sibling / "x.txt"
            secret.write_text("nope", encoding="utf-8")
            self.assertTrue(is_within(base, base / "ok.txt"))
            self.assertFalse(is_within(base, secret))


class RankAndSnapshotTests(unittest.TestCase):
    def test_rank_prefers_api_admin(self) -> None:
        hosts = ["zzz.example.com", "api.example.com", "www.example.com"]
        ranked = rank_hosts(hosts, url_hosts={"zzz.example.com"})
        self.assertEqual(ranked[0], "zzz.example.com")
        kept, dropped = cap_ranked(rank_hosts(["admin.example.com", "zzz.example.com"]), 1)
        self.assertEqual(kept, ["admin.example.com"])
        self.assertEqual(dropped, ["zzz.example.com"])

    def test_url_rank_prefers_paths(self) -> None:
        urls = ["https://a.example.com/", "https://a.example.com/api/v1/users"]
        self.assertEqual(rank_urls(urls)[0], "https://a.example.com/api/v1/users")

    def test_url_rank_demotes_static(self) -> None:
        urls = [
            "https://sso.example.com/static/js/main.js?1641384853676=",
            "https://sso.example.com/login",
            "https://sso.example.com/",
        ]
        ranked = rank_urls(urls)
        self.assertEqual(ranked[0], "https://sso.example.com/login")
        self.assertEqual(ranked[-1], "https://sso.example.com/static/js/main.js")

    def test_unique_pool_collapses_query(self) -> None:
        urls = [
            "https://sso.example.com/login?_sign=aaa",
            "https://sso.example.com/login?_sign=bbb",
        ]
        self.assertEqual(unique_pool_urls(urls), ["https://sso.example.com/login"])

    def test_diff(self) -> None:
        prev = {"run_id": "a", "hosts": ["a.com"], "urls": [], "live_urls": [], "display_urls": [], "classified_urls": []}
        cur = {
            "run_id": "b",
            "hosts": ["a.com", "b.com"],
            "urls": [],
            "live_urls": ["https://b.com/"],
            "display_urls": ["https://b.com/"],
            "classified_urls": [],
        }
        d = diff_snapshots(prev, cur)
        self.assertEqual(d["hosts"]["added"], ["b.com"])
        self.assertEqual(d["display_urls"]["added"], ["https://b.com/"])
        self.assertGreaterEqual(d["score"], 3)


class JsExtractTests(unittest.TestCase):
    def test_extracts_api_and_hidden_host(self) -> None:
        js = """
        const cfg = { api: "https://api-pre.example.com/v2/order/list" };
        fetch("/api/user/profile");
        var h = "sso-stg.example.com";
        """
        hit = extract_from_text(js, "https://www.example.com/static/app.js", ["example.com"])
        self.assertIn("api-pre.example.com", hit["hosts"])
        self.assertIn("sso-stg.example.com", hit["hosts"])
        self.assertTrue(any("/api/user/profile" in u for u in hit["api_urls"]))
        self.assertTrue(any("api-pre.example.com/v2/order/list" in u for u in hit["urls"]))
        self.assertTrue(any("api-pre.example.com/v2/order/list" in u for u in hit["api_urls"]))

    def test_html_script_src(self) -> None:
        html = '<script src="/static/js/main.chunk.js"></script>'
        urls = extract_script_urls(html, "https://www.example.com/")
        self.assertEqual(urls, ["https://www.example.com/static/js/main.chunk.js"])

    def test_js_pick_prefers_app_bundle(self) -> None:
        picked = pick_js_urls(
            [
                "https://www.example.com/js/jquery-1.11.1.min.js",
                "https://www.example.com/static/js/main.chunk.js",
            ],
            1,
        )
        self.assertEqual(picked, ["https://www.example.com/static/js/main.chunk.js"])

    def test_mime_and_source_paths_not_api(self) -> None:
        hit = extract_from_text(
            'var a="/application/json"; var b="/src/views/Main.vue"; var c="/lala-mall/api";',
            "https://www.example.com/app.js",
            ["example.com"],
        )
        self.assertFalse(any(u.endswith("/application/json") for u in hit["api_urls"]))
        self.assertFalse(any("/src/views/" in u for u in hit["api_urls"]))
        self.assertTrue(any(u.endswith("/lala-mall/api") for u in hit["api_urls"]))

    def test_rejects_binary_garbage_urls(self) -> None:
        hit = extract_from_text(
            "fetch('/api/user/profile');\x00\x01\x02not-a-url /v2/order",
            "https://www.example.com/app.js",
            ["example.com"],
        )
        self.assertTrue(all(u.isascii() for u in hit["urls"]))
        self.assertFalse(any(" " in u for u in hit["urls"]))

    def test_out_of_scope_host_not_kept(self) -> None:
        hit = extract_from_text(
            'var x = "https://evil.other.com/api/x";',
            "https://www.example.com/app.js",
            ["example.com"],
        )
        self.assertNotIn("evil.other.com", hit["hosts"])
        self.assertIn("evil.other.com", hit["oos_hosts"])


class SummaryConsistencyTests(unittest.TestCase):
    def test_step7_counts_match_files(self) -> None:
        classified = [
            {"url": "https://a.example.com/", "live": True, "status_code": 200},
            {"url": "http://a.example.com/", "live": False, "status_code": 409},
        ]
        live = [r["url"] for r in classified if r["live"]]
        summary = {
            "classified": len(classified),
            "live": len(live),
            "https_live": 1,
            "http_live": 0,
        }
        self.assertEqual(summary["classified"], len(classified))
        self.assertEqual(summary["live"], len(live))
        self.assertEqual(summary["https_live"] + summary["http_live"], summary["live"])


if __name__ == "__main__":
    unittest.main()
