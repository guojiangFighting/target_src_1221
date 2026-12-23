#!/usr/bin/env python3
# -*- coding: utf-8 -*-
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "collectors"))
sys.path.insert(0, str(ROOT / "desk"))

from common.runtime import load_dotenv  # noqa: E402
from common.shodan_client import (  # noqa: E402
    allocate_budget,
    attach_host_ports,
    build_shodan_queries,
    cache_get,
    cache_put,
    effective_budget,
    is_vendor_org,
    match_belongs,
    parse_dns_payload,
    parse_host_info,
    parse_match,
    rank_roots,
)
from certs import build_queries, resolve_engines  # noqa: E402
from pipeline import PROFILES  # noqa: E402


class ParseMatchTests(unittest.TestCase):
    def test_parse_hostnames_and_wildcard_cn(self) -> None:
        row = {
            "ip_str": "1.2.3.4",
            "port": 443,
            "hostnames": ["api.huolala.cn"],
            "domains": ["huolala.cn"],
            "ssl": {"cert": {"subject": {"CN": "*.huolala.cn", "O": "深圳货拉拉科技有限公司"}}},
        }
        parsed = parse_match(row)
        self.assertEqual(parsed["ip"], "1.2.3.4")
        self.assertIn("api.huolala.cn", parsed["hosts"])
        self.assertIn("huolala.cn", parsed["hosts"])
        self.assertEqual(parsed["cert_cn"], "huolala.cn")


class QueryBuildTests(unittest.TestCase):
    def test_one_query_per_root_no_or(self) -> None:
        qs = build_shodan_queries(["huolala.cn", "labafang.com", "9lh.cn"], ["深圳货拉拉科技有限公司"])
        self.assertEqual(qs, ["ssl:huolala.cn", "ssl:labafang.com", "ssl:9lh.cn"])
        self.assertTrue(all(" OR " not in q for q in qs))
        self.assertFalse(any(q.startswith('ssl:"') for q in qs))
        qs_org = build_shodan_queries(
            ["huolala.cn"],
            ["Tencent Technology (Shenzhen) Company Limited", "深圳货拉拉科技有限公司"],
            org_search=True,
        )
        self.assertFalse(any("Tencent" in q for q in qs_org))
        self.assertTrue(any("货拉拉" in q for q in qs_org))

    def test_drop_vendor_only_match(self) -> None:
        parsed = parse_match(
            {
                "ip_str": "8.8.8.8",
                "port": 443,
                "hostnames": ["cloud.tencent.com"],
                "ssl": {"cert": {"subject": {"CN": "*.tencent.com", "O": "Tencent"}}},
            }
        )
        self.assertTrue(is_vendor_org("Tencent Technology (Shenzhen) Company Limited"))
        self.assertFalse(match_belongs(parsed, ["huolala.cn"], ["深圳货拉拉科技有限公司"]))
        owned = parse_match(
            {
                "ip_str": "1.1.1.1",
                "port": 443,
                "hostnames": ["huolala.cn"],
                "ssl": {"cert": {"subject": {"CN": "*.huolala.cn", "O": "深圳货拉拉科技有限公司"}}},
            }
        )
        self.assertTrue(match_belongs(owned, ["huolala.cn"], ["深圳货拉拉科技有限公司"]))


class EngineAutoTests(unittest.TestCase):
    def test_auto_prefers_shodan_when_key_set(self) -> None:
        old = os.environ.get("SHODAN_API_KEY")
        os.environ["SHODAN_API_KEY"] = "test-key-not-real"
        try:
            self.assertEqual(resolve_engines("auto"), ["shodan"])
        finally:
            if old is None:
                os.environ.pop("SHODAN_API_KEY", None)
            else:
                os.environ["SHODAN_API_KEY"] = old

    def test_deep_profile_uncover_auto(self) -> None:
        self.assertTrue(PROFILES["deep"].get("step45_uncover"))
        self.assertEqual(PROFILES["deep"].get("step45_engines"), "auto")

    def test_auto_includes_hunter_when_key_set(self) -> None:
        old = os.environ.get("HUNTER_API_KEY")
        os.environ["HUNTER_API_KEY"] = "test-hunter-not-real"
        try:
            self.assertIn("hunter", resolve_engines("auto"))
        finally:
            if old is None:
                os.environ.pop("HUNTER_API_KEY", None)
            else:
                os.environ["HUNTER_API_KEY"] = old

    def test_mapping_queries_cover_new_engines(self) -> None:
        q = build_queries(["huolala.cn"], ["深圳货拉拉科技有限公司"])
        self.assertTrue(any("huolala.cn" in item for item in q["hunter"]))
        self.assertTrue(any("huolala.cn" in item for item in q["quake"]))
        self.assertTrue(any("huolala.cn" in item for item in q["zoomeye"]))
        self.assertTrue(any("huolala.cn" in item for item in q["censys"]))


class DnsAndBudgetTests(unittest.TestCase):
    def test_parse_dns_builds_fqdn_and_a_records(self) -> None:
        payload = {
            "subdomains": ["risk-gateway", "*.sfe", "uapi"],
            "more": False,
            "data": [
                {"subdomain": "risk-gateway", "type": "A", "value": "1.2.3.4"},
                {"subdomain": "", "type": "MX", "value": "mx.huolala.cn"},
                {"subdomain": "uapi", "type": "CNAME", "value": "uapi.huolala.cn"},
            ],
        }
        parsed = parse_dns_payload(payload, "huolala.cn")
        self.assertIn("huolala.cn", parsed["hosts"])
        empty = parse_dns_payload({"subdomains": [], "data": [], "more": False}, "huolala.cn")
        self.assertEqual(empty["hosts"], [])
        self.assertIn("risk-gateway.huolala.cn", parsed["hosts"])
        self.assertIn("sfe.huolala.cn", parsed["hosts"])
        self.assertIn("uapi.huolala.cn", parsed["hosts"])
        self.assertEqual(parsed["host_ips"]["risk-gateway.huolala.cn"], ["1.2.3.4"])
        self.assertFalse(parsed["more"])

    def test_budget_prefers_dns_then_search(self) -> None:
        self.assertEqual(allocate_budget(28, 7, 30), (28, 2))
        self.assertEqual(allocate_budget(10, 7, 40), (10, 7))
        self.assertEqual(effective_budget(36, 20, 8), 12)
        self.assertEqual(effective_budget(36, 5, 8), 0)

    def test_rank_roots_by_known_hosts(self) -> None:
        ranked = rank_roots(
            ["9lh.cn", "huolala.cn", "hll.net"],
            ["api.huolala.cn", "www.huolala.cn", "www.hll.net"],
        )
        self.assertEqual(ranked[0], "huolala.cn")
        self.assertEqual(ranked[-1], "9lh.cn")

    def test_attach_ports_skips_shared_cdn_ip(self) -> None:
        host_ports = attach_host_ports(
            domains=["huolala.cn"],
            host_ips={
                "a.huolala.cn": ["1.1.1.1"],
                "sfe.huolala.cn": ["1.1.1.1"],
                "apex.huolala.cn": ["9.9.9.9"],
                "b.huolala.cn": ["8.8.8.8"],
                "c.huolala.cn": ["8.8.8.8"],
                "d.huolala.cn": ["8.8.8.8"],
                "e.huolala.cn": ["8.8.8.8"],
                "f.huolala.cn": ["8.8.8.8"],
                "g.huolala.cn": ["8.8.8.8"],
                "h.huolala.cn": ["8.8.8.8"],
                "i.huolala.cn": ["8.8.8.8"],
                "j.huolala.cn": ["8.8.8.8"],
            },
            ip_hosts={"1.1.1.1": ["a.huolala.cn"], "9.9.9.9": ["huolala.cn"]},
            ip_port_map={
                "1.1.1.1": [443, 9000],
                "8.8.8.8": [80, 443],
                "9.9.9.9": list(range(80, 100)),
            },
            match_host_ports={"a.huolala.cn": {443}, "huolala.cn": {443}},
        )
        self.assertEqual(host_ports["a.huolala.cn"], [443, 9000])
        self.assertEqual(host_ports["sfe.huolala.cn"], [443, 9000])
        self.assertEqual(host_ports["huolala.cn"], [443])
        self.assertNotIn("b.huolala.cn", host_ports)
        self.assertNotIn("apex.huolala.cn", host_ports)

    def test_parse_host_info_ports(self) -> None:
        parsed = parse_host_info({"ip_str": "1.2.3.4", "ports": [80, 443, 9000], "hostnames": ["api.huolala.cn"]})
        self.assertEqual(parsed["ports"], [80, 443, 9000])
        self.assertIn("api.huolala.cn", parsed["hosts"])

    def test_cache_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cache_dir = Path(tmp)
            cache_put(cache_dir, "dns", "huolala.cn", {"subdomains": ["uapi"], "data": []})
            hit = cache_get(cache_dir, "dns", "huolala.cn", 24)
            self.assertIsNotNone(hit)
            self.assertEqual(hit.get("subdomains"), ["uapi"])
            miss = cache_get(cache_dir, "dns", "huolala.cn", 0)
            self.assertIsNone(miss)


class DotenvTests(unittest.TestCase):
    def test_load_does_not_override_existing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / ".env"
            p.write_text("SHODAN_API_KEY=from-file\nFOO_STEP8=1\n", encoding="utf-8")
            old = os.environ.get("SHODAN_API_KEY")
            os.environ["SHODAN_API_KEY"] = "already"
            try:
                load_dotenv(p)
                self.assertEqual(os.environ.get("SHODAN_API_KEY"), "already")
                self.assertEqual(os.environ.get("FOO_STEP8"), "1")
            finally:
                os.environ.pop("FOO_STEP8", None)
                if old is None:
                    os.environ.pop("SHODAN_API_KEY", None)
                else:
                    os.environ["SHODAN_API_KEY"] = old


if __name__ == "__main__":
    unittest.main()
