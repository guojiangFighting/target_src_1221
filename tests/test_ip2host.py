#!/usr/bin/env python3
# -*- coding: utf-8 -*-
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from common.ip2host import (  # noqa: E402
    apex_guess,
    belongs_to_roots,
    infer_roots,
    normalize_host,
    partition_by_roots,
    run_ip2host,
    write_ip2host_outputs,
)
from common.progress import STAGE_LABEL  # noqa: E402


class BelongTests(unittest.TestCase):
    def test_normalize_and_apex(self) -> None:
        self.assertEqual(normalize_host("*.API.Example.COM."), "api.example.com")
        self.assertEqual(apex_guess("a.b.huolala.cn"), "huolala.cn")
        self.assertEqual(apex_guess("foo.bar.com.cn"), "bar.com.cn")

    def test_belongs(self) -> None:
        roots = ["huolala.cn", "labafang.com"]
        self.assertTrue(belongs_to_roots("api.huolala.cn", roots))
        self.assertTrue(belongs_to_roots("huolala.cn", roots))
        self.assertFalse(belongs_to_roots("evil.com", roots))
        self.assertFalse(belongs_to_roots("not-huolala.cn", roots))

    def test_partition(self) -> None:
        owned, related = partition_by_roots(
            ["a.huolala.cn", "cdn.cloudflare.com", "a.huolala.cn", "1.2.3.4"],
            ["huolala.cn"],
        )
        self.assertEqual(owned, ["a.huolala.cn"])
        self.assertEqual(related, ["cdn.cloudflare.com"])

    def test_infer_roots(self) -> None:
        # 有显式根域时只用显式，避免 host_pool 里的 CDN/平台名放宽归属
        roots = infer_roots(
            ["www.huolala.cn", "d123.cloudfront.net", "api.labafang.com"],
            ["thll.cn", "huolala.cn"],
        )
        self.assertEqual(set(roots), {"thll.cn", "huolala.cn"})
        inferred = infer_roots(["www.huolala.cn", "x.cloudfront.net"], None)
        self.assertIn("huolala.cn", inferred)
        self.assertNotIn("cloudfront.net", inferred)

    def test_com_au_not_public_suffix_root(self) -> None:
        from common.ip2host import is_blocked_apex

        self.assertTrue(is_blocked_apex("com.au"))
        self.assertFalse(is_blocked_apex("shop.com.au"))


class RunIp2HostTests(unittest.TestCase):
    def test_filters_cdn_noise_and_marks_new(self) -> None:
        with mock.patch("common.ip2host.ptr_lookup", return_value=["ptr.other.com"]):
            with mock.patch(
                "common.ip2host.tls_names_from_ip",
                return_value=["secret.huolala.cn", "shared.vendor.com"],
            ):
                result = run_ip2host(
                    ["1.2.3.4"],
                    roots=["huolala.cn"],
                    known_hosts=["www.huolala.cn"],
                    idb_host_map={"1.2.3.4": ["api.huolala.cn", "noise.example.net"]},
                    do_ptr=True,
                    do_tls=True,
                    max_ips=10,
                    delay=0,
                )
        self.assertIn("api.huolala.cn", result["owned_hosts"])
        self.assertIn("secret.huolala.cn", result["owned_hosts"])
        self.assertIn("secret.huolala.cn", result["new_owned_hosts"])
        self.assertNotIn("www.huolala.cn", result["new_owned_hosts"])
        self.assertTrue(
            set(result["related_hosts"])
            >= {"ptr.other.com", "shared.vendor.com", "noise.example.net"}
        )

    def test_write_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            write_ip2host_outputs(
                out,
                {
                    "owned_hosts": ["a.example.com"],
                    "new_owned_hosts": ["a.example.com"],
                    "related_hosts": ["x.other.com"],
                    "source_hits": {"tls_san": 1},
                },
            )
            self.assertEqual(
                (out / "hosts_from_ip.txt").read_text(encoding="utf-8").strip(),
                "a.example.com",
            )
            self.assertTrue((out / "ip2host.json").exists())


class ProgressLabelTests(unittest.TestCase):
    def test_step6_label_mentions_reverse(self) -> None:
        self.assertIn("反查", STAGE_LABEL["6"])


if __name__ == "__main__":
    unittest.main()
