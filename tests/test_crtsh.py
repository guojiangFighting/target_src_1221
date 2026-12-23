#!/usr/bin/env python3
# -*- coding: utf-8 -*-
from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "collectors"))

from common import crtsh  # noqa: E402
from certs import fetch_crtsh  # noqa: E402
from subdomains import run_subfinder, source_crtsh  # noqa: E402


class FakeResp:
    def __init__(self, body: bytes, status: int = 200) -> None:
        self._body = body
        self.status = status

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> "FakeResp":
        return self

    def __exit__(self, *args: object) -> None:
        return None


class CrtshClientTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.cache = Path(self.tmp.name)
        self.env = patch.dict(
            os.environ,
            {
                "CRTSH_CACHE_DIR": str(self.cache),
                "CRTSH_MIN_INTERVAL": "0",
                "CRTSH_BACKOFF": "0",
                "CRTSH_TIMEOUT": "5",
                "CRTSH_ATTEMPTS": "3",
                "CRTSH_FAILFAST_AFTER": "3",
                "CRTSH_CACHE_HOURS": "8",
            },
            clear=False,
        )
        self.env.start()
        crtsh.reset_runtime_state()

    def tearDown(self) -> None:
        self.env.stop()
        self.tmp.cleanup()
        crtsh.reset_runtime_state()

    def test_retries_502_then_succeeds(self) -> None:
        calls = {"n": 0}
        payload = [{"name_value": "api.acme.test\nwww.acme.test"}]

        def fake_open(req, timeout=0):  # noqa: ANN001
            calls["n"] += 1
            if calls["n"] == 1:
                raise urllib.error.HTTPError(
                    req.full_url, 502, "Bad Gateway", hdrs=None, fp=io.BytesIO(b"502")
                )
            return FakeResp(json.dumps(payload).encode())

        class Opener:
            def open(self, req, timeout=0):  # noqa: ANN001
                return fake_open(req, timeout)

        with patch("common.crtsh._opener", return_value=Opener()):
            rows, meta = crtsh.fetch_rows("acme.test", cache_dir=self.cache)
        self.assertEqual(len(rows), 1)
        self.assertEqual(meta["query"], "full")
        self.assertFalse(meta["cached"])
        self.assertGreaterEqual(calls["n"], 2)

        rows2, meta2 = crtsh.fetch_rows("acme.test", cache_dir=self.cache)
        self.assertTrue(meta2["cached"])
        self.assertEqual(rows2, rows)

    def test_light_fallback_after_full_failures(self) -> None:
        seen: list[str] = []
        payload = [{"name_value": "mail.acme.test"}]

        class Opener:
            def open(self, req, timeout=0):  # noqa: ANN001
                seen.append(req.full_url)
                if "exclude=expired" not in req.full_url:
                    raise urllib.error.HTTPError(
                        req.full_url, 502, "Bad Gateway", hdrs=None, fp=io.BytesIO(b"502")
                    )
                return FakeResp(json.dumps(payload).encode())

        with patch("common.crtsh._opener", return_value=Opener()):
            rows, meta = crtsh.fetch_rows("acme.test", cache_dir=self.cache)
        self.assertEqual(meta["query"], "light")
        self.assertTrue(meta.get("fallback"))
        self.assertEqual(rows[0]["name_value"], "mail.acme.test")
        self.assertTrue(any("exclude=expired" in url for url in seen))

    def test_empty_list_is_success(self) -> None:
        class Opener:
            def open(self, req, timeout=0):  # noqa: ANN001
                return FakeResp(b"[]")

        with patch("common.crtsh._opener", return_value=Opener()):
            rows, meta = crtsh.fetch_rows("empty.test", cache_dir=self.cache)
        self.assertEqual(rows, [])
        self.assertEqual(meta["rows"], 0)

    def test_html_body_is_retried(self) -> None:
        calls = {"n": 0}

        class Opener:
            def open(self, req, timeout=0):  # noqa: ANN001
                calls["n"] += 1
                if calls["n"] < 3:
                    return FakeResp(b"<html>502</html>")
                return FakeResp(b"[]")

        with patch("common.crtsh._opener", return_value=Opener()):
            rows, meta = crtsh.fetch_rows("html.test", cache_dir=self.cache)
        self.assertEqual(rows, [])
        self.assertGreaterEqual(calls["n"], 3)
        self.assertEqual(meta["query"], "full")

    def test_source_crtsh_filters_scope(self) -> None:
        payload = [{"name_value": "*.acme.test\napi.acme.test\nother.test"}]

        class Opener:
            def open(self, req, timeout=0):  # noqa: ANN001
                return FakeResp(json.dumps(payload).encode())

        with patch("common.crtsh._opener", return_value=Opener()):
            found, err = source_crtsh("acme.test")
        self.assertEqual(err, "")
        self.assertEqual(found, {"api.acme.test"})

    def test_fetch_crtsh_keeps_suffix(self) -> None:
        payload = [{"name_value": "*.acme.test\napi.acme.test"}]

        class Opener:
            def open(self, req, timeout=0):  # noqa: ANN001
                return FakeResp(json.dumps(payload).encode())

        with patch("common.crtsh._opener", return_value=Opener()):
            names = fetch_crtsh("acme.test")
        self.assertIn("acme.test", names)
        self.assertIn("api.acme.test", names)

    def test_subfinder_excludes_crtsh(self) -> None:
        captured: dict[str, list[str]] = {}

        def fake_run(cmd, **kwargs):  # noqa: ANN001
            captured["cmd"] = list(cmd)
            class R:
                returncode = 0
                stdout = ""
                stderr = ""
            return R()

        out = self.cache / "sf.jsonl"
        with patch("subdomains.subprocess.run", fake_run):
            run_subfinder(["acme.test"], Path("subfinder.exe"), out, 1, False)
        self.assertIn("-es", captured["cmd"])
        self.assertIn("crtsh", captured["cmd"])


if __name__ == "__main__":
    unittest.main()
