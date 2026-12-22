#!/usr/bin/env python3
# -*- coding: utf-8 -*-
from __future__ import annotations

import json
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from common.daxin import (  # noqa: E402
    analyze_new_hosts,
    fetch_http,
    new_hosts_against_baseline,
    probe_host,
)
from common.host_ports import load_host_ports, parse_host_port, urls_for_host_ports  # noqa: E402
from common.snapshot import build_snapshot, diff_snapshots  # noqa: E402
from common.js_extract import decode_body  # noqa: E402
from common.sourcemap import (  # noqa: E402
    extract_from_sourcemap,
    find_sourcemap_url,
    map_allowed,
    parse_sourcemap,
)


class BaselineDiffTests(unittest.TestCase):
    def test_first_run_has_no_prev_hosts_filter(self) -> None:
        added = new_hosts_against_baseline(["a.example.com", "b.example.com"], None)
        self.assertEqual(added, ["a.example.com", "b.example.com"])

    def test_increment_only_new_hosts(self) -> None:
        prev = {"hosts": ["www.example.com", "api.example.com"]}
        added = new_hosts_against_baseline(
            ["www.example.com", "api.example.com", "sfe.example.com"],
            prev,
        )
        self.assertEqual(added, ["sfe.example.com"])


class SourcemapTests(unittest.TestCase):
    def test_find_source_mapping_url(self) -> None:
        js = "console.log(1);\n//# sourceMappingURL=app.js.map\n"
        self.assertTrue(find_sourcemap_url(js, "https://sfe.example.com/app.js").endswith("/app.js.map"))

    def test_parse_sources_content_extracts_api(self) -> None:
        raw = {
            "version": 3,
            "sources": ["webpack://app/src/api.ts"],
            "sourcesContent": ['fetch("https://sfe.example.com/api/v1/order"); const h="risk.example.com";'],
        }
        parsed = parse_sourcemap(raw)
        self.assertTrue(parsed["ok"])
        hit = extract_from_sourcemap(parsed, map_url="https://sfe.example.com/app.js.map", roots=["example.com"])
        self.assertTrue(any("/api/v1/order" in u for u in hit["api_urls"] + hit["urls"]))
        self.assertIn("risk.example.com", hit["hosts"])

    def test_map_stays_in_scope(self) -> None:
        self.assertTrue(map_allowed("https://sfe.example.com/app.js.map", "https://sfe.example.com/app.js", ["example.com"]))
        self.assertFalse(map_allowed("https://res.wx.qq.com/open/js/jweixin.js.map", "https://res.wx.qq.com/open/js/jweixin.js", ["example.com"]))
        self.assertFalse(map_allowed("https://appx/web-view.min.js.map", "https://appx/web-view.min.js", ["example.com"]))

    def test_gzip_js_decodes(self) -> None:
        import gzip

        raw = gzip.compress(b'const api="https://sfe.example.com/api/v1/order";')
        text = decode_body(raw)
        self.assertIn("/api/v1/order", text)


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A003
        return

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/":
            body = b'<html><script src="/app.js"></script>missing</html>'
            self.send_response(404)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == "/app.js":
            body = b'const api="https://127.0.0.1/api/hidden";\n//# sourceMappingURL=/app.js.map\n'
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == "/app.js.map":
            payload = {
                "version": 3,
                "sources": ["src/main.ts"],
                "sourcesContent": ['axios.get("/api/v2/map-order"); var x="map-hidden.example.com";'],
            }
            body = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()


class ReachabilityAndJsmapTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def test_fetch_keeps_404_status(self) -> None:
        url = f"http://127.0.0.1:{self.port}/"
        got = fetch_http(url, timeout=3)
        self.assertEqual(got["status"], 404)
        self.assertTrue(got["body"])

    def test_analyze_new_host_reads_js_and_map_on_404_home(self) -> None:
        # analyze_new_hosts probes https then http by hostname; use loop by calling internals via host header path
        host = f"127.0.0.1:{self.port}"
        # probe_host builds https://host/ which will fail SSL; http fallback should hit our server if host includes port
        # Our probe uses host without scheme; requests https://127.0.0.1:port/ then http.
        result = analyze_new_hosts([host], ["example.com", "127.0.0.1"], max_hosts=1, max_js=5, max_maps=5, timeout=3)
        self.assertEqual(result["probes"][0]["status"], 404)
        self.assertTrue(result["probes"][0]["reachable"])
        self.assertGreaterEqual(result["js_fetched"], 1)
        self.assertGreaterEqual(result["maps_parsed"], 1)
        blob = " ".join(result["js_api_urls"] + result["js_urls"] + result["js_hosts"])
        self.assertTrue("map-order" in blob or "hidden" in blob or "map-hidden.example.com" in blob)


class HostPortAndSnapshotTests(unittest.TestCase):
    def test_host_ports_ignore_ip_and_build_urls(self) -> None:
        self.assertIsNone(parse_host_port("1.2.3.4:443"))
        self.assertEqual(parse_host_port("api.example.com:8443"), ("api.example.com", 8443))
        urls = urls_for_host_ports(["api.example.com:8443", "1.2.3.4:443", "www.example.com:443"])
        self.assertIn("https://api.example.com:8443/", urls)
        self.assertIn("https://www.example.com/", urls)
        self.assertFalse(any("1.2.3.4" in u for u in urls))
        self.assertEqual(load_host_ports(["api.example.com:8443", "api.example.com:8443"]), ["api.example.com:8443"])

    def test_snapshot_tracks_cert_hosts_not_ips(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            run = root / "run1"
            (run / "merged").mkdir(parents=True)
            (run / "step_45").mkdir()
            (run / "merged" / "host_pool_all.txt").write_text("www.example.com\napi.example.com\n", encoding="utf-8")
            (run / "merged" / "url_pool.txt").write_text("", encoding="utf-8")
            (run / "step_45" / "by_source.json").write_text(
                json.dumps({"tlsx": ["api.example.com"], "crtsh": ["sfe.example.com"], "shodan_dns": ["dns.example.com"]}),
                encoding="utf-8",
            )
            (run / "step_45" / "host_ports.txt").write_text("api.example.com:8443\n1.2.3.4:443\n", encoding="utf-8")
            snap = build_snapshot(run)
            self.assertEqual(snap["cert_hosts"], ["api.example.com", "sfe.example.com"])
            self.assertEqual(snap["host_ports"], ["api.example.com:8443"])
            self.assertNotIn("ips", snap)
            prev = {"hosts": ["www.example.com"], "cert_hosts": ["api.example.com"], "host_ports": []}
            diff = diff_snapshots(prev, snap)
            self.assertEqual(diff["cert_hosts"]["added"], ["sfe.example.com"])
            self.assertEqual(diff["host_ports"]["added"], ["api.example.com:8443"])


if __name__ == "__main__":
    unittest.main()
