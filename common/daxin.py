#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""打新：相对基线找出新主机，确认可达性（含 40x 状态码），再补 JS / sourcemap。"""
from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from common.js_extract import (
    decode_body,
    extract_from_text,
    extract_script_urls,
    host_of,
    in_scope,
    pick_js_urls,
)
from common.sourcemap import (
    MAX_MAP_BYTES,
    extract_from_sourcemap,
    find_sourcemap_url,
    map_allowed,
    parse_sourcemap,
    _decode_data_url,
)

USER_AGENT = "src-targetsGet-daxin/1.0 (+authorized asset recon)"
MAX_BODY = 2_000_000


def _openers() -> list[urllib.request.OpenerDirector]:
    verified = ssl.create_default_context()
    loose = ssl._create_unverified_context()
    return [
        urllib.request.build_opener(urllib.request.HTTPSHandler(context=verified)),
        urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPSHandler(context=verified),
        ),
        urllib.request.build_opener(urllib.request.HTTPSHandler(context=loose)),
        urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPSHandler(context=loose),
        ),
    ]


def fetch_http(url: str, timeout: float = 10.0, max_body: int = MAX_BODY) -> dict[str, Any]:
    """抓取 URL。40x/5xx 也返回状态码和正文，不当作忽略。"""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
    last_err = "fetch failed"
    for opener in _openers():
        try:
            with opener.open(req, timeout=timeout) as resp:
                data = resp.read(max_body + 1)[:max_body]
                return {
                    "ok": True,
                    "status": int(getattr(resp, "status", 0) or 0) or None,
                    "url": url,
                    "final_url": str(resp.geturl() or url),
                    "content_type": str(resp.headers.get("Content-Type") or ""),
                    "body": data,
                    "error": None,
                }
        except urllib.error.HTTPError as exc:
            data = b""
            try:
                data = exc.read(max_body + 1)[:max_body]
            except Exception:  # noqa: BLE001
                data = b""
            return {
                "ok": True,
                "status": int(exc.code),
                "url": url,
                "final_url": str(exc.geturl() or url) if hasattr(exc, "geturl") else url,
                "content_type": str(exc.headers.get("Content-Type") or "") if exc.headers else "",
                "body": data,
                "error": None,
            }
        except Exception as exc:  # noqa: BLE001
            last_err = f"{type(exc).__name__}: {exc}"[:180]
            continue
    return {
        "ok": False,
        "status": None,
        "url": url,
        "final_url": url,
        "content_type": "",
        "body": b"",
        "error": last_err,
    }


def probe_host(host: str, timeout: float = 8.0) -> dict[str, Any]:
    https = fetch_http(f"https://{host}/", timeout=timeout, max_body=65536)
    chosen = https
    if not https.get("status"):
        http = fetch_http(f"http://{host}/", timeout=timeout, max_body=65536)
        if http.get("status") or not https.get("error"):
            chosen = http
    status = chosen.get("status")
    return {
        "host": host,
        "url": chosen.get("url"),
        "final_url": chosen.get("final_url"),
        "status": status,
        "reachable": bool(status),
        "error": None if status else (chosen.get("error") or "no_http_status"),
        "content_type": chosen.get("content_type") or "",
    }


def baseline_hosts(prev: dict[str, Any] | None) -> set[str]:
    if not prev:
        return set()
    return {str(h).strip().lower().rstrip(".") for h in (prev.get("hosts") or []) if h}


def new_hosts_against_baseline(current: list[str], prev: dict[str, Any] | None) -> list[str]:
    known = baseline_hosts(prev)
    out: list[str] = []
    seen: set[str] = set()
    for raw in current:
        h = str(raw).strip().lower().rstrip(".")
        if not h or h in seen or h in known:
            continue
        seen.add(h)
        out.append(h)
    return out


def _merge_hits(dst: dict[str, list[str]], hit: dict[str, Any]) -> None:
    for key in ("urls", "api_urls", "hosts"):
        dst.setdefault(key, [])
        for item in hit.get(key) or []:
            if item not in dst[key]:
                dst[key].append(item)


def analyze_new_hosts(
    hosts: list[str],
    roots: list[str],
    *,
    max_hosts: int = 80,
    max_js: int = 80,
    max_maps: int = 40,
    timeout: float = 10.0,
) -> dict[str, Any]:
    targets = hosts[: max(0, max_hosts)]
    probes = [probe_host(h, timeout=min(timeout, 8.0)) for h in targets]
    reachable = [p for p in probes if p.get("reachable")]
    hits: dict[str, list[str]] = {"urls": [], "api_urls": [], "hosts": []}
    js_fetched = 0
    maps_fetched = 0
    maps_parsed = 0
    html_fetched = 0
    errors: list[str] = []
    discovered_js: list[str] = []
    map_rows: list[dict[str, Any]] = []

    for probe in reachable:
        page = str(probe.get("final_url") or probe.get("url") or f"https://{probe['host']}/")
        resp = fetch_http(page, timeout=timeout)
        text = decode_body(resp.get("body") or b"")
        if not resp.get("status"):
            errors.append(f"html {page}: {resp.get('error')}")
            continue
        html_fetched += 1
        if text:
            discovered_js.extend(extract_script_urls(text, page))
            _merge_hits(hits, extract_from_text(text, page, roots))

    scoped_js = [u for u in discovered_js if in_scope(host_of(u), roots)]
    js_targets = pick_js_urls(scoped_js, max_js)
    fetched_js_bodies: list[tuple[str, str]] = []
    for ju in js_targets:
        resp = fetch_http(ju, timeout=timeout)
        text = decode_body(resp.get("body") or b"")
        if not resp.get("status"):
            errors.append(f"js {ju}: {resp.get('error')}")
            continue
        if not text:
            errors.append(f"js {ju}: empty_or_binary status={resp.get('status')}")
            continue
        js_fetched += 1
        fetched_js_bodies.append((ju, text))
        _merge_hits(hits, extract_from_text(text, ju, roots))

    map_budget = max(0, max_maps)
    for ju, text in fetched_js_bodies:
        if maps_fetched >= map_budget:
            break
        map_url = find_sourcemap_url(text, ju)
        if not map_url or not map_allowed(map_url, ju, roots):
            continue
        if map_url.startswith("data:"):
            raw = _decode_data_url(map_url)
            maps_fetched += 1
        else:
            resp = fetch_http(map_url, timeout=timeout, max_body=MAX_MAP_BYTES)
            if not resp.get("status"):
                errors.append(f"map {map_url}: {resp.get('error')}")
                map_rows.append({"js": ju, "map": map_url, "status": None, "ok": False})
                continue
            maps_fetched += 1
            raw = decode_body(resp.get("body") or b"") or (resp.get("body") or b"").decode("utf-8", "replace")
            final_map = str(resp.get("final_url") or map_url)
            map_rows.append(
                {
                    "js": ju,
                    "map": map_url,
                    "final_url": final_map,
                    "status": resp.get("status"),
                    "ok": bool(raw),
                }
            )
            if int(resp.get("status") or 0) >= 400:
                errors.append(f"map {map_url}: status={resp.get('status')}")
                continue
            if not map_allowed(final_map, ju, roots):
                errors.append(f"map {map_url}: redirect_out_of_scope {final_map}")
                continue
        parsed = parse_sourcemap(raw)
        if not parsed.get("ok"):
            errors.append(f"map {map_url[:120]}: {parsed.get('error')}")
            continue
        maps_parsed += 1
        extracted = extract_from_sourcemap(parsed, map_url=map_url if "://" in map_url else ju, roots=roots)
        _merge_hits(hits, extracted)
        if map_rows:
            map_rows[-1]["sources"] = extracted.get("sources")
            map_rows[-1]["api_urls"] = len(extracted.get("api_urls") or [])

    status_counts: dict[str, int] = {}
    for p in probes:
        key = str(p.get("status") if p.get("status") is not None else "none")
        status_counts[key] = status_counts.get(key, 0) + 1

    status = "ok"
    if targets and not reachable:
        status = "degraded"
    return {
        "status": status,
        "hosts_in": len(hosts),
        "hosts_checked": len(targets),
        "reachable": len(reachable),
        "unreachable": len(targets) - len(reachable),
        "status_counts": status_counts,
        "html_fetched": html_fetched,
        "js_targets": len(js_targets),
        "js_fetched": js_fetched,
        "maps_fetched": maps_fetched,
        "maps_parsed": maps_parsed,
        "probes": probes,
        "js_urls": hits.get("urls") or [],
        "js_api_urls": hits.get("api_urls") or [],
        "js_hosts": hits.get("hosts") or [],
        "maps": map_rows,
        "errors": errors[:40],
    }


def write_daxin_outputs(outdir: Path, payload: dict[str, Any]) -> None:
    outdir.mkdir(parents=True, exist_ok=True)
    (outdir / "summary.json").write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    probes = payload.get("probes") or []
    lines = []
    for p in probes:
        st = p.get("status")
        mark = str(st) if st is not None else (p.get("error") or "none")
        lines.append(f"{p.get('host')}\t{mark}\t{p.get('url') or ''}")
    (outdir / "reachability.txt").write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    (outdir / "new_hosts.txt").write_text(
        "\n".join(payload.get("new_hosts") or []) + ("\n" if payload.get("new_hosts") else ""),
        encoding="utf-8",
    )
    (outdir / "js_urls.txt").write_text(
        "\n".join(payload.get("js_urls") or []) + ("\n" if payload.get("js_urls") else ""),
        encoding="utf-8",
    )
    (outdir / "js_api_urls.txt").write_text(
        "\n".join(payload.get("js_api_urls") or []) + ("\n" if payload.get("js_api_urls") else ""),
        encoding="utf-8",
    )
    (outdir / "js_hosts.txt").write_text(
        "\n".join(payload.get("js_hosts") or []) + ("\n" if payload.get("js_hosts") else ""),
        encoding="utf-8",
    )
    (outdir / "maps.json").write_text(
        json.dumps(payload.get("maps") or [], ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    if "change_queue" in payload:
        (outdir / "change_queue.json").write_text(
            json.dumps(payload.get("change_queue") or {}, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
