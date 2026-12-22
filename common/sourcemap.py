#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Sourcemap / jsmap 解析：从 JS 定位 map，抽出原始源码里的 URL 与隐藏域。"""
from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import urljoin, urlparse

from common.js_extract import extract_from_text, host_of, in_scope, normalize_abs_url

SOURCEMAP_RE = re.compile(
    r"""(?://[#@]|/\*)\s*sourceMappingURL\s*=\s*([^\s*]+)""",
    re.I,
)
MAX_MAP_BYTES = 2_000_000
MAX_SOURCES = 80
MAX_SOURCE_CHARS = 200_000


def find_sourcemap_url(js_text: str, js_url: str) -> str | None:
    text = js_text or ""
    matches = SOURCEMAP_RE.findall(text[-4000:] if len(text) > 4000 else text)
    raw = (matches[-1] if matches else "").strip().strip("'\"")
    if raw.startswith("data:"):
        return raw
    if raw:
        return normalize_abs_url(raw, js_url) or urljoin(js_url, raw)
    path = urlparse(js_url).path or ""
    if path.endswith(".js"):
        return js_url + ".map"
    return None


def _decode_data_url(raw: str) -> str:
    if not raw.startswith("data:"):
        return ""
    try:
        header, payload = raw.split(",", 1)
    except ValueError:
        return ""
    if ";base64" in header.lower():
        import base64

        try:
            return base64.b64decode(payload).decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            return ""
    from urllib.parse import unquote

    return unquote(payload)


def parse_sourcemap(blob: str | bytes | dict[str, Any]) -> dict[str, Any]:
    if isinstance(blob, dict):
        data = blob
    else:
        text = blob.decode("utf-8", "replace") if isinstance(blob, (bytes, bytearray)) else str(blob or "")
        text = text.strip()
        if text.startswith(")]}'"):
            text = text.split("\n", 1)[-1]
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return {"ok": False, "error": "invalid_json", "sources": [], "sources_content": []}
    if not isinstance(data, dict):
        return {"ok": False, "error": "not_object", "sources": [], "sources_content": []}
    sources = [str(x) for x in (data.get("sources") or []) if x]
    contents = data.get("sourcesContent") or []
    if not isinstance(contents, list):
        contents = []
    sections = data.get("sections") or []
    if isinstance(sections, list):
        for sec in sections:
            if not isinstance(sec, dict):
                continue
            nested = sec.get("map")
            if isinstance(nested, dict):
                parsed = parse_sourcemap(nested)
                sources.extend(parsed.get("sources") or [])
                contents.extend(parsed.get("sources_content") or [])
    return {
        "ok": True,
        "file": data.get("file"),
        "sources": sources[:MAX_SOURCES],
        "sources_content": [str(x)[:MAX_SOURCE_CHARS] for x in contents[:MAX_SOURCES] if x],
        "source_root": data.get("sourceRoot") or "",
    }


def extract_from_sourcemap(
    parsed: dict[str, Any],
    *,
    map_url: str,
    roots: list[str],
) -> dict[str, Any]:
    urls: list[str] = []
    api_urls: list[str] = []
    hosts: list[str] = []
    oos_hosts: list[str] = []
    source_root = str(parsed.get("source_root") or "")
    base = map_url if "://" in map_url else "https://local.invalid/"
    for src in parsed.get("sources") or []:
        token = str(src)
        if source_root and not token.startswith(("http://", "https://", "/")):
            token = source_root.rstrip("/") + "/" + token.lstrip("/")
        nu = normalize_abs_url(token, base) if "://" in token or token.startswith("/") else None
        if nu:
            h = host_of(nu)
            if h and in_scope(h, roots):
                urls.append(nu)
                hosts.append(h)
    for content in parsed.get("sources_content") or []:
        hit = extract_from_text(str(content), base, roots)
        urls.extend(hit.get("urls") or [])
        api_urls.extend(hit.get("api_urls") or [])
        hosts.extend(hit.get("hosts") or [])
        oos_hosts.extend(hit.get("oos_hosts") or [])

    def uniq(items: list[str]) -> list[str]:
        return list(dict.fromkeys(x for x in items if x))

    return {
        "urls": uniq(urls),
        "api_urls": uniq(api_urls),
        "hosts": uniq(hosts),
        "oos_hosts": uniq(oos_hosts)[:100],
        "sources": len(parsed.get("sources") or []),
        "sources_with_content": len(parsed.get("sources_content") or []),
    }


def map_allowed(map_url: str, js_url: str, roots: list[str]) -> bool:
    if map_url.startswith("data:"):
        return True
    mh = host_of(map_url)
    if not mh or "." not in mh:
        return False
    if not in_scope(host_of(js_url), roots):
        return False
    return in_scope(mh, roots)
