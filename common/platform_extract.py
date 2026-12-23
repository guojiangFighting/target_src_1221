#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""从协作平台公开文本中抽取范围内主机/URL，并识别疑似泄露位置。"""
from __future__ import annotations

import json
import re
from typing import Any, Iterable
from urllib.parse import urlsplit

from common.assets import normalize_host, normalize_url

HOST_RE = re.compile(
    r"(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b"
)
ABS_URL_RE = re.compile(r"""(?i)\bhttps?://[^\s"'`<>\\]+""")
APIFOX_RE = re.compile(r"(?i)\bhttps?://[a-z0-9.-]+\.apifox\.cn(?:/[^\s\"'`<>\\]*)?")
DOC_URL_RE = re.compile(
    r"(?i)\bhttps?://(?:"
    r"[a-z0-9.-]+\.apifox\.cn|"
    r"[a-z0-9.-]+\.apifox\.com|"
    r"docs\.apipost\.cn|"
    r"docs\.apipost\.net|"
    r"console-docs\.apipost\.cn|"
    r"doc\.apipost\.cn|"
    r"(?:www\.)?showdoc\.com\.cn|"
    r"(?:www\.)?showdoc\.cc|"
    r"(?:www\.)?eolink\.com|"
    r"apihub\.eolink\.com|"
    r"[a-z0-9.-]+\.stoplight\.io|"
    r"[a-z0-9.-]+\.readme\.io|"
    r"[a-z0-9.-]+\.readme\.com"
    r")(?:/[^\s\"'`<>\\]*)?"
)
DOC_SOURCE_SUFFIXES = (
    ("apifox", ("apifox.cn", "apifox.com")),
    ("apipost", ("apipost.cn", "apipost.net")),
    ("showdoc", ("showdoc.com.cn", "showdoc.cc")),
    ("eolink", ("eolink.com",)),
    ("stoplight", ("stoplight.io",)),
    ("readme", ("readme.io", "readme.com")),
)

NOISE_SUFFIXES = (
    "github.com",
    "githubusercontent.com",
    "github.io",
    "gitee.com",
    "gitlab.com",
    "postman.com",
    "postman.co",
    "swagger.io",
    "swaggerhub.com",
    "smartbear.com",
    "apifox.cn",
    "apifox.com",
    "apipost.cn",
    "apipost.net",
    "showdoc.com.cn",
    "showdoc.cc",
    "eolink.com",
    "stoplight.io",
    "readme.io",
    "readme.com",
    "grep.app",
    "sourcegraph.com",
    "gitcode.com",
    "atomgit.com",
    "localhost",
    "local",
    "internal",
    "example.com",
    "example.org",
    "example.net",
    "w3.org",
    "schema.org",
    "googleapis.com",
    "gstatic.com",
    "cloudflare.com",
    "jquery.com",
    "npmjs.com",
)
FILE_EXTS = {
    "java", "json", "jpg", "jpeg", "png", "gif", "svg", "webp", "ico",
    "js", "mjs", "ts", "tsx", "jsx", "vue", "css", "scss", "html", "htm",
    "xml", "yml", "yaml", "md", "txt", "pdf", "zip", "gz", "jar", "class",
    "py", "go", "rb", "php", "cs", "cpp", "h", "properties", "gradle",
    "lock", "map", "woff", "ttf", "eot", "mp4", "mp3", "wasm",
}
PLACEHOLDER_HOSTS = {
    "your-domain.com",
    "yourdomain.com",
    "domain.com",
    "hostname.com",
    "api.example.com",
    "www.example.com",
}
LEAK_HINTS = (
    ("bearer", re.compile(r"(?i)authorization['\"]?\s*[:=]\s*['\"]?bearer\s+[A-Za-z0-9._\-]{12,}")),
    ("aws_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY-----")),
    ("assignment", re.compile(r"(?i)\b(?:api[_-]?key|secret|token|password|passwd)\b\s*[:=]\s*['\"][^'\"]{8,}['\"]")),
)


def clean_candidate_host(raw: str) -> str | None:
    s = (raw or "").strip().lower()
    if not s:
        return None
    s = s.lstrip(".")
    if s.startswith("252f"):
        s = s[4:]
    elif s.startswith("2f") and "." in s[2:]:
        s = s[2:]
    s = s.strip(".")
    return normalize_host(s)


def host_in_scope(host: str, roots: Iterable[str]) -> bool:
    h = (host or "").strip().lower().rstrip(".")
    if not h:
        return False
    for raw in roots:
        root = (raw or "").strip().lower().rstrip(".")
        if not root:
            continue
        if h == root or h.endswith("." + root):
            return True
    return False


def is_noise_host(host: str) -> bool:
    h = (host or "").strip().lower().rstrip(".")
    if not h or h in PLACEHOLDER_HOSTS:
        return True
    if h.endswith(".local") or h.endswith(".internal") or h.endswith(".localhost"):
        return True
    last = h.rsplit(".", 1)[-1]
    if last in FILE_EXTS:
        return True
    for suffix in NOISE_SUFFIXES:
        if h == suffix or h.endswith("." + suffix):
            return True
    return False


def extract_hosts(text: str) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    blob = text or ""
    for raw in HOST_RE.findall(blob):
        host = clean_candidate_host(raw)
        if host and host not in seen:
            seen.add(host)
            found.append(host)
    for raw in ABS_URL_RE.findall(blob):
        host = clean_candidate_host(raw)
        if host and host not in seen:
            seen.add(host)
            found.append(host)
    return found


def extract_urls(text: str) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    for raw in ABS_URL_RE.findall(text or ""):
        url = normalize_url(raw.rstrip(").,;]}>'\" "))
        if url and url not in seen:
            seen.add(url)
            found.append(url)
    return found


def extract_doc_urls(text: str) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    for raw in DOC_URL_RE.findall(text or ""):
        url = normalize_url(raw.rstrip(").,;]}>'\" "))
        if url and url not in seen:
            seen.add(url)
            found.append(url)
    return found


def extract_apifox_urls(text: str) -> list[str]:
    return [url for url in extract_doc_urls(text) if doc_source_of(url) == "apifox"]


def doc_source_of(url: str) -> str:
    host = url_host(url) or ""
    for source, suffixes in DOC_SOURCE_SUFFIXES:
        for suffix in suffixes:
            if host == suffix or host.endswith("." + suffix):
                return source
    return "docs"


def swaggerhub_url_allowed(url: str) -> bool:
    host = url_host(url) or ""
    return host == "swaggerhub.com" or host.endswith(".swaggerhub.com")


def strip_html(text: str) -> str:
    blob = re.sub(r"(?is)<script[^>]*>.*?</script>", " ", text or "")
    blob = re.sub(r"(?is)<style[^>]*>.*?</style>", " ", blob)
    blob = re.sub(r"(?s)<[^>]+>", " ", blob)
    return re.sub(r"\s+", " ", blob)


def parse_sourcegraph_stream(body: str) -> list[dict[str, str]]:
    matches: list[dict[str, str]] = []
    event = ""
    for raw in (body or "").splitlines():
        line = raw.rstrip("\r")
        if line.startswith("event:"):
            event = line.split(":", 1)[1].strip()
            continue
        if not line.startswith("data:") or event != "matches":
            continue
        try:
            payload = json.loads(line.split(":", 1)[1].strip())
        except json.JSONDecodeError:
            continue
        rows = payload if isinstance(payload, list) else []
        for item in rows:
            if not isinstance(item, dict):
                continue
            repo = str(item.get("repository") or "")
            path = str(item.get("path") or "")
            chunks: list[str] = []
            for hunk in item.get("lineMatches") or []:
                if isinstance(hunk, dict) and hunk.get("line"):
                    chunks.append(str(hunk["line"]))
            for hunk in item.get("hunks") or []:
                if isinstance(hunk, dict):
                    chunks.append(str(hunk.get("content") or hunk.get("text") or ""))
            matches.append(
                {
                    "repository": repo,
                    "path": path,
                    "text": "\n".join(x for x in chunks if x),
                }
            )
    return matches


def classify_finding(
    host: str,
    roots: Iterable[str],
) -> str:
    if host_in_scope(host, roots):
        return "in_scope"
    if is_noise_host(host):
        return "noise"
    return "out_of_scope"


def filter_scoped(
    hosts: Iterable[str],
    urls: Iterable[str],
    roots: Iterable[str],
) -> dict[str, list[Any]]:
    kept_hosts: list[str] = []
    kept_urls: list[str] = []
    rejected: list[dict[str, str]] = []
    seen_h: set[str] = set()
    seen_u: set[str] = set()
    root_list = [str(x).strip().lower().rstrip(".") for x in roots if str(x).strip()]
    for raw in hosts:
        host = clean_candidate_host(str(raw))
        if not host:
            continue
        verdict = classify_finding(host, root_list)
        if verdict != "in_scope":
            rejected.append({"kind": "host", "value": host, "reason": verdict})
            continue
        if host not in seen_h:
            seen_h.add(host)
            kept_hosts.append(host)
    for raw in urls:
        url = normalize_url(str(raw))
        if not url:
            continue
        host = clean_candidate_host(url)
        if not host:
            continue
        verdict = classify_finding(host, root_list)
        if verdict != "in_scope":
            rejected.append({"kind": "url", "value": url, "reason": verdict})
            continue
        if url not in seen_u:
            seen_u.add(url)
            kept_urls.append(url)
        if host not in seen_h:
            seen_h.add(host)
            kept_hosts.append(host)
    return {"hosts": kept_hosts, "urls": kept_urls, "rejected": rejected}


def leak_hints(text: str) -> list[str]:
    blob = text or ""
    hits: list[str] = []
    for name, pattern in LEAK_HINTS:
        if pattern.search(blob):
            hits.append(name)
    return hits


def company_hit_has_scope(text: str, roots: Iterable[str]) -> bool:
    scoped = filter_scoped(extract_hosts(text), extract_urls(text), roots)
    return bool(scoped["hosts"] or scoped["urls"])


def walk_json_strings(obj: Any) -> Iterable[str]:
    if isinstance(obj, str):
        yield obj
        return
    if isinstance(obj, dict):
        for v in obj.values():
            yield from walk_json_strings(v)
        return
    if isinstance(obj, list):
        for v in obj:
            yield from walk_json_strings(v)


def extract_from_json(obj: Any) -> tuple[list[str], list[str], str]:
    chunks = list(walk_json_strings(obj))
    blob = "\n".join(chunks)
    return extract_hosts(blob), extract_urls(blob), blob


def github_raw_url(html_url: str) -> str:
    raw = (html_url or "").replace("https://github.com/", "https://raw.githubusercontent.com/")
    return raw.replace("/blob/", "/")


def swaggerhub_spec_urls(payload: Any) -> list[str]:
    urls: list[str] = []
    if not isinstance(payload, dict):
        return urls
    for api in payload.get("apis") or []:
        if not isinstance(api, dict):
            continue
        for prop in api.get("properties") or []:
            if not isinstance(prop, dict):
                continue
            if str(prop.get("type") or "") in {"Swagger", "X-Swagger-URL", "X-API-URL"}:
                url = str(prop.get("url") or "").strip()
                if url and swaggerhub_url_allowed(url):
                    urls.append(url)
    return list(dict.fromkeys(urls))


def openapi_hosts_and_urls(spec: Any) -> tuple[list[str], list[str]]:
    hosts: list[str] = []
    urls: list[str] = []
    if not isinstance(spec, dict):
        return hosts, urls
    servers = spec.get("servers") or []
    if isinstance(servers, list):
        for item in servers:
            if isinstance(item, dict) and item.get("url"):
                urls.append(str(item["url"]))
    host = spec.get("host")
    base = spec.get("basePath") or ""
    schemes = spec.get("schemes") or ["https"]
    if host:
        scheme = schemes[0] if isinstance(schemes, list) and schemes else "https"
        urls.append(f"{scheme}://{host}{base}")
    paths = spec.get("paths") or {}
    prefixes = list(urls)
    if isinstance(paths, dict):
        extra = 0
        for path in paths:
            if not (isinstance(path, str) and path.startswith("/")):
                continue
            for prefix in prefixes:
                urls.append(prefix.rstrip("/") + path)
                extra += 1
                if extra >= 400:
                    break
            if extra >= 400:
                break
    blob_hosts, blob_urls, _ = extract_from_json(spec)
    hosts.extend(blob_hosts)
    urls.extend(blob_urls)
    return hosts, urls


def dump_jsonl(rows: Iterable[dict[str, Any]]) -> str:
    lines = [json.dumps(row, ensure_ascii=False) for row in rows]
    return "\n".join(lines) + ("\n" if lines else "")


def url_host(url: str) -> str | None:
    try:
        return clean_candidate_host(urlsplit(url).hostname or "")
    except Exception:  # noqa: BLE001
        return None
