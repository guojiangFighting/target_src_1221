#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""从 HTML/JS 抽取接口 URL 与隐藏域名，供步骤 3b 回灌探测。"""
from __future__ import annotations

import gzip
import io
import re
import ssl
import urllib.error
import urllib.request
import zlib
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urljoin, urlparse, urlunparse

USER_AGENT = "src-targetsGet-js-extract/1.0 (+authorized asset recon)"
MAX_BODY = 2_000_000

ABS_URL_RE = re.compile(r"""(?i)\bhttps?://[^\s"'`<>\\]+""")
PROTO_REL_RE = re.compile(r"""(?i)(?<!:)//(?:[a-z0-9-]+\.)+[a-z]{2,24}(?::\d+)?(?:/[^\s"'`<>\\]*)?""")
QUOTED_RE = re.compile(r"""['"`]([^'"`]{1,240})['"`]""")
HOST_RE = re.compile(
    r"""(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b"""
)
SCRIPT_SRC_RE = re.compile(
    r"""(?is)<script[^>]+src\s*=\s*['"]([^'"]+)['"]"""
)
LINK_JS_RE = re.compile(
    r"""(?is)<link[^>]+href\s*=\s*['"]([^'"]+\.js(?:\?[^'"]*)?)['"]"""
)

STATIC_EXT = (
    ".css",
    ".js",
    ".map",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".ico",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".webp",
    ".mp4",
    ".pdf",
    ".zip",
)
BAD_HOST_SUFFIX = {".js", ".css", ".map", ".png", ".jpg", ".json", ".html", ".htm"}
API_HINTS = (
    "/api",
    "/v1/",
    "/v2/",
    "/v3/",
    "/gateway",
    "/openapi",
    "/graphql",
    "/rest/",
    "/ajax",
    "/oauth",
    "/sso",
    "/admin",
    "/login",
    "/auth",
    "/rpc",
    "/gql",
)
SAFE_URL_RE = re.compile(r"^https?://[A-Za-z0-9._~:/?#\[\]@!$&'*+,;=%-]+$")
PATH_SEG_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._-]{0,60}$")
MIME_PATHS = {
    "/text/javascript",
    "/application/javascript",
    "/application/json",
    "/application/x-www-form-urlencoded",
    "/image/x-icon",
    "/image/webp",
    "/text/css",
    "/text/html",
    "/text/plain",
    "/multipart/form-data",
}
SOURCE_PREFIXES = ("/src/", "/node_modules/", "/webpack/")
NON_API_EXT = (".html", ".htm", ".shtml", ".vue", ".swf", ".map")
VENDOR_JS = ("jquery", "html5shiv", "bootstrap.min", "vue.min", "react.production", "polyfill")
APP_JS = ("app.", "main.", "chunk", "index.", "runtime", "bundle")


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


def in_scope(host: str | None, roots: list[str]) -> bool:
    if not host:
        return False
    if not roots:
        return True
    h = host.lower().rstrip(".")
    for r in roots:
        rr = r.lower().rstrip(".")
        if h == rr or h.endswith("." + rr):
            return True
    return False


def sane_host(host: str | None, roots: list[str]) -> bool:
    if not host or not in_scope(host, roots):
        return False
    h = host.lower().rstrip(".")
    if len(h) > 80 or h.count(".") > 6:
        return False
    if any(h.endswith(suf) for suf in BAD_HOST_SUFFIX):
        return False
    for lab in h.split("."):
        if not lab or len(lab) > 40 or lab.startswith("-") or lab.endswith("-"):
            return False
        if not re.match(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?$", lab):
            return False
    return True


def looks_static(path: str) -> bool:
    p = (path or "").split("?", 1)[0].lower()
    return p.endswith(STATIC_EXT)


def looks_api_path(path: str) -> bool:
    p = (path or "").lower()
    if not p.startswith("/"):
        return False
    if looks_static(p) or p in MIME_PATHS or p.endswith(NON_API_EXT):
        return False
    if any(p.startswith(pref) for pref in SOURCE_PREFIXES):
        return False
    first = p.split("/")[1] if p.count("/") >= 1 else ""
    if first in {"application", "text", "image", "multipart", "audio", "video", "font"}:
        return False
    if any(h in p for h in API_HINTS):
        return True
    parts = [x for x in p.split("/") if x]
    if len(parts) < 2:
        return False
    return all(PATH_SEG_RE.match(seg) for seg in parts[:8])


def normalize_abs_url(raw: str, base: str | None = None) -> str | None:
    s = (raw or "").strip().strip("\\").rstrip(").,;]")
    if not s or s.startswith(("javascript:", "data:", "mailto:", "#")):
        return None
    if s.startswith("//"):
        s = "https:" + s
    if base and not re.match(r"^https?://", s, re.I):
        s = urljoin(base, s)
    if not re.match(r"^https?://", s, re.I):
        return None
    try:
        p = urlparse(s)
        if not p.hostname:
            return None
        host = p.hostname.lower()
        netloc = host
        if p.port and not ((p.scheme == "http" and p.port == 80) or (p.scheme == "https" and p.port == 443)):
            netloc = f"{host}:{p.port}"
        path = p.path or "/"
        nu = urlunparse((p.scheme.lower(), netloc, path, "", p.query, ""))
        if not url_is_clean(nu):
            return None
        return nu
    except Exception:
        return None


def url_is_clean(url: str) -> bool:
    if not url or not SAFE_URL_RE.match(url):
        return False
    path = (urlparse(url).path or "/").lower()
    if path in MIME_PATHS:
        return False
    if path.endswith((")", "(", ",", ";")) or "&quot" in url.lower():
        return False
    if any(ord(ch) < 32 for ch in url):
        return False
    return True


def host_of(url: str) -> str | None:
    try:
        h = urlparse(url).hostname
        return h.lower().rstrip(".") if h else None
    except Exception:
        return None


def extract_script_urls(html: str, page_url: str) -> list[str]:
    found: list[str] = []
    for rx in (SCRIPT_SRC_RE, LINK_JS_RE):
        for m in rx.finditer(html or ""):
            nu = normalize_abs_url(m.group(1), page_url)
            if nu:
                found.append(nu)
    return list(dict.fromkeys(found))


def extract_from_text(text: str, base_url: str, roots: list[str]) -> dict[str, Any]:
    """从一段 HTML/JS 抽出范围内 URL、接口路径、隐藏域。"""
    urls: list[str] = []
    api_urls: list[str] = []
    hosts: list[str] = []
    oos_hosts: list[str] = []
    blob = text or ""

    candidates: list[str] = []
    candidates.extend(ABS_URL_RE.findall(blob))
    candidates.extend(PROTO_REL_RE.findall(blob))
    for m in QUOTED_RE.finditer(blob):
        candidates.append(m.group(1))

    for raw in candidates:
        token = raw.strip()
        if not token:
            continue
        if token.startswith("/") and looks_api_path(token.split("?", 1)[0]):
            nu = normalize_abs_url(token, base_url)
        elif re.match(r"^(?:https?:)?//", token, re.I) or re.match(r"^https?://", token, re.I):
            nu = normalize_abs_url(token, base_url)
        elif re.match(r"^[a-z0-9.-]+\.[a-z]{2,}(/|$)", token, re.I):
            nu = normalize_abs_url("https://" + token, base_url)
        elif "/" in token and looks_api_path("/" + token.lstrip("./")):
            nu = normalize_abs_url("/" + token.lstrip("./"), base_url)
        else:
            nu = None
        if not nu:
            continue
        h = host_of(nu)
        if not h:
            continue
        if sane_host(h, roots) and url_is_clean(nu):
            path = urlparse(nu).path or "/"
            if looks_static(path) and not is_js_url(nu):
                hosts.append(h)
                continue
            urls.append(nu)
            hosts.append(h)
            if looks_api_path(path) and not looks_static(path):
                api_urls.append(nu)
        elif roots and not in_scope(h, roots) and "." in h:
            oos_hosts.append(h)

    for m in HOST_RE.finditer(blob):
        h = m.group(0).lower().rstrip(".")
        if sane_host(h, roots):
            hosts.append(h)
        elif "." in h and not any(h.endswith(suf) for suf in BAD_HOST_SUFFIX):
            if re.match(r"^[a-z0-9.-]+$", h) and not in_scope(h, roots):
                oos_hosts.append(h)

    def uniq(items: Iterable[str]) -> list[str]:
        return list(dict.fromkeys(x for x in items if x))

    return {
        "urls": uniq(urls),
        "api_urls": uniq(api_urls),
        "hosts": uniq(hosts),
        "oos_hosts": uniq(oos_hosts),
    }


def fetch_bytes(url: str, timeout: float = 12.0, max_body: int = MAX_BODY) -> tuple[bytes, str]:
    last_err = "fetch failed"
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
    for opener in _openers():
        try:
            with opener.open(req, timeout=timeout) as resp:
                ctype = str(resp.headers.get("Content-Type") or "")
                data = resp.read(max_body + 1)
                if len(data) > max_body:
                    data = data[:max_body]
                return data, ctype
        except Exception as exc:  # noqa: BLE001
            last_err = str(exc)[:200]
            continue
    raise urllib.error.URLError(last_err)


def _inflate(data: bytes) -> bytes:
    if data.startswith(b"\x1f\x8b"):
        try:
            return gzip.decompress(data)
        except Exception:  # noqa: BLE001
            try:
                return gzip.GzipFile(fileobj=io.BytesIO(data)).read()
            except Exception:  # noqa: BLE001
                return data
    if len(data) >= 2 and data[0] == 0x78 and data[1] in {0x01, 0x5E, 0x9C, 0xDA}:
        try:
            return zlib.decompress(data)
        except Exception:  # noqa: BLE001
            return data
    return data


def decode_body(data: bytes) -> str:
    if not data:
        return ""
    data = _inflate(data)
    sample = data[:4096]
    if b"\x00" in sample:
        return ""
    # 压缩包/图片不当 JS 解析
    if sample.startswith((b"\x89PNG", b"GIF8", b"\xff\xd8\xff", b"PK\x03\x04", b"%PDF")):
        return ""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        try:
            text = data.decode("gb18030")
        except UnicodeDecodeError:
            return ""
    if not text:
        return ""
    bad = sum(1 for ch in text[:4000] if ord(ch) < 9 or (13 < ord(ch) < 32))
    if bad > 8:
        return ""
    return text


def is_js_url(url: str) -> bool:
    path = (urlparse(url).path or "").lower()
    return path.endswith(".js") or ".js?" in (url.lower())


def js_fetch_rank(url: str) -> tuple[int, str]:
    u = url.lower()
    score = 0
    if any(tok in u for tok in APP_JS):
        score += 20
    if any(tok in u for tok in VENDOR_JS):
        score -= 40
    if looks_static(urlparse(url).path or "") and not is_js_url(url):
        score -= 10
    return (-score, url)


def pick_js_urls(urls: Iterable[str], limit: int) -> list[str]:
    js = [u for u in urls if u and is_js_url(u)]
    ranked = sorted(dict.fromkeys(js), key=js_fetch_rank)
    return ranked[: max(0, limit)]


def pick_html_seeds(hosts: Iterable[str], urls: Iterable[str], limit: int) -> list[str]:
    seeds: list[str] = []
    skip_ext = (".apk", ".ipa", ".txt", ".json", ".xml", ".pdf", ".zip")
    for u in urls:
        path = (urlparse(u).path or "").lower() if "://" in u else ""
        if not u or is_js_url(u) or looks_static(path) or path.endswith(skip_ext):
            continue
        if path.rstrip("/").endswith("robots.txt") or "/.well-known/" in path:
            continue
        seeds.append(u if "://" in u else f"https://{u}/")
    for h in hosts:
        h = (h or "").strip().lower()
        if h:
            seeds.append(f"https://{h}/")
    # 业务主机优先
    def rank(u: str) -> tuple[int, str]:
        host = host_of(u) or ""
        label = host.split(".")[0]
        score = 0
        if label in {"api", "admin", "sso", "open", "gateway", "m", "app"}:
            score += 20
        if any(x in host for x in (".stg.", "-stg", ".dev.", "-dev", "pre.", "uat.")):
            score += 15
        return (-score, u)

    return sorted(dict.fromkeys(seeds), key=rank)[: max(0, limit)]


def run_js_extract(
    *,
    roots: list[str],
    urls: list[str],
    hosts: list[str],
    max_js: int = 120,
    max_html: int = 60,
    workers: int = 6,
    timeout: float = 12.0,
) -> dict[str, Any]:
    html_seeds = pick_html_seeds(hosts, urls, max_html)
    js_queue = pick_js_urls(urls, max_js)
    fetched_html = 0
    fetched_js = 0
    errors: list[str] = []
    found_urls: list[str] = []
    found_api: list[str] = []
    found_hosts: list[str] = []
    oos_hosts: list[str] = []
    discovered_js: list[str] = []

    def pull(url: str) -> tuple[str, str, str]:
        data, ctype = fetch_bytes(url, timeout=timeout)
        return url, decode_body(data), ctype

    # 先抓 HTML，补 script src
    if html_seeds:
        with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
            futs = {pool.submit(pull, u): u for u in html_seeds}
            for fut in as_completed(futs):
                src = futs[fut]
                try:
                    page, text, _ctype = fut.result()
                except Exception as exc:  # noqa: BLE001
                    errors.append(f"html {src}: {exc}"[:180])
                    continue
                if not text:
                    errors.append(f"html {src}: empty_or_binary")
                    continue
                fetched_html += 1
                discovered_js.extend(extract_script_urls(text, page))
                hit = extract_from_text(text, page, roots)
                found_urls.extend(hit["urls"])
                found_api.extend(hit["api_urls"])
                found_hosts.extend(hit["hosts"])
                oos_hosts.extend(hit["oos_hosts"])

    js_targets = pick_js_urls(list(js_queue) + discovered_js, max_js)
    if js_targets:
        with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
            futs = {pool.submit(pull, u): u for u in js_targets}
            for fut in as_completed(futs):
                src = futs[fut]
                try:
                    page, text, ctype = fut.result()
                except Exception as exc:  # noqa: BLE001
                    errors.append(f"js {src}: {exc}"[:180])
                    continue
                if not text:
                    errors.append(f"js {src}: empty_or_binary")
                    continue
                if "html" in (ctype or "").lower() and "<html" in text[:200].lower():
                    discovered_js.extend(extract_script_urls(text, page))
                fetched_js += 1
                hit = extract_from_text(text, page, roots)
                found_urls.extend(hit["urls"])
                found_api.extend(hit["api_urls"])
                found_hosts.extend(hit["hosts"])
                oos_hosts.extend(hit["oos_hosts"])

    def uniq(items: list[str]) -> list[str]:
        return list(dict.fromkeys(items))

    status = "ok"
    if (html_seeds or js_targets) and fetched_html + fetched_js == 0:
        status = "degraded"
    elif errors and fetched_html + fetched_js < max(1, (len(html_seeds) + len(js_targets)) // 5):
        status = "degraded"

    return {
        "status": status,
        "html_seeds": len(html_seeds),
        "js_targets": len(js_targets),
        "fetched_html": fetched_html,
        "fetched_js": fetched_js,
        "urls": uniq(found_urls),
        "api_urls": uniq(found_api),
        "hosts": uniq(found_hosts),
        "oos_hosts": uniq(oos_hosts)[:200],
        "errors": errors[:40],
        "discovered_js": uniq(discovered_js)[: max_js],
    }


def write_js_outputs(outdir: Path, result: dict[str, Any]) -> None:
    outdir.mkdir(parents=True, exist_ok=True)
    (outdir / "js_urls.txt").write_text(
        "\n".join(result.get("urls") or []) + ("\n" if result.get("urls") else ""),
        encoding="utf-8",
    )
    (outdir / "js_api_urls.txt").write_text(
        "\n".join(result.get("api_urls") or []) + ("\n" if result.get("api_urls") else ""),
        encoding="utf-8",
    )
    (outdir / "js_hosts.txt").write_text(
        "\n".join(result.get("hosts") or []) + ("\n" if result.get("hosts") else ""),
        encoding="utf-8",
    )
