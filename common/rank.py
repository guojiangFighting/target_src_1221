#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""主机/URL 价值排序与配额截断。"""
from __future__ import annotations

from urllib.parse import urlsplit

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
)

HIGH_LABELS = {
    "admin",
    "api",
    "login",
    "sso",
    "auth",
    "vpn",
    "oa",
    "git",
    "gitlab",
    "jenkins",
    "ci",
    "grafana",
    "kibana",
    "nacos",
    "apollo",
    "gateway",
    "portal",
    "console",
    "manage",
    "dashboard",
    "openapi",
}


def host_score(host: str, url_hosts: set[str], new_hosts: set[str] | None = None) -> int:
    h = (host or "").lower().rstrip(".")
    score = 0
    if h in url_hosts:
        score += 80
    label = h.split(".")[0]
    if label in HIGH_LABELS:
        score += 50
    if new_hosts and h in new_hosts:
        score += 30
    if label in ("www", "mail"):
        score += 5
    return score


def rank_hosts(
    hosts: list[str],
    url_hosts: set[str] | None = None,
    new_hosts: set[str] | None = None,
) -> list[str]:
    uh = url_hosts or set()
    uniq = list(dict.fromkeys(h.lower().rstrip(".") for h in hosts if h))
    return sorted(uniq, key=lambda h: (-host_score(h, uh, new_hosts), h))


def is_static_url(url: str) -> bool:
    try:
        path = (urlsplit(url).path or "").lower()
    except Exception:  # noqa: BLE001
        return False
    return path.endswith(STATIC_EXT)


def url_score(url: str) -> int:
    try:
        p = urlsplit(url)
    except Exception:  # noqa: BLE001
        return 0
    path = (p.path or "/").lower()
    score = 0
    if path not in ("", "/"):
        score += 40
        score += min(12, path.count("/"))
    else:
        score += 25  # 首页仍保留探测价值
    host = (p.hostname or "").lower()
    label = host.split(".")[0] if host else ""
    if label in HIGH_LABELS:
        score += 30
    if any(tok in path for tok in ("/api", "/login", "/admin", "/sso", "/oauth", "/graphql", "/swagger", "/gateway", "/openapi")):
        score += 35
    if is_static_url(url):
        score -= 80
    if p.scheme == "https":
        score += 2
    # 缓存戳查询不加权，避免同一静态资源占满配额
    if p.query and not is_static_url(url):
        score += 3
    return score


def canonical_pool_url(url: str) -> str:
    """配额去重：同一 host+path 只留一条，丢掉签名/缓存戳查询。"""
    try:
        p = urlsplit(url)
    except Exception:  # noqa: BLE001
        return url
    path = p.path or "/"
    scheme = (p.scheme or "https").lower()
    netloc = p.netloc.lower()
    return f"{scheme}://{netloc}{path}"


def unique_pool_urls(urls: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for u in urls:
        key = canonical_pool_url(u)
        if key in seen:
            continue
        seen.add(key)
        out.append(key)
    return out


def rank_urls(urls: list[str]) -> list[str]:
    uniq = unique_pool_urls(urls)
    return sorted(uniq, key=lambda u: (-url_score(u), u))


def cap_ranked(items: list[str], cap: int) -> tuple[list[str], list[str]]:
    if cap <= 0 or len(items) <= cap:
        return items, []
    return items[:cap], items[cap:]
