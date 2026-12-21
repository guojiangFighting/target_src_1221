#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""HTTP 探活、分桶与站点质量：WAF/泛响应去噪，主机名关键词只作疑似。"""
from __future__ import annotations

import hashlib
import re
from typing import Any
from urllib.parse import urlparse

ADMIN_RE = re.compile(
    r"admin|manage|console|dashboard|jenkins|grafana|kibana|phpmyadmin|nacos|apollo|rancher|k8s|kubernetes",
    re.I,
)
LOGIN_RE = re.compile(r"login|signin|sign-in|auth|sso|oauth|passport|\bcas\b", re.I)
LOGIN_PATH_RE = re.compile(r"login|signin|sign-in|sso|oauth|passport", re.I)
CMS_TECH = re.compile(
    r"wordpress|drupal|joomla|magento|shopify|typo3|discuz|dedecms|thinkphp|laravel|spring|struts|tomcat|weblogic|jboss|exchange|owa|sharepoint",
    re.I,
)
API_RE = re.compile(r"\bapi\b|graphql|swagger|openapi|/v\d+/", re.I)
WAF_TITLE_RE = re.compile(
    r"attention required|just a moment|access denied|request blocked|forbidden|cloudflare|waf",
    re.I,
)
WAF_SERVER_RE = re.compile(r"cloudflare|yunjiasu|wangsu|akamai.?ghost", re.I)

# Cloudflare 拦截页常见极短正文
WAF_SMALL_BODIES = {16, 17, 18}

QUALITY_VERSION = "site-quality-v1"
VISIBLE_QUALITY_STATES = frozenset({"active", "restricted", "spa_shell", "transient_block"})
HIDDEN_QUALITY_STATES = frozenset(
    {"soft_404", "placeholder", "redirect_alias", "protocol_error", "waf", "catchall", "evidence_only"}
)

SOFT_404_TITLE_PATTERNS = (
    re.compile(r"访问的页面不存在", re.I),
    re.compile(r"(?:页面|网页|资源).{0,16}(?:不存在|未找到)", re.I),
    re.compile(r"(?:page|resource).{0,16}(?:not\s+found|missing)", re.I),
    re.compile(r"\b404\b.{0,12}not\s+found", re.I),
    re.compile(r"^\s*(?:404\s+)?not\s+found\s*$", re.I),
    re.compile(r"^\s*未找到\s*$", re.I),
    re.compile(r"没有找到站点", re.I),
)

PLACEHOLDER_TITLE_MARKERS = (
    "welcome to nginx",
    "welcome to openresty",
    "welcome to tengine",
    "welcome to centos",
    "apache http server test page",
    "test page for the nginx http",
    "apache2 ubuntu default page",
    "iis windows server",
)

GENERIC_REDIRECT_TITLES = frozenset(
    {
        "301 moved permanently",
        "302 found",
        "302 moved temporarily",
        "303 see other",
        "307 temporary redirect",
        "308 permanent redirect",
    }
)

GENERIC_LOADING_TITLES = frozenset(
    {
        "loading",
        "loading...",
        "please wait",
        "please wait...",
        "redirecting",
        "redirecting...",
        "加载中",
        "加载中...",
        "页面加载中",
        "正在加载",
        "跳转中",
    }
)

SPA_TECH_MARKERS = (
    "vue",
    "react",
    "angular",
    "next.js",
    "nextjs",
    "nuxt",
    "svelte",
    "webpack",
    "vite",
)

RESTRICTED_STATUS = {401, 403}
TRANSIENT_STATUS = {408, 418, 425, 429, 500, 501, 502, 503, 504}
NOT_FOUND_STATUS = {404, 410}
PROTOCOL_ERROR_STATUS = {400, 405, 411, 413, 414, 415, 421}

QUALITY_LABELS = {
    "active": "可测",
    "restricted": "需认证",
    "spa_shell": "前端壳",
    "transient_block": "暂时失败",
    "soft_404": "软404",
    "placeholder": "占位页",
    "redirect_alias": "跳转别名",
    "protocol_error": "协议错误",
    "waf": "拦截页",
    "catchall": "泛响应",
    "evidence_only": "仅证据",
}


def _status(row: dict[str, Any]) -> int | None:
    raw = row.get("status_code") or row.get("status-code") or row.get("status")
    try:
        return int(raw)
    except (TypeError, ValueError):
        return None


def _len(row: dict[str, Any]) -> int | None:
    raw = row.get("content_length") or row.get("content-length")
    try:
        return int(raw)
    except (TypeError, ValueError):
        return None


def _title(row: dict[str, Any]) -> str:
    return str(row.get("title") or "").strip()


def _techs(row: dict[str, Any]) -> list[str]:
    techs = row.get("tech") or row.get("technologies") or []
    if isinstance(techs, str):
        return [x.strip() for x in techs.split(",") if x.strip()]
    if isinstance(techs, list):
        return [str(x) for x in techs]
    return []


def body_fingerprint(row: dict[str, Any]) -> str:
    body = str(row.get("body") or row.get("raw") or "")[:4000]
    title = str(row.get("title") or "")
    status = _status(row)
    clen = _len(row)
    blob = f"{status}|{clen}|{title}|{body}"
    return hashlib.sha1(blob.encode("utf-8", "replace")).hexdigest()[:16]


def is_waf_or_block(row: dict[str, Any]) -> bool:
    status = _status(row)
    title = str(row.get("title") or "")
    server = str(row.get("webserver") or row.get("server") or "")
    clen = _len(row)
    techs = row.get("tech") or []
    tech_s = ",".join(str(x) for x in techs) if isinstance(techs, list) else str(techs)
    if status == 409 and (clen in WAF_SMALL_BODIES or clen is None or clen < 64):
        return True
    if WAF_TITLE_RE.search(title) and status in (403, 409, 410, 503, 429, 418):
        return True
    if re.search(r"web应用防火墙|waf", title, re.I):
        return True
    if WAF_SERVER_RE.search(server) and status in (403, 409, 503) and (clen or 0) < 800:
        return True
    if re.search(r"cloudflare", tech_s, re.I) and status in (403, 409) and (clen or 0) < 800:
        return True
    return False


def looks_like_soft_404_title(title: str) -> bool:
    text = (title or "").strip()
    if not text:
        return False
    return any(p.search(text) for p in SOFT_404_TITLE_PATTERNS)


def looks_like_placeholder_title(title: str) -> bool:
    text = (title or "").strip().lower()
    if not text:
        return False
    return any(marker in text for marker in PLACEHOLDER_TITLE_MARKERS)


def looks_like_redirect_alias_title(title: str) -> bool:
    return (title or "").strip().lower() in GENERIC_REDIRECT_TITLES


def looks_like_spa_shell(row: dict[str, Any]) -> bool:
    title = _title(row).lower()
    tech_s = ",".join(_techs(row)).lower()
    spa_tech = any(marker in tech_s for marker in SPA_TECH_MARKERS)
    if not spa_tech:
        return False
    if not title or title in GENERIC_LOADING_TITLES:
        return True
    return False


def classify_quality(row: dict[str, Any]) -> dict[str, Any]:
    """给单条探测结果打质量层。原始证据保留，主表默认只展示可见状态。"""
    status = _status(row)
    title = _title(row)
    bucket = str(row.get("bucket") or "")

    def result(state: str, reason: str) -> dict[str, Any]:
        visible = state in VISIBLE_QUALITY_STATES
        return {
            "quality_state": state,
            "quality_reason": reason,
            "quality_label": QUALITY_LABELS.get(state, state),
            "display_eligible": visible,
            "quality_version": QUALITY_VERSION,
        }

    if row.get("failed") or not status:
        return result("evidence_only", "probe_failed_or_no_status")
    if bucket == "waf" or is_waf_or_block(row):
        return result("waf", "waf_or_block_page")
    if bucket == "catchall" or row.get("catchall"):
        return result("catchall", "catchall_response")
    if status in RESTRICTED_STATUS:
        return result("restricted", f"status_{status}")
    if status in TRANSIENT_STATUS:
        return result("transient_block", f"status_{status}")
    if status in NOT_FOUND_STATUS:
        return result("soft_404", f"status_{status}")
    if status in PROTOCOL_ERROR_STATUS:
        return result("protocol_error", f"status_{status}")
    if status in (204, 205):
        return result("placeholder", "empty_http_response")
    if looks_like_soft_404_title(title):
        return result("soft_404", "soft_404_title")
    if looks_like_placeholder_title(title):
        return result("placeholder", "placeholder_title")
    if looks_like_redirect_alias_title(title):
        return result("redirect_alias", "generic_redirect_title")
    if looks_like_spa_shell(row):
        return result("spa_shell", "spa_shell_low_title")
    return result("active", "informative_response")


def apply_quality(row: dict[str, Any]) -> dict[str, Any]:
    row.update(classify_quality(row))
    return row


def is_display_eligible(row: dict[str, Any]) -> bool:
    if "display_eligible" in row and row.get("quality_state"):
        return bool(row.get("display_eligible"))
    return bool(classify_quality(row).get("display_eligible"))


def is_confirmed_live(row: dict[str, Any]) -> bool:
    if row.get("failed"):
        return False
    status = _status(row)
    if not status:
        return False
    if is_waf_or_block(row):
        return False
    # 404/410 有响应但不算有效业务存活
    if status in (404, 410):
        return False
    title = _title(row)
    if looks_like_soft_404_title(title) or looks_like_placeholder_title(title):
        return False
    if looks_like_redirect_alias_title(title):
        return False
    return 100 <= status < 500


def classify_bucket(row: dict[str, Any]) -> tuple[str, list[str], str]:
    """返回 bucket, reasons, confidence(confirmed|candidate)."""
    url = str(row.get("url") or row.get("input") or "")
    title = str(row.get("title") or "")
    status = _status(row)
    server = str(row.get("webserver") or row.get("server") or "")
    techs = row.get("tech") or []
    if not isinstance(techs, list):
        techs = [str(techs)]
    tech_s = ",".join(str(x) for x in techs)
    host = urlparse(url).hostname or ""
    reasons: list[str] = []

    if is_waf_or_block(row):
        return "waf", ["waf_or_block_page"], "candidate"
    if status in (401, 403):
        return "auth_wall", [f"status_{status}"], "confirmed"
    if CMS_TECH.search(tech_s) or CMS_TECH.search(title):
        return "cms", ["tech_or_title_cms"], "confirmed"
    path = urlparse(url).path or "/"
    path_l = path.lower()
    noisy_path = path_l.endswith(("/robots.txt", "/favicon.ico", "/sitemap.xml")) or "/.well-known/" in path_l
    if LOGIN_PATH_RE.search(path) and not noisy_path:
        return "login", ["login_path"], "confirmed"
    if LOGIN_RE.search(title) and not noisy_path and (path in ("", "/") or LOGIN_PATH_RE.search(path)):
        return "login", ["login_title"], "confirmed"
    if API_RE.search(url) or API_RE.search(title) or re.search(r"swagger|openapi|graphql", tech_s, re.I):
        return "api", ["api_signal"], "confirmed"
    if ADMIN_RE.search(title) or ADMIN_RE.search(tech_s):
        return "admin", ["admin_title_or_tech"], "confirmed"

    # 主机名关键词只标疑似，不抬成确认 admin/login
    if ADMIN_RE.search(host):
        reasons.append("hostname_admin_candidate")
        return "admin_candidate", reasons, "candidate"
    if LOGIN_RE.search(host):
        reasons.append("hostname_login_candidate")
        return "login_candidate", reasons, "candidate"
    if not techs:
        return "unknown_tech", ["no_tech_detect"], "confirmed"
    return "other", reasons or ["default"], "confirmed"


def mark_catchall(rows: list[dict[str, Any]], min_share: float = 0.45) -> list[dict[str, Any]]:
    """同一 host 大量相同 (status,len,title) 时标为泛响应。"""
    by_host: dict[str, list[dict[str, Any]]] = {}
    for r in rows:
        host = str(r.get("host") or urlparse(str(r.get("url") or "")).hostname or "")
        by_host.setdefault(host, []).append(r)
    for host, items in by_host.items():
        if len(items) < 4:
            continue
        freq: dict[tuple, int] = {}
        keys = []
        for r in items:
            key = (_status(r), _len(r), str(r.get("title") or ""))
            keys.append(key)
            freq[key] = freq.get(key, 0) + 1
        top_key, top_n = max(freq.items(), key=lambda kv: kv[1])
        if top_n / len(items) < min_share:
            continue
        for r, key in zip(items, keys):
            if key == top_key:
                if r.get("waf") or r.get("bucket") == "waf":
                    continue
                r["catchall"] = True
                r["bucket"] = "catchall"
                reasons = list(r.get("reasons") or [])
                reasons.append("catchall_response")
                r["reasons"] = reasons
                r["confidence"] = "candidate"
                r["live"] = False
                apply_quality(r)
    return rows
