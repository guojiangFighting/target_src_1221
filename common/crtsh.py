#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""crt.sh JSON 客户端：串行、长超时、长退避、成功缓存。

crt.sh 源站经常 502/404/超时，短间隔重试和并行请求会把成功率打下去。
本模块给步骤 3 / 45 共用同一套节流与缓存。
"""
from __future__ import annotations

import json
import os
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

WORKSPACE = Path(__file__).resolve().parents[1]
USER_AGENT = "src-targetsGet-crtsh/1.1 (+local research)"
RETRYABLE_HTTP = {404, 408, 425, 429, 500, 502, 503, 504}

_LOCK = threading.Lock()
_LAST_REQUEST_AT = 0.0
_CONSECUTIVE_FAILS = 0


def env_float(name: str, default: float) -> float:
    raw = (os.environ.get(name) or "").strip()
    if not raw:
        return default
    try:
        return float(raw)
    except ValueError:
        return default


def env_int(name: str, default: int) -> int:
    raw = (os.environ.get(name) or "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def default_cache_dir() -> Path:
    env = (os.environ.get("CRTSH_CACHE_DIR") or "").strip()
    if env:
        return Path(env)
    return WORKSPACE / "data" / ".crtsh_cache"


def cache_hours() -> float:
    return env_float("CRTSH_CACHE_HOURS", 8.0)


def request_timeout() -> float:
    return env_float("CRTSH_TIMEOUT", 80.0)


def min_interval() -> float:
    return env_float("CRTSH_MIN_INTERVAL", 12.0)


def max_attempts() -> int:
    return max(1, env_int("CRTSH_ATTEMPTS", 4))


def failfast_after() -> int:
    return max(1, env_int("CRTSH_FAILFAST_AFTER", 3))


def backoff_seconds(attempt_index: int) -> float:
    base = env_float("CRTSH_BACKOFF", 18.0)
    return max(0.0, base * (attempt_index + 1))


def reset_runtime_state() -> None:
    global _LAST_REQUEST_AT, _CONSECUTIVE_FAILS
    with _LOCK:
        _LAST_REQUEST_AT = 0.0
        _CONSECUTIVE_FAILS = 0


def _opener() -> urllib.request.OpenerDirector:
    proxy = (
        os.environ.get("HTTPS_PROXY")
        or os.environ.get("HTTP_PROXY")
        or os.environ.get("https_proxy")
        or os.environ.get("http_proxy")
        or os.environ.get("ALL_PROXY")
        or ""
    )
    if proxy:
        return urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": proxy, "https": proxy})
        )
    return urllib.request.build_opener()


def query_url(domain: str, *, light: bool = False) -> str:
    q = urllib.parse.quote(f"%.{domain.strip().lower().rstrip('.')}")
    url = f"https://crt.sh/?q={q}&output=json"
    if light:
        url += "&exclude=expired&deduplicate=Y"
    return url


def _cache_path(cache_dir: Path, domain: str) -> Path:
    safe = "".join(ch if ch.isalnum() or ch in ".-_" else "_" for ch in domain.lower())
    return cache_dir / f"{safe}.json"


def cache_get(domain: str, cache_dir: Path | None = None, ttl_hours: float | None = None) -> dict[str, Any] | None:
    hours = cache_hours() if ttl_hours is None else float(ttl_hours)
    if hours <= 0:
        return None
    path = _cache_path(cache_dir or default_cache_dir(), domain)
    if not path.exists():
        return None
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    saved = float(payload.get("saved_at") or 0)
    if saved <= 0 or (time.time() - saved) > hours * 3600:
        return None
    rows = payload.get("rows")
    if not isinstance(rows, list):
        return None
    return payload


def cache_put(domain: str, rows: list[Any], *, query: str, cache_dir: Path | None = None) -> None:
    root = cache_dir or default_cache_dir()
    root.mkdir(parents=True, exist_ok=True)
    path = _cache_path(root, domain)
    payload = {
        "saved_at": time.time(),
        "domain": domain,
        "query": query,
        "rows": rows,
    }
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    tmp.replace(path)


def _pace() -> None:
    global _LAST_REQUEST_AT
    gap = min_interval()
    now = time.time()
    wait = (_LAST_REQUEST_AT + gap) - now if _LAST_REQUEST_AT else 0.0
    if wait > 0:
        time.sleep(wait)
    _LAST_REQUEST_AT = time.time()


def _retry_after(exc: urllib.error.HTTPError, fallback: float) -> float:
    raw = ""
    try:
        raw = str(exc.headers.get("Retry-After") or "")
    except Exception:
        raw = ""
    try:
        hinted = float(raw)
    except ValueError:
        hinted = 0.0
    return max(fallback, hinted)


def _http_get_json(url: str, timeout: float) -> list[Any]:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
    )
    with _opener().open(req, timeout=timeout) as resp:
        status = int(getattr(resp, "status", 200) or 200)
        raw = resp.read()
    if status != 200:
        raise urllib.error.HTTPError(url, status, f"HTTP {status}", hdrs=None, fp=None)
    text = raw.decode("utf-8", errors="replace").strip()
    if not text:
        raise json.JSONDecodeError("empty body", text, 0)
    if text[:1] not in "[{":
        raise json.JSONDecodeError("non-json body", text, 0)
    data = json.loads(text)
    if not isinstance(data, list):
        raise ValueError("crt.sh JSON is not a list")
    return data


def _is_retryable(exc: BaseException) -> bool:
    if isinstance(exc, urllib.error.HTTPError):
        return int(exc.code) in RETRYABLE_HTTP
    return isinstance(
        exc,
        (
            urllib.error.URLError,
            TimeoutError,
            json.JSONDecodeError,
            ValueError,
            OSError,
        ),
    )


def fetch_rows(
    domain: str,
    *,
    cache_dir: Path | None = None,
    use_cache: bool = True,
) -> tuple[list[Any], dict[str, Any]]:
    """返回 (证书行, 元信息)。失败时抛出最后一次异常。"""
    global _CONSECUTIVE_FAILS
    host = domain.strip().lower().rstrip(".")
    meta: dict[str, Any] = {"domain": host, "cached": False, "query": "full", "attempts": 0}
    if use_cache:
        cached = cache_get(host, cache_dir=cache_dir)
        if cached is not None:
            meta["cached"] = True
            meta["query"] = str(cached.get("query") or "full")
            meta["rows"] = len(cached["rows"])
            return list(cached["rows"]), meta

    failfast = False
    with _LOCK:
        failfast = _CONSECUTIVE_FAILS >= failfast_after()
    attempts = 1 if failfast else max_attempts()
    timeout = min(request_timeout(), 45.0) if failfast else request_timeout()
    last: BaseException | None = None

    def once(light: bool) -> list[Any]:
        with _LOCK:
            _pace()
            return _http_get_json(query_url(host, light=light), timeout)

    for i in range(attempts):
        meta["attempts"] = i + 1
        try:
            rows = once(False)
            cache_put(host, rows, query="full", cache_dir=cache_dir)
            with _LOCK:
                _CONSECUTIVE_FAILS = 0
            meta["query"] = "full"
            meta["rows"] = len(rows)
            meta["failfast"] = failfast
            return rows, meta
        except Exception as exc:  # noqa: BLE001
            last = exc
            if not _is_retryable(exc):
                break
            if i + 1 < attempts:
                wait = backoff_seconds(i)
                if isinstance(exc, urllib.error.HTTPError):
                    wait = _retry_after(exc, wait)
                if wait > 0:
                    time.sleep(wait)

    # 完整查询过重或源站抖动时，再试一次更轻的 JSON。
    try:
        meta["attempts"] = int(meta["attempts"]) + 1
        rows = once(True)
        cache_put(host, rows, query="light", cache_dir=cache_dir)
        with _LOCK:
            _CONSECUTIVE_FAILS = 0
        meta["query"] = "light"
        meta["rows"] = len(rows)
        meta["failfast"] = failfast
        meta["fallback"] = True
        return rows, meta
    except Exception as exc:  # noqa: BLE001
        last = exc

    with _LOCK:
        _CONSECUTIVE_FAILS += 1
        meta["consecutive_fails"] = _CONSECUTIVE_FAILS
    meta["failfast"] = failfast
    meta["error"] = str(last) if last else "crt.sh failed"
    if last:
        raise last
    raise RuntimeError("crt.sh failed")


def names_from_rows(rows: list[Any]) -> list[str]:
    names: list[str] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        raw = str(row.get("name_value") or "")
        for part in raw.replace(",", "\n").splitlines():
            host = part.strip().lower().rstrip(".")
            if host:
                names.append(host)
    return names
