#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""跨步骤去重与归一化。"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

_HOST_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-z0-9-]+(?:\.[a-z0-9-]+)+\.?$",
    re.I,
)
_IP_RE = re.compile(
    r"^(?:\d{1,3}\.){3}\d{1,3}$|^(?:\[[0-9a-f:]+\]|[0-9a-f:]+)$",
    re.I,
)


def normalize_host(raw: str) -> str | None:
    s = (raw or "").strip().lower()
    if not s or s.startswith("#"):
        return None
    if "://" in s:
        try:
            s = urlsplit(s).hostname or ""
        except Exception:  # noqa: BLE001
            return None
    s = s.split("/")[0].split("?")[0].split("#")[0]
    if s.startswith("[") and "]" in s:
        s = s[1 : s.index("]")]
    elif s.count(":") == 1 and not s.startswith("["):
        # host:port
        host, _, port = s.partition(":")
        if port.isdigit():
            s = host
    s = s.rstrip(".")
    if not s:
        return None
    if _IP_RE.match(s) or _HOST_RE.match(s):
        return s
    # 宽松：带下划线的内部名也保留
    if re.match(r"^[a-z0-9._-]+$", s) and "." in s:
        return s
    return None


def normalize_url(raw: str) -> str | None:
    s = (raw or "").strip()
    if not s or s.startswith("#"):
        return None
    if "://" not in s:
        host = normalize_host(s)
        return f"https://{host}" if host else None
    try:
        p = urlsplit(s)
    except Exception:  # noqa: BLE001
        return None
    host = (p.hostname or "").lower().rstrip(".")
    if not host:
        return None
    scheme = (p.scheme or "https").lower()
    path = p.path or "/"
    while "//" in path:
        path = path.replace("//", "/")
    # 去默认端口
    netloc = host
    if p.port and not ((scheme == "http" and p.port == 80) or (scheme == "https" and p.port == 443)):
        netloc = f"{host}:{p.port}"
    return urlunsplit((scheme, netloc, path, p.query, ""))


def read_lines(path: Path | None) -> list[str]:
    if not path or not path.exists():
        return []
    out: list[str] = []
    for raw in path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
        s = raw.strip()
        if s and not s.startswith("#"):
            out.append(s)
    return out


def dedupe_hosts(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for it in items:
        h = normalize_host(it)
        if h and h not in seen:
            seen.add(h)
            out.append(h)
    return out


def dedupe_urls(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for it in items:
        u = normalize_url(it)
        if u and u not in seen:
            seen.add(u)
            out.append(u)
    return out


def write_lines(path: Path, lines: list[str]) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return len(lines)


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def inputs_hash(paths: list[Path], extra: str = "") -> str:
    """对存在的输入文件内容 + 额外配置串做稳定哈希。"""
    h = hashlib.sha256()
    h.update(extra.encode("utf-8", errors="replace"))
    for p in sorted(paths, key=lambda x: str(x).lower()):
        if not p.exists() or not p.is_file():
            h.update(f"MISSING:{p}\n".encode())
            continue
        h.update(f"FILE:{p.name}:{p.stat().st_size}\n".encode())
        h.update(file_sha256(p).encode())
    return h.hexdigest()[:16]


def merge_host_files(paths: list[Path], out: Path) -> dict:
    items: list[str] = []
    per: dict[str, int] = {}
    for p in paths:
        lines = read_lines(p)
        per[p.name] = len(lines)
        items.extend(lines)
    merged = dedupe_hosts(items)
    write_lines(out, merged)
    return {
        "sources": {k: v for k, v in per.items()},
        "raw": len(items),
        "unique": len(merged),
        "out": str(out),
    }
