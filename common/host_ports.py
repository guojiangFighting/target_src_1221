#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""主机名端口：测绘端口挂在 host:port 上，供探活使用。IP 只作落点观测。"""
from __future__ import annotations

from typing import Iterable
from urllib.parse import urlsplit


def parse_host_port(raw: str) -> tuple[str, int] | None:
    text = str(raw or "").strip().lower()
    if not text or text.startswith("#") or text.count(":") != 1:
        return None
    host, port_s = text.rsplit(":", 1)
    host = host.strip().rstrip(".")
    if not host or host.replace(".", "").isdigit():
        return None
    try:
        port = int(port_s)
    except ValueError:
        return None
    if port <= 0 or port > 65535:
        return None
    return host, port


def load_host_ports(lines: Iterable[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for raw in lines:
        parsed = parse_host_port(raw)
        if not parsed:
            continue
        token = f"{parsed[0]}:{parsed[1]}"
        if token in seen:
            continue
        seen.add(token)
        out.append(token)
    return out


def urls_for_host_port(host: str, port: int) -> list[str]:
    if port == 443:
        return [f"https://{host}/"]
    if port == 80:
        return [f"http://{host}/"]
    if port in {8443, 9443, 4443}:
        return [f"https://{host}:{port}/"]
    if port in {8080, 8000, 8008, 8888, 3000, 5000, 9000}:
        return [f"http://{host}:{port}/", f"https://{host}:{port}/"]
    return [f"https://{host}:{port}/", f"http://{host}:{port}/"]


def urls_for_host_ports(lines: Iterable[str]) -> list[str]:
    urls: list[str] = []
    seen: set[str] = set()
    for token in load_host_ports(lines):
        parsed = parse_host_port(token)
        if not parsed:
            continue
        for url in urls_for_host_port(*parsed):
            if url not in seen:
                seen.add(url)
                urls.append(url)
    return urls


def host_of_url(url: str) -> str | None:
    try:
        host = urlsplit(url).hostname
    except Exception:  # noqa: BLE001
        return None
    return host.lower().rstrip(".") if host else None
