#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""DNS 真实性：过滤 fake-IP / 私网，DoH 解析，泛解析检测。"""
from __future__ import annotations

import ipaddress
import json
import secrets
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Iterable

FAKE_IP_NETS = (
    ipaddress.ip_network("198.18.0.0/15"),
)


def is_untrusted_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return True
    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return True
    for net in FAKE_IP_NETS:
        if addr in net:
            return True
    return False


def ips_from_row(row: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for key in ("a", "aaaa", "A", "AAAA"):
        val = row.get(key)
        if isinstance(val, list):
            out.extend(str(x) for x in val)
        elif isinstance(val, str) and val:
            out.append(val)
    return list(dict.fromkeys(out))


def trusted_ips(ips: Iterable[str]) -> list[str]:
    return [ip for ip in ips if ip and not is_untrusted_ip(ip)]


def row_trusted_ips(row: dict[str, Any]) -> list[str]:
    return trusted_ips(ips_from_row(row))


def fake_ip_ratio(rows: list[dict[str, Any]]) -> float:
    ips: list[str] = []
    for row in rows:
        ips.extend(ips_from_row(row))
    if not ips:
        return 0.0
    bad = sum(1 for ip in ips if is_untrusted_ip(ip))
    return bad / len(ips)


def _doh_openers() -> list[urllib.request.OpenerDirector]:
    # 先直连绕过 HTTP 代理的 fake-IP，失败再走系统/环境代理
    return [
        urllib.request.build_opener(urllib.request.ProxyHandler({})),
        urllib.request.build_opener(),
    ]


def doh_query(name: str, qtype: str = "A", timeout: float = 8.0) -> dict[str, Any]:
    url = "https://cloudflare-dns.com/dns-query?" + urllib.parse.urlencode(
        {"name": name, "type": qtype}
    )
    req = urllib.request.Request(url, headers={"Accept": "application/dns-json"})
    last_err: Exception | None = None
    for opener in _doh_openers():
        try:
            with opener.open(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8", "replace"))
        except Exception as exc:  # noqa: BLE001
            last_err = exc
    raise last_err or RuntimeError("doh failed")


def doh_resolve_host(host: str) -> dict[str, Any]:
    a: list[str] = []
    aaaa: list[str] = []
    cname: list[str] = []
    err = ""
    for qtype, bucket in (("A", a), ("AAAA", aaaa)):
        try:
            payload = doh_query(host, qtype)
        except Exception as exc:  # noqa: BLE001
            err = f"{type(exc).__name__}: {exc}"
            break
        for ans in payload.get("Answer") or []:
            t = ans.get("type")
            data = str(ans.get("data") or "").rstrip(".")
            if t == 5:
                cname.append(data.lower())
            elif t == 1 and qtype == "A":
                a.append(data)
            elif t == 28 and qtype == "AAAA":
                aaaa.append(data)
        time.sleep(0.03)
    row: dict[str, Any] = {"host": host, "resolver": ["cloudflare-doh"]}
    if a:
        row["a"] = list(dict.fromkeys(a))
    if aaaa:
        row["aaaa"] = list(dict.fromkeys(aaaa))
    if cname:
        row["cname"] = list(dict.fromkeys(cname))
    if err:
        row["error"] = err
    return row


def doh_resolve_hosts(hosts: list[str], workers: int = 8) -> list[dict[str, Any]]:
    if not hosts:
        return []
    rows: list[dict[str, Any] | None] = [None] * len(hosts)
    with ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
        futs = {ex.submit(doh_resolve_host, h): i for i, h in enumerate(hosts)}
        for fut in as_completed(futs):
            i = futs[fut]
            try:
                rows[i] = fut.result()
            except Exception as exc:  # noqa: BLE001
                rows[i] = {"host": hosts[i], "error": f"{type(exc).__name__}: {exc}"}
    return [r or {"host": hosts[i], "error": "empty"} for i, r in enumerate(rows)]


def detect_wildcard_ips(roots: list[str], resolver=doh_resolve_host) -> dict[str, list[str]]:
    """对每个根域解析随机标签；若有可信 A 记录，视为泛解析。"""
    found: dict[str, list[str]] = {}
    for root in roots:
        label = "nx-" + secrets.token_hex(6)
        row = resolver(f"{label}.{root}")
        ips = row_trusted_ips(row)
        if ips:
            found[root] = ips
    return found


def filter_resolved_rows(
    rows: list[dict[str, Any]],
    wildcard_ips: dict[str, list[str]] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    kept: list[dict[str, Any]] = []
    stats = {"in": len(rows), "untrusted": 0, "wildcard": 0, "kept": 0, "no_ip": 0}
    wild_all = set()
    for ips in (wildcard_ips or {}).values():
        wild_all.update(ips)
    for row in rows:
        ips = ips_from_row(row)
        if not ips:
            stats["no_ip"] += 1
            continue
        good = trusted_ips(ips)
        if not good:
            stats["untrusted"] += 1
            continue
        if wild_all and set(good) <= wild_all:
            stats["wildcard"] += 1
            continue
        cleaned = dict(row)
        cleaned["a"] = [ip for ip in (row.get("a") or []) if ip in good] or good
        kept.append(cleaned)
    stats["kept"] = len(kept)
    return kept, stats
