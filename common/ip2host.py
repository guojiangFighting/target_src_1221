#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""真实源站 IP → 域名反查（排除 CDN 干扰后的扩面侧车）。

来源优先级（无 key）：
  1) InternetDB hostnames
  2) TLS 证书 SAN/CN（直连 IP:443）
  3) PTR

归属过滤：只把落在已知根域下的主机回灌；其余进 related，不进主池。
"""
from __future__ import annotations

import ipaddress
import json
import re
import socket
import ssl
import time
from collections import defaultdict
from pathlib import Path
from typing import Any, Iterable

HOST_RE = re.compile(
    r"^(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$",
    re.I,
)
MULTI_TLD = frozenset(
    {
        "com.cn",
        "net.cn",
        "org.cn",
        "gov.cn",
        "edu.cn",
        "co.uk",
        "com.hk",
        "com.tw",
        "co.jp",
        "com.au",
        "co.nz",
        "com.br",
        "co.kr",
        "com.sg",
    }
)

# 平台/CDN 后缀：不能当归属根域，否则反查噪声会灌进主池
BLOCKED_APEX = frozenset(
    {
        "cloudflare.net",
        "cloudfront.net",
        "akamaiedge.net",
        "edgekey.net",
        "edgesuite.net",
        "fastly.net",
        "fastlylb.net",
        "azureedge.net",
        "trafficmanager.net",
        "amazonaws.com",
        "elb.amazonaws.com",
        "github.io",
        "herokuapp.com",
        "netlify.app",
        "vercel.app",
        "pages.dev",
        "workers.dev",
        "googleusercontent.com",
        "ghs.googlehosted.com",
        "azurewebsites.net",
        "cloudapp.net",
        "office.com",
        "microsoftonline.com",
        "sharepoint.com",
        "cdn.cloudflare.net",
        "w.incapdns.net",
        "qiniudns.com",
        "alicdn.com",
        "myqcloud.com",
        "bdydns.com",
    }
)


def is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def normalize_host(raw: str) -> str | None:
    s = (raw or "").strip().lower().rstrip(".")
    if not s or is_ip(s):
        return None
    if s.startswith("*."):
        s = s[2:]
    if not HOST_RE.match(s):
        return None
    return s


def apex_guess(host: str) -> str | None:
    host = normalize_host(host) or ""
    if not host:
        return None
    parts = host.split(".")
    if len(parts) < 2:
        return host
    last2 = ".".join(parts[-2:])
    if last2 in MULTI_TLD and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last2


def is_blocked_apex(apex: str | None) -> bool:
    if not apex:
        return True
    a = apex.lower().rstrip(".")
    if a in BLOCKED_APEX:
        return True
    for bad in BLOCKED_APEX:
        if a.endswith("." + bad):
            return True
    # 公共后缀本身（com / com.au）不可作根
    if "." not in a:
        return True
    if a in MULTI_TLD:
        return True
    return False


def infer_roots(hosts: Iterable[str], explicit: Iterable[str] | None = None) -> list[str]:
    """有显式根域时只用显式列表；否则从输入主机推断可注册域，并丢掉平台/CDN 后缀。"""
    roots: set[str] = set()
    explicit_list = [str(x) for x in (explicit or []) if str(x).strip()]
    if explicit_list:
        for r in explicit_list:
            n = normalize_host(r)
            if not n or is_blocked_apex(n) or is_blocked_apex(apex_guess(n)):
                continue
            roots.add(n)
            ag = apex_guess(n)
            if ag and not is_blocked_apex(ag):
                roots.add(ag)
        return sorted(roots)
    for h in hosts:
        ag = apex_guess(str(h))
        if ag and not is_blocked_apex(ag):
            roots.add(ag)
    return sorted(roots)


def belongs_to_roots(host: str, roots: Iterable[str]) -> bool:
    h = normalize_host(host)
    if not h:
        return False
    for root in roots:
        r = normalize_host(str(root))
        if not r:
            continue
        if h == r or h.endswith("." + r):
            return True
    return False


def partition_by_roots(
    hosts: Iterable[str], roots: Iterable[str]
) -> tuple[list[str], list[str]]:
    owned: list[str] = []
    related: list[str] = []
    seen: set[str] = set()
    root_list = list(roots)
    for raw in hosts:
        h = normalize_host(str(raw))
        if not h or h in seen:
            continue
        seen.add(h)
        if belongs_to_roots(h, root_list):
            owned.append(h)
        else:
            related.append(h)
    return owned, related


def ptr_lookup(ip: str, timeout: float = 3.0) -> list[str]:
    try:
        old = socket.getdefaulttimeout()
        socket.setdefaulttimeout(timeout)
        try:
            name, aliases, _ = socket.gethostbyaddr(ip)
        finally:
            socket.setdefaulttimeout(old)
    except Exception:  # noqa: BLE001
        return []
    out: list[str] = []
    for raw in [name, *(aliases or [])]:
        h = normalize_host(str(raw))
        if h:
            out.append(h)
    return list(dict.fromkeys(out))


def _dns_names_from_der(der: bytes) -> list[str]:
    """CERT_NONE 下 getpeercert() 为空字典，必须从 DER 解析。"""
    names: list[str] = []
    try:
        from cryptography import x509
        from cryptography.hazmat.backends import default_backend

        cert = x509.load_der_x509_certificate(der, default_backend())
        try:
            ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            for name in ext.value.get_values_for_type(x509.DNSName):
                h = normalize_host(str(name))
                if h:
                    names.append(h)
        except Exception:  # noqa: BLE001
            pass
        try:
            for attr in cert.subject:
                if attr.oid == x509.oid.NameOID.COMMON_NAME:
                    h = normalize_host(str(attr.value))
                    if h and h not in names:
                        names.append(h)
        except Exception:  # noqa: BLE001
            pass
        return names
    except Exception:  # noqa: BLE001
        pass
    # 无 cryptography 时用 openssl 抽文本
    import shutil
    import subprocess
    import tempfile

    openssl = shutil.which("openssl")
    if not openssl or not der:
        return names
    pem = b"-----BEGIN CERTIFICATE-----\n"
    import base64

    b64 = base64.b64encode(der).decode("ascii")
    for i in range(0, len(b64), 64):
        pem += (b64[i : i + 64] + "\n").encode("ascii")
    pem += b"-----END CERTIFICATE-----\n"
    with tempfile.NamedTemporaryFile(suffix=".pem", delete=False) as tf:
        tf.write(pem)
        path = tf.name
    try:
        p = subprocess.run(
            [openssl, "x509", "-in", path, "-noout", "-text"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=8,
        )
        blob = p.stdout or ""
        for m in re.finditer(r"DNS:([^\s,]+)", blob, re.I):
            h = normalize_host(m.group(1))
            if h and h not in names:
                names.append(h)
        for m in re.finditer(r"Subject:.*?CN\s*=\s*([^/\n,]+)", blob, re.I | re.S):
            h = normalize_host(m.group(1).strip())
            if h and h not in names:
                names.append(h)
    except Exception:  # noqa: BLE001
        return names
    finally:
        try:
            Path(path).unlink(missing_ok=True)
        except Exception:  # noqa: BLE001
            pass
    return names


def tls_names_from_ip(
    ip: str,
    sni_hints: list[str] | None = None,
    timeout: float = 4.0,
) -> list[str]:
    """直连 IP:443 抽 SAN/CN；先试已知 SNI，再试 IP 本身拿默认证。"""
    names: list[str] = []
    tried: set[str] = set()
    order: list[str] = []
    for h in sni_hints or []:
        n = normalize_host(h)
        if n and n not in tried:
            order.append(n)
            tried.add(n)
    if ip not in tried:
        order.append(ip)
    last_err: str | None = None
    for sni in order[:3]:
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((ip, 443), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=sni) as ssock:
                    der = ssock.getpeercert(binary_form=True)
            if not der:
                last_err = "empty_der"
                continue
            sans = _dns_names_from_der(der)
        except Exception as exc:  # noqa: BLE001
            last_err = f"{type(exc).__name__}:{exc}"[:120]
            continue
        for h in sans:
            if h not in names:
                names.append(h)
        if names:
            break
    if not names and last_err:
        # 调用方可在记录里看到；此处保持返回空列表
        pass
    return names


def _host_matches_san(host: str, san: str) -> bool:
    host = host.lower().rstrip(".")
    san = san.lower().rstrip(".")
    if not host or not san:
        return False
    if san.startswith("*."):
        base = san[2:]
        return host == base or host.endswith("." + base)
    return host == san or host.endswith("." + san)


def tls_san_probe(ip: str, host: str, timeout: float = 4.0) -> dict[str, Any]:
    """对候选 IP 做 TLS(SNI=host)，看证书是否覆盖该主机。"""
    out: dict[str, Any] = {"ip": ip, "host": host, "ok": False, "sans": [], "error": None}
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((ip, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                der = ssock.getpeercert(binary_form=True)
        if not der:
            out["error"] = "empty_der"
            return out
        sans = _dns_names_from_der(der)
        out["sans"] = sans
        host_n = normalize_host(host) or host.lower().rstrip(".")
        out["ok"] = any(_host_matches_san(host_n, s) for s in sans)
        if out["ok"]:
            out["signal"] = "tls_san_match"
    except Exception as exc:  # noqa: BLE001
        out["error"] = f"{type(exc).__name__}: {exc}"[:160]
    return out


def collect_for_ip(
    ip: str,
    *,
    idb_hosts: list[str] | None = None,
    dns_hosts: list[str] | None = None,
    do_ptr: bool = True,
    do_tls: bool = True,
    delay: float = 0.0,
) -> dict[str, Any]:
    by_source: dict[str, list[str]] = {}
    if idb_hosts:
        cleaned = [h for h in (normalize_host(x) for x in idb_hosts) if h]
        if cleaned:
            by_source["internetdb"] = list(dict.fromkeys(cleaned))
    if do_ptr:
        ptrs = ptr_lookup(ip)
        if ptrs:
            by_source["ptr"] = ptrs
        if delay > 0:
            time.sleep(delay)
    if do_tls:
        hints = list(dns_hosts or []) + list(idb_hosts or [])
        tls = tls_names_from_ip(ip, sni_hints=hints)
        if tls:
            by_source["tls_san"] = tls
        if delay > 0:
            time.sleep(delay)
    all_hosts: list[str] = []
    for lst in by_source.values():
        for h in lst:
            if h not in all_hosts:
                all_hosts.append(h)
    return {"ip": ip, "by_source": by_source, "hosts": all_hosts}


def run_ip2host(
    ips: list[str],
    *,
    roots: list[str],
    known_hosts: Iterable[str] | None = None,
    idb_host_map: dict[str, list[str]] | None = None,
    ip_dns_hosts: dict[str, list[str]] | None = None,
    do_ptr: bool = True,
    do_tls: bool = True,
    max_ips: int = 40,
    delay: float = 0.4,
) -> dict[str, Any]:
    """对候选真实 IP 做反查，按根域切分为 owned / related。"""
    known = {h for h in (normalize_host(x) or "" for x in (known_hosts or [])) if h}
    idb_host_map = idb_host_map or {}
    ip_dns_hosts = ip_dns_hosts or {}
    records: list[dict[str, Any]] = []
    owned_all: list[str] = []
    related_all: list[str] = []
    source_hits: dict[str, int] = defaultdict(int)

    seed_ips = [ip for ip in ips if ip and not _bad_ip(ip)][: max(1, max_ips)]
    for ip in seed_ips:
        rec = collect_for_ip(
            ip,
            idb_hosts=idb_host_map.get(ip) or [],
            dns_hosts=ip_dns_hosts.get(ip) or [],
            do_ptr=do_ptr,
            do_tls=do_tls,
            delay=delay,
        )
        owned, related = partition_by_roots(rec["hosts"], roots)
        rec["owned"] = owned
        rec["related"] = related
        records.append(rec)
        for src, lst in (rec.get("by_source") or {}).items():
            source_hits[src] += len(lst)
        for h in owned:
            if h not in owned_all:
                owned_all.append(h)
        for h in related:
            if h not in related_all:
                related_all.append(h)

    new_owned = [h for h in owned_all if h not in known]
    return {
        "ips_probed": len(seed_ips),
        "roots": list(roots),
        "source_hits": dict(source_hits),
        "owned_hosts": owned_all,
        "related_hosts": related_all,
        "new_owned_hosts": new_owned,
        "records": records,
    }


def _bad_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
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
    if ip.startswith("198.18.") or ip.startswith("198.19."):
        return True
    return False


def write_ip2host_outputs(outdir: Path, result: dict[str, Any]) -> None:
    outdir.mkdir(parents=True, exist_ok=True)
    owned = result.get("owned_hosts") or []
    related = result.get("related_hosts") or []
    new_owned = result.get("new_owned_hosts") or []
    (outdir / "hosts_from_ip.txt").write_text(
        "\n".join(owned) + ("\n" if owned else ""), encoding="utf-8"
    )
    (outdir / "hosts_from_ip_new.txt").write_text(
        "\n".join(new_owned) + ("\n" if new_owned else ""), encoding="utf-8"
    )
    (outdir / "hosts_related.txt").write_text(
        "\n".join(related) + ("\n" if related else ""), encoding="utf-8"
    )
    (outdir / "ip2host.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8"
    )
