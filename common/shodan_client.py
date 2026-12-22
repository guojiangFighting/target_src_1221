#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Shodan 测绘客户端：省额度编排。

扣费（Dev/OSS 实测口径）：
  - /dns/domain/{domain}     1 query credit / 页
  - /shodan/host/search      带 filter 时 1 credit / 页
  - /shodan/host/count       免费
  - /shodan/host/{ip} minify 免费（补全端口）
  - /api-info                免费

编排：缓存 → DNS 扩子域 → count 跳过 0 命中 → 只搜第 1 页 → 免费 host 补端口。
默认不做组织名 ssl:"org"（易与根域搜索重叠且污染共享云）。
不在日志里打印 API key。
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Iterable

from common.ip2host import belongs_to_roots, normalize_host

VENDOR_ORG_MARKERS = (
    "tencent",
    "alibaba",
    "aliyun",
    "cloudflare",
    "amazon",
    "google trust",
    "microsoft",
    "digicert",
    "let's encrypt",
    "letsencrypt",
    "globalsign",
    "sectigo",
    "huawei",
    "腾讯",
    "阿里",
    "华为",
)

API = "https://api.shodan.io"
DEFAULT_CACHE_HOURS = 168.0
DEFAULT_QUERY_BUDGET = 36
DEFAULT_CREDIT_RESERVE = 8
DEFAULT_HOST_LOOKUP_MAX = 80
SHARED_HOST_THRESHOLD = 8


def is_vendor_org(org: str) -> bool:
    s = (org or "").strip().lower()
    if not s:
        return True
    return any(m in s for m in VENDOR_ORG_MARKERS)


def match_belongs(parsed: dict[str, Any], domains: list[str], orgs: list[str]) -> bool:
    hosts = parsed.get("hosts") or []
    if any(belongs_to_roots(h, domains) for h in hosts):
        return True
    cert_org = str(parsed.get("cert_org") or "")
    if cert_org and not is_vendor_org(cert_org):
        for o in orgs:
            if o and not is_vendor_org(o) and (o in cert_org or cert_org in o):
                return True
    return False


def shodan_key() -> str:
    return (os.environ.get("SHODAN_API_KEY") or os.environ.get("SHODAN_KEY") or "").strip()


def default_cache_dir() -> Path:
    env = (os.environ.get("SHODAN_CACHE_DIR") or "").strip()
    if env:
        return Path(env)
    root = Path(__file__).resolve().parents[1]
    preferred = root / "data" / ".shodan_cache"
    legacy = root / "step45_auto" / ".shodan_cache"
    if preferred.exists() or not legacy.exists():
        return preferred
    return legacy


def env_int(name: str, default: int) -> int:
    raw = (os.environ.get(name) or "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def env_float(name: str, default: float) -> float:
    raw = (os.environ.get(name) or "").strip()
    if not raw:
        return default
    try:
        return float(raw)
    except ValueError:
        return default


def _opener() -> urllib.request.OpenerDirector:
    proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY") or os.environ.get("ALL_PROXY")
    handlers: list[Any] = []
    if proxy:
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    handlers.append(urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    return urllib.request.build_opener(*handlers)


_OP = _opener()


def _get(path: str, params: dict[str, str], timeout: float = 40.0) -> dict[str, Any]:
    key = shodan_key()
    if not key:
        raise RuntimeError("missing SHODAN_API_KEY")
    q = dict(params)
    q["key"] = key
    url = f"{API}{path}?{urllib.parse.urlencode(q)}"
    req = urllib.request.Request(url, headers={"User-Agent": "src-targetsGet-shodan/1.1"})
    try:
        with _OP.open(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read().decode("utf-8", errors="replace")[:240]
        except Exception:  # noqa: BLE001
            body = str(exc)
        raise RuntimeError(f"shodan HTTP {exc.code}: {body}") from exc


def api_info() -> dict[str, Any]:
    data = _get("/api-info", {})
    return {
        "plan": data.get("plan"),
        "query_credits": data.get("query_credits"),
        "scan_credits": data.get("scan_credits"),
        "unlocked": data.get("unlocked"),
    }


def host_count(query: str) -> int:
    data = _get("/shodan/host/count", {"query": query})
    try:
        return int(data.get("total") or 0)
    except (TypeError, ValueError):
        return 0


def host_search(query: str, page: int = 1) -> dict[str, Any]:
    return _get("/shodan/host/search", {"query": query, "page": str(page)})


def dns_domain(domain: str, page: int = 1) -> dict[str, Any]:
    quoted = urllib.parse.quote(domain, safe=".-")
    return _get(f"/dns/domain/{quoted}", {"page": str(page)})


def host_info(ip: str, minify: bool = True) -> dict[str, Any]:
    quoted = urllib.parse.quote(ip, safe=".")
    params = {"minify": "true"} if minify else {}
    return _get(f"/shodan/host/{quoted}", params)


def _is_http_404(exc: Exception) -> bool:
    return "HTTP 404" in str(exc)


def _clean_name(raw: str) -> str | None:
    s = (raw or "").strip().lower().rstrip(".")
    if s.startswith("*."):
        s = s[2:]
    return normalize_host(s)


def fqdn_from_sub(sub: str, root: str) -> str | None:
    root_n = normalize_host(root) or ""
    if not root_n:
        return None
    s = (sub or "").strip().lower().rstrip(".")
    if s.startswith("*."):
        s = s[2:]
    if not s:
        return root_n
    if s == root_n or s.endswith("." + root_n):
        return normalize_host(s)
    return normalize_host(f"{s}.{root_n}")


def parse_match(row: dict[str, Any]) -> dict[str, Any]:
    ip = str(row.get("ip_str") or row.get("ip") or "").strip()
    port = row.get("port")
    names: list[str] = []
    for src in (row.get("hostnames") or [], row.get("domains") or []):
        if isinstance(src, str):
            src = [src]
        for item in src:
            n = _clean_name(str(item))
            if n and n not in names:
                names.append(n)
    ssl_info = row.get("ssl") if isinstance(row.get("ssl"), dict) else {}
    cert = ssl_info.get("cert") if isinstance(ssl_info.get("cert"), dict) else {}
    subject = cert.get("subject") if isinstance(cert.get("subject"), dict) else {}
    cn = _clean_name(str(subject.get("CN") or ""))
    if cn and cn not in names:
        names.append(cn)
    org = str(subject.get("O") or "").strip()
    return {
        "ip": ip,
        "port": port,
        "hosts": names,
        "cert_cn": cn,
        "cert_org": org,
        "query_host": names[0] if names else "",
    }


def parse_dns_payload(payload: dict[str, Any], root: str) -> dict[str, Any]:
    """把 /dns/domain 结果收成 hosts / A 记录 IP / host→IP。"""
    hosts: list[str] = []
    ips: list[str] = []
    host_ips: dict[str, list[str]] = {}
    records: list[dict[str, Any]] = []

    def add_host(name: str | None) -> None:
        if name and name not in hosts:
            hosts.append(name)

    for sub in payload.get("subdomains") or []:
        add_host(fqdn_from_sub(str(sub), root))
    for row in payload.get("data") or []:
        if not isinstance(row, dict):
            continue
        name = fqdn_from_sub(str(row.get("subdomain") or ""), root)
        typ = str(row.get("type") or "").upper()
        val = str(row.get("value") or "").strip()
        records.append({"host": name, "type": typ, "value": val, "last_seen": row.get("last_seen")})
        add_host(name)
        if typ in {"A", "AAAA"} and val:
            if val not in ips:
                ips.append(val)
            if name:
                bucket = host_ips.setdefault(name, [])
                if val not in bucket:
                    bucket.append(val)
        elif typ == "CNAME" and val:
            target = _clean_name(val)
            if target and belongs_to_roots(target, [root]):
                add_host(target)
    if hosts or records:
        add_host(normalize_host(root))
    owned = [h for h in hosts if belongs_to_roots(h, [root])]
    return {
        "hosts": owned,
        "ips": ips,
        "host_ips": host_ips,
        "records": records,
        "more": bool(payload.get("more")),
    }


def parse_host_info(data: dict[str, Any]) -> dict[str, Any]:
    ip = str(data.get("ip_str") or data.get("ip") or "").strip()
    ports: list[int] = []
    for p in data.get("ports") or []:
        try:
            n = int(p)
        except (TypeError, ValueError):
            continue
        if n not in ports:
            ports.append(n)
    if not ports:
        for row in data.get("data") or []:
            if not isinstance(row, dict):
                continue
            try:
                n = int(row.get("port"))
            except (TypeError, ValueError):
                continue
            if n not in ports:
                ports.append(n)
    names: list[str] = []
    for item in data.get("hostnames") or []:
        n = _clean_name(str(item))
        if n and n not in names:
            names.append(n)
    return {"ip": ip, "ports": ports, "hosts": names}


def rank_roots(domains: Iterable[str], known_hosts: Iterable[str] | None = None) -> list[str]:
    """已知主机多的根域优先：同样 1 credit，先打更可能有增量的根域。"""
    roots = [d for d in (normalize_host(x) or "" for x in domains) if d]
    known = [h for h in (normalize_host(x) or "" for x in (known_hosts or [])) if h]

    def score(root: str) -> tuple[int, int, str]:
        n = sum(1 for h in known if h == root or h.endswith("." + root))
        return (-n, len(root), root)

    return sorted(dict.fromkeys(roots), key=score)


def allocate_budget(dns_needed: int, search_needed: int, budget: int) -> tuple[int, int]:
    """预算先给 DNS（扩子域），剩余再给 search（扩 IP/端口）。"""
    cap = max(0, int(budget))
    dns_n = min(max(0, dns_needed), cap)
    search_n = min(max(0, search_needed), max(0, cap - dns_n))
    return dns_n, search_n


def effective_budget(configured: int, credits: int | None, reserve: int) -> int:
    cap = max(0, int(configured))
    if credits is None:
        return cap
    return max(0, min(cap, int(credits) - max(0, int(reserve))))


def build_shodan_queries(
    domains: Iterable[str],
    orgs: Iterable[str],
    *,
    batch_size: int = 6,
    org_search: bool = False,
) -> list[str]:
    """每根域一条 ssl: 查询。Dev/OSS 套餐不支持 OR，禁止拼接。"""
    del batch_size  # 保留参数兼容旧调用
    roots = [d for d in (normalize_host(x) or "" for x in domains) if d]
    queries: list[str] = [f"ssl:{d}" for d in roots]
    if org_search:
        for org in orgs:
            o = str(org).strip()
            if o and not is_vendor_org(o):
                queries.append(f'ssl:"{o}"')
    return list(dict.fromkeys(queries))


def _cache_file(cache_dir: Path, kind: str, key: str) -> Path:
    digest = hashlib.sha1(key.encode("utf-8")).hexdigest()[:16]
    safe = re.sub(r"[^a-z0-9._-]+", "_", key.lower())[:80]
    return cache_dir / f"{kind}_{safe}_{digest}.json"


def cache_get(cache_dir: Path | None, kind: str, key: str, ttl_hours: float) -> dict[str, Any] | None:
    if not cache_dir or ttl_hours <= 0:
        return None
    path = _cache_file(cache_dir, kind, key)
    if not path.is_file():
        return None
    try:
        blob = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    saved = float(blob.get("saved_at") or 0)
    if saved <= 0 or (time.time() - saved) > ttl_hours * 3600:
        return None
    data = blob.get("data")
    return data if isinstance(data, dict) else None


def cache_put(cache_dir: Path | None, kind: str, key: str, data: dict[str, Any]) -> None:
    if not cache_dir:
        return
    cache_dir.mkdir(parents=True, exist_ok=True)
    path = _cache_file(cache_dir, kind, key)
    payload = {"saved_at": time.time(), "key": key, "data": data}
    path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")


def attach_host_ports(
    *,
    domains: list[str],
    host_ips: dict[str, list[str]],
    ip_hosts: dict[str, list[str]],
    ip_port_map: dict[str, list[int]],
    match_host_ports: dict[str, set[int]],
    shared_threshold: int = SHARED_HOST_THRESHOLD,
) -> dict[str, list[int]]:
    """把 IP 端口挂到主机。共享 IP（主机过多）不扇出，避免 CDN 端口污染。"""
    out: dict[str, set[int]] = {h: set(ps) for h, ps in match_host_ports.items()}
    dns_peers: dict[str, set[str]] = {}
    for host, ips in host_ips.items():
        if not belongs_to_roots(host, domains):
            continue
        for ip in ips:
            dns_peers.setdefault(ip, set()).add(host)

    for ip, ports in ip_port_map.items():
        if not ports or len(ports) > 12:
            # 端口特别多的 IP 视为共享入口，只保留 banner 上实际看到的 host:port
            continue
        named = [h for h in (ip_hosts.get(ip) or []) if belongs_to_roots(h, domains)]
        dns_named = sorted(dns_peers.get(ip) or [])
        targets: list[str] = []
        if named and len(named) <= shared_threshold:
            targets.extend(named)
        if dns_named and len(dns_named) <= 3:
            targets.extend(dns_named)
        for host in dict.fromkeys(targets):
            out.setdefault(host, set()).update(ports)
    return {h: sorted(ps) for h, ps in sorted(out.items()) if ps}


def _empty_result(meta: dict[str, Any]) -> dict[str, Any]:
    return {
        "hosts": [],
        "related_hosts": [],
        "dns_hosts": [],
        "ips": [],
        "ip_ports": [],
        "ip_hosts": {},
        "host_ips": {},
        "host_ports": {},
        "matches": [],
        "meta": meta,
    }


def collect_shodan(
    domains: list[str],
    orgs: list[str],
    *,
    limit_per_query: int = 100,
    max_queries: int = 40,
    pause: float = 1.1,
    known_hosts: list[str] | None = None,
    cache_dir: Path | str | None = None,
    cache_hours: float | None = None,
    query_budget: int | None = None,
    credit_reserve: int | None = None,
    host_lookup_max: int = DEFAULT_HOST_LOOKUP_MAX,
    org_search: bool = False,
) -> dict[str, Any]:
    """省额度收集：DNS 子域 → count 跳过 → search 第 1 页 → 免费 host 补端口。"""
    meta: dict[str, Any] = {
        "ok": False,
        "error": None,
        "queries": [],
        "skipped_zero": [],
        "credits_before": None,
        "credits_after": None,
        "plan_order": ["cache", "dns", "count", "search", "host_minify"],
        "org_search": bool(org_search),
    }
    if not shodan_key():
        meta["error"] = "missing API key"
        return _empty_result(meta)

    cache_path = Path(cache_dir) if cache_dir else default_cache_dir()
    ttl = DEFAULT_CACHE_HOURS if cache_hours is None else float(cache_hours)
    budget_cfg = DEFAULT_QUERY_BUDGET if query_budget is None else int(query_budget)
    reserve = DEFAULT_CREDIT_RESERVE if credit_reserve is None else int(credit_reserve)

    try:
        info = api_info()
        meta["credits_before"] = info.get("query_credits")
        meta["plan"] = info.get("plan")
    except Exception as exc:  # noqa: BLE001
        meta["error"] = str(exc)[:200]
        return _empty_result(meta)

    credits_now = meta.get("credits_before")
    try:
        credits_int = int(credits_now) if credits_now is not None else None
    except (TypeError, ValueError):
        credits_int = None
    budget = effective_budget(budget_cfg, credits_int, reserve)
    meta["query_budget"] = budget
    meta["credit_reserve"] = reserve
    meta["cache_hours"] = ttl
    meta["cache_dir"] = str(cache_path)

    spent = 0
    cache_hits = 0
    ranked = rank_roots(domains, known_hosts)
    dns_hosts: list[str] = []
    host_ips: dict[str, list[str]] = {}
    ips: list[str] = []
    dns_more: list[str] = []

    def can_spend() -> bool:
        return spent < budget

    # 1) DNS：每根域 1 credit，优先扩子域
    for root in ranked:
        cached = cache_get(cache_path, "dns", root, ttl)
        payload: dict[str, Any] | None = cached
        if cached is not None:
            cache_hits += 1
            meta.setdefault("dns_cached", []).append(root)
        else:
            if not can_spend():
                meta.setdefault("dns_skipped_budget", []).append(root)
                continue
            try:
                payload = dns_domain(root, page=1)
                spent += 1
                cache_put(cache_path, "dns", root, payload)
                time.sleep(pause)
            except Exception as exc:  # noqa: BLE001
                if _is_http_404(exc):
                    empty = {"domain": root, "subdomains": [], "data": [], "more": False}
                    cache_put(cache_path, "dns", root, empty)
                    meta.setdefault("dns_empty", []).append(root)
                    time.sleep(0.2)
                    continue
                meta.setdefault("dns_errors", []).append(f"{root}:{exc}")
                continue
        parsed = parse_dns_payload(payload or {}, root)
        if parsed.get("more"):
            dns_more.append(root)
        for h in parsed.get("hosts") or []:
            if h not in dns_hosts:
                dns_hosts.append(h)
        for h, addrs in (parsed.get("host_ips") or {}).items():
            bucket = host_ips.setdefault(h, [])
            for ip in addrs:
                if ip not in bucket:
                    bucket.append(ip)
                if ip not in ips:
                    ips.append(ip)

    # 2) count 免费，决定哪些根域值得花 search credit
    planned = build_shodan_queries(ranked, orgs, org_search=org_search)
    counted: list[tuple[str, int]] = []
    for q in planned:
        cached_search = cache_get(cache_path, "search", q, ttl)
        if cached_search is not None:
            cache_hits += 1
            counted.append((q, int(cached_search.get("total") or 0)))
            meta["queries"].append({"query": q, "count": int(cached_search.get("total") or 0), "cached": True})
            continue
        try:
            total = host_count(q)
        except Exception as exc:  # noqa: BLE001
            meta.setdefault("count_errors", []).append(f"{q[:80]}:{type(exc).__name__}")
            counted.append((q, -1))
            continue
        rec = {"query": q, "count": total}
        meta["queries"].append(rec)
        if total <= 0:
            meta["skipped_zero"].append(q)
            cache_put(cache_path, "search", q, {"total": 0, "matches": []})
            continue
        counted.append((q, total))
        time.sleep(0.2)

    counted.sort(key=lambda x: (-(x[1] if x[1] > 0 else 0), x[0]))
    search_slots = max(0, min(max_queries, budget - spent))
    selected: list[str] = []
    paid_needed = 0
    for q, total in counted:
        if total == 0:
            continue
        cached_search = cache_get(cache_path, "search", q, ttl)
        if cached_search is not None:
            selected.append(q)
            continue
        if paid_needed >= search_slots:
            meta.setdefault("search_skipped_budget", []).append(q)
            continue
        selected.append(q)
        paid_needed += 1

    matches: list[dict[str, Any]] = []
    hosts: list[str] = []
    ip_ports: list[str] = []
    ip_port_map: dict[str, list[int]] = {}
    ip_hosts: dict[str, list[str]] = {}
    ip_hosts_obs: dict[str, list[str]] = {}
    match_host_ports: dict[str, set[int]] = {}

    def add_ip_port(ip: str, port: Any) -> None:
        if not ip or port in (None, ""):
            return
        try:
            n = int(port)
        except (TypeError, ValueError):
            return
        token = f"{ip}:{n}"
        if token not in ip_ports:
            ip_ports.append(token)
        bucket = ip_port_map.setdefault(ip, [])
        if n not in bucket:
            bucket.append(n)

    def add_ip_host(ip: str, host: str, *, observed: bool = False) -> None:
        if not ip or not host:
            return
        bucket = ip_hosts.setdefault(ip, [])
        if host not in bucket:
            bucket.append(host)
        if observed:
            seen = ip_hosts_obs.setdefault(ip, [])
            if host not in seen:
                seen.append(host)

    # 3) search 第 1 页：拿 IP/端口/证书名
    paid_searches = 0
    for q in selected:
        cached_search = cache_get(cache_path, "search", q, ttl)
        if cached_search is not None:
            data = cached_search
        else:
            if paid_searches >= search_slots or not can_spend():
                meta.setdefault("search_skipped_budget", []).append(q)
                continue
            try:
                data = host_search(q, page=1)
                spent += 1
                paid_searches += 1
                cache_put(
                    cache_path,
                    "search",
                    q,
                    {"total": data.get("total"), "matches": data.get("matches") or []},
                )
                time.sleep(pause)
            except Exception as exc:  # noqa: BLE001
                meta.setdefault("search_errors", []).append(f"{q[:80]}:{exc}")
                continue
        rows = data.get("matches") or []
        taken = 0
        for row in rows:
            if taken >= limit_per_query:
                break
            if not isinstance(row, dict):
                continue
            parsed = parse_match(row)
            parsed["query"] = q
            parsed["total"] = data.get("total")
            if not match_belongs(parsed, list(domains), list(orgs)):
                meta["dropped_unrelated"] = int(meta.get("dropped_unrelated") or 0) + 1
                continue
            matches.append(parsed)
            taken += 1
            ip = parsed.get("ip") or ""
            port = parsed.get("port")
            if ip:
                if ip not in ips:
                    ips.append(ip)
                add_ip_port(ip, port)
                for h in parsed.get("hosts") or []:
                    add_ip_host(ip, h, observed=True)
                    if belongs_to_roots(h, domains) and port not in (None, ""):
                        try:
                            match_host_ports.setdefault(h, set()).add(int(port))
                        except (TypeError, ValueError):
                            pass
                    if h not in hosts:
                        hosts.append(h)

    # DNS A 记录补 ip→host，便于后面把端口挂回主机
    for host, addrs in host_ips.items():
        for ip in addrs:
            add_ip_host(ip, host)

    # 4) 免费 host minify：补 search 页看不到的同 IP 其它端口
    lookup_ips = sorted(ips, key=lambda x: (":" in x, x))[: max(0, int(host_lookup_max))]
    host_lookups = 0
    for ip in lookup_ips:
        cached_host = cache_get(cache_path, "host", ip, ttl)
        info_row: dict[str, Any] | None = cached_host
        if cached_host is not None:
            cache_hits += 1
        else:
            try:
                info_row = host_info(ip, minify=True)
                cache_put(cache_path, "host", ip, info_row)
                host_lookups += 1
                time.sleep(0.35)
            except Exception as exc:  # noqa: BLE001
                if _is_http_404(exc):
                    cache_put(cache_path, "host", ip, {"ip_str": ip, "ports": [], "hostnames": []})
                    meta["host_empty"] = int(meta.get("host_empty") or 0) + 1
                    continue
                meta.setdefault("host_errors", []).append(f"{ip}:{str(exc)[:80]}")
                continue
        parsed_host = parse_host_info(info_row or {})
        hip = parsed_host.get("ip") or ip
        for p in parsed_host.get("ports") or []:
            add_ip_port(hip, p)
        for h in parsed_host.get("hosts") or []:
            add_ip_host(hip, h, observed=True)
            if h not in hosts:
                hosts.append(h)

    owned_dns = [h for h in dns_hosts if belongs_to_roots(h, domains)]
    owned_search = [h for h in hosts if belongs_to_roots(h, domains)]
    owned = list(dict.fromkeys(owned_dns + owned_search))
    related = [h for h in hosts if h not in owned]
    host_ports = attach_host_ports(
        domains=list(domains),
        host_ips=host_ips,
        ip_hosts=ip_hosts_obs,
        ip_port_map=ip_port_map,
        match_host_ports=match_host_ports,
    )
    try:
        meta["credits_after"] = api_info().get("query_credits")
    except Exception:  # noqa: BLE001
        pass
    meta["ok"] = True
    meta["credits_spent_est"] = spent
    meta["cache_hits"] = cache_hits
    meta["search_queries"] = selected
    meta["match_count"] = len(matches)
    meta["dns_hosts"] = len(owned_dns)
    meta["owned_hosts"] = len(owned)
    meta["related_hosts"] = len(related)
    meta["ips"] = len(ips)
    meta["ip_ports"] = len(ip_ports)
    meta["host_ports"] = len(host_ports)
    meta["host_lookups"] = host_lookups
    meta["dns_more"] = dns_more
    meta["ranked_roots"] = ranked
    return {
        "hosts": owned,
        "related_hosts": related,
        "dns_hosts": owned_dns,
        "ips": ips,
        "ip_ports": ip_ports,
        "ip_hosts": ip_hosts,
        "host_ips": host_ips,
        "host_ports": host_ports,
        "matches": matches,
        "meta": meta,
    }
