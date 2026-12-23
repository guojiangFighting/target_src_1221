#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
步骤 3：根域名 → 子域。

策略（对齐 src-asset-step-redundancy.html）：
  1 个被动 B 类主干（subfinder）
  + 证书/免费源 A 类兜底（crt.sh、HackerTarget、AlienVault）
  + 可选 dnsx 解析
  + 可选小字典主动补洞（默认关）

故意不并行堆 subfinder+amass+OneForAll：被动源高度重叠。
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Iterable

ROOT = Path(__file__).resolve().parent
WORKSPACE = ROOT.parent
if str(WORKSPACE) not in sys.path:
    sys.path.insert(0, str(WORKSPACE))

from common.bins import which_tool  # noqa: E402
from common.crtsh import fetch_rows, names_from_rows  # noqa: E402
from common.netguard import (  # noqa: E402
    detect_wildcard_ips,
    doh_resolve_hosts,
    fake_ip_ratio,
    filter_resolved_rows,
    row_trusted_ips,
)

DEFAULT_BIN = WORKSPACE / "tools" / "bin"
DEFAULT_WORDLIST = ROOT / "wordlists" / "small.txt"
USER_AGENT = "src-targetsGet-step3/1.0 (+local research)"
FAKE_IP_DEGRADE = 0.2
FAKE_IP_FAIL = 0.5

# 主动补洞默认小前缀：补被动常漏的边缘名，不是大字典卷覆盖
DEFAULT_PREFIXES = [
    "www",
    "mail",
    "api",
    "app",
    "admin",
    "test",
    "dev",
    "stg",
    "stage",
    "staging",
    "uat",
    "qa",
    "beta",
    "m",
    "mobile",
    "cdn",
    "static",
    "img",
    "image",
    "oss",
    "vpn",
    "oa",
    "sso",
    "auth",
    "login",
    "portal",
    "git",
    "gitlab",
    "jenkins",
    "ci",
    "monitor",
    "grafana",
    "kibana",
    "nacos",
    "apollo",
    "gateway",
    "open",
    "openapi",
    "docs",
    "wiki",
]


def load_roots(path: Path | None, domains: list[str]) -> list[str]:
    items: list[str] = []
    if path:
        for raw in path.read_text(encoding="utf-8-sig").splitlines():
            s = raw.strip().lower().rstrip(".")
            if not s or s.startswith("#"):
                continue
            items.append(s)
    for d in domains:
        s = d.strip().lower().rstrip(".")
        if s:
            items.append(s)
    seen: set[str] = set()
    out: list[str] = []
    for x in items:
        if x in seen:
            continue
        seen.add(x)
        out.append(x)
    return out


def ensure_outdir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    return path


def normalize_host(host: str, root: str) -> str | None:
    h = host.strip().lower().rstrip(".")
    if not h or "*" in h or " " in h:
        return None
    # crt.sh 偶发带 email / URL
    if "/" in h or "@" in h:
        return None
    root = root.lower().rstrip(".")
    if h == root or h.endswith("." + root):
        return h
    return None


def _http_opener() -> urllib.request.OpenerDirector:
    proxy = (
        os.environ.get("HTTPS_PROXY")
        or os.environ.get("HTTP_PROXY")
        or os.environ.get("https_proxy")
        or os.environ.get("http_proxy")
        or ""
    )
    if proxy:
        return urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": proxy, "https": proxy})
        )
    return urllib.request.build_opener()


def http_get_json(url: str, timeout: float = 25.0) -> Any:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    with _http_opener().open(req, timeout=timeout) as resp:
        raw = resp.read()
    return json.loads(raw.decode("utf-8", errors="replace"))


def http_get_text(url: str, timeout: float = 25.0) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with _http_opener().open(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")


def _retry(fn, attempts: int = 3, base: float = 1.2):
    last: Exception | None = None
    for i in range(max(1, attempts)):
        try:
            return fn(), None
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, socket.timeout, OSError) as e:
            last = e
            time.sleep(base * (2**i))
    return None, last


def source_crtsh(root: str) -> tuple[set[str], str]:
    """证书透明度兜底（A 类单源）。走串行长超时客户端。"""
    try:
        data, meta = fetch_rows(root)
    except Exception as exc:  # noqa: BLE001
        print(f"  [crtsh] skip {root}: {exc}", flush=True)
        return set(), str(exc)
    found: set[str] = set()
    for part in names_from_rows(data):
        h = normalize_host(part, root)
        if h:
            found.add(h)
    tag = "cache" if meta.get("cached") else str(meta.get("query") or "full")
    print(f"  [crtsh] {root}: {len(found)} via {tag}", flush=True)
    return found, ""


def source_hackertarget(root: str) -> tuple[set[str], str]:
    url = f"https://api.hackertarget.com/hostsearch/?q={urllib.parse.quote(root)}"
    text, err = _retry(lambda: http_get_text(url, timeout=20))
    if err:
        print(f"  [hackertarget] skip {root}: {err}", flush=True)
        return set(), str(err)
    text = text or ""
    if "error" in text.lower() and "api count" in text.lower():
        print(f"  [hackertarget] rate-limited {root}", flush=True)
        return set(), "rate-limited"
    found: set[str] = set()
    for line in text.splitlines():
        host = line.split(",")[0].strip()
        h = normalize_host(host, root)
        if h:
            found.add(h)
    return found, ""


def source_otx(root: str) -> tuple[set[str], str]:
    url = (
        "https://otx.alienvault.com/api/v1/indicators/domain/"
        f"{urllib.parse.quote(root)}/passive_dns"
    )
    data, err = _retry(lambda: http_get_json(url, timeout=30))
    if err:
        print(f"  [otx] skip {root}: {err}", flush=True)
        return set(), str(err)
    found: set[str] = set()
    if not isinstance(data, dict):
        return found, "non-dict"
    for row in data.get("passive_dns") or []:
        h = normalize_host(str(row.get("hostname") or ""), root)
        if h:
            found.add(h)
    return found, ""


def run_subfinder(
    roots: list[str],
    bin_path: Path,
    out_jsonl: Path,
    timeout_min: int,
    all_sources: bool,
) -> dict[str, set[str]]:
    """被动 B 类主干。用 -cs/-oJ 记下每个子域来自哪些源，便于算重叠。"""
    by_src: dict[str, set[str]] = defaultdict(set)
    if not roots:
        return by_src
    list_file = out_jsonl.parent / "_roots_for_subfinder.txt"
    list_file.write_text("\n".join(roots) + "\n", encoding="utf-8")
    cmd = [
        str(bin_path),
        "-dL",
        str(list_file),
        "-silent",
        "-oJ",
        "-cs",
        "-o",
        str(out_jsonl),
        "-max-time",
        str(timeout_min),
        "-duc",
        "-es",
        "crtsh",
    ]
    if all_sources:
        cmd.append("-all")
    print(f"  [subfinder] {' '.join(cmd)}", flush=True)
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    except OSError as e:
        print(f"  [subfinder] failed to start: {e}", flush=True)
        return by_src
    if r.returncode != 0:
        print(f"  [subfinder] exit={r.returncode} stderr={r.stderr[-500:]}", flush=True)
    if not out_jsonl.exists():
        return by_src
    for line in out_jsonl.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        host = str(obj.get("host") or obj.get("input") or "").lower().rstrip(".")
        sources = obj.get("sources") or obj.get("source") or []
        if isinstance(sources, str):
            sources = [sources]
        if not host:
            continue
        if not sources:
            by_src["subfinder"].add(host)
            continue
        for s in sources:
            by_src[f"subfinder:{s}"].add(host)
    return by_src


def run_builtin_passive(
    root: str, enabled: Iterable[str]
) -> tuple[dict[str, set[str]], dict[str, Any]]:
    enabled_set = set(enabled)
    mapping = {
        "hackertarget": source_hackertarget,
        "otx": source_otx,
    }
    out: dict[str, set[str]] = {}
    health: dict[str, Any] = {}
    for name, fn in mapping.items():
        if name not in enabled_set:
            continue
        got, err = fn(root)
        out[name] = got
        health[name] = {
            "ok": not err,
            "count": len(got),
            "error": err,
            "root": root,
        }
        print(f"  [{name}] {root}: {len(got)}" + (f" err={err}" if err else ""), flush=True)
        time.sleep(0.4)
    return out, health


def load_prefixes(path: Path | None) -> list[str]:
    if path and path.exists():
        xs = []
        for raw in path.read_text(encoding="utf-8-sig").splitlines():
            s = raw.strip().lower()
            if s and not s.startswith("#"):
                xs.append(s)
        return xs or list(DEFAULT_PREFIXES)
    return list(DEFAULT_PREFIXES)


def active_candidates(roots: list[str], prefixes: list[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for root in roots:
        for p in prefixes:
            host = f"{p}.{root}"
            if host not in seen:
                seen.add(host)
                out.append(host)
    return out


def run_dnsx(hosts: list[str], bin_path: Path, out_jsonl: Path, threads: int) -> list[dict[str, Any]]:
    if not hosts:
        return []
    infile = out_jsonl.parent / "_hosts_for_dnsx.txt"
    infile.write_text("\n".join(hosts) + "\n", encoding="utf-8")
    cmd = [
        str(bin_path),
        "-l",
        str(infile),
        "-silent",
        "-json",
        "-o",
        str(out_jsonl),
        "-t",
        str(threads),
        "-retry",
        "2",
    ]
    print(f"  [dnsx] resolving {len(hosts)} hosts", flush=True)
    # DNS 解析不要走 HTTP 代理，否则大量无应答
    old_env = {
        k: os.environ.get(k)
        for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy")
    }
    for k in list(old_env):
        os.environ.pop(k, None)
    try:
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
        except OSError as e:
            print(f"  [dnsx] failed to start: {e}", flush=True)
            return []
    finally:
        for k, v in old_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    if r.returncode != 0:
        print(f"  [dnsx] exit={r.returncode} stderr={r.stderr[-400:]}", flush=True)
    rows: list[dict[str, Any]] = []
    if not out_jsonl.exists():
        return rows
    for line in out_jsonl.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return rows


def resolve_hosts(
    hosts: list[str],
    dnsx: Path | None,
    out_jsonl: Path,
    threads: int,
    force_doh: bool,
    allow_doh: bool,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """dnsx 后若 fake-IP 比例高则改走 DoH；最终只保留可信解析。"""
    info: dict[str, Any] = {
        "resolver": "none",
        "raw": 0,
        "fake_ip_ratio": 0.0,
        "filter": {},
        "doh_fallback": False,
    }
    if not hosts:
        return [], info
    rows: list[dict[str, Any]] = []
    use_doh = force_doh or not dnsx
    if dnsx and not force_doh:
        rows = run_dnsx(hosts, dnsx, out_jsonl, threads)
        info["resolver"] = "dnsx"
        info["raw"] = len(rows)
        ratio = fake_ip_ratio(rows)
        info["fake_ip_ratio"] = round(ratio, 4)
        if allow_doh and ratio >= FAKE_IP_DEGRADE:
            print(
                f"  [dns] fake-IP ratio={ratio:.2%} ≥ {FAKE_IP_DEGRADE:.0%} → DoH fallback",
                flush=True,
            )
            use_doh = True
            info["doh_fallback"] = True
    if use_doh:
        print(f"  [doh] resolving {len(hosts)} hosts", flush=True)
        rows = doh_resolve_hosts(hosts)
        info["resolver"] = "cloudflare-doh"
        info["raw"] = len(rows)
        info["fake_ip_ratio"] = round(fake_ip_ratio(rows), 4)
        with out_jsonl.open("w", encoding="utf-8") as f:
            for row in rows:
                f.write(json.dumps(row, ensure_ascii=False) + "\n")
    return rows, info


def merge_maps(maps: list[dict[str, set[str]]]) -> dict[str, set[str]]:
    merged: dict[str, set[str]] = defaultdict(set)
    for m in maps:
        for k, vs in m.items():
            merged[k].update(vs)
    return dict(merged)


def compute_overlap(by_source: dict[str, set[str]]) -> dict[str, Any]:
    """验证冗余：两两 Jaccard + 仅单源独有。"""
    names = sorted(by_source.keys())
    pairwise = []
    for i, a in enumerate(names):
        for b in names[i + 1 :]:
            sa, sb = by_source[a], by_source[b]
            inter = len(sa & sb)
            union = len(sa | sb) or 1
            pairwise.append(
                {
                    "a": a,
                    "b": b,
                    "intersection": inter,
                    "only_a": len(sa - sb),
                    "only_b": len(sb - sa),
                    "jaccard": round(inter / union, 4),
                }
            )
    pairwise.sort(key=lambda x: (-x["jaccard"], -x["intersection"]))
    unique_only = {}
    for name in names:
        others: set[str] = set()
        for n2, s2 in by_source.items():
            if n2 != name:
                others |= s2
        unique_only[name] = sorted(by_source[name] - others)
    return {
        "source_counts": {k: len(v) for k, v in sorted(by_source.items(), key=lambda x: -len(x[1]))},
        "pairwise_top": pairwise[:30],
        "unique_only_counts": {k: len(v) for k, v in unique_only.items()},
        "unique_only_samples": {k: v[:20] for k, v in unique_only.items() if v},
    }


def write_outputs(
    outdir: Path,
    roots: list[str],
    by_source: dict[str, set[str]],
    resolved_rows: list[dict[str, Any]],
    meta: dict[str, Any],
) -> None:
    all_hosts: set[str] = set()
    for vs in by_source.values():
        all_hosts |= vs
    # 根域本身也写入，方便后续流水线
    all_hosts |= set(roots)
    hosts_sorted = sorted(all_hosts)
    (outdir / "subdomains.txt").write_text(
        "\n".join(hosts_sorted) + ("\n" if hosts_sorted else ""), encoding="utf-8"
    )
    by_source_json = {k: sorted(v) for k, v in sorted(by_source.items())}
    (outdir / "by_source.json").write_text(
        json.dumps(by_source_json, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    overlap = compute_overlap(by_source)
    (outdir / "overlap.json").write_text(
        json.dumps(overlap, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    with (outdir / "resolved.jsonl").open("w", encoding="utf-8") as f:
        for row in resolved_rows:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
    if resolved_rows:
        resolved_hosts = sorted(
            {
                str(r.get("host") or r.get("input") or "").lower().rstrip(".")
                for r in resolved_rows
                if r.get("host") or r.get("input")
            }
        )
        (outdir / "resolved.txt").write_text(
            "\n".join(resolved_hosts) + ("\n" if resolved_hosts else ""), encoding="utf-8"
        )
    summary = {
        "status": meta.get("status", "ok"),
        "roots": len(roots),
        "subdomains_total": len(hosts_sorted),
        "sources": {k: len(v) for k, v in sorted(by_source.items(), key=lambda x: -len(x[1]))},
        "source_health": meta.get("source_health") or {},
        "resolved": len(resolved_rows),
        "dns": meta.get("dns") or {},
        "overlap_hint": {
            "top_pairs": overlap.get("pairwise_top", [])[:5],
            "unique_only_counts": overlap.get("unique_only_counts"),
        },
        "meta": meta,
        "files": [
            "subdomains.txt",
            "by_source.json",
            "overlap.json",
            "summary.json",
            "resolved.jsonl",
        ]
        + (["resolved.txt"] if resolved_rows else []),
    }
    (outdir / "summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(json.dumps(summary, ensure_ascii=False, indent=2))


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="步骤3：根域名 → 子域（subfinder 主干 + crt.sh 等兜底 + 可选主动）"
    )
    p.add_argument("-f", "--roots-file", type=Path, help="根域名文件（步骤2 roots.txt）")
    p.add_argument("-d", "--domain", action="append", default=[], help="单个根域名，可重复")
    p.add_argument("-o", "--outdir", type=Path, default=ROOT / "out", help="输出目录")
    p.add_argument("--bin-dir", type=Path, default=DEFAULT_BIN, help="外部二进制目录")
    p.add_argument(
        "--builtin",
        default="crtsh,hackertarget,otx",
        help="内置被动源，逗号分隔；可用 none 关闭",
    )
    p.add_argument("--no-subfinder", action="store_true", help="跳过 subfinder")
    p.add_argument("--subfinder-all", action="store_true", help="subfinder -all（更慢）")
    p.add_argument("--subfinder-max-time", type=int, default=8, help="subfinder 每批最大分钟")
    p.add_argument("--resolve", action="store_true", help="对合并结果跑解析")
    p.add_argument("--active", action="store_true", help="小字典主动补洞")
    p.add_argument("--wordlist", type=Path, default=None, help="主动前缀词表，一行一个")
    p.add_argument("--threads", type=int, default=50, help="dnsx 线程")
    p.add_argument("--doh", action="store_true", help="强制 Cloudflare DoH，绕过 fake-IP")
    p.add_argument("--no-doh", action="store_true", help="禁用 DoH 回退")
    p.add_argument(
        "--parallel-roots",
        type=int,
        default=3,
        help="内置被动源按根域并行度",
    )
    p.add_argument("--run-id", default="", help="跑次 ID，结束时写入 PostgreSQL")
    return p.parse_args()


def main() -> int:
    args = parse_args()
    roots = load_roots(args.roots_file, args.domain)
    if not roots:
        print("请提供 -f roots.txt 或 -d domain", file=sys.stderr)
        return 2

    outdir = ensure_outdir(args.outdir)
    bin_dir = args.bin_dir
    subfinder = None if args.no_subfinder else which_tool("subfinder", bin_dir)
    dnsx = which_tool("dnsx", bin_dir)

    print(f"[step3] roots={len(roots)} out={outdir}", flush=True)
    print(f"[tools] subfinder={subfinder or 'MISSING'} dnsx={dnsx or 'MISSING'}", flush=True)

    maps: list[dict[str, set[str]]] = []
    source_health: dict[str, Any] = {}

    if subfinder:
        sf_jsonl = outdir / "_subfinder.jsonl"
        maps.append(
            run_subfinder(
                roots,
                subfinder,
                sf_jsonl,
                max(1, args.subfinder_max_time),
                args.subfinder_all,
            )
        )
        total_sf = len(set().union(*maps[-1].values())) if maps[-1] else 0
        source_health["subfinder"] = {
            "ok": total_sf > 0,
            "count": total_sf,
            "status": "ok" if total_sf > 0 else "empty",
        }
        print(f"  [subfinder] unique hosts={total_sf}", flush=True)
    else:
        source_health["subfinder"] = {"ok": False, "count": 0, "status": "skipped"}
        print("  [subfinder] not found — 仅用内置被动源（覆盖会明显变窄）", flush=True)

    builtin = [x.strip() for x in args.builtin.split(",") if x.strip() and x.strip() != "none"]
    if builtin:
        builtin_maps: dict[str, set[str]] = defaultdict(set)
        builtin_health: dict[str, dict[str, Any]] = {
            n: {"ok": 0, "fail": 0, "count": 0, "errors": []} for n in builtin
        }

        def absorb(src: str, hosts: set[str], health: dict[str, Any]) -> None:
            builtin_maps[src].update(hosts)
            rec = builtin_health.setdefault(src, {"ok": 0, "fail": 0, "count": 0, "errors": []})
            if health.get("ok"):
                rec["ok"] = int(rec.get("ok") or 0) + 1
            else:
                rec["fail"] = int(rec.get("fail") or 0) + 1
                if health.get("error"):
                    rec["errors"].append(str(health.get("error"))[:180])

        # crt.sh 必须串行：并行根域会把源站 502/限流放大。
        if "crtsh" in builtin:
            print(f"[crtsh] serial roots={len(roots)}", flush=True)
            for root in roots:
                got, err = source_crtsh(root)
                absorb("crtsh", got, {"ok": not err, "error": err, "count": len(got), "root": root})

        others = [n for n in builtin if n != "crtsh"]
        if others:
            def one(root: str) -> tuple[dict[str, set[str]], dict[str, Any]]:
                return run_builtin_passive(root, others)

            with ThreadPoolExecutor(max_workers=max(1, args.parallel_roots)) as ex:
                futs = {ex.submit(one, r): r for r in roots}
                for fut in as_completed(futs):
                    got, health = fut.result()
                    for src, hosts in got.items():
                        absorb(src, hosts, health.get(src) or {})
        for src, hosts in builtin_maps.items():
            builtin_health.setdefault(src, {})["count"] = len(hosts)
            fails = int(builtin_health[src].get("fail") or 0)
            oks = int(builtin_health[src].get("ok") or 0)
            builtin_health[src]["status"] = (
                "ok" if oks and not fails else ("degraded" if oks else "failed")
            )
        source_health.update(builtin_health)
        maps.append(dict(builtin_maps))
    else:
        for n in ("crtsh", "hackertarget", "otx"):
            source_health[n] = {"status": "skipped", "count": 0}

    by_source = merge_maps(maps)
    all_passive = set().union(*by_source.values()) if by_source else set()

    resolved_rows: list[dict[str, Any]] = []
    active_hits: set[str] = set()
    dns_info: dict[str, Any] = {}
    force_doh = bool(args.doh)
    allow_doh = not bool(args.no_doh)
    wildcard_ips: dict[str, list[str]] = {}
    if (args.active or args.resolve) and allow_doh:
        print("[wildcard] random-label DoH check", flush=True)
        try:
            wildcard_ips = detect_wildcard_ips(roots)
        except Exception as exc:  # noqa: BLE001
            print(f"  [wildcard] skip: {exc}", flush=True)
            wildcard_ips = {}
        print(f"  [wildcard] roots_hit={len(wildcard_ips)}", flush=True)

    raw_active_rows: list[dict[str, Any]] = []
    if args.active:
        prefixes = load_prefixes(args.wordlist or DEFAULT_WORDLIST)
        cands = active_candidates(roots, prefixes)
        cands = [h for h in cands if h not in all_passive]
        raw_active_rows, active_dns = resolve_hosts(
            cands,
            dnsx,
            outdir / "_active_dnsx.jsonl",
            args.threads,
            force_doh=force_doh,
            allow_doh=allow_doh,
        )
        kept, filt = filter_resolved_rows(raw_active_rows, wildcard_ips)
        for row in kept:
            host = str(row.get("host") or row.get("input") or "").lower().rstrip(".")
            if host and row_trusted_ips(row):
                active_hits.add(host)
        if active_hits:
            by_source["active:dnsx-wordlist"] = active_hits
        dns_info["active"] = {**active_dns, "filter": filt, "hits_trusted": len(active_hits)}
        print(
            f"  [active] candidates={len(cands)} trusted_hits={len(active_hits)} "
            f"dropped_untrusted={filt.get('untrusted', 0)} wildcard={filt.get('wildcard', 0)}",
            flush=True,
        )
        source_health["active"] = {
            "status": "ok" if active_hits or not cands else "empty",
            "count": len(active_hits),
            "candidates": len(cands),
        }

    if args.resolve:
        hosts = sorted(set().union(*by_source.values()) | set(roots) if by_source else set(roots))
        raw_rows, resolve_dns = resolve_hosts(
            hosts,
            dnsx,
            outdir / "_resolve_dnsx.jsonl",
            args.threads,
            force_doh=force_doh or bool((dns_info.get("active") or {}).get("doh_fallback")),
            allow_doh=allow_doh,
        )
        resolved_rows, filt = filter_resolved_rows(raw_rows, wildcard_ips)
        dns_info["resolve"] = {**resolve_dns, "filter": filt, "kept": len(resolved_rows)}
        print(
            f"  [resolve] raw={len(raw_rows)} trusted={len(resolved_rows)} "
            f"untrusted={filt.get('untrusted', 0)}",
            flush=True,
        )

    fake_ratio = float((dns_info.get("resolve") or dns_info.get("active") or {}).get("fake_ip_ratio") or 0)
    if dns_info.get("resolve", {}).get("resolver") == "cloudflare-doh":
        fake_ratio = float(dns_info["resolve"].get("fake_ip_ratio") or 0)
    status = "ok"
    core_ok = any(
        int((source_health.get(n) or {}).get("count") or 0) > 0
        for n in ("subfinder", "crtsh", "hackertarget", "otx")
    )
    if not core_ok and not active_hits:
        status = "degraded"
    if fake_ratio >= FAKE_IP_FAIL and (dns_info.get("resolve") or {}).get("resolver") != "cloudflare-doh":
        status = "failed"
    elif fake_ratio >= FAKE_IP_DEGRADE:
        status = "degraded" if status == "ok" else status
    builtin_failed = [
        n
        for n in builtin
        if (source_health.get(n) or {}).get("status") == "failed"
    ]
    if builtin_failed and status == "ok":
        status = "degraded"

    meta = {
        "status": status,
        "strategy": "1x subfinder(B) + builtin A(crtsh/ht/otx) + trusted DNS (dnsx/DoH)",
        "why_not_stack_aggregators": (
            "被动聚合器共享 CT/数据集/搜索引擎等数据面；重叠高。"
            "主动与被动正交，用小字典补洞而不是再跑一个被动工具。"
        ),
        "subfinder": str(subfinder) if subfinder else None,
        "dnsx": str(dnsx) if dnsx else None,
        "builtin": builtin,
        "active": bool(args.active),
        "resolve": bool(args.resolve),
        "doh": allow_doh,
        "wildcard_ips": wildcard_ips,
        "source_health": source_health,
        "dns": dns_info,
        "fake_ip_ratio": fake_ratio,
    }
    write_outputs(outdir, roots, by_source, resolved_rows, meta)
    from common.persist import finish_collector

    finish_collector("3", outdir, getattr(args, "run_id", "") or "")
    if status == "failed":
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
