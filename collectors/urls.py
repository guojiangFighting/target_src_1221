#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
步骤 3b：URL / JS / 页面内发现（与步骤 3 子域并行，不是 5.5）。

P0：
  1) 优先用探活种子再 katana（httpx / --live）
  2) katana 默认 -jc
  3) 内置 URL 归一去噪（类 uro：去追踪参数 + 排序 query 再去重）

P0.5（同功能差距实测后）：
  4) hist 抽主机 → httpx 探活 → 再 katana（对齐 reconftw：活站再爬）
  5) katana 默认 depth=3 + -iqp/-aff/-pc
  6) gau 稀疏时 CDX 并集兜底；gau 加 retries（不用 --fp，本环境会空结果）
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from collections import defaultdict
from pathlib import Path
from typing import Iterable
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

ROOT = Path(__file__).resolve().parent
WORKSPACE = ROOT.parent
DEFAULT_BIN = WORKSPACE / "tools" / "bin"
USER_AGENT = "src-targetsGet-step3b/1.0 (+authorized asset recon)"
if str(WORKSPACE) not in sys.path:
    sys.path.insert(0, str(WORKSPACE))

from common.bins import which_tool  # noqa: E402
from common.js_extract import pick_js_urls, run_js_extract, write_js_outputs  # noqa: E402
# gau 结果少于此值（且未达 hist-limit）时并入 CDX
HIST_SPARSE_FLOOR = 200
# hist→httpx 默认最多探活多少主机（根域/seeds 另计）
DEFAULT_MAX_HIST_LIVE = 60

# 常见追踪参数：归一时丢弃（对齐 uro/urless 去噪思路）
TRACKING_PARAMS = {
    "utm_source",
    "utm_medium",
    "utm_campaign",
    "utm_term",
    "utm_content",
    "utm_id",
    "utm_reader",
    "utm_name",
    "utm_social",
    "utm_social-type",
    "gclid",
    "gclsrc",
    "dclid",
    "fbclid",
    "fb_action_ids",
    "fb_action_types",
    "fb_source",
    "mc_cid",
    "mc_eid",
    "msclkid",
    "zanpid",
    "igshid",
    "_ga",
    "_gl",
    "yclid",
    "spm",
    "scm",
    "from",
    "sources",  # 货拉拉营销参数常见
}


def load_lines(path: Path | None, extras: list[str] | None = None) -> list[str]:
    items: list[str] = []
    if path and path.exists():
        for raw in path.read_text(encoding="utf-8-sig").splitlines():
            s = raw.strip()
            if s and not s.startswith("#"):
                items.append(s)
    for x in extras or []:
        if x.strip():
            items.append(x.strip())
    seen: set[str] = set()
    out: list[str] = []
    for x in items:
        k = x.lower()
        if k in seen:
            continue
        seen.add(k)
        out.append(x)
    return out


def which_tool_local(name: str, bin_dir: Path) -> Path | None:
    return which_tool(
        name,
        bin_dir,
        WORKSPACE / "tools" / "bin",
    )


def run_cmd(cmd: list[str], timeout: int = 600) -> tuple[int, str, str]:
    try:
        p = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            stdin=subprocess.DEVNULL,
        )
        return p.returncode, p.stdout or "", p.stderr or ""
    except FileNotFoundError:
        return 127, "", "not found"
    except subprocess.TimeoutExpired as exc:
        # 超时仍保留已写出的 stdout，避免 gau/katana 长时间跑后整批记 0
        out = exc.stdout or b""
        err = exc.stderr or b""
        if isinstance(out, bytes):
            out = out.decode("utf-8", "replace")
        if isinstance(err, bytes):
            err = err.decode("utf-8", "replace")
        return 124, out or "", (err or "") + "\ntimeout"


def normalize_url(u: str) -> str | None:
    """基础合法化：补 scheme、小写 host、去 fragment。"""
    s = u.strip().strip('"').strip("'")
    if not s or s.startswith("#"):
        return None
    if s.startswith("//"):
        s = "https:" + s
    if not re.match(r"^https?://", s, re.I):
        if s.startswith("/") or " " in s:
            return None
        if re.match(r"^[a-z0-9.-]+\.[a-z]{2,}(/|$)", s, re.I):
            s = "https://" + s
        else:
            return None
    try:
        p = urlparse(s)
        if not p.netloc or not p.hostname:
            return None
        host = p.hostname.lower()
        port = p.port
        netloc = host
        if port and not ((p.scheme == "http" and port == 80) or (p.scheme == "https" and port == 443)):
            netloc = f"{host}:{port}"
        path = p.path or "/"
        return urlunparse((p.scheme.lower(), netloc, path, "", p.query, ""))
    except Exception:
        return None


def canonicalize_url(u: str) -> str | None:
    """类 uro：去追踪参数、query 排序，供去重。"""
    base = normalize_url(u)
    if not base:
        return None
    p = urlparse(base)
    q = []
    for k, v in parse_qsl(p.query, keep_blank_values=True):
        if k.lower() in TRACKING_PARAMS:
            continue
        if k.lower().startswith("utm_"):
            continue
        q.append((k, v))
    q.sort(key=lambda kv: (kv[0].lower(), kv[1]))
    return urlunparse((p.scheme, p.netloc, p.path or "/", "", urlencode(q, doseq=True), ""))


def host_from_url(u: str) -> str | None:
    try:
        h = urlparse(u).hostname
        return h.lower().rstrip(".") if h else None
    except Exception:
        return None


def in_scope(host: str | None, roots: list[str]) -> bool:
    if not host or not roots:
        return True
    h = host.lower().rstrip(".")
    for r in roots:
        r = r.lower().rstrip(".")
        if h == r or h.endswith("." + r):
            return True
    return False


def sane_host(host: str | None, roots: list[str]) -> bool:
    """过滤 katana/归档噪声主机名。"""
    if not host or not in_scope(host, roots):
        return False
    h = host.lower().rstrip(".")
    if len(h) > 80:
        return False
    labels = h.split(".")
    if len(labels) > 6:
        return False
    for lab in labels:
        if not lab or len(lab) > 40:
            return False
        if lab.startswith("-") or lab.endswith("-"):
            return False
        if not re.match(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?$", lab):
            return False
    return True


def line_to_seed_url(s: str) -> str | None:
    s = s.strip()
    if not s:
        return None
    if re.match(r"^https?://", s, re.I):
        return normalize_url(s)
    # host or host:port
    host = s.split("/")[0].strip().lower()
    if not host:
        return None
    return normalize_url(f"https://{host}/")


def cdx_wayback(domain: str, limit: int = 2000) -> list[str]:
    q = urllib.parse.urlencode(
        {
            "url": f"*.{domain}/*",
            "output": "json",
            "fl": "original",
            "collapse": "urlkey",
            "limit": str(limit),
        }
    )
    url = f"https://web.archive.org/cdx/search/cdx?{q}"
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
    except Exception:
        return []
    out: list[str] = []
    for row in data[1:] if isinstance(data, list) and data else []:
        raw = row[0] if isinstance(row, list) and row else (row if isinstance(row, str) else None)
        nu = canonicalize_url(str(raw)) if raw else None
        if nu:
            out.append(nu)
    return out


def _collect_lines_dedup(lines: Iterable[str]) -> list[str]:
    """先规范化并去重，不做条数截断。"""
    return dedupe_urls(lines)


def collect_hist(domains: list[str], bin_dir: Path, limit: int) -> tuple[list[str], dict]:
    meta: dict = {
        "tool": None,
        "ok": False,
        "error": None,
        "counts": {},
        "cdx_supplement": None,
        "truncated": False,
    }
    per_domain: dict[str, list[str]] = {}
    gau = which_tool("gau", bin_dir)
    urlfinder = which_tool("urlfinder", bin_dir)
    waybackurls = which_tool("waybackurls", bin_dir)
    primary = "none"

    if gau:
        # 不用 --fp：本机实测会落到 0 条；providers 显式全开也曾空结果
        primary = "gau"
        meta["tool"] = "gau"
        for d in domains:
            cmd = [
                str(gau),
                "--subs",
                "--retries",
                "2",
                "--timeout",
                "60",
                d,
            ]
            code, out, err = run_cmd(cmd, timeout=360)
            got = _collect_lines_dedup(out.splitlines())
            per_domain[d] = got
            meta["counts"][d] = len(got)
            if code not in (0, 1) and not got:
                meta["error"] = (err or out)[:300]
            elif code == 124 and got:
                meta["error"] = f"gau timeout but kept {len(got)} urls"
        meta["ok"] = bool(any(per_domain.values())) or meta["error"] is None
    elif urlfinder:
        primary = "urlfinder"
        meta["tool"] = "urlfinder"
        for d in domains:
            code, out, err = run_cmd([str(urlfinder), "-d", d, "-silent"], timeout=300)
            got = _collect_lines_dedup(out.splitlines())
            per_domain[d] = got
            meta["counts"][d] = len(got)
            if code not in (0, 1) and not got:
                meta["error"] = (err or out)[:300]
        meta["ok"] = bool(any(per_domain.values()))
    elif waybackurls:
        primary = "waybackurls"
        meta["tool"] = "waybackurls"
        for d in domains:
            code, out, err = run_cmd([str(waybackurls), d], timeout=300)
            got = _collect_lines_dedup(out.splitlines())
            per_domain[d] = got
            meta["counts"][d] = len(got)
            if code not in (0, 1) and not got:
                meta["error"] = (err or out)[:300]
        meta["ok"] = bool(any(per_domain.values()))
    else:
        primary = "cdx_wayback_builtin"
        meta["tool"] = "cdx_wayback_builtin"
        for d in domains:
            got = dedupe_urls(cdx_wayback(d, limit=limit or 2000))
            per_domain[d] = got
            meta["counts"][d] = len(got)
            time.sleep(0.5)
        meta["ok"] = bool(any(per_domain.values()))
        if not meta["ok"]:
            meta["error"] = "CDX empty or blocked"

    uniq = dedupe_urls([u for got in per_domain.values() for u in got])
    # 稀疏判定：未达全局上限且去重后仍很少（避免被 limit 截断后误判）
    hit_cap = bool(limit) and len(uniq) >= limit
    sparse = primary != "cdx_wayback_builtin" and (not uniq or (len(uniq) < HIST_SPARSE_FLOOR and not hit_cap))
    if sparse:
        cdx_all: list[str] = []
        cdx_counts: dict[str, int] = {}
        for d in domains:
            got = dedupe_urls(cdx_wayback(d, limit=limit or 2000))
            cdx_counts[d] = len(got)
            cdx_all.extend(got)
            time.sleep(0.3)
        before = len(uniq)
        uniq = dedupe_urls(uniq + cdx_all)
        meta["cdx_supplement"] = {
            "reason": "sparse_or_empty",
            "primary": primary,
            "primary_n": before,
            "cdx_counts": cdx_counts,
            "union_n": len(uniq),
        }
        meta["tool"] = f"{primary}+cdx"
        meta["ok"] = bool(uniq)
        if not uniq:
            meta["error"] = "primary sparse and CDX empty"

    if limit and len(uniq) > limit:
        uniq = uniq[:limit]
        meta["truncated"] = True
    return uniq, meta


def httpx_live(candidates: list[str], bin_dir: Path, timeout: int = 120) -> tuple[list[str], dict]:
    """对 host/URL 候选做 httpx 探活，返回最终 URL 列表。"""
    meta: dict = {"tool": None, "ok": False, "error": None, "in_n": len(candidates), "out_n": 0}
    if not candidates:
        meta["error"] = "no candidates"
        return [], meta
    httpx = which_tool("httpx", bin_dir)
    if not httpx:
        meta["error"] = "httpx not found"
        return [], meta
    meta["tool"] = "httpx"
    tmp = ROOT / "out_verify" / "_httpx_in.txt"
    tmp.parent.mkdir(parents=True, exist_ok=True)
    # httpx 接受 host 或 URL
    lines = []
    for c in candidates:
        if re.match(r"^https?://", c, re.I):
            lines.append(c)
        else:
            lines.append(c)
    tmp.write_text("\n".join(lines) + "\n", encoding="utf-8")
    cmd = [
        str(httpx),
        "-l",
        str(tmp),
        "-silent",
        "-nc",
        "-timeout",
        "5",
        "-retries",
        "1",
        "-no-color",
    ]
    code, out, err = run_cmd(cmd, timeout=timeout)
    live = []
    for line in out.splitlines():
        nu = normalize_url(line.strip())
        if nu:
            live.append(nu)
    live = list(dict.fromkeys(live))
    meta["out_n"] = len(live)
    meta["ok"] = bool(live)
    if not live:
        meta["error"] = (err or f"exit {code}")[:300]
    return live, meta


def hist_hosts_for_live(
    hist_urls: list[str],
    domains: list[str],
    max_hosts: int,
) -> list[str]:
    """从历史 URL 抽可探活主机：出现次数优先，同频再按标签深度。"""
    counts: dict[str, int] = defaultdict(int)
    for u in hist_urls:
        h = host_from_url(u)
        if not h or not sane_host(h, domains):
            continue
        counts[h] += 1
    scored = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0].count("."), kv[0]))
    out = [h for h, _ in scored]
    if max_hosts > 0:
        out = out[:max_hosts]
    return out


def build_crawl_seeds(
    domains: list[str],
    live_file: Path | None,
    seeds_file: Path | None,
    bin_dir: Path,
    use_httpx: bool,
    allow_root_crawl: bool,
    extra_hosts: list[str] | None = None,
) -> tuple[list[str], dict]:
    """
    P0-1 / P0.5：优先探活种子。
    顺序：--live 文件 → httpx(根域 + seeds + hist主机) → 可选回退根域 URL。
    """
    meta: dict = {
        "mode": None,
        "live_file_n": 0,
        "httpx": None,
        "fallback_root": False,
        "seed_n": 0,
        "extra_hosts_n": len(extra_hosts or []),
    }
    seeds: list[str] = []

    if live_file:
        for s in load_lines(live_file):
            u = line_to_seed_url(s)
            if u and in_scope(host_from_url(u), domains):
                seeds.append(u)
        meta["live_file_n"] = len(seeds)
        if seeds:
            meta["mode"] = "live_file"
            seeds = list(dict.fromkeys(seeds))
            meta["seed_n"] = len(seeds)
            return seeds, meta

    # 候选：根域 + www + seeds 文件 + hist 抽出的主机
    candidates: list[str] = list(domains)
    for d in domains:
        candidates.append(f"www.{d}")
    for s in load_lines(seeds_file):
        if re.match(r"^https?://", s, re.I):
            candidates.append(s)
        else:
            h = s.split("/")[0].strip().lower()
            if h:
                candidates.append(h)
    for h in extra_hosts or []:
        h = h.strip().lower().rstrip(".")
        if h and in_scope(h, domains):
            candidates.append(h)
    candidates = list(dict.fromkeys(candidates))
    meta["candidates_n"] = len(candidates)

    if use_httpx:
        live, hx = httpx_live(candidates, bin_dir, timeout=max(120, 8 * max(1, len(candidates) // 10)))
        meta["httpx"] = hx
        if live:
            meta["mode"] = "httpx" if not extra_hosts else "httpx_hist_seeds"
            meta["seed_n"] = len(live)
            return live, meta
        # httpx 全挂：仍把 hist/候选主机收成 https URL，避免只剩根域
        if extra_hosts:
            for h in extra_hosts:
                u = normalize_url(f"https://{h}/")
                if u:
                    seeds.append(u)
            if seeds:
                meta["mode"] = "hist_hosts_no_httpx"
                meta["seed_n"] = len(list(dict.fromkeys(seeds)))
                return list(dict.fromkeys(seeds)), meta

    if allow_root_crawl:
        for d in domains:
            u = normalize_url(f"https://{d}/")
            if u:
                seeds.append(u)
        meta["mode"] = "root_fallback"
        meta["fallback_root"] = True
        meta["seed_n"] = len(seeds)
        return list(dict.fromkeys(seeds)), meta

    meta["mode"] = "none"
    meta["seed_n"] = 0
    return [], meta


def collect_crawl(
    seeds: list[str],
    bin_dir: Path,
    depth: int,
    limit: int,
    js_crawl: bool,
    ignore_query_params: bool = True,
    automatic_form_fill: bool = True,
    path_climb: bool = True,
    roots: list[str] | None = None,
) -> tuple[list[str], dict]:
    meta: dict = {
        "tool": None,
        "ok": False,
        "error": None,
        "seed_n": len(seeds),
        "jc": js_crawl,
        "depth": depth,
        "iqp": ignore_query_params,
        "aff": automatic_form_fill,
        "pc": path_climb,
        "truncated": False,
    }
    if not seeds:
        meta["error"] = "no seeds"
        return [], meta
    katana = which_tool("katana", bin_dir)
    if not katana:
        meta["error"] = "katana not found"
        return [], meta
    meta["tool"] = "katana"
    seed_file = ROOT / "out_verify" / "_katana_seeds.txt"
    seed_file.parent.mkdir(parents=True, exist_ok=True)
    seed_file.write_text("\n".join(seeds) + "\n", encoding="utf-8")
    cmd = [
        str(katana),
        "-list",
        str(seed_file),
        "-d",
        str(depth),
        "-silent",
        "-nc",
        "-timeout",
        "10",
        "-c",
        "10",
    ]
    if js_crawl:
        cmd.append("-jc")
    if ignore_query_params:
        cmd.append("-iqp")
    if automatic_form_fill:
        cmd.append("-aff")
    if path_climb:
        cmd.append("-pc")
    # 下限 180s，约每种子 25s，上限 20min
    timeout = min(1200, max(180, 25 * len(seeds)))
    meta["timeout_s"] = timeout
    code, out, err = run_cmd(cmd, timeout=timeout)
    urls = dedupe_urls(out.splitlines())
    # 先范围过滤再截断，避免站外/噪声吃满 crawl-limit
    if roots:
        before = len(urls)
        urls = [u for u in urls if sane_host(host_from_url(u), roots)]
        meta["scoped_from"] = before
        meta["scoped_to"] = len(urls)
    if limit and len(urls) > limit:
        urls = urls[:limit]
        meta["truncated"] = True
    meta["ok"] = code == 0 or bool(urls)
    meta["cmd"] = cmd
    if code == 124 and urls:
        meta["error"] = f"katana timeout but kept {len(urls)} urls"
    elif not urls:
        meta["error"] = (err or f"exit {code}")[:400]
    return urls, meta


def merge_js_into_outputs(
    outdir: Path,
    domains: list[str],
    base_urls: list[str],
    js_result: dict,
    by_source: dict[str, list[str]],
) -> tuple[list[str], list[str]]:
    js_urls = list(js_result.get("urls") or [])
    js_hosts = list(js_result.get("hosts") or [])
    by_source["js_extract"] = js_urls
    by_source["js_hosts"] = js_hosts
    all_urls = dedupe_urls(base_urls + js_urls)
    all_urls = [u for u in all_urls if sane_host(host_from_url(u), domains)]
    hosts: list[str] = []
    seen_h: set[str] = set()
    for h in list(js_hosts) + [host_from_url(u) or "" for u in all_urls]:
        if not h or h in seen_h:
            continue
        if not sane_host(h, domains):
            continue
        seen_h.add(h)
        hosts.append(h)
    hosts.sort()
    write_js_outputs(outdir, js_result)
    (outdir / "urls.txt").write_text("\n".join(all_urls) + ("\n" if all_urls else ""), encoding="utf-8")
    (outdir / "hosts_from_urljs.txt").write_text("\n".join(hosts) + ("\n" if hosts else ""), encoding="utf-8")
    (outdir / "by_source.json").write_text(
        json.dumps({k: v for k, v in by_source.items()}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return all_urls, hosts


def collect_jsluice(
    urls: list[str],
    bin_dir: Path,
    limit_js: int = 80,
    work_dir: Path | None = None,
) -> tuple[list[str], dict]:
    """AST 抽 URL：优先 app/main/chunk 类业务 JS；缺二进制时 ok=False 供 deep 标 degraded。"""
    meta: dict = {
        "tool": None,
        "ok": False,
        "error": None,
        "js_fetched": 0,
        "js_targets": 0,
        "preferred": True,
    }
    jsluice = which_tool("jsluice", bin_dir)
    if not jsluice:
        meta["error"] = "jsluice not found"
        return [], meta
    meta["tool"] = "jsluice"
    js_urls = pick_js_urls(urls, limit_js)
    meta["js_targets"] = len(js_urls)
    work = work_dir or (ROOT / "out_verify")
    work.mkdir(parents=True, exist_ok=True)
    found: list[str] = []
    for i, ju in enumerate(js_urls):
        try:
            req = urllib.request.Request(ju, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=15) as resp:
                body = resp.read()
        except Exception as exc:  # noqa: BLE001
            meta.setdefault("fetch_errors", []).append(f"{ju[:120]}:{type(exc).__name__}")
            continue
        meta["js_fetched"] += 1
        tmp = work / f"_jsluice_{i}.js"
        try:
            tmp.write_bytes(body[:2_000_000])
            code, out, err = run_cmd([str(jsluice), "urls", str(tmp)], timeout=60)
            if code not in (0, 1) and not out:
                meta.setdefault("parse_errors", []).append(f"{ju[:120]}:exit={code}")
            for line in out.splitlines():
                u = None
                try:
                    j = json.loads(line)
                    u = j.get("url") or j.get("value")
                except Exception:  # noqa: BLE001
                    u = line.strip()
                nu = canonicalize_url(str(u)) if u else None
                if nu:
                    found.append(nu)
        finally:
            try:
                tmp.unlink(missing_ok=True)
            except Exception:  # noqa: BLE001
                pass
    meta["ok"] = True
    meta["urls"] = len(found)
    return found, meta


def dedupe_urls(urls: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for u in urls:
        cu = canonicalize_url(u) if u else None
        if not cu or cu in seen:
            continue
        seen.add(cu)
        out.append(cu)
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description="步骤3b URL/JS/页面发现（P0/P0.5：活站种子+jc+归一去噪）")
    ap.add_argument("-d", "--domain", action="append", default=[], help="根域，可多次")
    ap.add_argument("-f", "--domains-file", type=Path, help="根域文件")
    ap.add_argument("--live", type=Path, help="已探活 URL/主机列表（优先作爬虫种子）")
    ap.add_argument("--seeds", type=Path, help="候选主机/URL；无 --live 时交给 httpx 探活")
    ap.add_argument("-o", "--outdir", type=Path, default=ROOT / "out_verify" / "run")
    ap.add_argument("--bin-dir", type=Path, default=DEFAULT_BIN)
    ap.add_argument("--hist-limit", type=int, default=20000)
    ap.add_argument("--crawl-depth", type=int, default=3, help="katana 深度（默认 3，对齐官方）")
    ap.add_argument("--crawl-limit", type=int, default=20000)
    ap.add_argument("--max-hist-live", type=int, default=DEFAULT_MAX_HIST_LIVE,
                    help="从 hist 抽多少主机交给 httpx 作爬虫种子")
    ap.add_argument("--no-hist-seeds", action="store_true", help="禁止用 hist 主机扩充爬虫种子")
    ap.add_argument("--no-crawl", action="store_true")
    ap.add_argument("--no-httpx", action="store_true", help="禁止自动 httpx 探活")
    ap.add_argument("--no-root-crawl", action="store_true", help="无活站时不回退爬根域")
    ap.add_argument("--no-jc", action="store_true", help="关闭 katana -jc（默认开启）")
    ap.add_argument("--no-iqp", action="store_true", help="关闭 katana -iqp")
    ap.add_argument("--no-aff", action="store_true", help="关闭 katana -aff")
    ap.add_argument("--no-pc", action="store_true", help="关闭 katana -pc")
    ap.add_argument(
        "--jsluice",
        action="store_true",
        help="开启 jsluice AST 抽 URL（deep 编排默认开）",
    )
    ap.add_argument("--no-jsluice", action="store_true", help="关闭 jsluice")
    ap.add_argument("--js-extract", action="store_true", default=True, help="内置 JS/API/隐藏域抽取（默认开）")
    ap.add_argument("--no-js-extract", action="store_true", help="关闭内置 JS 抽取")
    ap.add_argument("--js-only", action="store_true", help="只做 JS 抽取，合并进已有 urls/hosts")
    ap.add_argument("--urls-file", type=Path, help="已有 URL 列表，供 JS 抽取")
    ap.add_argument("--hosts-file", type=Path, help="额外主机，抓首页 script 与 JS")
    ap.add_argument("--max-js", type=int, default=120, help="最多抓取多少个 JS 文件")
    ap.add_argument("--max-html", type=int, default=60, help="最多抓取多少个 HTML 种子页")
    ap.add_argument("--js-workers", type=int, default=6)
    ap.add_argument("--no-scope-filter", action="store_true")
    ap.add_argument("--run-id", default="", help="跑次 ID，结束时写入 PostgreSQL")
    args = ap.parse_args()

    domains = [x.lower().rstrip(".") for x in load_lines(args.domains_file, args.domain)]
    if not domains:
        print("需要 -d 或 -f 根域", file=sys.stderr)
        return 2

    outdir: Path = args.outdir
    outdir.mkdir(parents=True, exist_ok=True)
    bin_dir: Path = args.bin_dir
    by_source: dict[str, list[str]] = defaultdict(list)
    js_enabled = bool(args.js_extract) and not bool(args.no_js_extract)
    jsluice_enabled = bool(args.jsluice) and not bool(args.no_jsluice)

    if args.js_only:
        base_urls = dedupe_urls(load_lines(args.urls_file) or load_lines(outdir / "urls.txt"))
        extra_hosts = load_lines(args.hosts_file)
        print(
            f"[js-only] urls={len(base_urls)} hosts={len(extra_hosts)} "
            f"max_js={args.max_js} max_html={args.max_html} jsluice={jsluice_enabled}",
            flush=True,
        )
        js_urls_ast: list[str] = []
        js_meta: dict = {"skipped": True}
        if jsluice_enabled:
            js_urls_ast, js_meta = collect_jsluice(
                base_urls, bin_dir, limit_js=args.max_js, work_dir=outdir
            )
            by_source["jsluice"] = js_urls_ast
            print(
                f"[jsluice] fetched_js={js_meta.get('js_fetched')}/{js_meta.get('js_targets')} "
                f"n={len(js_urls_ast)} err={js_meta.get('error')}",
                flush=True,
            )
        js_result = run_js_extract(
            roots=domains,
            urls=dedupe_urls(base_urls + js_urls_ast),
            hosts=extra_hosts,
            max_js=args.max_js,
            max_html=args.max_html,
            workers=args.js_workers,
        )
        print(
            f"[js] html={js_result.get('fetched_html')}/{js_result.get('html_seeds')} "
            f"js={js_result.get('fetched_js')}/{js_result.get('js_targets')} "
            f"urls={len(js_result.get('urls') or [])} api={len(js_result.get('api_urls') or [])} "
            f"hosts={len(js_result.get('hosts') or [])} status={js_result.get('status')}",
            flush=True,
        )
        prev_by = outdir / "by_source.json"
        if prev_by.exists():
            try:
                old = json.loads(prev_by.read_text(encoding="utf-8"))
                if isinstance(old, dict):
                    for k, v in old.items():
                        if isinstance(v, list):
                            by_source[k] = [str(x) for x in v]
            except Exception:
                pass
        all_urls, hosts = merge_js_into_outputs(
            outdir, domains, dedupe_urls(base_urls + js_urls_ast), js_result, by_source
        )
        step_status = js_result.get("status") or "ok"
        if jsluice_enabled and not js_meta.get("ok"):
            step_status = "degraded"
            js_meta["degraded_reason"] = "jsluice_missing_or_failed"
        summary = {
            "step": "3b",
            "mode": "js-only",
            "status": step_status,
            "domains": domains,
            "urls_total": len(all_urls),
            "hosts_total": len(hosts),
            "jsluice": js_meta,
            "jsluice_urls": len(js_urls_ast),
            "js_extract": {
                k: js_result.get(k)
                for k in (
                    "status",
                    "html_seeds",
                    "js_targets",
                    "fetched_html",
                    "fetched_js",
                    "oos_hosts",
                    "errors",
                )
            },
            "js_urls": len(js_result.get("urls") or []),
            "js_api_urls": len(js_result.get("api_urls") or []),
            "js_hosts": len(js_result.get("hosts") or []),
            "outputs": {
                "urls": str(outdir / "urls.txt"),
                "hosts_from_urljs": str(outdir / "hosts_from_urljs.txt"),
                "js_urls": str(outdir / "js_urls.txt"),
                "js_api_urls": str(outdir / "js_api_urls.txt"),
                "js_hosts": str(outdir / "js_hosts.txt"),
            },
        }
        (outdir / "js_extract.json").write_text(
            json.dumps(js_result, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        (outdir / "js_summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
        prev_summary: dict = {}
        sp = outdir / "summary.json"
        if sp.exists():
            try:
                loaded = json.loads(sp.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    prev_summary = loaded
            except Exception:
                prev_summary = {}
        prev_summary.update(
            {
                "urls_total": len(all_urls),
                "hosts_total": len(hosts),
                "js_urls": summary["js_urls"],
                "js_api_urls": summary["js_api_urls"],
                "js_hosts": summary["js_hosts"],
                "jsluice_pass2": js_meta,
                "js_extract_pass2": summary["js_extract"],
                "status": summary["status"]
                if summary["status"] in ("failed", "degraded")
                else (prev_summary.get("status") or "ok"),
            }
        )
        sp.write_text(json.dumps(prev_summary, ensure_ascii=False, indent=2), encoding="utf-8")
        print(json.dumps({"urls": len(all_urls), "hosts": len(hosts), "js_api": summary["js_api_urls"]}, ensure_ascii=False))
        from common.persist import finish_collector

        finish_collector("3bjs", outdir, getattr(args, "run_id", "") or "")
        return 0 if summary["status"] != "failed" else 3

    hist_urls, hist_meta = collect_hist(domains, bin_dir, args.hist_limit)
    by_source["hist"] = hist_urls
    print(
        f"[hist] tool={hist_meta.get('tool')} n={len(hist_urls)} "
        f"cdx_sup={bool(hist_meta.get('cdx_supplement'))}",
        flush=True,
    )

    extra_hosts: list[str] = []
    if not args.no_hist_seeds and not args.live:
        extra_hosts = hist_hosts_for_live(hist_urls, domains, args.max_hist_live)
        print(f"[hist-seeds] candidates={len(extra_hosts)} (max={args.max_hist_live})", flush=True)

    seeds, seed_meta = build_crawl_seeds(
        domains=domains,
        live_file=args.live,
        seeds_file=args.seeds,
        bin_dir=bin_dir,
        use_httpx=not args.no_httpx,
        allow_root_crawl=not args.no_root_crawl,
        extra_hosts=extra_hosts,
    )
    print(
        f"[seeds] mode={seed_meta.get('mode')} n={seed_meta.get('seed_n')} "
        f"httpx={((seed_meta.get('httpx') or {}).get('out_n'))} "
        f"candidates={seed_meta.get('candidates_n')}",
        flush=True,
    )
    (outdir / "crawl_seeds.txt").write_text("\n".join(seeds) + ("\n" if seeds else ""), encoding="utf-8")

    crawl_urls: list[str] = []
    crawl_meta: dict = {"skipped": True}
    if not args.no_crawl:
        crawl_urls, crawl_meta = collect_crawl(
            seeds,
            bin_dir,
            args.crawl_depth,
            args.crawl_limit,
            js_crawl=not args.no_jc,
            ignore_query_params=not args.no_iqp,
            automatic_form_fill=not args.no_aff,
            path_climb=not args.no_pc,
            roots=None if args.no_scope_filter else domains,
        )
        crawl_meta["seed_meta"] = seed_meta
        by_source["crawl"] = crawl_urls
        print(
            f"[crawl] tool={crawl_meta.get('tool')} d={crawl_meta.get('depth')} "
            f"jc={crawl_meta.get('jc')} iqp={crawl_meta.get('iqp')} "
            f"aff={crawl_meta.get('aff')} pc={crawl_meta.get('pc')} "
            f"n={len(crawl_urls)} err={crawl_meta.get('error')}",
            flush=True,
        )
    else:
        print("[crawl] skipped", flush=True)

    js_urls: list[str] = []
    js_meta: dict = {"skipped": True}
    if jsluice_enabled:
        pool = dedupe_urls(hist_urls + crawl_urls)
        js_urls, js_meta = collect_jsluice(
            pool, bin_dir, limit_js=args.max_js, work_dir=outdir
        )
        by_source["jsluice"] = js_urls
        print(
            f"[jsluice] fetched_js={js_meta.get('js_fetched')}/{js_meta.get('js_targets')} "
            f"n={len(js_urls)} err={js_meta.get('error')}",
            flush=True,
        )
    else:
        print("[jsluice] skipped", flush=True)

    extract_meta: dict = {"skipped": True}
    extract_urls: list[str] = []
    if js_enabled:
        extra_hosts = load_lines(args.hosts_file)
        pool = dedupe_urls(hist_urls + crawl_urls + js_urls)
        extract_meta = run_js_extract(
            roots=domains,
            urls=pool,
            hosts=extra_hosts or domains,
            max_js=args.max_js,
            max_html=args.max_html,
            workers=args.js_workers,
        )
        extract_urls = list(extract_meta.get("urls") or [])
        by_source["js_extract"] = extract_urls
        by_source["js_hosts"] = list(extract_meta.get("hosts") or [])
        write_js_outputs(outdir, extract_meta)
        (outdir / "js_extract.json").write_text(
            json.dumps(extract_meta, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        print(
            f"[js] html={extract_meta.get('fetched_html')}/{extract_meta.get('html_seeds')} "
            f"js={extract_meta.get('fetched_js')}/{extract_meta.get('js_targets')} "
            f"urls={len(extract_urls)} api={len(extract_meta.get('api_urls') or [])} "
            f"hosts={len(extract_meta.get('hosts') or [])} status={extract_meta.get('status')}",
            flush=True,
        )
    else:
        print("[js] skipped", flush=True)

    raw_n = len(hist_urls) + len(crawl_urls) + len(js_urls) + len(extract_urls)
    all_urls = dedupe_urls(hist_urls + crawl_urls + js_urls + extract_urls)
    if not args.no_scope_filter:
        all_urls = [u for u in all_urls if sane_host(host_from_url(u), domains)]

    hosts: list[str] = []
    seen_h: set[str] = set()
    for h in list(extract_meta.get("hosts") or []) + [host_from_url(u) or "" for u in all_urls]:
        if not h or h in seen_h:
            continue
        if not sane_host(h, domains):
            continue
        seen_h.add(h)
        hosts.append(h)
    hosts.sort()

    (outdir / "urls.txt").write_text("\n".join(all_urls) + ("\n" if all_urls else ""), encoding="utf-8")
    (outdir / "hosts_from_urljs.txt").write_text("\n".join(hosts) + ("\n" if hosts else ""), encoding="utf-8")
    (outdir / "by_source.json").write_text(
        json.dumps({k: v for k, v in by_source.items()}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    step_status = "ok"
    if js_enabled and extract_meta.get("status") == "degraded":
        step_status = "degraded"
    if jsluice_enabled and not js_meta.get("ok"):
        step_status = "degraded"
        js_meta["degraded_reason"] = "jsluice_missing_or_failed"
    summary = {
        "step": "3b",
        "status": step_status,
        "p0": ["live_seeds_httpx", "katana_jc_default", "url_canonicalize_dedupe"],
        "p0_5": [
            "hist_hosts_to_httpx_seeds",
            "katana_depth3_iqp_aff_pc",
            "gau_retries_cdx_sparse_union",
        ],
        "p1": ["builtin_js_extract_api_hosts", "jsluice_ast_when_enabled"],
        "domains": domains,
        "urls_raw_sum": raw_n,
        "urls_total": len(all_urls),
        "hosts_total": len(hosts),
        "hist": hist_meta,
        "seeds": seed_meta,
        "crawl": crawl_meta,
        "jsluice": js_meta,
        "js_extract": {
            "status": extract_meta.get("status"),
            "skipped": extract_meta.get("skipped", False),
            "fetched_html": extract_meta.get("fetched_html"),
            "fetched_js": extract_meta.get("fetched_js"),
            "urls": len(extract_urls),
            "api_urls": len(extract_meta.get("api_urls") or []),
            "hosts": len(extract_meta.get("hosts") or []),
            "oos_hosts": extract_meta.get("oos_hosts") or [],
        },
        "js_urls": len(extract_urls),
        "js_api_urls": len(extract_meta.get("api_urls") or []),
        "js_hosts": len(extract_meta.get("hosts") or []),
        "tools_present": {
            "gau": bool(which_tool("gau", bin_dir)),
            "urlfinder": bool(which_tool("urlfinder", bin_dir)),
            "katana": bool(which_tool("katana", bin_dir)),
            "httpx": bool(which_tool("httpx", bin_dir)),
            "jsluice": bool(which_tool("jsluice", bin_dir)),
            "js_extract": True,
        },
        "outputs": {
            "urls": str(outdir / "urls.txt"),
            "hosts_from_urljs": str(outdir / "hosts_from_urljs.txt"),
            "crawl_seeds": str(outdir / "crawl_seeds.txt"),
            "js_urls": str(outdir / "js_urls.txt"),
            "js_api_urls": str(outdir / "js_api_urls.txt"),
            "js_hosts": str(outdir / "js_hosts.txt"),
        },
    }
    (outdir / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(
        json.dumps(
            {
                "urls": len(all_urls),
                "hosts": len(hosts),
                "seeds_mode": seed_meta.get("mode"),
                "crawl_depth": args.crawl_depth,
                "jc": not args.no_jc,
                "outdir": str(outdir),
            },
            ensure_ascii=False,
        )
    )
    from common.persist import finish_collector

    finish_collector("3b", outdir, getattr(args, "run_id", "") or "")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
