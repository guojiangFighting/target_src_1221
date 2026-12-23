#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
步骤3覆盖面实践对比：同一探针逐一跑开源工具，再与 step3_auto 比集合。

公平口径：
  1) raw：工具原文去重主机名
  2) resolved：经 dnsx 解析有应答
  3) clean_resolved：resolved 且过滤明显噪声（超长 / 可疑拼接）

用法：
  python compare_tools.py -d huolala.cn -o out_compare
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Callable

ROOT = Path(__file__).resolve().parent
WORKSPACE = ROOT.parents[1]
BIN = WORKSPACE / "tools" / "bin"
UA = "src-targetsGet-step3-compare/1.0"

_PROXY = os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY") or os.environ.get("ALL_PROXY")
_OPENER = (
    urllib.request.build_opener(urllib.request.ProxyHandler({"http": _PROXY, "https": _PROXY}))
    if _PROXY
    else urllib.request.build_opener()
)


def normalize(host: str, root: str) -> str | None:
    h = host.strip().lower().rstrip(".")
    h = h.removeprefix("*.")
    if not h or " " in h or "/" in h or "@" in h:
        return None
    if "*" in h:
        return None
    root = root.lower().rstrip(".")
    if h == root or h.endswith("." + root):
        return h
    return None


def is_noise(host: str, root: str) -> bool:
    """过滤证书/被动源里常见的无意义超长拼接名。"""
    if host == root:
        return False
    labels = host[: -len(root) - 1].split(".") if host.endswith("." + root) else host.split(".")
    left = labels[0] if labels else host
    if len(host) > 55:
        return True
    if left.count("-") >= 4:
        return True
    # 多段品牌脏数据特征
    bad_tokens = ("hpaypwebapp", "awsftp", "merchlax", "invoicep-gra", "tools-container-v")
    if any(t in host for t in bad_tokens):
        return True
    return False


def save_set(path: Path, hosts: set[str]) -> None:
    path.write_text("\n".join(sorted(hosts)) + ("\n" if hosts else ""), encoding="utf-8")


def http_get(url: str, timeout: float) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
    with _OPENER.open(req, timeout=timeout) as resp:
        return resp.read()


def run_cmd(cmd: list[str], timeout: int, cwd: Path | None = None) -> tuple[int, str, str]:
    try:
        r = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            cwd=str(cwd) if cwd else None,
        )
        return r.returncode, r.stdout or "", r.stderr or ""
    except subprocess.TimeoutExpired as e:
        out = e.stdout if isinstance(e.stdout, str) else ""
        err = e.stderr if isinstance(e.stderr, str) else f"timeout after {timeout}s"
        return 124, out or "", err or ""
    except OSError as e:
        return 127, "", str(e)


def resolve_hosts(hosts: set[str], outdir: Path, tag: str, threads: int = 80) -> set[str]:
    dnsx = BIN / "dnsx"
    if not dnsx.exists() or not hosts:
        return set()
    infile = outdir / f"_resolve_{tag}_in.txt"
    outfile = outdir / f"_resolve_{tag}_out.jsonl"
    save_set(infile, hosts)
    # dnsx 走系统 DNS；HTTP 代理会导致解析大量失败
    old_env = {k: os.environ.get(k) for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy")}
    for k in list(old_env):
        os.environ.pop(k, None)
    try:
        code, so, se = run_cmd(
            [
                str(dnsx),
                "-l",
                str(infile),
                "-silent",
                "-json",
                "-o",
                str(outfile),
                "-t",
                str(threads),
                "-retry",
                "2",
            ],
            timeout=180,
        )
    finally:
        for k, v in old_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    resolved: set[str] = set()
    if outfile.exists():
        for line in outfile.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            h = str(obj.get("host") or obj.get("input") or "").lower().rstrip(".")
            if h:
                resolved.add(h)
    if code not in (0, 124) and not resolved:
        print(f"    dnsx warn exit={code} {se[-160:]}", flush=True)
    return resolved


def tool_subfinder(root: str, outdir: Path, timeout: int) -> set[str]:
    exe = BIN / "subfinder"
    out = outdir / "_raw_subfinder.txt"
    run_cmd(
        [
            str(exe),
            "-d",
            root,
            "-silent",
            "-o",
            str(out),
            "-max-time",
            str(max(1, timeout // 60) or 1),
            "-duc",
        ],
        timeout,
    )
    hosts: set[str] = set()
    if out.exists():
        for line in out.read_text(encoding="utf-8", errors="replace").splitlines():
            h = normalize(line, root)
            if h:
                hosts.add(h)
    return hosts


def tool_findomain(root: str, outdir: Path, timeout: int) -> set[str]:
    exe = BIN / "findomain"
    # Windows 下 -u 对绝对盘符路径不稳定；在 outdir 内用相对名
    out_name = "_raw_findomain.txt"
    out = outdir / out_name
    if out.exists():
        out.unlink()
    code, so, se = run_cmd([str(exe), "-t", root, "-u", out_name, "-q"], timeout, cwd=outdir)
    hosts: set[str] = set()
    text = out.read_text(encoding="utf-8", errors="replace") if out.exists() else (so + "\n" + se)
    for line in text.splitlines():
        # 跳过进度行
        if "Searching" in line or "error" in line.lower() and "huolala" not in line:
            continue
        h = normalize(line.strip().split()[0] if line.strip() else "", root)
        if h:
            hosts.add(h)
    if not hosts:
        print(f"    findomain warn exit={code} stderr_tail={se[-200:]}", flush=True)
    return hosts


def tool_amass_passive(root: str, outdir: Path, timeout: int) -> set[str]:
    exe = BIN / "amass"
    out = outdir / "_raw_amass.txt"
    if out.exists():
        out.unlink()
    # amass v4 默认图格式；用 -nocolor 并自己抽 FQDN
    code, so, se = run_cmd(
        [str(exe), "enum", "-passive", "-d", root, "-o", str(out)],
        timeout,
    )
    blob = ""
    if out.exists():
        blob += out.read_text(encoding="utf-8", errors="replace") + "\n"
    blob += so + "\n" + se
    hosts: set[str] = set()
    # 匹配形如 xxx.huolala.cn
    for m in re.finditer(rf"\b([a-z0-9_.-]+\.{re.escape(root)})\b", blob.lower()):
        h = normalize(m.group(1), root)
        if h:
            hosts.add(h)
    hosts.add(root)
    if len(hosts) <= 1:
        print(f"    amass warn exit={code} extracted={len(hosts)}", flush=True)
    return hosts


def tool_crtsh(root: str, outdir: Path, timeout: int) -> set[str]:
    q = urllib.parse.quote(f"%.{root}")
    url = f"https://crt.sh/?q={q}&output=json"
    hosts: set[str] = set()
    try:
        raw = http_get(url, timeout=min(timeout, 70))
        data = json.loads(raw.decode("utf-8", errors="replace"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as e:
        print(f"    crtsh warn {e}", flush=True)
        return hosts
    if not isinstance(data, list):
        return hosts
    for row in data:
        for part in re.split(r"[\n\s,]+", str(row.get("name_value") or "")):
            h = normalize(part, root)
            if h:
                hosts.add(h)
    save_set(outdir / "_raw_crtsh.txt", hosts)
    return hosts


def tool_hackertarget(root: str, outdir: Path, timeout: int) -> set[str]:
    url = f"https://api.hackertarget.com/hostsearch/?q={urllib.parse.quote(root)}"
    hosts: set[str] = set()
    try:
        text = http_get(url, timeout=min(timeout, 35)).decode("utf-8", errors="replace")
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        print(f"    hackertarget warn {e}", flush=True)
        return hosts
    for line in text.splitlines():
        h = normalize(line.split(",")[0], root)
        if h:
            hosts.add(h)
    save_set(outdir / "_raw_hackertarget.txt", hosts)
    return hosts


def tool_step3(root: str, outdir: Path, timeout: int, active: bool) -> set[str]:
    tag = "full" if active else "passive"
    step_out = outdir / f"_step3_{tag}"
    step_out.mkdir(parents=True, exist_ok=True)
    cmd = [
        sys.executable,
        str(ROOT / "step3_collect.py"),
        "-d",
        root,
        "-o",
        str(step_out),
        "--subfinder-max-time",
        str(max(1, timeout // 60) or 3),
        "--parallel-roots",
        "1",
        "--builtin",
        "crtsh,hackertarget,otx",
    ]
    if active:
        cmd.extend(["--active", "--resolve"])
    code, so, se = run_cmd(cmd, timeout + 90)
    hosts: set[str] = set()
    path = step_out / "subdomains.txt"
    if path.exists():
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            h = normalize(line, root)
            if h:
                hosts.add(h)
    if code not in (0, 124) and not hosts:
        print(f"    step3 warn exit={code} {(se or so)[-240:]}", flush=True)
    return hosts


TOOLS: list[tuple[str, Callable[[str, Path, int], set[str]], int]] = [
    ("crtsh_only", tool_crtsh, 90),
    ("hackertarget_only", tool_hackertarget, 40),
    ("subfinder_only", tool_subfinder, 300),
    ("findomain_only", tool_findomain, 180),
    ("amass_passive_only", tool_amass_passive, 300),
    ("step3_passive", lambda r, o, t: tool_step3(r, o, t, False), 420),
    ("step3_full_active", lambda r, o, t: tool_step3(r, o, t, True), 540),
]


def summarize(results_raw: dict[str, set[str]], results_res: dict[str, set[str]], results_clean: dict[str, set[str]], root: str) -> dict:
    def table(bucket: dict[str, set[str]], baseline: str) -> list[dict]:
        base = bucket.get(baseline, set())
        rows = []
        for name, hosts in bucket.items():
            rows.append(
                {
                    "tool": name,
                    "count": len(hosts),
                    "only_vs_baseline": len(hosts - base),
                    "missing_vs_baseline": len(base - hosts),
                    "intersection": len(hosts & base),
                    "jaccard": round(len(hosts & base) / (len(hosts | base) or 1), 4),
                }
            )
        rows.sort(key=lambda x: (-x["count"], x["tool"]))
        return rows

    oss = [n for n in results_clean if not n.startswith("step3_")]
    oss_union = set().union(*(results_clean[n] for n in oss)) if oss else set()
    step3p = results_clean.get("step3_passive", set())
    step3f = results_clean.get("step3_full_active", set())
    return {
        "domain": root,
        "proxy": _PROXY,
        "raw_counts": {k: len(v) for k, v in results_raw.items()},
        "resolved_counts": {k: len(v) for k, v in results_res.items()},
        "clean_resolved_counts": {k: len(v) for k, v in results_clean.items()},
        "clean_table_vs_step3_full": table(results_clean, "step3_full_active"),
        "oss_union_clean": len(oss_union),
        "step3_passive_minus_oss_union": sorted(step3p - oss_union),
        "oss_union_minus_step3_passive": sorted(oss_union - step3p),
        "step3_full_minus_oss_union": sorted(step3f - oss_union),
        "oss_union_minus_step3_full": sorted(oss_union - step3f),
        "verdict_clean_resolved": {
            "step3_passive_ge_each_oss": {
                n: len(step3p) >= len(results_clean.get(n, set())) for n in oss
            },
            "step3_passive_covers_oss_union": len(oss_union - step3p) == 0,
            "step3_full_covers_oss_union": len(oss_union - step3f) == 0,
            "step3_full_unique_vs_oss_union": len(step3f - oss_union),
            "note": (
                "以 clean_resolved 为准：dnsx 有应答且去掉超长/脏拼接名。"
                "raw 含大量证书噪声时不能直接比条数。"
            ),
        },
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("-d", "--domain", required=True)
    ap.add_argument("-o", "--outdir", type=Path, default=ROOT / "out_compare")
    ap.add_argument("--skip", default="")
    args = ap.parse_args()
    root = args.domain.strip().lower().rstrip(".")
    outdir = args.outdir
    outdir.mkdir(parents=True, exist_ok=True)
    skip = {x.strip() for x in args.skip.split(",") if x.strip()}

    raw: dict[str, set[str]] = {}
    resolved: dict[str, set[str]] = {}
    clean: dict[str, set[str]] = {}
    timings: dict[str, float] = {}

    print(f"[compare] domain={root} proxy={_PROXY} out={outdir}", flush=True)
    for name, fn, timeout in TOOLS:
        if name in skip:
            print(f"[skip] {name}", flush=True)
            continue
        need = {
            "subfinder_only": "subfinder",
            "findomain_only": "findomain",
            "amass_passive_only": "amass",
        }
        if name in need and not (BIN / need[name]).exists():
            print(f"[skip] {name} (no binary)", flush=True)
            continue
        print(f"[run] {name} ...", flush=True)
        t0 = time.time()
        hosts = fn(root, outdir, timeout)
        timings[name] = round(time.time() - t0, 2)
        raw[name] = hosts
        save_set(outdir / f"{name}.raw.txt", hosts)
        print(f"  raw={len(hosts)} ({timings[name]}s) -> resolving...", flush=True)
        res = resolve_hosts(hosts, outdir, name)
        resolved[name] = res
        cl = {h for h in res if not is_noise(h, root)}
        # 根域本身保留
        if root in res:
            cl.add(root)
        clean[name] = cl
        save_set(outdir / f"{name}.resolved.txt", res)
        save_set(outdir / f"{name}.clean.txt", cl)
        print(f"  resolved={len(res)} clean_resolved={len(cl)}", flush=True)

    report = summarize(raw, resolved, clean, root)
    report["timings_sec"] = timings
    (outdir / "compare_report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    print("\n=== clean_resolved counts (fair) ===", flush=True)
    for row in report["clean_table_vs_step3_full"]:
        print(
            f"{row['count']:4d}  {row['tool']:22s}  "
            f"only={row['only_vs_baseline']:3d}  missing={row['missing_vs_baseline']:3d}  "
            f"jaccard={row['jaccard']}",
            flush=True,
        )
    v = report["verdict_clean_resolved"]
    print("\n=== verdict ===", flush=True)
    print(json.dumps(v, ensure_ascii=False, indent=2), flush=True)
    print(f"oss_union_clean={report['oss_union_clean']}", flush=True)
    print(
        f"step3_full unique vs oss_union: {report['verdict_clean_resolved']['step3_full_unique_vs_oss_union']} "
        f"-> {report['step3_full_minus_oss_union'][:30]}",
        flush=True,
    )
    print(
        f"oss_union missing from step3_full: {len(report['oss_union_minus_step3_full'])} "
        f"-> {report['oss_union_minus_step3_full'][:30]}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
