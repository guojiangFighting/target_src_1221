#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""同功能目标对照：量化 step3b 与 gau/CDX/katana 变体差距。

探针默认 huolala.cn。输出 out_verify/gap_compare/。
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

from step3b_collect import (
    DEFAULT_BIN,
    canonicalize_url,
    cdx_wayback,
    collect_crawl,
    collect_hist,
    dedupe_urls,
    host_from_url,
    httpx_live,
    normalize_url,
    run_cmd,
    sane_host,
    which_tool,
)

ROOT = Path(__file__).resolve().parent


def hosts_of(urls: list[str], roots: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for u in urls:
        h = host_from_url(u)
        if not h or h in seen:
            continue
        if not sane_host(h, roots):
            continue
        seen.add(h)
        out.append(h)
    return sorted(out)


def filter_scope(urls: list[str], roots: list[str]) -> list[str]:
    return [u for u in urls if sane_host(host_from_url(u), roots)]


def run_gau_variant(gau: Path, domain: str, extra: list[str], out_txt: Path, timeout: int) -> dict:
    cmd = [str(gau), "--subs", *extra, domain]
    t0 = time.time()
    code, out, err = run_cmd(cmd, timeout=timeout)
    elapsed = round(time.time() - t0, 1)
    out_txt.write_text(out, encoding="utf-8")
    raw = [x for x in out.splitlines() if x.strip()]
    canon = dedupe_urls(raw)
    return {
        "cmd": cmd,
        "exit": code,
        "elapsed_s": elapsed,
        "raw_n": len(raw),
        "canon_n": len(canon),
        "stderr_tail": (err or "")[-400:],
        "urls": canon,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="step3b 同功能差距对照")
    ap.add_argument("-d", "--domain", default="huolala.cn")
    ap.add_argument("-o", "--outdir", type=Path, default=ROOT / "out_verify" / "gap_compare")
    ap.add_argument("--bin-dir", type=Path, default=DEFAULT_BIN)
    ap.add_argument("--skip-crawl", action="store_true")
    ap.add_argument("--hist-timeout", type=int, default=300)
    args = ap.parse_args()

    domain = args.domain.lower().rstrip(".")
    roots = [domain]
    outdir: Path = args.outdir
    outdir.mkdir(parents=True, exist_ok=True)
    bin_dir = args.bin_dir
    gau = which_tool("gau", bin_dir)
    katana = which_tool("katana", bin_dir)
    httpx = which_tool("httpx", bin_dir)

    report: dict = {
        "probe": domain,
        "tools": {
            "gau": str(gau) if gau else None,
            "katana": str(katana) if katana else None,
            "httpx": str(httpx) if httpx else None,
        },
        "variants": {},
    }

    # --- hist peers ---
    if gau:
        print("[peer] gau baseline (current step3b args: --retries 2 --timeout 60)", flush=True)
        report["variants"]["gau_baseline"] = run_gau_variant(
            gau,
            domain,
            ["--retries", "2", "--timeout", "60"],
            outdir / "gau_baseline.txt",
            args.hist_timeout,
        )
        print(
            f"  raw={report['variants']['gau_baseline']['raw_n']} "
            f"canon={report['variants']['gau_baseline']['canon_n']} "
            f"t={report['variants']['gau_baseline']['elapsed_s']}s",
            flush=True,
        )

        print("[peer] gau tuned (--threads 5 --fp --providers all --timeout 60)", flush=True)
        report["variants"]["gau_tuned"] = run_gau_variant(
            gau,
            domain,
            [
                "--threads",
                "5",
                "--fp",
                "--providers",
                "wayback,commoncrawl,otx,urlscan",
                "--timeout",
                "60",
            ],
            outdir / "gau_tuned.txt",
            args.hist_timeout,
        )
        print(
            f"  raw={report['variants']['gau_tuned']['raw_n']} "
            f"canon={report['variants']['gau_tuned']['canon_n']} "
            f"t={report['variants']['gau_tuned']['elapsed_s']}s",
            flush=True,
        )
    else:
        print("[peer] gau MISSING", flush=True)

    print("[peer] CDX builtin", flush=True)
    t0 = time.time()
    cdx = dedupe_urls(cdx_wayback(domain, limit=5000))
    report["variants"]["cdx"] = {
        "elapsed_s": round(time.time() - t0, 1),
        "canon_n": len(cdx),
        "urls": cdx,
    }
    print(f"  canon={len(cdx)} t={report['variants']['cdx']['elapsed_s']}s", flush=True)

    print("[peer] step3b collect_hist()", flush=True)
    t0 = time.time()
    hist_urls, hist_meta = collect_hist([domain], bin_dir, limit=20000)
    report["variants"]["step3b_hist"] = {
        "elapsed_s": round(time.time() - t0, 1),
        "meta": hist_meta,
        "canon_n": len(hist_urls),
        "urls": hist_urls,
    }
    print(f"  canon={len(hist_urls)} meta={hist_meta}", flush=True)

    # union hist peers
    gau_b = report["variants"].get("gau_baseline", {}).get("urls", [])
    gau_t = report["variants"].get("gau_tuned", {}).get("urls", [])
    hist_union = dedupe_urls(gau_b + gau_t + cdx)
    report["variants"]["hist_union_peers"] = {"canon_n": len(hist_union), "urls": hist_union}

    # --- crawl peers ---
    seeds: list[str] = []
    if httpx:
        live, hx = httpx_live([domain, f"www.{domain}", f"static.{domain}"], bin_dir)
        report["httpx_seeds"] = hx
        seeds = live
    if not seeds:
        u = normalize_url(f"https://{domain}/")
        seeds = [u] if u else []
    (outdir / "crawl_seeds.txt").write_text("\n".join(seeds) + "\n", encoding="utf-8")
    print(f"[seeds] n={len(seeds)} {seeds[:5]}", flush=True)

    if not args.skip_crawl and katana and seeds:
        variants_crawl = [
            ("katana_current", {"depth": 2, "js_crawl": True, "extra": []}),
            (
                "katana_opt",
                {
                    "depth": 3,
                    "js_crawl": True,
                    "extra": ["-iqp", "-aff", "-pc"],
                },
            ),
        ]
        for name, cfg in variants_crawl:
            print(f"[peer] {name}", flush=True)
            # temporarily wrap collect_crawl for extra flags via direct cmd
            seed_file = outdir / f"_{name}_seeds.txt"
            seed_file.write_text("\n".join(seeds) + "\n", encoding="utf-8")
            cmd = [
                str(katana),
                "-list",
                str(seed_file),
                "-d",
                str(cfg["depth"]),
                "-silent",
                "-nc",
                "-timeout",
                "10",
                "-c",
                "10",
            ]
            if cfg["js_crawl"]:
                cmd.append("-jc")
            cmd.extend(cfg["extra"])
            t0 = time.time()
            code, out, err = run_cmd(cmd, timeout=900)
            urls = dedupe_urls(out.splitlines())
            report["variants"][name] = {
                "cmd": cmd,
                "exit": code,
                "elapsed_s": round(time.time() - t0, 1),
                "canon_n": len(urls),
                "stderr_tail": (err or "")[-400:],
                "urls": urls,
            }
            print(
                f"  canon={len(urls)} t={report['variants'][name]['elapsed_s']}s "
                f"err={(err or '')[:80]!r}",
                flush=True,
            )

        print("[peer] step3b collect_crawl() current defaults", flush=True)
        t0 = time.time()
        crawl_urls, crawl_meta = collect_crawl(
            seeds,
            bin_dir,
            depth=3,
            limit=20000,
            js_crawl=True,
            roots=roots,
        )
        report["variants"]["step3b_crawl"] = {
            "elapsed_s": round(time.time() - t0, 1),
            "meta": crawl_meta,
            "canon_n": len(crawl_urls),
            "urls": crawl_urls,
        }
        print(f"  canon={len(crawl_urls)} meta_ok={crawl_meta.get('ok')}", flush=True)

    # --- gap matrices (hosts + urls after scope) ---
    gaps: dict = {}
    for name, var in report["variants"].items():
        urls = filter_scope(var.get("urls") or [], roots)
        hs = hosts_of(urls, roots)
        gaps[name] = {
            "urls_scoped": len(urls),
            "hosts": len(hs),
            "js_urls": sum(1 for u in urls if ".js" in u.lower()),
            "host_list": hs,
        }
        (outdir / f"{name}_scoped_urls.txt").write_text(
            "\n".join(urls) + ("\n" if urls else ""), encoding="utf-8"
        )
        (outdir / f"{name}_hosts.txt").write_text(
            "\n".join(hs) + ("\n" if hs else ""), encoding="utf-8"
        )

    # exclusive hosts: tuned/cdx/opt vs step3b hist+crawl
    base_hosts = set(gaps.get("step3b_hist", {}).get("host_list", [])) | set(
        gaps.get("step3b_crawl", {}).get("host_list", [])
    )
    if not base_hosts:
        # fallback: union of baseline pieces if step3b keys missing
        base_hosts = set(gaps.get("gau_baseline", {}).get("host_list", [])) | set(
            gaps.get("katana_current", {}).get("host_list", [])
        )

    def excl(name: str) -> list[str]:
        return sorted(set(gaps.get(name, {}).get("host_list", [])) - base_hosts)

    report["gap_summary"] = {
        "per_variant": {k: {kk: vv for kk, vv in v.items() if kk != "host_list"} for k, v in gaps.items()},
        "hosts_base_step3b": sorted(base_hosts),
        "hosts_exclusive_vs_step3b": {
            "gau_tuned": excl("gau_tuned"),
            "cdx": excl("cdx"),
            "katana_opt": excl("katana_opt"),
            "hist_union_peers": excl("hist_union_peers"),
        },
    }

    # drop heavy url lists from saved summary
    slim = json.loads(json.dumps(report))
    for v in slim.get("variants", {}).values():
        if isinstance(v, dict) and "urls" in v:
            v["urls_sample"] = (v.get("urls") or [])[:20]
            del v["urls"]
    (outdir / "compare_summary.json").write_text(
        json.dumps(slim, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(json.dumps(slim["gap_summary"], ensure_ascii=False, indent=2))
    print(f"[done] {outdir / 'compare_summary.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
