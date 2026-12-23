#!/usr/bin/env python3
# -*- coding: utf-8 -*-
from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent
WORKSPACE = ROOT.parents[1]
BIN = WORKSPACE / "tools" / "bin"
OUT = ROOT / "out_compare_recalc"
OUT.mkdir(exist_ok=True)
DOMAIN = "huolala.cn"

CANDIDATES = {
    "hackertarget_only": [
        ROOT / "out_compare_huolala2" / "hackertarget_only.raw.txt",
        ROOT / "out_compare_huolala" / "_raw_hackertarget.txt",
        ROOT / "out_compare_fair" / "hackertarget_only.raw.txt",
    ],
    "subfinder_only": [
        ROOT / "out_compare_fair" / "subfinder_only.raw.txt",
        ROOT / "out_compare_huolala2" / "subfinder_only.raw.txt",
        ROOT / "out_compare_huolala" / "subfinder_only.txt",
    ],
    "findomain_only": [
        ROOT / "out_compare_huolala2" / "findomain_only.raw.txt",
        ROOT / "out_compare_fair" / "_raw_findomain.txt",
        ROOT / "out_compare_huolala" / "_fd_retry.txt",
    ],
    "amass_passive_only": [
        ROOT / "out_compare_fair" / "amass_passive_only.raw.txt",
        ROOT / "out_compare_huolala2" / "amass_passive_only.raw.txt",
        ROOT / "out_compare_huolala" / "_raw_amass.txt",
    ],
    "crtsh_only": [
        ROOT / "out_compare_fair" / "crtsh_only.raw.txt",
        ROOT / "out_compare_huolala2" / "crtsh_only.raw.txt",
        ROOT / "out_verify_huolala" / "by_source.json",
    ],
    "step3_passive": [
        ROOT / "out_compare_fair" / "step3_passive.raw.txt",
        ROOT / "out_compare_fair" / "_step3_passive" / "subdomains.txt",
    ],
    "step3_full_active": [
        ROOT / "out_compare_fair" / "step3_full_active.raw.txt",
        ROOT / "out_compare_fair" / "_step3_full" / "subdomains.txt",
    ],
}


def norm(host: str, root: str = DOMAIN) -> str | None:
    h = (host or "").strip().lower().rstrip(".")
    h = h.removeprefix("*.")
    if not h or "*" in h or " " in h or "/" in h or "@" in h:
        return None
    m = re.search(rf"([a-z0-9_.-]+\.{re.escape(root)})", h)
    if m:
        h = m.group(1)
    if h == root or h.endswith("." + root):
        return h
    return None


def load_from_path(path: Path) -> set[str]:
    out: set[str] = set()
    if not path.exists():
        return out
    if path.suffix == ".json" and path.name == "by_source.json":
        data = json.loads(path.read_text(encoding="utf-8"))
        for vs in data.values():
            for x in vs:
                h = norm(x)
                if h:
                    out.add(h)
        return out
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if any(x in line for x in ("Searching", "Job finished", "error connecting", "Good luck")):
            continue
        token = line.strip().split()[0] if line.strip() else ""
        h = norm(token)
        if h:
            out.add(h)
    return out


def load_best(paths: list[Path]) -> tuple[set[str], str | None]:
    best: set[str] = set()
    src = None
    for p in paths:
        s = load_from_path(p)
        if len(s) > len(best):
            best, src = s, str(p)
    return best, src


def main() -> None:
    raw: dict[str, set[str]] = {}
    meta: dict[str, dict] = {}
    for name, paths in CANDIDATES.items():
        s, src = load_best(paths)
        raw[name] = s
        meta[name] = {"raw": len(s), "source_file": src}
        (OUT / f"{name}.raw.txt").write_text(
            "\n".join(sorted(s)) + ("\n" if s else ""), encoding="utf-8"
        )
        print(f"raw {name:22s} {len(s):5d} from {src}")

    all_hosts = set().union(*raw.values()) if raw else set()
    infile = OUT / "_all_in.txt"
    outfile = OUT / "_all_dnsx.jsonl"
    infile.write_text("\n".join(sorted(all_hosts)) + "\n", encoding="utf-8")

    old = {
        k: os.environ.pop(k, None)
        for k in (
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
        )
    }
    try:
        subprocess.run(
            [
                str(BIN / "dnsx"),
                "-l",
                str(infile),
                "-silent",
                "-json",
                "-o",
                str(outfile),
                "-t",
                "100",
                "-retry",
                "2",
            ],
            check=False,
        )
    finally:
        for k, v in old.items():
            if v is not None:
                os.environ[k] = v

    resolved_all: set[str] = set()
    if outfile.exists():
        for line in outfile.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            h = str(obj.get("host") or obj.get("input") or "").lower().rstrip(".")
            if h:
                resolved_all.add(h)
    print(f"resolved_universe {len(resolved_all)} of {len(all_hosts)}")

    resolved = {k: (v & resolved_all) for k, v in raw.items()}
    for k, v in resolved.items():
        (OUT / f"{k}.resolved.txt").write_text(
            "\n".join(sorted(v)) + ("\n" if v else ""), encoding="utf-8"
        )
        meta[k]["resolved"] = len(v)
        print(f"resolved {k:22s} {len(v):5d}")

    oss = [k for k in resolved if not k.startswith("step3_")]
    oss_union = set().union(*(resolved[k] for k in oss)) if oss else set()
    s3p = resolved.get("step3_passive", set())
    s3f = resolved.get("step3_full_active", set())
    better_each = all(len(s3p) >= len(resolved[k]) for k in oss)
    covers = len(oss_union - s3p) == 0

    report = {
        "domain": DOMAIN,
        "metric": "dnsx_resolved ∩ each tool raw (best available run)",
        "per_tool": meta,
        "resolved_counts": {k: len(v) for k, v in resolved.items()},
        "oss_union_resolved": len(oss_union),
        "step3_passive_vs_each_oss": {
            k: {
                "step3": len(s3p),
                "oss": len(resolved[k]),
                "step3_ge": len(s3p) >= len(resolved[k]),
                "oss_only": sorted(resolved[k] - s3p)[:30],
            }
            for k in oss
        },
        "oss_union_minus_step3_passive": sorted(oss_union - s3p),
        "step3_passive_minus_oss_union_count": len(s3p - oss_union),
        "oss_union_minus_step3_full": sorted(oss_union - s3f),
        "step3_full_minus_oss_union_count": len(s3f - oss_union),
        "step3_full_minus_passive_count": len(s3f - s3p),
        "verdict": {
            "more_complete_than_each_single_oss": better_each,
            "covers_union_of_compared_oss": covers,
            "practical": (
                "step3_passive 在对比集合上"
                + ("不低于任一单工具的 resolved 数；" if better_each else "并未全面超过每个单工具；")
                + (
                    "能覆盖这些 OSS 的 resolved 并集。"
                    if covers
                    else f"对 OSS 并集仍缺 {len(oss_union - s3p)} 个。"
                )
                + "优势主要来自编排合并，不是新发明数据源；raw 条数不能直接比。"
            ),
        },
    }
    (OUT / "compare_report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print("\nVERDICT")
    print(json.dumps(report["verdict"], ensure_ascii=False, indent=2))
    print("oss_union", len(oss_union))
    print("missing_from_step3_passive", report["oss_union_minus_step3_passive"][:40])
    print("step3_passive_extra", report["step3_passive_minus_oss_union_count"])
    print("step3_full_extra_vs_oss", report["step3_full_minus_oss_union_count"])


if __name__ == "__main__":
    main()
