#!/usr/bin/env python3
"""步骤4-5：证书组织名回捞 + 测绘。

主干（调研+实跑验证后冻结）:
  1) tlsx 对种子主机抽 subject_org / SAN（有则）
  2) 生成查询式 domain / cert
  3) uncover 多引擎（需 key；无 key 跳过并记账）
  4) crt.sh 无 key 兜底
  5) 可选 cdncheck 标记

用法:
  python step45_collect.py -d huolala.cn -o out_huolala
  python step45_collect.py -f roots.txt --orgs orgs.txt --hosts hosts.txt -o out --uncover
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
WORKSPACE = ROOT.parent
if str(WORKSPACE) not in sys.path:
    sys.path.insert(0, str(WORKSPACE))

from common.bins import which_tool  # noqa: E402

BIN = ROOT / "bin"


def which(name: str) -> Path | None:
    found = which_tool(name, BIN)
    if found:
        return found
    if name == "chaos":
        return which("chaos-client")
    return None


def opener() -> urllib.request.OpenerDirector:
    proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY") or os.environ.get("ALL_PROXY")
    handlers: list[Any] = []
    if proxy:
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    handlers.append(urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    return urllib.request.build_opener(*handlers)


OP = opener()


def run_cmd(cmd: list[str], timeout: int = 180, env: dict[str, str] | None = None) -> tuple[int, str, str]:
    try:
        p = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env=env,
        )
        return p.returncode, p.stdout or "", p.stderr or ""
    except FileNotFoundError as e:
        return 127, "", str(e)
    except subprocess.TimeoutExpired as e:
        return 124, e.stdout or "", "timeout"


def load_lines(path: Path | None) -> list[str]:
    if not path or not path.exists():
        return []
    out = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        s = line.strip()
        if s and not s.startswith("#"):
            out.append(s)
    return out


def normalize_host(h: str) -> str:
    h = h.strip().lower()
    h = re.sub(r"^https?://", "", h)
    h = h.split("/")[0].split(":")[0]
    return h.lstrip("*.")


def fetch_crtsh(domain: str) -> set[str]:
    import time

    q = urllib.parse.quote(f"%.{domain}")
    url = f"https://crt.sh/?q={q}&output=json"
    req = urllib.request.Request(url, headers={"User-Agent": "src-targetsGet-step45/1.0"})
    last: Exception | None = None
    data = None
    for i in range(3):
        try:
            with OP.open(req, timeout=90) as r:
                data = json.loads(r.read().decode("utf-8", errors="replace"))
            last = None
            break
        except Exception as exc:  # noqa: BLE001
            last = exc
            time.sleep(1.2 * (2**i))
    if last:
        raise last
    names: set[str] = set()
    for row in data if isinstance(data, list) else []:
        for part in re.split(r"[\n,]", row.get("name_value") or ""):
            h = normalize_host(part)
            if h.endswith(domain):
                names.add(h)
    return names


def run_tlsx(hosts: list[str], out_jsonl: Path) -> list[dict[str, Any]]:
    tlsx = which("tlsx")
    if not tlsx or not hosts:
        return []
    infile = out_jsonl.parent / "_tlsx_in.txt"
    infile.write_text("\n".join(hosts) + "\n", encoding="utf-8")
    # -san/-cn 不可与 -so 混用；组织名在 json 的 subject_org
    code, out, err = run_cmd(
        [str(tlsx), "-l", str(infile), "-san", "-cn", "-silent", "-json"],
        timeout=180,
    )
    rows: list[dict[str, Any]] = []
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    out_jsonl.write_text("\n".join(json.dumps(x, ensure_ascii=False) for x in rows) + ("\n" if rows else ""), encoding="utf-8")
    if code not in (0, 124) and not rows:
        print(f"  [tlsx] exit={code} {err[-200:]}", flush=True)
    return rows


def orgs_from_tlsx(rows: list[dict[str, Any]]) -> set[str]:
    orgs: set[str] = set()
    for row in rows:
        for o in row.get("subject_org") or []:
            o = str(o).strip()
            if o:
                orgs.add(o)
        # 偶发在 subject_dn
        dn = row.get("subject_dn") or ""
        m = re.search(r"O=([^,]+)", dn)
        if m:
            orgs.add(m.group(1).strip())
    return orgs


def hosts_from_tlsx(rows: list[dict[str, Any]], roots: list[str]) -> set[str]:
    out: set[str] = set()
    for row in rows:
        for h in [row.get("host"), row.get("subject_cn"), *(row.get("subject_an") or [])]:
            if not h:
                continue
            h = normalize_host(str(h))
            if any(h == r or h.endswith("." + r) for r in roots):
                out.add(h)
    return out


def build_queries(domains: list[str], orgs: list[str]) -> dict[str, list[str]]:
    """按引擎方言生成查询（uncover 原样转发）。

    DayDayMap 实测（huolala）：
      - domain / domain.root / cert="组织名" / cert.subject.cn 可用
      - cert.subject.org / org.name / icp.name 需会员（code 2003）
    """
    fofa: list[str] = []
    shodan: list[str] = []
    daydaymap: list[str] = []
    for d in domains:
        fofa.append(f'domain="{d}"')
        shodan.append(f'ssl.cert.subject.cn:"{d}"')
        daydaymap.append(f'domain.root="{d}"')
        daydaymap.append(f'cert.subject.cn="{d}"')
    for o in orgs:
        fofa.append(f'cert="{o}"')
        shodan.append(f'ssl.cert.subject.org:"{o}"')
        # DayDayMap：通用 cert= 字符串，不要用 cert.subject.org（会员）
        daydaymap.append(f'cert="{o}"')
    return {
        "fofa": fofa,
        "shodan": shodan,
        "daydaymap": daydaymap,
        "all_fofa_or": [" || ".join(fofa)] if fofa else [],
    }


def run_uncover(queries: list[str], engines: list[str], limit: int, out_jsonl: Path) -> list[str]:
    uncover = which("uncover")
    if not uncover:
        print("  [uncover] missing binary", flush=True)
        return []
    hits: list[str] = []
    with out_jsonl.open("w", encoding="utf-8") as sink:
        for eng in engines:
            for q in queries:
                code, out, err = run_cmd(
                    [str(uncover), "-q", q, "-e", eng, "-silent", "-l", str(limit)],
                    timeout=120,
                )
                lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
                rec = {
                    "engine": eng,
                    "query": q,
                    "exit": code,
                    "count": len(lines),
                    "stderr_tail": err[-300:],
                    "sample": lines[:20],
                }
                sink.write(json.dumps(rec, ensure_ascii=False) + "\n")
                hits.extend(lines)
                if not lines and ("key" in err.lower() or "requires keys" in err.lower()):
                    print(f"  [uncover] {eng} needs API key", flush=True)
                    break  # 同引擎后续 query 也会缺 key
    # 去重保序
    seen: set[str] = set()
    uniq = []
    for h in hits:
        if h not in seen:
            seen.add(h)
            uniq.append(h)
    return uniq


def main() -> int:
    ap = argparse.ArgumentParser(description="步骤4-5：证书组织名 + 测绘")
    ap.add_argument("-d", "--domain", action="append", default=[], help="根域，可多次")
    ap.add_argument("-f", "--file", type=Path, help="根域文件")
    ap.add_argument("--hosts", type=Path, help="可选：已探活主机，供 tlsx")
    ap.add_argument("--orgs", type=Path, help="可选：已知组织名")
    ap.add_argument("-o", "--outdir", type=Path, required=True)
    ap.add_argument("--uncover", action="store_true", help="尝试 uncover（需 key）")
    ap.add_argument(
        "--engines",
        default="daydaymap",
        help="uncover 引擎列表（默认 daydaymap；也可 fofa,hunter,quake,shodan）",
    )
    ap.add_argument("--limit", type=int, default=100)
    ap.add_argument("--skip-crtsh", action="store_true")
    ap.add_argument("--skip-tlsx", action="store_true")
    args = ap.parse_args()

    domains = list(dict.fromkeys([normalize_host(x) for x in (args.domain + load_lines(args.file)) if x]))
    if not domains:
        print("need -d/--file", file=sys.stderr)
        return 2

    outdir = args.outdir
    outdir.mkdir(parents=True, exist_ok=True)

    orgs = set(load_lines(args.orgs))
    seed_hosts = list(dict.fromkeys(load_lines(args.hosts) or [d for d in domains] + [f"www.{d}" for d in domains]))

    by_source: dict[str, set[str]] = {}
    meta: dict[str, Any] = {
        "strategy": "tlsx org → uncover cert/domain + crt.sh fallback",
        "domains": domains,
        "tools": {
            "tlsx": str(which("tlsx")),
            "uncover": str(which("uncover")),
            "cdncheck": str(which("cdncheck")),
        },
    }

    tls_rows: list[dict[str, Any]] = []
    if not args.skip_tlsx:
        print(f"[tlsx] hosts={len(seed_hosts)}", flush=True)
        tls_rows = run_tlsx(seed_hosts, outdir / "tlsx.jsonl")
        orgs |= orgs_from_tlsx(tls_rows)
        th = hosts_from_tlsx(tls_rows, domains)
        if th:
            by_source["tlsx"] = th
        print(f"  [tlsx] rows={len(tls_rows)} orgs={sorted(orgs)}", flush=True)

    (outdir / "orgs.txt").write_text("\n".join(sorted(orgs)) + ("\n" if orgs else ""), encoding="utf-8")
    queries = build_queries(domains, sorted(orgs))
    (outdir / "queries.json").write_text(json.dumps(queries, ensure_ascii=False, indent=2), encoding="utf-8")

    source_health: dict[str, Any] = {}
    uncover_skipped_reason = ""
    if args.uncover:
        engines = [e.strip() for e in args.engines.split(",") if e.strip()]
        # 按引擎选方言；daydaymap 用实测可用语法
        qlist: list[str] = []
        for eng in engines:
            if eng == "daydaymap":
                qlist.extend(queries.get("daydaymap") or [])
            elif eng == "shodan":
                qlist.extend(queries.get("shodan") or [])
            else:
                qlist.extend(queries.get("fofa") or [])
        # 保序去重
        qlist = list(dict.fromkeys(qlist))
        print(f"[uncover] engines={engines} queries={len(qlist)}", flush=True)
        hits = run_uncover(qlist, engines, args.limit, outdir / "uncover.jsonl")
        uncover_hosts: set[str] = set()
        uncover_ip_ports: set[str] = set()
        uncover_ips: set[str] = set()
        for h in hits:
            h = h.strip()
            if not h:
                continue
            # uncover 默认 ip:port；偶发 host
            if re.match(r"^\d+\.\d+\.\d+\.\d+(?::\d+)?$", h) or re.match(r"^\[[0-9a-f:]+\](?::\d+)?$", h, re.I):
                uncover_ip_ports.add(h if ":" in h else f"{h}")
                uncover_ips.add(h.split(":")[0].strip("[]"))
            else:
                nh = normalize_host(h)
                if nh:
                    uncover_hosts.add(nh)
                    if any(nh == d or nh.endswith("." + d) for d in domains):
                        by_source.setdefault("uncover", set()).add(nh)
        if uncover_ip_ports:
            (outdir / "ip_ports.txt").write_text(
                "\n".join(sorted(uncover_ip_ports)) + "\n", encoding="utf-8"
            )
            (outdir / "ips.txt").write_text("\n".join(sorted(uncover_ips)) + "\n", encoding="utf-8")
        print(
            f"  [uncover] hits={len(hits)} ip_ports={len(uncover_ip_ports)} hosts={len(uncover_hosts)}",
            flush=True,
        )
        meta["uncover_ip_ports"] = len(uncover_ip_ports)
        meta["uncover_ips"] = len(uncover_ips)
        key_missing = False
        uj = outdir / "uncover.jsonl"
        if uj.exists():
            blob = uj.read_text(encoding="utf-8", errors="replace").lower()
            if "api key" in blob or "requires keys" in blob or "need api" in blob:
                key_missing = True
        if not which("uncover"):
            source_health["uncover"] = {"status": "skipped", "reason": "binary missing", "count": 0}
        elif key_missing and not hits:
            source_health["uncover"] = {"status": "skipped", "reason": "missing API key", "count": 0}
            uncover_skipped_reason = "missing API key"
            print("  [uncover] skipped: missing API key", flush=True)
        elif not hits:
            source_health["uncover"] = {"status": "empty", "count": 0}
        else:
            source_health["uncover"] = {"status": "ok", "count": len(hits)}
    else:
        print("[uncover] skipped (pass --uncover)", flush=True)
        uncover_ip_ports = set()
        uncover_ips = set()
        source_health["uncover"] = {"status": "skipped", "reason": "flag off", "count": 0}

    crtsh_ok = 0
    crtsh_fail = 0
    if not args.skip_crtsh:
        for d in domains:
            print(f"[crtsh] {d}", flush=True)
            try:
                names = fetch_crtsh(d)
                crtsh_ok += 1
            except Exception as e:
                print(f"  [crtsh] fail {e}", flush=True)
                names = set()
                crtsh_fail += 1
            by_source.setdefault("crtsh", set()).update(names)
            print(f"  [crtsh] {len(names)}", flush=True)
        source_health["crtsh"] = {
            "status": "ok" if crtsh_ok and not crtsh_fail else ("degraded" if crtsh_ok else "failed"),
            "ok": crtsh_ok,
            "fail": crtsh_fail,
            "count": len(by_source.get("crtsh") or []),
        }
    else:
        source_health["crtsh"] = {"status": "skipped", "count": 0}

    # 合并主机名（根域后缀）
    all_hosts: set[str] = set()
    for s in by_source.values():
        all_hosts |= s
    filtered = {h for h in all_hosts if any(h == d or h.endswith("." + d) for d in domains)}

    (outdir / "hosts.txt").write_text("\n".join(sorted(filtered)) + ("\n" if filtered else ""), encoding="utf-8")
    (outdir / "by_source.json").write_text(
        json.dumps({k: sorted(v) for k, v in by_source.items()}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    status = "ok"
    if args.uncover and (source_health.get("uncover") or {}).get("status") == "skipped":
        status = "degraded"
    if (source_health.get("crtsh") or {}).get("status") == "failed" and not filtered:
        status = "degraded"
    if (source_health.get("crtsh") or {}).get("status") == "failed" and args.uncover and (
        source_health.get("uncover") or {}
    ).get("status") in ("skipped", "empty", "failed"):
        status = "degraded"
    meta.update(
        {
            "status": status,
            "orgs": sorted(orgs),
            "counts": {k: len(v) for k, v in by_source.items()},
            "hosts_total": len(filtered),
            "uncover_enabled": bool(args.uncover),
            "source_health": source_health,
            "uncover_skipped_reason": uncover_skipped_reason,
        }
    )
    (outdir / "summary.json").write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
    print(
        json.dumps(
            meta["counts"]
            | {
                "hosts_total": len(filtered),
                "uncover_ip_ports": meta.get("uncover_ip_ports", 0),
                "uncover_ips": meta.get("uncover_ips", 0),
                "orgs": sorted(orgs),
            },
            ensure_ascii=False,
        ),
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
