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
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
WORKSPACE = ROOT.parent
if str(WORKSPACE) not in sys.path:
    sys.path.insert(0, str(WORKSPACE))

from common.assets import read_lines as load_lines  # noqa: E402
from common.bins import which_tool  # noqa: E402
from common.crtsh import fetch_rows, names_from_rows  # noqa: E402
from common.runtime import load_dotenv  # noqa: E402
from common.shodan_client import collect_shodan, shodan_key  # noqa: E402

BIN = WORKSPACE / "tools" / "bin"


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


def normalize_host(h: str) -> str:
    h = h.strip().lower()
    h = re.sub(r"^https?://", "", h)
    h = h.split("/")[0].split(":")[0]
    return h.lstrip("*.")


def fetch_crtsh(domain: str) -> set[str]:
    data, meta = fetch_rows(domain)
    names: set[str] = set()
    for part in names_from_rows(data):
        h = normalize_host(part)
        if h == domain or h.endswith("." + domain):
            names.add(h)
    tag = "cache" if meta.get("cached") else str(meta.get("query") or "full")
    print(f"  [crtsh] via {tag}", flush=True)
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
    hunter: list[str] = []
    quake: list[str] = []
    zoomeye: list[str] = []
    censys: list[str] = []
    for d in domains:
        fofa.append(f'domain="{d}"')
        shodan.append(f"ssl:{d}")
        shodan.append(f"hostname:{d}")
        daydaymap.append(f'domain.root="{d}"')
        daydaymap.append(f'cert.subject.cn="{d}"')
        hunter.append(f'domain.suffix="{d}"')
        quake.append(f'domain:"{d}"')
        zoomeye.append(f'hostname:"{d}"')
        censys.append(f"services.tls.certificates.leaf.names: {d}")
    for o in orgs:
        fofa.append(f'cert="{o}"')
        shodan.append(f'ssl:"{o}"')
        # DayDayMap：通用 cert= 字符串，不要用 cert.subject.org（会员）
        daydaymap.append(f'cert="{o}"')
        hunter.append(f'cert.subject="{o}"')
        quake.append(f'cert:"{o}"')
        zoomeye.append(f'ssl:"{o}"')
        censys.append(f'services.tls.certificates.leaf.subject.organization: "{o}"')
    return {
        "fofa": fofa,
        "shodan": shodan,
        "daydaymap": daydaymap,
        "hunter": hunter,
        "quake": quake,
        "zoomeye": zoomeye,
        "censys": censys,
        "all_fofa_or": [" || ".join(fofa)] if fofa else [],
    }


def provider_config_path() -> Path | None:
    local = ROOT / "provider-config.yaml"
    if local.exists():
        return local
    return None


def _env_set(*names: str) -> bool:
    return any((os.environ.get(name) or "").strip() for name in names)


def resolve_engines(raw: str) -> list[str]:
    text = (raw or "auto").strip().lower()
    if text in {"", "auto"}:
        engines: list[str] = []
        if shodan_key():
            engines.append("shodan")
        if _env_set("DAYDAYMAP_API_KEY"):
            engines.append("daydaymap")
        if _env_set("FOFA_KEY", "FOFA_API_KEY"):
            engines.append("fofa")
        if _env_set("HUNTER_API_KEY"):
            engines.append("hunter")
        if _env_set("QUAKE_TOKEN"):
            engines.append("quake")
        if _env_set("ZOOMEYE_API_KEY"):
            engines.append("zoomeye")
        if _env_set("CENSYS_API_ID", "CENSYS_API_TOKEN") and _env_set(
            "CENSYS_API_SECRET", "CENSYS_ORGANIZATION_ID"
        ):
            engines.append("censys")
        return engines or ["daydaymap"]
    return [e.strip() for e in text.split(",") if e.strip()]


def run_uncover(
    queries: list[str] | dict[str, list[str]],
    engines: list[str],
    limit: int,
    out_jsonl: Path,
) -> list[str]:
    uncover = which("uncover")
    if not uncover:
        print("  [uncover] missing binary", flush=True)
        return []
    hits: list[str] = []
    pc = provider_config_path()
    with out_jsonl.open("w", encoding="utf-8") as sink:
        for eng in engines:
            qlist = queries.get(eng) if isinstance(queries, dict) else queries
            for q in qlist or []:
                cmd = [str(uncover), "-q", q, "-e", eng, "-silent", "-j", "-l", str(limit)]
                if pc:
                    cmd += ["-pc", str(pc)]
                code, out, err = run_cmd(cmd, timeout=120)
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
    ap.add_argument("--uncover", action="store_true", help="尝试测绘（需 key；Shodan 走原生 API）")
    ap.add_argument(
        "--engines",
        default="auto",
        help="auto=按已配置 key 选择；也可 shodan,fofa,daydaymap,hunter,quake,zoomeye,censys",
    )
    ap.add_argument("--limit", type=int, default=100)
    ap.add_argument("--shodan-max-queries", type=int, default=40)
    ap.add_argument("--shodan-budget", type=int, default=None, help="本次最多消耗的 query credit，默认 36")
    ap.add_argument("--shodan-cache-hours", type=float, default=None, help="DNS/search/host 缓存小时，默认 168")
    ap.add_argument("--shodan-org-search", action="store_true", help="额外做 ssl:\"组织名\"（默认关，省额度且防污染）")
    ap.add_argument("--skip-crtsh", action="store_true")
    ap.add_argument("--skip-tlsx", action="store_true")
    ap.add_argument("--run-id", default="", help="跑次 ID，结束时写入 PostgreSQL")
    args = ap.parse_args()

    load_dotenv()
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
        engines = resolve_engines(args.engines)
        uncover_hosts: set[str] = set()
        uncover_ip_ports: set[str] = set()
        uncover_ips: set[str] = set()
        ip_host_map: dict[str, list[str]] = {}
        related_hosts: set[str] = set()

        if "shodan" in engines:
            print("[shodan] cache → DNS 子域 → count 跳过 → search → 免费 host 补端口", flush=True)
            sh = collect_shodan(
                domains,
                sorted(orgs),
                limit_per_query=args.limit,
                max_queries=max(1, args.shodan_max_queries),
                known_hosts=seed_hosts,
                query_budget=args.shodan_budget,
                cache_hours=args.shodan_cache_hours,
                org_search=bool(args.shodan_org_search),
            )
            sh_meta = sh.get("meta") or {}
            (outdir / "shodan.json").write_text(
                json.dumps(
                    {
                        "meta": sh_meta,
                        "hosts": sh.get("hosts") or [],
                        "dns_hosts": sh.get("dns_hosts") or [],
                        "related_hosts": sh.get("related_hosts") or [],
                        "ips": sh.get("ips") or [],
                        "ip_ports": sh.get("ip_ports") or [],
                        "host_ports": sh.get("host_ports") or {},
                    },
                    ensure_ascii=False,
                    indent=2,
                ),
                encoding="utf-8",
            )
            with (outdir / "shodan_matches.jsonl").open("w", encoding="utf-8") as sink:
                for row in sh.get("matches") or []:
                    sink.write(json.dumps(row, ensure_ascii=False) + "\n")
            dns_hosts = [h for h in (sh.get("dns_hosts") or []) if h]
            if dns_hosts:
                (outdir / "shodan_dns_hosts.txt").write_text(
                    "\n".join(sorted(dns_hosts)) + "\n", encoding="utf-8"
                )
            host_ports = sh.get("host_ports") or {}
            if host_ports:
                (outdir / "host_ports.json").write_text(
                    json.dumps(host_ports, ensure_ascii=False, indent=2), encoding="utf-8"
                )
                hp_lines = [f"{h}:{p}" for h, ports in host_ports.items() for p in ports]
                (outdir / "host_ports.txt").write_text(
                    "\n".join(hp_lines) + ("\n" if hp_lines else ""), encoding="utf-8"
                )
            for h in dns_hosts:
                uncover_hosts.add(h)
                by_source.setdefault("shodan_dns", set()).add(h)
            for h in sh.get("hosts") or []:
                uncover_hosts.add(h)
                by_source.setdefault("shodan", set()).add(h)
            related_hosts.update(sh.get("related_hosts") or [])
            uncover_ips.update(sh.get("ips") or [])
            uncover_ip_ports.update(sh.get("ip_ports") or [])
            for ip, hs in (sh.get("ip_hosts") or {}).items():
                ip_host_map.setdefault(ip, [])
                for h in hs:
                    if h not in ip_host_map[ip]:
                        ip_host_map[ip].append(h)
            if sh_meta.get("error") == "missing API key":
                source_health["shodan"] = {"status": "skipped", "reason": "missing API key", "count": 0}
            elif not sh_meta.get("ok"):
                source_health["shodan"] = {
                    "status": "failed",
                    "reason": sh_meta.get("error") or "search failed",
                    "count": 0,
                }
            elif not (sh.get("ips") or sh.get("hosts") or sh.get("dns_hosts")):
                source_health["shodan"] = {"status": "empty", "count": 0, "meta": sh_meta}
            else:
                source_health["shodan"] = {
                    "status": "ok",
                    "count": len(sh.get("matches") or []),
                    "hosts": len(sh.get("hosts") or []),
                    "dns_hosts": len(dns_hosts),
                    "ips": len(sh.get("ips") or []),
                    "ip_ports": len(sh.get("ip_ports") or []),
                    "host_ports": len(host_ports),
                    "credits_before": sh_meta.get("credits_before"),
                    "credits_after": sh_meta.get("credits_after"),
                    "credits_spent_est": sh_meta.get("credits_spent_est"),
                    "cache_hits": sh_meta.get("cache_hits"),
                    "query_budget": sh_meta.get("query_budget"),
                }
            print(
                f"  [shodan] dns={len(dns_hosts)} hosts={len(sh.get('hosts') or [])} "
                f"ips={len(sh.get('ips') or [])} ports={len(sh.get('ip_ports') or [])} "
                f"credits {sh_meta.get('credits_before')}→{sh_meta.get('credits_after')} "
                f"spent≈{sh_meta.get('credits_spent_est')} cache={sh_meta.get('cache_hits')}",
                flush=True,
            )
            meta["shodan"] = source_health["shodan"]

        other_engines = [e for e in engines if e != "shodan"]
        hits: list[str] = []
        if other_engines:
            qmap = {eng: list(dict.fromkeys(queries.get(eng) or queries.get("fofa") or [])) for eng in other_engines}
            qcount = sum(len(v) for v in qmap.values())
            print(f"[uncover] engines={other_engines} queries={qcount}", flush=True)
            hits = run_uncover(qmap, other_engines, args.limit, outdir / "uncover.jsonl")
            for h in hits:
                h = h.strip()
                if not h:
                    continue
                parsed = None
                if h.startswith("{"):
                    try:
                        parsed = json.loads(h)
                    except json.JSONDecodeError:
                        parsed = None
                if isinstance(parsed, dict):
                    ip = str(parsed.get("ip") or "").strip()
                    port = parsed.get("port")
                    host = normalize_host(str(parsed.get("host") or ""))
                    if ip:
                        uncover_ips.add(ip)
                        if port:
                            uncover_ip_ports.add(f"{ip}:{port}")
                    if host:
                        uncover_hosts.add(host)
                        if any(host == d or host.endswith("." + d) for d in domains):
                            by_source.setdefault("uncover", set()).add(host)
                    continue
                if re.match(r"^\d+\.\d+\.\d+\.\d+(?::\d+)?$", h) or re.match(
                    r"^\[[0-9a-f:]+\](?::\d+)?$", h, re.I
                ):
                    uncover_ip_ports.add(h if ":" in h else f"{h}")
                    uncover_ips.add(h.split(":")[0].strip("[]"))
                else:
                    nh = normalize_host(h)
                    if nh:
                        uncover_hosts.add(nh)
                        if any(nh == d or nh.endswith("." + d) for d in domains):
                            by_source.setdefault("uncover", set()).add(nh)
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
            print(
                f"  [uncover] hits={len(hits)} ip_ports={len(uncover_ip_ports)} hosts={len(uncover_hosts)}",
                flush=True,
            )
        elif "shodan" not in engines:
            source_health["uncover"] = {"status": "skipped", "reason": "no engine", "count": 0}

        if uncover_ip_ports:
            (outdir / "ip_ports.txt").write_text(
                "\n".join(sorted(uncover_ip_ports)) + "\n", encoding="utf-8"
            )
        if uncover_ips:
            (outdir / "ips.txt").write_text("\n".join(sorted(uncover_ips)) + "\n", encoding="utf-8")
        if ip_host_map:
            (outdir / "ip_hosts.json").write_text(
                json.dumps(ip_host_map, ensure_ascii=False, indent=2), encoding="utf-8"
            )
        if related_hosts:
            (outdir / "hosts_related.txt").write_text(
                "\n".join(sorted(related_hosts)) + "\n", encoding="utf-8"
            )
        meta["uncover_ip_ports"] = len(uncover_ip_ports)
        meta["uncover_ips"] = len(uncover_ips)
        meta["engines"] = engines
        if args.uncover and not any(
            (source_health.get(k) or {}).get("status") == "ok" for k in ("shodan", "uncover")
        ):
            if (source_health.get("shodan") or {}).get("status") == "skipped" or (
                source_health.get("uncover") or {}
            ).get("status") == "skipped":
                uncover_skipped_reason = uncover_skipped_reason or "missing API key"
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
    mapping_ok = any(
        (source_health.get(k) or {}).get("status") == "ok" for k in ("shodan", "uncover")
    )
    mapping_skipped = args.uncover and not mapping_ok and any(
        (source_health.get(k) or {}).get("status") in ("skipped", "failed")
        for k in ("shodan", "uncover")
    )
    if mapping_skipped:
        status = "degraded"
    if (source_health.get("crtsh") or {}).get("status") == "failed" and not filtered:
        status = "degraded"
    if (source_health.get("shodan") or {}).get("status") == "failed":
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
    from common.persist import finish_collector

    finish_collector("45", outdir, getattr(args, "run_id", "") or "")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
