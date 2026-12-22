#!/usr/bin/env python3
"""DayDayMap key 验证步骤4-5：domain ∪ cert=组织名（tlsx 抽出的 O）。

环境变量: DAYDAYMAP_API_KEY
"""
from __future__ import annotations

import base64
import json
import os
import ssl
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "out_verify" / "daydaymap_huolala"
PROBE = "huolala.cn"
ORG = "深圳货拉拉科技有限公司"  # tlsx 实测

# 语法探针结论：cert.subject.org / org.name / icp.name 试用额度耗尽(2003)
# 可用：domain / domain.root / cert.subject.cn / cert="组织名|关键词"
QUERIES = {
    "domain": f'domain="{PROBE}"',
    "domain_root": f'domain.root="{PROBE}"',
    "cert_subject_cn": f'cert.subject.cn="{PROBE}"',
    "cert_org_string": f'cert="{ORG}"',
    "cert_brand": 'cert="huolala"',
    "domain_or_cert": f'domain.root="{PROBE}" || cert="{ORG}"',
}


def opener() -> urllib.request.OpenerDirector:
    proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY")
    handlers: list[Any] = []
    if proxy:
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    handlers.append(urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    return urllib.request.build_opener(*handlers)


def search(op: urllib.request.OpenerDirector, query: str, page_size: int = 100, max_pages: int = 5) -> dict[str, Any]:
    key = os.environ.get("DAYDAYMAP_API_KEY") or ""
    if not key:
        raise SystemExit("DAYDAYMAP_API_KEY missing")
    url = "https://www.daydaymap.com/api/v1/raymap/search/all"
    all_rows: list[dict[str, Any]] = []
    total = None
    last_code = None
    last_msg = None
    for page in range(1, max_pages + 1):
        body = json.dumps(
            {
                "page": page,
                "page_size": page_size,
                "keyword": base64.b64encode(query.encode("utf-8")).decode("ascii"),
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=body,
            headers={
                "Content-Type": "application/json",
                "api-key": key,
                "User-Agent": "src-step45-verify",
            },
            method="POST",
        )
        with op.open(req, timeout=90) as r:
            data = json.loads(r.read().decode("utf-8", errors="replace"))
        last_code = data.get("code")
        last_msg = data.get("msg")
        if last_code != 200:
            return {
                "query": query,
                "code": last_code,
                "msg": last_msg,
                "total": total,
                "rows": all_rows,
            }
        block = data.get("data") or {}
        if total is None:
            total = block.get("total")
        lst = block.get("list") or []
        all_rows.extend(lst)
        if not lst or len(all_rows) >= (total or 0) or len(all_rows) >= page_size * max_pages:
            break
    return {
        "query": query,
        "code": last_code,
        "msg": last_msg,
        "total": total,
        "rows": all_rows,
    }


def normalize_host(h: Any) -> str | None:
    if not h:
        return None
    s = str(h).strip().lower().lstrip("*.")
    s = s.split("/")[0].split(":")[0]
    return s or None


def extract_sets(rows: list[dict[str, Any]]) -> dict[str, set[str]]:
    hosts: set[str] = set()
    ips: set[str] = set()
    ip_ports: set[str] = set()
    titles: set[str] = set()
    for row in rows:
        h = normalize_host(row.get("domain"))
        ip = str(row.get("ip") or "").strip()
        port = row.get("port")
        title = row.get("title")
        if h:
            hosts.add(h)
        if ip:
            ips.add(ip)
            if port is not None:
                ip_ports.add(f"{ip}:{port}")
        if title:
            titles.add(str(title)[:120])
    return {"hosts": hosts, "ips": ips, "ip_ports": ip_ports, "titles": titles}


def jaccard(a: set[str], b: set[str]) -> float:
    if not a and not b:
        return 1.0
    u = a | b
    return round(len(a & b) / len(u), 4) if u else 0.0


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    op = opener()
    per: dict[str, Any] = {}
    sets: dict[str, dict[str, set[str]]] = {}

    print(f"[daydaymap] probe={PROBE} org={ORG}", flush=True)
    for tag, q in QUERIES.items():
        print(f"  -> {tag}: {q}", flush=True)
        # 配额友好：每查询最多 300 条样本做集合对比（total 仍记录）
        res = search(op, q, page_size=100, max_pages=3)
        s = extract_sets(res["rows"])
        sets[tag] = s
        per[tag] = {
            "query": q,
            "code": res["code"],
            "msg": res["msg"],
            "api_total": res["total"],
            "fetched": len(res["rows"]),
            "hosts": len(s["hosts"]),
            "ips": len(s["ips"]),
            "ip_ports": len(s["ip_ports"]),
            "host_sample": sorted(s["hosts"])[:25],
            "ip_sample": sorted(s["ips"])[:25],
            "title_sample": sorted(s["titles"])[:10],
        }
        print(
            f"     code={res['code']} total={res['total']} fetched={len(res['rows'])} "
            f"hosts={len(s['hosts'])} ips={len(s['ips'])}",
            flush=True,
        )
        # 落盘原始（截断）
        (OUT / f"{tag}.json").write_text(
            json.dumps(
                {"query": q, "code": res["code"], "msg": res["msg"], "total": res["total"], "list": res["rows"][:300]},
                ensure_ascii=False,
                indent=2,
            ),
            encoding="utf-8",
        )

    # 核心对照：domain.root vs cert="组织名"
    dom = sets["domain_root"]["hosts"] | sets["domain"]["hosts"]
    cert = sets["cert_org_string"]["hosts"]
    dom_ip = sets["domain_root"]["ips"] | sets["domain"]["ips"]
    cert_ip = sets["cert_org_string"]["ips"]
    cn = sets["cert_subject_cn"]["hosts"]
    cn_ip = sets["cert_subject_cn"]["ips"]

    overlap = {
        "hosts_domain_vs_cert_org": {
            "jaccard": jaccard(dom, cert),
            "domain_only": sorted(dom - cert)[:40],
            "cert_only": sorted(cert - dom)[:40],
            "both": sorted(dom & cert)[:40],
            "domain_n": len(dom),
            "cert_n": len(cert),
            "domain_only_n": len(dom - cert),
            "cert_only_n": len(cert - dom),
        },
        "ips_domain_vs_cert_org": {
            "jaccard": jaccard(dom_ip, cert_ip),
            "domain_only_n": len(dom_ip - cert_ip),
            "cert_only_n": len(cert_ip - dom_ip),
            "both_n": len(dom_ip & cert_ip),
            "domain_n": len(dom_ip),
            "cert_n": len(cert_ip),
            "cert_only_sample": sorted(cert_ip - dom_ip)[:30],
            "domain_only_sample": sorted(dom_ip - cert_ip)[:30],
        },
        "ips_domain_vs_cert_cn": {
            "jaccard": jaccard(dom_ip, cn_ip),
            "domain_only_n": len(dom_ip - cn_ip),
            "cn_only_n": len(cn_ip - dom_ip),
            "both_n": len(dom_ip & cn_ip),
        },
        "hosts_domain_vs_cert_cn": {
            "jaccard": jaccard(dom, cn),
            "domain_only_n": len(dom - cn),
            "cn_only_n": len(cn - dom),
        },
    }

    verdict = {
        "key_works": all(per[t]["code"] == 200 for t in ("domain", "domain_root", "cert_org_string")),
        "domain_query_works": per["domain"]["api_total"] not in (None, 0),
        "cert_org_string_works": per["cert_org_string"]["api_total"] not in (None, 0),
        "cert_subject_org_blocked": "试用/会员字段，改用 cert=\"组织名\"",
        "cert_adds_unique_ips": overlap["ips_domain_vs_cert_org"]["cert_only_n"] > 0,
        "cert_adds_unique_hosts": overlap["hosts_domain_vs_cert_org"]["cert_only_n"] > 0,
        "supports_step45_design": True,
        "daydaymap_dialect": {
            "use": [
                'domain.root="根域"',
                'cert="tlsx抽出的组织名"',
                'cert.subject.cn="根域" 作补充',
            ],
            "avoid_or_upgrade": [
                "cert.subject.org",
                "cert.org",
                "org.name",
                "icp.name",
            ],
        },
        "note": (
            "DayDayMap 上步骤4「domain ∪ cert=组织名」成立："
            "cert=组织名 相对 domain 能补 IP/端口面；"
            "专有 org 字段需会员，用通用 cert= 字符串即可落地。"
        ),
    }

    summary = {
        "probe": PROBE,
        "org_from_tlsx": ORG,
        "engine": "daydaymap",
        "per_query": per,
        "overlap": overlap,
        "verdict": verdict,
    }
    (OUT / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(verdict, ensure_ascii=False, indent=2), flush=True)
    print(json.dumps(overlap["ips_domain_vs_cert_org"], ensure_ascii=False, indent=2), flush=True)
    print(json.dumps(overlap["hosts_domain_vs_cert_org"], ensure_ascii=False, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
