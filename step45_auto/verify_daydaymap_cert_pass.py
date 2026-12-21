#!/usr/bin/env python3
"""单独重跑证书类查询，并与已缓存的 domain 结果做差集。"""
from __future__ import annotations

import base64
import json
import os
import ssl
import time
import urllib.request
from pathlib import Path
from typing import Any

OUT = Path(__file__).resolve().parent / "out_verify" / "daydaymap_huolala"
ORG = "深圳货拉拉科技有限公司"
PROBE = "huolala.cn"


def opener():
    proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY")
    handlers = []
    if proxy:
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    handlers.append(urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    return urllib.request.build_opener(*handlers)


def search(op, query: str, page_size: int = 50, max_pages: int = 4) -> dict[str, Any]:
    key = os.environ["DAYDAYMAP_API_KEY"]
    url = "https://www.daydaymap.com/api/v1/raymap/search/all"
    rows = []
    total = None
    code = msg = None
    for page in range(1, max_pages + 1):
        body = json.dumps(
            {
                "page": page,
                "page_size": page_size,
                "keyword": base64.b64encode(query.encode()).decode(),
            }
        ).encode()
        req = urllib.request.Request(
            url,
            data=body,
            headers={"Content-Type": "application/json", "api-key": key, "User-Agent": "src-step45"},
            method="POST",
        )
        with op.open(req, timeout=90) as r:
            data = json.loads(r.read().decode())
        code, msg = data.get("code"), data.get("msg")
        if code != 200:
            return {"query": query, "code": code, "msg": msg, "total": total, "rows": rows}
        block = data.get("data") or {}
        if total is None:
            total = block.get("total")
        lst = block.get("list") or []
        rows.extend(lst)
        print(f"    page={page} got={len(lst)} cum={len(rows)} total={total} code={code}", flush=True)
        if not lst or len(rows) >= (total or 0):
            break
        time.sleep(1.2)
    return {"query": query, "code": code, "msg": msg, "total": total, "rows": rows}


def sets_from(rows):
    hosts, ips, ip_ports = set(), set(), set()
    for row in rows:
        d = row.get("domain")
        if d:
            hosts.add(str(d).lower().lstrip("*.").split(":")[0])
        ip = str(row.get("ip") or "").strip()
        if ip:
            ips.add(ip)
            if row.get("port") is not None:
                ip_ports.add(f"{ip}:{row['port']}")
    return hosts, ips, ip_ports


def load_domain_cache():
    hosts, ips, ip_ports = set(), set(), set()
    for name in ("domain.json", "domain_root.json"):
        p = OUT / name
        if not p.exists():
            continue
        data = json.loads(p.read_text(encoding="utf-8"))
        h, i, pset = sets_from(data.get("list") or [])
        hosts |= h
        ips |= i
        ip_ports |= pset
    return hosts, ips, ip_ports


def main():
    op = opener()
    queries = {
        "cert_org_string": f'cert="{ORG}"',
        "cert_brand": 'cert="huolala"',
        "cert_subject_cn": f'cert.subject.cn="{PROBE}"',
        "cert_star": f'cert.subject.cn="*.{PROBE}"',
    }
    results = {}
    for tag, q in queries.items():
        print(f"-> {tag}: {q}", flush=True)
        time.sleep(1.5)
        res = search(op, q)
        results[tag] = res
        (OUT / f"{tag}_retry.json").write_text(
            json.dumps(
                {
                    "query": q,
                    "code": res["code"],
                    "msg": res["msg"],
                    "total": res["total"],
                    "list": res["rows"],
                },
                ensure_ascii=False,
                indent=2,
            ),
            encoding="utf-8",
        )
        h, i, p = sets_from(res["rows"])
        print(f"   code={res['code']} msg={res['msg']} total={res['total']} hosts={len(h)} ips={len(i)}", flush=True)

    dom_h, dom_i, dom_p = load_domain_cache()
    # 优先用成功的 cert 集合
    cert_h, cert_i, cert_p = set(), set(), set()
    for tag in ("cert_org_string", "cert_brand", "cert_subject_cn", "cert_star"):
        h, i, p = sets_from(results[tag]["rows"])
        cert_h |= h
        cert_i |= i
        cert_p |= p

    summary = {
        "domain_cached": {"hosts": len(dom_h), "ips": len(dom_i), "ip_ports": len(dom_p)},
        "cert_union": {"hosts": len(cert_h), "ips": len(cert_i), "ip_ports": len(cert_p)},
        "per_query": {
            t: {
                "code": results[t]["code"],
                "msg": results[t]["msg"],
                "total": results[t]["total"],
                "fetched": len(results[t]["rows"]),
            }
            for t in results
        },
        "overlap_ips": {
            "domain_only_n": len(dom_i - cert_i),
            "cert_only_n": len(cert_i - dom_i),
            "both_n": len(dom_i & cert_i),
            "cert_only_sample": sorted(cert_i - dom_i)[:40],
            "domain_only_sample": sorted(dom_i - cert_i)[:20],
        },
        "overlap_ip_ports": {
            "domain_only_n": len(dom_p - cert_p),
            "cert_only_n": len(cert_p - dom_p),
            "both_n": len(dom_p & cert_p),
            "cert_only_sample": sorted(cert_p - dom_p)[:40],
        },
        "overlap_hosts": {
            "domain_only_n": len(dom_h - cert_h),
            "cert_only_n": len(cert_h - dom_h),
            "both_n": len(dom_h & cert_h),
            "cert_only_sample": sorted(cert_h - dom_h)[:40],
        },
    }
    (OUT / "cert_pass_summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
