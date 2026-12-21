#!/usr/bin/env python3
"""再补一轮精确检索，凑齐 >=100 筛选仓库（仍不读 catalog）。"""
from __future__ import annotations

import json
import os
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from pathlib import Path
from typing import Any

OUT = Path(__file__).resolve().parent / "out_verify" / "quota_gh_screen"

QUERIES = [
    "projectdiscovery uncover",
    "wenject xl-search",
    "youmulijiang octox",
    "ExpLangcn InfoSearchAll",
    "dark-kingA superSearchPlus",
    "fofapro fofa",
    "knownsec ZoomEye-python",
    "achillean shodan-python",
    "SpenserCai Hunter-SDK",
    "SleepingBag945 dddd",
    "burpheart koko-moni",
    "Cl0udG0d Fofa-hack",
    "LubyRuffy fofa",
    "xiaoyi510 fofax",
    "asaotomo FofaMap",
    "wgpsec fofa_viewer",
    "hunter.qianxin OR 鹰图 api stars:>10",
    "360 quake api python stars:>10",
    "zoomeye-python stars:>20",
    "shodan-python stars:>100",
    "censys-python stars:>100",
    "fofa key language:Go stars:>15",
    "fofa key language:Python stars:>15",
    "空间资产测绘 stars:>30",
    "网络空间搜索引擎 API stars:>10",
]

PLATFORM_RE = re.compile(
    r"fofa|hunter|quake|zoomeye|shodan|censys|daydaymap|netlas|onyphe|"
    r"greynoise|criminalip|publicwww|hunterhow|binaryedge|threatbook|"
    r"测绘|uncover|asamf|fofax|fofamap|octox|xl-search|infosearch",
    re.I,
)
QUOTA_HINT_RE = re.compile(
    r"api\s*key|apikey|token|额度|限额|积分|rate\s*limit|多\s*key|multiple\s*key|"
    r"quota|credit|provider|轮询|轮换|余额",
    re.I,
)
NOISE_RE = re.compile(
    r"ecommerce|awesome[\s-]*list|wordlist|payloads?|CVE-20\d{2}|malware",
    re.I,
)


def opener():
    proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY")
    handlers: list[Any] = []
    if proxy:
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    handlers.append(urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    return urllib.request.build_opener(*handlers)


OP = opener()
TOKEN = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or ""


def gh_get(url: str) -> Any:
    h = {"User-Agent": "src-quota-fill/1.0", "Accept": "application/vnd.github+json"}
    if TOKEN:
        h["Authorization"] = f"Bearer {TOKEN}"
    req = urllib.request.Request(url, headers=h)
    with OP.open(req, timeout=45) as r:
        return json.loads(r.read().decode("utf-8", errors="replace"))


def search(q: str) -> list[dict[str, Any]]:
    url = (
        "https://api.github.com/search/repositories?q="
        + urllib.parse.quote(q)
        + "&sort=stars&order=desc&per_page=20"
    )
    try:
        data = gh_get(url)
    except urllib.error.HTTPError as e:
        print("FAIL", e.code, q[:40], flush=True)
        if e.code == 403:
            time.sleep(75)
            try:
                data = gh_get(url)
            except Exception:
                return []
        else:
            return []
    out = []
    for it in data.get("items") or []:
        out.append(
            {
                "full_name": it.get("full_name"),
                "stars": it.get("stargazers_count") or 0,
                "description": (it.get("description") or "")[:300],
                "html_url": it.get("html_url"),
                "language": it.get("language"),
                "topics": it.get("topics") or [],
                "archived": bool(it.get("archived")),
                "query": q,
            }
        )
    print(f"OK {len(out)} {q[:50]}", flush=True)
    return out


def pass_screen(it: dict[str, Any]) -> tuple[bool, str]:
    if it.get("archived"):
        return False, "archived"
    text = " ".join([it.get("full_name") or "", it.get("description") or "", " ".join(it.get("topics") or [])])
    if NOISE_RE.search(text):
        return False, "noise"
    if not PLATFORM_RE.search(text):
        return False, "no_platform_signal"
    if QUOTA_HINT_RE.search(text):
        return True, "platform+quota_hint"
    return True, "platform_signal"


def main() -> int:
    prev = json.loads((OUT / "screened.json").read_text(encoding="utf-8"))
    by = {x["full_name"]: x for x in prev.get("items") or []}
    print("prev", len(by), flush=True)
    time.sleep(20)
    for q in QUERIES:
        for it in search(q):
            n = it.get("full_name")
            if not n:
                continue
            if n not in by or it["stars"] > by[n].get("stars", 0):
                by[n] = it
        time.sleep(6.5 if not TOKEN else 1.0)

    reject = Counter()
    screened = []
    for it in by.values():
        ok, reason = pass_screen(it)
        if ok:
            it["screen_reason"] = reason
            screened.append(it)
        else:
            reject[reason] += 1
    screened.sort(key=lambda x: (-x.get("stars", 0), x["full_name"]))
    (OUT / "screened.json").write_text(
        json.dumps(
            {
                "total_unique": len(by),
                "screened": len(screened),
                "reject_counts": dict(reject),
                "items": screened,
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )

    # refresh summary + html lightly
    ev = json.loads((OUT / "readme_evidence.json").read_text(encoding="utf-8"))
    summary = {
        "method": "GitHub Search 重新检索+规则筛选（不使用 catalog_100）",
        "unique_candidates": len(by),
        "screened": len(screened),
        "reject_counts": dict(reject),
        "readme_sampled": ev.get("sampled"),
        "strategy_hit_counts": ev.get("strategy_hit_counts"),
        "gte_100": len(screened) >= 100,
        "includes_uncover": any(x["full_name"] == "projectdiscovery/uncover" for x in screened),
    }
    (OUT / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")

    rows = "".join(
        f"<tr><td>{i}</td><td><a href='{it['html_url']}'>{it['full_name']}</a></td>"
        f"<td>{it.get('stars')}</td><td>{it.get('language') or ''}</td>"
        f"<td>{it.get('screen_reason')}</td><td>{(it.get('description') or '')[:100]}</td></tr>"
        for i, it in enumerate(screened, 1)
    )
    html = f"""<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><title>测绘限额 GitHub 筛选</title>
<style>body{{font:14px/1.5 Segoe UI,PingFang SC,sans-serif;margin:0;background:#f6f5f2}}
main{{max-width:1100px;margin:0 auto;padding:24px 16px 64px}}
table{{width:100%;border-collapse:collapse;background:#fff;border:1px solid #e4e0d8;font-size:13px}}
th,td{{padding:6px 8px;border-top:1px solid #e4e0d8;text-align:left;vertical-align:top}}
.card{{background:#fff;border:1px solid #e4e0d8;border-radius:10px;padding:12px;margin:12px 0}}</style></head>
<body><main><h1>测绘限额：GitHub 重新筛选（非 catalog）</h1>
<div class="card"><pre>{json.dumps(summary, ensure_ascii=False, indent=2)}</pre></div>
<table><thead><tr><th>#</th><th>仓库</th><th>Stars</th><th>语言</th><th>理由</th><th>描述</th></tr></thead>
<tbody>{rows}</tbody></table></main></body></html>"""
    report = Path(__file__).resolve().parent.parent / "src-asset-mapping-quota-gh-screen.html"
    report.write_text(html, encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    print("wrote", report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
