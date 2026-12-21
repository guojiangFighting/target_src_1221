#!/usr/bin/env python3
"""清洗误匹配 + GitHub 直查补关键仓（仍不读 catalog）。"""
from __future__ import annotations

import json
import os
import re
import ssl
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

OUT = Path(__file__).resolve().parent / "out_verify" / "quota_gh_screen"

# 仅按仓库名误伤过滤（不要用 topics 里的 bugbounty 误杀 uncover）
FALSE_NAME = re.compile(
    r"(claude-?bughunter|shadowbroker|kingofbugbounty|job[-_]?hunter|headhunter|"
    r"bughuntertips|bug-?bounty-?tips)",
    re.I,
)

# 搜索常漏的关键仓：用 repos API 直查（不是本地目录）
DIRECT_REPOS = [
    "projectdiscovery/uncover",
    "wenject/xl-search",
    "youmulijiang/octox",
    "ExpLangcn/InfoSearchAll",
    "burpheart/koko-moni",
    "Kento-Sec/AsamF",
    "10cks/fofaEX",
    "fofapro/fofa-py",
    "FofaInfo/GoFOFA",
    "knownsec/ZoomEye-python",
    "SpenserCai/Hunter-SDK",
    "Explorer1092/quake_sdk",
    "netlas-io/netlas-python",
    "onyphe/pyonyphe",
    "GreyNoise-Intelligence/pygreynoise",
    "RuoJi6/fofa_quake_hunter_mcp",
    "dark-kingA/superSearchPlus",
    "s7ckTeam/Glass",
    "SleepingBag945/dddd",
    "wgpsec/fofa_viewer",
]

PLATFORM_RE = re.compile(
    r"fofa|quake|zoomeye|shodan|censys|daydaymap|netlas|onyphe|greynoise|"
    r"criminalip|publicwww|hunterhow|binaryedge|threatbook|测绘|uncover|"
    r"asamf|fofax|fofamap|octox|xl-search|infosearch|鹰图|"
    r"(?<![a-z])hunter(?![a-z])",  # 独立 hunter，减少 bughunter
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


def gh_repo(full_name: str) -> dict[str, Any] | None:
    url = f"https://api.github.com/repos/{full_name}"
    headers = {"User-Agent": "src-quota-cleanup/1.0", "Accept": "application/vnd.github+json"}
    if TOKEN:
        headers["Authorization"] = f"Bearer {TOKEN}"
    req = urllib.request.Request(url, headers=headers)
    try:
        with OP.open(req, timeout=30) as r:
            it = json.loads(r.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as e:
        print("repo_fail", full_name, e.code, flush=True)
        return None
    return {
        "full_name": it.get("full_name"),
        "stars": it.get("stargazers_count") or 0,
        "description": (it.get("description") or "")[:300],
        "html_url": it.get("html_url"),
        "language": it.get("language"),
        "topics": it.get("topics") or [],
        "archived": bool(it.get("archived")),
        "query": "direct_repos_api",
        "screen_reason": "direct_lookup",
    }


def still_valid(it: dict[str, Any]) -> bool:
    if it.get("archived"):
        return False
    name = it.get("full_name") or ""
    if FALSE_NAME.search(name):
        return False
    blob = " ".join([name, it.get("description") or "", " ".join(it.get("topics") or [])])
    if not PLATFORM_RE.search(blob):
        return False
    return True


def fetch_readme(repo: str) -> str:
    for branch in ("main", "master", "dev"):
        url = f"https://raw.githubusercontent.com/{repo}/{branch}/README.md"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "src-quota-cleanup/1.0"})
            with OP.open(req, timeout=30) as r:
                return r.read().decode("utf-8", errors="replace")[:100000]
        except Exception:
            continue
    return ""


PAT = {
    "multi_key": re.compile(r"multiple\s*api\s*key|多\s*key|多个\s*key|keys:|api.?keys", re.I),
    "balance_select": re.compile(r"余额|credit|积分|有余额|自动.*key", re.I),
    "rate_limit": re.compile(r"rate.?limit|限速|throttle", re.I),
    "retry": re.compile(r"retry|重试|backoff|冷却|cooldown", re.I),
    "schedule": re.compile(r"定时|cron|schedule|monitor|监控", re.I),
    "import_file": re.compile(r"导入|import.*(csv|excel|json)|鹰图|夸克", re.I),
    "limit_page": re.compile(r"\blimit\b|page_size|分页|默认.*100|一页", re.I),
    "provider_config": re.compile(r"provider-config|provider\.yaml", re.I),
}


def main() -> int:
    prev = json.loads((OUT / "screened.json").read_text(encoding="utf-8"))
    by = {x["full_name"]: x for x in prev.get("items") or []}

    # 清洗
    cleaned = {}
    dropped = []
    for name, it in by.items():
        if still_valid(it):
            cleaned[name] = it
        else:
            dropped.append(name)
    print("after_clean", len(cleaned), "dropped", len(dropped), flush=True)

    # 直查补仓
    for name in DIRECT_REPOS:
        print("direct", name, flush=True)
        it = gh_repo(name)
        time.sleep(0.8)
        if not it or not it.get("full_name"):
            continue
        if it.get("archived"):
            continue
        if not still_valid(it):
            # uncover 描述一定含 uncover，应通过
            print("  skip_invalid", name, flush=True)
            continue
        cleaned[it["full_name"]] = it

    screened = sorted(cleaned.values(), key=lambda x: (-x.get("stars", 0), x["full_name"]))
    (OUT / "screened.json").write_text(
        json.dumps(
            {
                "total_unique": len(screened),
                "screened": len(screened),
                "dropped_false_positive": dropped[:50],
                "direct_lookups": DIRECT_REPOS,
                "items": screened,
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )

    # 对直查新增补 README
    ev_path = OUT / "readme_evidence.json"
    ev = json.loads(ev_path.read_text(encoding="utf-8")) if ev_path.exists() else {"items": []}
    have = {x["repo"] for x in ev.get("items") or []}
    items = list(ev.get("items") or [])
    for name in DIRECT_REPOS:
        if name in have:
            continue
        if name not in cleaned:
            continue
        print("readme", name, flush=True)
        text = fetch_readme(name)
        flags = {k: bool(p.search(text)) for k, p in PAT.items()}
        items.append(
            {
                "repo": name,
                "stars": cleaned[name].get("stars"),
                "screen_reason": "direct_lookup",
                "readme_len": len(text),
                "flags": flags,
            }
        )
        time.sleep(0.3)

    # 汇总策略
    from collections import Counter

    hits: Counter[str] = Counter()
    for e in items:
        for k, v in (e.get("flags") or {}).items():
            if v:
                hits[k] += 1
    strategies = []
    names = {
        "multi_key": "多 Key",
        "balance_select": "余额/积分选 Key",
        "rate_limit": "客户端限速",
        "retry": "重试/冷却",
        "schedule": "定时摊额度",
        "import_file": "文件导入旁路",
        "limit_page": "limit/分页",
        "provider_config": "provider 配置",
    }
    for sid, title in names.items():
        repos = [e["repo"] for e in items if (e.get("flags") or {}).get(sid)]
        strategies.append({"id": sid, "name": title, "count": len(repos), "repos": repos[:15]})

    (OUT / "readme_evidence.json").write_text(
        json.dumps({"sampled": len(items), "strategy_hit_counts": dict(hits), "items": items}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    summary = {
        "method": "GitHub Search 筛选 + 误匹配清洗 + repos API 直查补关键仓（未使用 catalog_100）",
        "screened": len(screened),
        "dropped_false_positive_n": len(dropped),
        "readme_sampled": len(items),
        "strategy_hit_counts": dict(hits),
        "strategies": strategies,
        "gte_100": len(screened) >= 100,
        "includes_uncover": any(x["full_name"] == "projectdiscovery/uncover" for x in screened),
        "note": "开源对策以多Key/余额选择/限速/分页/定时/导入旁路为主，无破解平台限额银弹",
    }
    (OUT / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")

    rows = "".join(
        f"<tr><td>{i}</td><td><a href='{it['html_url']}'>{it['full_name']}</a></td>"
        f"<td>{it.get('stars')}</td><td>{it.get('language') or ''}</td>"
        f"<td>{it.get('screen_reason')}</td><td>{(it.get('description') or '')[:100]}</td></tr>"
        for i, it in enumerate(screened, 1)
    )
    srows = "".join(
        f"<tr><td>{s['id']}</td><td>{s['name']}</td><td>{s['count']}</td><td>{', '.join(s['repos'][:8])}</td></tr>"
        for s in strategies
    )
    html = f"""<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><title>测绘限额 GitHub 筛选</title>
<style>body{{font:14px/1.5 Segoe UI,PingFang SC,sans-serif;margin:0;background:#f6f5f2}}
main{{max-width:1100px;margin:0 auto;padding:24px 16px 64px}}
table{{width:100%;border-collapse:collapse;background:#fff;border:1px solid #e4e0d8;font-size:13px}}
th,td{{padding:6px 8px;border-top:1px solid #e4e0d8;vertical-align:top;text-align:left}}
.card{{background:#fff;border:1px solid #e4e0d8;border-radius:10px;padding:12px;margin:12px 0}}</style></head>
<body><main>
<h1>测绘限额：GitHub 重新筛选（非已有目录）</h1>
<div class="card"><pre>{json.dumps(summary, ensure_ascii=False, indent=2)}</pre></div>
<h2>策略命中（README）</h2>
<table><thead><tr><th>ID</th><th>策略</th><th>命中</th><th>样例</th></tr></thead><tbody>{srows}</tbody></table>
<h2>筛选列表 ({len(screened)})</h2>
<table><thead><tr><th>#</th><th>仓库</th><th>Stars</th><th>语言</th><th>来源</th><th>描述</th></tr></thead>
<tbody>{rows}</tbody></table>
</main></body></html>"""
    report = Path(__file__).resolve().parent.parent / "src-asset-mapping-quota-gh-screen.html"
    report.write_text(html, encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    print("wrote", report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
