#!/usr/bin/env python3
"""从 GitHub 重新检索测绘相关仓库并筛选（不读 catalog_100）。

步骤:
  1) GitHub Search API 多查询拉候选（>100）
  2) 规则筛选：描述/主题含测绘平台或 API key/限额相关
  3) 对入选仓库拉 README，抽取限额对策证据
  4) 落盘筛选清单 + 策略报告
"""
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
OUT.mkdir(parents=True, exist_ok=True)

# 刻意不 import / 不读 catalog_100.json
SEARCH_QUERIES = [
    "FOFA API key language:Go stars:>20",
    "FOFA API language:Python stars:>20",
    "Hunter Quake ZoomEye API stars:>30",
    "Shodan Censys API client stars:>50",
    "fofa hunter quake zoomeye stars:>50",
    "cyberspace mapping API key stars:>20",
    "网络空间测绘 FOFA OR Hunter OR Quake stars:>20",
    "daydaymap OR hunterhow OR netlas API stars:>5",
    "FOFA 多key OR 额度 OR 积分 stars:>5",
    "uncover fofa provider-config stars:>100",
    "quake hunter zoomeye apikey stars:>20",
    "fofa viewer OR fofa search stars:>50",
]

PLATFORM_RE = re.compile(
    r"fofa|hunter|quake|zoomeye|shodan|censys|daydaymap|netlas|onyphe|"
    r"greynoise|criminalip|publicwww|hunterhow|binaryedge|threatbook|"
    r"0\.zone|零零|测绘|uncover",
    re.I,
)
QUOTA_HINT_RE = re.compile(
    r"api\s*key|apikey|token|额度|限额|积分|rate\s*limit|多\s*key|multiple\s*key|"
    r"quota|credit|provider|轮询|轮换|余额",
    re.I,
)
EXCLUDE_RE = re.compile(
    r"awesome[\s-]*list|wordlist|payload|CVE-20\d{2}|malware\s*sample",
    re.I,
)


def opener() -> urllib.request.OpenerDirector:
    proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY")
    handlers: list[Any] = []
    if proxy:
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    handlers.append(urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    return urllib.request.build_opener(*handlers)


OP = opener()
GH_TOKEN = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or ""


def gh_get(url: str, accept: str = "application/vnd.github+json") -> Any:
    headers = {
        "User-Agent": "src-quota-gh-screen/1.0",
        "Accept": accept,
    }
    if GH_TOKEN:
        headers["Authorization"] = f"Bearer {GH_TOKEN}"
    req = urllib.request.Request(url, headers=headers)
    with OP.open(req, timeout=45) as r:
        return json.loads(r.read().decode("utf-8", errors="replace"))


def search_repos(query: str, per_page: int = 30) -> list[dict[str, Any]]:
    q = urllib.parse.quote(query)
    url = f"https://api.github.com/search/repositories?q={q}&sort=stars&order=desc&per_page={per_page}"
    try:
        data = gh_get(url)
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="replace")[:300]
        print(f"  SEARCH_FAIL {e.code} {query[:60]} {body}", flush=True)
        return []
    items = []
    for it in data.get("items") or []:
        items.append(
            {
                "full_name": it.get("full_name"),
                "stars": it.get("stargazers_count") or 0,
                "description": (it.get("description") or "")[:300],
                "html_url": it.get("html_url"),
                "language": it.get("language"),
                "topics": it.get("topics") or [],
                "archived": bool(it.get("archived")),
                "query": query,
            }
        )
    print(f"  SEARCH_OK n={len(items)} total={data.get('total_count')} q={query[:70]}", flush=True)
    return items


def pass_screen(item: dict[str, Any]) -> tuple[bool, str]:
    if item.get("archived"):
        return False, "archived"
    text = " ".join(
        [
            item.get("full_name") or "",
            item.get("description") or "",
            " ".join(item.get("topics") or []),
        ]
    )
    if EXCLUDE_RE.search(text) and not PLATFORM_RE.search(text):
        return False, "exclude_noise"
    if not PLATFORM_RE.search(text):
        return False, "no_platform_signal"
    # 限额调研相关：平台信号足够即可入池；带 key/额度词加权但非必须
    if QUOTA_HINT_RE.search(text):
        return True, "platform+quota_hint"
    return True, "platform_signal"


def fetch_readme(repo: str) -> str:
    for branch in ("main", "master", "dev"):
        url = f"https://raw.githubusercontent.com/{repo}/{branch}/README.md"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "src-quota-gh-screen/1.0"})
            with OP.open(req, timeout=30) as r:
                return r.read().decode("utf-8", errors="replace")[:100000]
        except Exception:
            continue
    return ""


README_PATTERNS = {
    "multi_key": re.compile(r"multiple\s*api\s*key|多\s*key|多个\s*key|key.*\[|keys:|api.?keys", re.I),
    "balance_select": re.compile(r"余额|credit|积分|有余额|自动.*key|选.*key", re.I),
    "rate_limit": re.compile(r"rate.?limit|限速|throttle|req(uest)?s?\s*/\s*(sec|s|min)", re.I),
    "retry": re.compile(r"retry|重试|backoff|冷却|cooldown", re.I),
    "schedule": re.compile(r"定时|cron|schedule|monitor|监控", re.I),
    "import_file": re.compile(r"导入|import.*(csv|excel|json)|鹰图|夸克", re.I),
    "limit_page": re.compile(r"\blimit\b|page_size|分页|-l\s|默认.*100|一页", re.I),
    "provider_config": re.compile(r"provider-config|provider\.yaml|\.config/.+key", re.I),
}


def classify_readme(text: str) -> dict[str, bool]:
    return {k: bool(p.search(text)) for k, p in README_PATTERNS.items()}


def main() -> int:
    print(f"[quota-screen] token={'yes' if GH_TOKEN else 'no'}", flush=True)
    raw: list[dict[str, Any]] = []
    for q in SEARCH_QUERIES:
        raw.extend(search_repos(q))
        time.sleep(2.5 if not GH_TOKEN else 0.8)  # 未认证搜索约 10次/分

    # 去重
    by_name: dict[str, dict[str, Any]] = {}
    for it in raw:
        name = it["full_name"]
        if not name:
            continue
        if name not in by_name or it["stars"] > by_name[name]["stars"]:
            by_name[name] = it
        else:
            # 合并命中查询
            qs = by_name[name].setdefault("queries", [by_name[name].get("query")])
            if it.get("query") and it["query"] not in qs:
                qs.append(it["query"])
    unique = list(by_name.values())
    for it in unique:
        if "queries" not in it:
            it["queries"] = [it.get("query")] if it.get("query") else []

    (OUT / "search_raw_unique.json").write_text(
        json.dumps({"total": len(unique), "items": unique}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    print(f"unique_candidates={len(unique)}", flush=True)

    screened = []
    reject_counts: Counter[str] = Counter()
    for it in unique:
        ok, reason = pass_screen(it)
        if ok:
            it["screen_reason"] = reason
            screened.append(it)
        else:
            reject_counts[reason] += 1

    screened.sort(key=lambda x: (-(x.get("stars") or 0), x.get("full_name") or ""))
    (OUT / "screened.json").write_text(
        json.dumps(
            {
                "total_unique": len(unique),
                "screened": len(screened),
                "reject_counts": dict(reject_counts),
                "items": screened,
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )
    print(f"screened={len(screened)} reject={dict(reject_counts)}", flush=True)

    if len(screened) < 100:
        print(
            f"WARN screened<{100}: only {len(screened)}. "
            "可设 GITHUB_TOKEN 提高搜索配额后重跑。",
            flush=True,
        )

    # README 证据：优先前 40 + 含 quota hint 的再补到最多 60
    sample = screened[:40]
    extra = [x for x in screened[40:] if x.get("screen_reason") == "platform+quota_hint"][:20]
    sample_repos = sample + extra

    evidence = []
    strategy_hits: Counter[str] = Counter()
    for it in sample_repos:
        repo = it["full_name"]
        print(f"  README {repo}", flush=True)
        text = fetch_readme(repo)
        flags = classify_readme(text)
        for k, v in flags.items():
            if v:
                strategy_hits[k] += 1
        evidence.append(
            {
                "repo": repo,
                "stars": it.get("stars"),
                "screen_reason": it.get("screen_reason"),
                "readme_len": len(text),
                "flags": flags,
            }
        )
        time.sleep(0.35)

    (OUT / "readme_evidence.json").write_text(
        json.dumps(
            {"sampled": len(evidence), "strategy_hit_counts": dict(strategy_hits), "items": evidence},
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )

    # 从证据反推策略（仍不依赖旧 catalog）
    strategies = [
        {
            "id": "multi_key",
            "name": "多 Key 配置/随机",
            "repos_with_signal": [e["repo"] for e in evidence if e["flags"].get("multi_key")][:15],
            "count": strategy_hits.get("multi_key", 0),
        },
        {
            "id": "balance_select",
            "name": "按余额/积分选 Key",
            "repos_with_signal": [e["repo"] for e in evidence if e["flags"].get("balance_select")][:15],
            "count": strategy_hits.get("balance_select", 0),
        },
        {
            "id": "rate_limit",
            "name": "客户端限速",
            "repos_with_signal": [e["repo"] for e in evidence if e["flags"].get("rate_limit")][:15],
            "count": strategy_hits.get("rate_limit", 0),
        },
        {
            "id": "retry",
            "name": "重试/冷却",
            "repos_with_signal": [e["repo"] for e in evidence if e["flags"].get("retry")][:15],
            "count": strategy_hits.get("retry", 0),
        },
        {
            "id": "schedule",
            "name": "定时/监控摊额度",
            "repos_with_signal": [e["repo"] for e in evidence if e["flags"].get("schedule")][:15],
            "count": strategy_hits.get("schedule", 0),
        },
        {
            "id": "import_file",
            "name": "导出文件导入旁路 API",
            "repos_with_signal": [e["repo"] for e in evidence if e["flags"].get("import_file")][:15],
            "count": strategy_hits.get("import_file", 0),
        },
        {
            "id": "limit_page",
            "name": "limit/分页控消耗",
            "repos_with_signal": [e["repo"] for e in evidence if e["flags"].get("limit_page")][:15],
            "count": strategy_hits.get("limit_page", 0),
        },
        {
            "id": "provider_config",
            "name": "provider 配置文件集中管 Key",
            "repos_with_signal": [e["repo"] for e in evidence if e["flags"].get("provider_config")][:15],
            "count": strategy_hits.get("provider_config", 0),
        },
    ]
    summary = {
        "method": "GitHub Search API 多查询 → 规则筛选 → README 证据（未使用 catalog_100）",
        "search_queries": SEARCH_QUERIES,
        "unique_candidates": len(unique),
        "screened": len(screened),
        "reject_counts": dict(reject_counts),
        "readme_sampled": len(evidence),
        "strategy_hit_counts": dict(strategy_hits),
        "strategies": strategies,
        "screened_top": [
            {"repo": x["full_name"], "stars": x["stars"], "reason": x["screen_reason"]}
            for x in screened[:30]
        ],
    }
    (OUT / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")

    # HTML
    rows = "".join(
        f"<tr><td class='num'>{i}</td><td><a href='{it['html_url']}'>{it['full_name']}</a></td>"
        f"<td>{it.get('stars')}</td><td>{it.get('language') or ''}</td>"
        f"<td>{it.get('screen_reason')}</td><td>{(it.get('description') or '')[:120]}</td></tr>"
        for i, it in enumerate(screened, 1)
    )
    srows = "".join(
        f"<tr><td>{s['id']}</td><td>{s['name']}</td><td>{s['count']}</td>"
        f"<td>{', '.join(s['repos_with_signal'][:8])}</td></tr>"
        for s in strategies
    )
    html = f"""<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<title>测绘限额：GitHub 重新筛选</title>
<style>
body{{font:14px/1.5 Segoe UI,PingFang SC,Microsoft YaHei,sans-serif;margin:0;background:#f6f5f2}}
main{{max-width:1100px;margin:0 auto;padding:24px 16px 64px}}
table{{width:100%;border-collapse:collapse;background:#fff;border:1px solid #e4e0d8}}
th,td{{padding:6px 8px;border-top:1px solid #e4e0d8;vertical-align:top;text-align:left}}
td.num{{width:3em;text-align:right;color:#666}}
.card{{background:#fff;border:1px solid #e4e0d8;border-radius:10px;padding:12px 14px;margin:12px 0}}
</style></head><body><main>
<h1>测绘限额对策：GitHub 重新检索筛选</h1>
<div class="card">
<pre>{json.dumps(summary, ensure_ascii=False, indent=2)}</pre>
</div>
<h2>策略信号（README 抽样）</h2>
<table><thead><tr><th>ID</th><th>策略</th><th>命中数</th><th>样例仓库</th></tr></thead><tbody>{srows}</tbody></table>
<h2>筛选通过列表（{len(screened)}）</h2>
<table><thead><tr><th></th><th>仓库</th><th>Stars</th><th>语言</th><th>筛选理由</th><th>描述</th></tr></thead>
<tbody>{rows}</tbody></table>
</main></body></html>"""
    report = Path(__file__).resolve().parent.parent / "src-asset-mapping-quota-gh-screen.html"
    report.write_text(html, encoding="utf-8")
    print("wrote", report)
    print(json.dumps({k: summary[k] for k in ("unique_candidates", "screened", "readme_sampled", "strategy_hit_counts")}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
