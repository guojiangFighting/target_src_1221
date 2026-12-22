#!/usr/bin/env python3
"""继续 GitHub 检索补齐 >=100 筛选结果（不读 catalog）。"""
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

# 更精确、避免百万噪声的查询
MORE_QUERIES = [
    "fofa in:name stars:>10",
    "fofa in:description stars:>30",
    "hunter api key in:readme stars:>10",
    "quake api in:readme stars:>10",
    "zoomeye api in:readme stars:>20",
    "shodan api client stars:>100",
    "censys api search stars:>50",
    "daydaymap stars:>1",
    "hunterhow api stars:>5",
    "netlas api stars:>10",
    "fofamap OR fofax OR fofa_viewer stars:>20",
    "ThunderSearch OR AsamF OR InfoSearchAll stars:>10",
    "koko-moni OR superSearchPlus OR Glass fofa stars:>20",
    "ENScan FOFA OR 测绘 stars:>20",
    "ARL fofa OR hunter stars:>50",
    "空间测绘 API stars:>10",
    "fofa hunter 积分 OR 额度 stars:>5",
    "zoomeye quake hunter stars:>20",
    "criminalip OR onyphe OR greynoise api stars:>30",
    "publicwww OR binaryedge api stars:>20",
]

PLATFORM_RE = re.compile(
    r"fofa|hunter|quake|zoomeye|shodan|censys|daydaymap|netlas|onyphe|"
    r"greynoise|criminalip|publicwww|hunterhow|binaryedge|threatbook|"
    r"0\.zone|零零|测绘|uncover|asamf|fofax|fofamap",
    re.I,
)
QUOTA_HINT_RE = re.compile(
    r"api\s*key|apikey|token|额度|限额|积分|rate\s*limit|多\s*key|multiple\s*key|"
    r"quota|credit|provider|轮询|轮换|余额",
    re.I,
)
# 更严噪声
NOISE_RE = re.compile(
    r"ecommerce|crawler.?framework|awesome[\s-]*list|wordlist|payloads?|"
    r"CVE-20\d{2}|malware|vpn\s*proxy\s*pool|rotateproxy|sentinel-scanner",
    re.I,
)

README_PATTERNS = {
    "multi_key": re.compile(r"multiple\s*api\s*key|多\s*key|多个\s*key|keys:|api.?keys", re.I),
    "balance_select": re.compile(r"余额|credit|积分|有余额|自动.*key", re.I),
    "rate_limit": re.compile(r"rate.?limit|限速|throttle", re.I),
    "retry": re.compile(r"retry|重试|backoff|冷却|cooldown", re.I),
    "schedule": re.compile(r"定时|cron|schedule|monitor|监控", re.I),
    "import_file": re.compile(r"导入|import.*(csv|excel|json)|鹰图|夸克", re.I),
    "limit_page": re.compile(r"\blimit\b|page_size|分页|默认.*100|一页", re.I),
    "provider_config": re.compile(r"provider-config|provider\.yaml", re.I),
}


def opener():
    proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY")
    handlers: list[Any] = []
    if proxy:
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    handlers.append(urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    return urllib.request.build_opener(*handlers)


OP = opener()
GH_TOKEN = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or ""


def gh_get(url: str) -> Any:
    headers = {"User-Agent": "src-quota-gh-screen/1.1", "Accept": "application/vnd.github+json"}
    if GH_TOKEN:
        headers["Authorization"] = f"Bearer {GH_TOKEN}"
    req = urllib.request.Request(url, headers=headers)
    with OP.open(req, timeout=45) as r:
        return json.loads(r.read().decode("utf-8", errors="replace"))


def search(query: str) -> list[dict[str, Any]]:
    url = (
        "https://api.github.com/search/repositories?q="
        + urllib.parse.quote(query)
        + "&sort=stars&order=desc&per_page=30"
    )
    try:
        data = gh_get(url)
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="replace")[:200]
        print(f"FAIL {e.code} {query[:50]} {body}", flush=True)
        if e.code == 403:
            # 等限额
            print("sleep 70s for rate limit...", flush=True)
            time.sleep(70)
            try:
                data = gh_get(url)
            except Exception as e2:
                print(f"RETRY_FAIL {e2}", flush=True)
                return []
        else:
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
    print(f"OK n={len(items)} total={data.get('total_count')} q={query[:60]}", flush=True)
    return items


def pass_screen(item: dict[str, Any]) -> tuple[bool, str]:
    if item.get("archived"):
        return False, "archived"
    text = " ".join(
        [item.get("full_name") or "", item.get("description") or "", " ".join(item.get("topics") or [])]
    )
    if NOISE_RE.search(text):
        return False, "noise"
    if not PLATFORM_RE.search(text):
        return False, "no_platform_signal"
    if QUOTA_HINT_RE.search(text):
        return True, "platform+quota_hint"
    return True, "platform_signal"


def fetch_readme(repo: str) -> str:
    for branch in ("main", "master", "dev"):
        url = f"https://raw.githubusercontent.com/{repo}/{branch}/README.md"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "src-quota-gh-screen/1.1"})
            with OP.open(req, timeout=30) as r:
                return r.read().decode("utf-8", errors="replace")[:100000]
        except Exception:
            continue
    return ""


def main() -> int:
    prev_path = OUT / "screened.json"
    prev_items = []
    if prev_path.exists():
        prev = json.loads(prev_path.read_text(encoding="utf-8"))
        prev_items = prev.get("items") or []

    by_name = {x["full_name"]: x for x in prev_items if x.get("full_name")}
    print(f"loaded_prev={len(by_name)}", flush=True)

    # 先等一会，降低续跑立刻 403
    time.sleep(15)

    for q in MORE_QUERIES:
        for it in search(q):
            name = it.get("full_name")
            if not name:
                continue
            if name not in by_name or it["stars"] > by_name[name].get("stars", 0):
                by_name[name] = it
        time.sleep(6.5 if not GH_TOKEN else 1.0)

    unique = list(by_name.values())
    screened = []
    reject = Counter()
    for it in unique:
        ok, reason = pass_screen(it)
        if ok:
            it["screen_reason"] = reason
            screened.append(it)
        else:
            reject[reason] += 1
    screened.sort(key=lambda x: (-(x.get("stars") or 0), x.get("full_name") or ""))

    (OUT / "screened.json").write_text(
        json.dumps(
            {
                "total_unique": len(unique),
                "screened": len(screened),
                "reject_counts": dict(reject),
                "items": screened,
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )
    print(f"unique={len(unique)} screened={len(screened)} reject={dict(reject)}", flush=True)

    # 对尚未取 README 的前 N 个补证据
    old_ev = {}
    ev_path = OUT / "readme_evidence.json"
    if ev_path.exists():
        old = json.loads(ev_path.read_text(encoding="utf-8"))
        old_ev = {x["repo"]: x for x in old.get("items") or []}

    need = [x for x in screened if x["full_name"] not in old_ev][:50]
    evidence = list(old_ev.values())
    strategy_hits: Counter[str] = Counter()
    for e in evidence:
        for k, v in (e.get("flags") or {}).items():
            if v:
                strategy_hits[k] += 1

    for it in need:
        repo = it["full_name"]
        print(f"README {repo}", flush=True)
        text = fetch_readme(repo)
        flags = {k: bool(p.search(text)) for k, p in README_PATTERNS.items()}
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

    # 去重 evidence by repo keep latest
    ev_map = {e["repo"]: e for e in evidence}
    evidence = list(ev_map.values())
    strategy_hits = Counter()
    for e in evidence:
        for k, v in (e.get("flags") or {}).items():
            if v:
                strategy_hits[k] += 1

    (OUT / "readme_evidence.json").write_text(
        json.dumps(
            {"sampled": len(evidence), "strategy_hit_counts": dict(strategy_hits), "items": evidence},
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )

    strategies = []
    for sid, name in [
        ("multi_key", "多 Key"),
        ("balance_select", "余额/积分选 Key"),
        ("rate_limit", "客户端限速"),
        ("retry", "重试/冷却"),
        ("schedule", "定时摊额度"),
        ("import_file", "文件导入旁路"),
        ("limit_page", "limit/分页"),
        ("provider_config", "provider 配置"),
    ]:
        repos = [e["repo"] for e in evidence if (e.get("flags") or {}).get(sid)]
        strategies.append({"id": sid, "name": name, "count": len(repos), "repos": repos[:20]})

    summary = {
        "method": "GitHub Search 重新检索+规则筛选（不使用 catalog_100）",
        "unique_candidates": len(unique),
        "screened": len(screened),
        "reject_counts": dict(reject),
        "readme_sampled": len(evidence),
        "strategy_hit_counts": dict(strategy_hits),
        "strategies": strategies,
        "gte_100": len(screened) >= 100,
    }
    (OUT / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")

    rows = "".join(
        f"<tr><td>{i}</td><td><a href='{it['html_url']}'>{it['full_name']}</a></td>"
        f"<td>{it.get('stars')}</td><td>{it.get('language') or ''}</td>"
        f"<td>{it.get('screen_reason')}</td><td>{(it.get('description') or '')[:100]}</td></tr>"
        for i, it in enumerate(screened, 1)
    )
    srows = "".join(
        f"<tr><td>{s['id']}</td><td>{s['name']}</td><td>{s['count']}</td>"
        f"<td>{', '.join(s['repos'][:8])}</td></tr>"
        for s in strategies
    )
    html = f"""<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">
<title>测绘限额 GitHub 筛选</title>
<style>
body{{font:14px/1.5 Segoe UI,PingFang SC,sans-serif;margin:0;background:#f6f5f2}}
main{{max-width:1100px;margin:0 auto;padding:24px 16px 64px}}
table{{width:100%;border-collapse:collapse;background:#fff;border:1px solid #e4e0d8;font-size:13px}}
th,td{{padding:6px 8px;border-top:1px solid #e4e0d8;text-align:left;vertical-align:top}}
.card{{background:#fff;border:1px solid #e4e0d8;border-radius:10px;padding:12px;margin:12px 0}}
</style></head><body><main>
<h1>测绘限额：GitHub 重新筛选（非 catalog）</h1>
<div class="card"><pre>{json.dumps(summary, ensure_ascii=False, indent=2)}</pre></div>
<h2>策略命中</h2>
<table><thead><tr><th>ID</th><th>策略</th><th>命中</th><th>样例</th></tr></thead><tbody>{srows}</tbody></table>
<h2>筛选列表 ({len(screened)})</h2>
<table><thead><tr><th>#</th><th>仓库</th><th>Stars</th><th>语言</th><th>理由</th><th>描述</th></tr></thead>
<tbody>{rows}</tbody></table>
</main></body></html>"""
    report = Path(__file__).resolve().parent.parent / "src-asset-mapping-quota-gh-screen.html"
    report.write_text(html, encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    print("wrote", report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
