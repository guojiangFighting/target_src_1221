#!/usr/bin/env python3
"""用已登录 Chrome（需在主屏前台）逐个打开搜索页并 Ctrl+S 存 HTML，再解析仓库名。

注意：Computer Use 只能控主屏；请把 Chrome 放在主显示器。
"""
from __future__ import annotations

import json
import re
import time
import urllib.parse
from pathlib import Path

OUT = Path(__file__).resolve().parent / "out_verify" / "quota_gh_screen" / "browser_html"
OUT.mkdir(parents=True, exist_ok=True)

QUERIES = [
    "fofa hunter quake",
    "fofa zoomeye shodan",
    "fofa API key stars:>10",
    "AsamF OR ThunderSearch OR uncover",
    "网络空间测绘 FOFA",
    "daydaymap",
    "fofa 多key OR 额度 OR 积分",
    "hunter quake zoomeye API",
    "xl-search OR octox OR InfoSearchAll",
    "fofaEX OR koko-moni OR Deadpool",
    "censys-python OR shodan-python OR ZoomEye-python",
    "fofamap OR fofax OR fofa_viewer",
    "空间资产测绘",
    "fofa rate limit OR 限速",
    "netlas OR onyphe OR greynoise API",
]

REPO_RE = re.compile(r'href="/([^\"/#]+/[^\"/#]+)"[^>]*>\s*<span[^>]*>|data-testid="results-list".*?href="/([^/]+/[^/\"]+)"', re.S)
REPO_RE2 = re.compile(r'href="https://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)"')
REPO_RE3 = re.compile(r'href="/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)"[^>]*>\1<')
# GitHub search result titles often: <a href="/owner/repo" ...>owner/<em>repo</em></a>
REPO_RE4 = re.compile(r'<a[^>]+href="/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)"[^>]*class="[^"]*Link[^"]*"[^>]*>')


def parse_html(path: Path) -> list[str]:
    text = path.read_text(encoding="utf-8", errors="replace")
    found = set()
    for rx in (REPO_RE4, REPO_RE2, REPO_RE3):
        for m in rx.finditer(text):
            repo = m.group(1)
            if any(
                x in repo.lower()
                for x in ("topics/", "search", "login", "settings", "about", "pricing", "features/", "orgs/")
            ):
                continue
            if repo.count("/") != 1:
                continue
            found.add(repo)
    return sorted(found)


def main() -> None:
    # 仅解析已存在的 html；保存步骤由外部 SendKeys/人工触发也可
    all_repos: dict[str, str] = {}
    for p in sorted(OUT.glob("*.html")):
        repos = parse_html(p)
        for r in repos:
            all_repos[r] = p.name
        print(f"{p.name}: {len(repos)} repos", flush=True)

    out = {
        "html_files": len(list(OUT.glob('*.html'))),
        "repos": sorted(all_repos),
        "count": len(all_repos),
        "source_file": {k: v for k, v in all_repos.items()},
    }
    (OUT.parent / "browser_parsed.json").write_text(
        json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(json.dumps({"html_files": out["html_files"], "count": out["count"]}, ensure_ascii=False))


if __name__ == "__main__":
    main()
