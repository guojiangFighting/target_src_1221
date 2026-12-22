#!/usr/bin/env python3
"""合并 browser_html/q_*.json 到 search_raw / browser_merged，并标出未进 screened 的 ≥10★ 候选。"""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent / "out_verify" / "quota_gh_screen"
HTML = ROOT / "browser_html"
SCREENED = ROOT / "screened.json"
RAW = ROOT / "search_raw_unique.json"


def load_browser() -> dict[str, dict]:
    found: dict[str, dict] = {}
    for p in sorted(HTML.glob("q_*.json")):
        data = json.loads(p.read_text(encoding="utf-8"))
        q = data.get("query", p.stem)
        for r in data.get("repos", []):
            name = (r.get("full_name") or r.get("repo") or "").strip()
            if not name or name.count("/") != 1:
                continue
            stars = r.get("stars")
            prev = found.get(name)
            if prev is None:
                found[name] = {
                    "full_name": name,
                    "stars": stars,
                    "queries": [q],
                    "source": "browser_mcp",
                    "html_url": f"https://github.com/{name}",
                }
            else:
                if q not in prev["queries"]:
                    prev["queries"].append(q)
                if stars is not None and (prev["stars"] is None or stars > (prev["stars"] or 0)):
                    prev["stars"] = stars
    return found


def main() -> None:
    browser = load_browser()
    screened = json.loads(SCREENED.read_text(encoding="utf-8"))
    raw = json.loads(RAW.read_text(encoding="utf-8"))

    screened_items = screened.get("items") or []
    raw_items = raw.get("items") or []

    screened_names = {x.get("full_name") for x in screened_items if isinstance(x, dict)}
    raw_by = {x.get("full_name"): x for x in raw_items if isinstance(x, dict) and x.get("full_name")}

    new_raw = []
    new_ge10 = []
    for name, meta in sorted(browser.items()):
        if name not in raw_by:
            new_raw.append(meta)
            raw_by[name] = meta
            raw_items.append(meta)
        if name not in screened_names and (meta.get("stars") or 0) >= 10:
            new_ge10.append(meta)

    raw["items"] = list(raw_by.values())
    raw["total"] = len(raw["items"])
    RAW.write_text(json.dumps(raw, ensure_ascii=False, indent=2), encoding="utf-8")

    report = {
        "browser_query_files": len(list(HTML.glob("q_*.json"))),
        "browser_unique": len(browser),
        "new_to_raw": len(new_raw),
        "raw_total": raw["total"],
        "screened_total": len(screened_names),
        "new_ge10_not_in_screened": [
            {"full_name": x["full_name"], "stars": x["stars"]} for x in new_ge10
        ],
        "new_ge10_count": len(new_ge10),
    }
    (ROOT / "browser_merged.json").write_text(
        json.dumps({**report, "repos": list(browser.values())}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
