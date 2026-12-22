#!/usr/bin/env python3
"""构建 URL/JS/页面发现 50+ 开源目录（角色分类，供选型，不全部接入）。"""
from __future__ import annotations

import json
import time
import urllib.parse
import urllib.request
from pathlib import Path

OUT = Path(__file__).resolve().parent / "out_verify" / "catalog_50.json"

# 种子：方法论/冗余文档 + 常见 recon URL/JS 工具（full_name, role, note）
SEED: list[tuple[str, str, str]] = [
    # hist_url — 历史 URL 被动库
    ("lc/gau", "hist_url", "多源历史 URL（Wayback/OTX/CommonCrawl/URLScan）"),
    ("tomnomnom/waybackurls", "hist_url", "Wayback 单库"),
    ("xnl-h4ck3r/waymore", "hist_url", "Wayback+多源增强"),
    ("projectdiscovery/urlfinder", "hist_url", "PD 历史 URL 多源"),
    ("bp0lr/gauplus", "hist_url", "gau 增强"),
    ("IAmStoxe/urlgrab", "hist_url", "历史 URL 抓取"),
    ("ozguralp/godigger", "hist_url", "多源 URL/子域挖掘"),
    ("Josue87/gotator", "hist_url", "URL/域名排列（侧车）"),
    # crawl — 在线爬虫
    ("projectdiscovery/katana", "crawl", "现代爬虫主干候选"),
    ("jaeles-project/gospider", "crawl", "快速爬虫"),
    ("hakluke/hakrawler", "crawl", "轻量爬虫"),
    ("s0md3v/Photon", "crawl", "情报向爬虫"),
    ("0ang3el/aem-hacker", "crawl", "AEM 专项（窄）"),
    ("1N3/BlackWidow", "crawl", "经典爬虫"),
    ("cgboal/sonarsearch", "crawl", "Rapid7 正向 DNS 数据集侧车"),
    ("Threezh1/JSFinder", "crawl_js", "页面/JS 抽 URL 与子域"),
    ("GerbenJavado/LinkFinder", "js_parse", "JS 端点提取经典"),
    ("xnl-h4ck3r/xnLinkFinder", "js_parse", "LinkFinder 增强"),
    ("BishopFox/jsluice", "js_parse", "JS 抽象语法抽 URL/密钥"),
    ("m4ll0k/SecretFinder", "js_parse", "JS 敏感信息"),
    ("danielmiessler/SecLists", "dict", "字典侧车非发现引擎"),
    ("tomnomnom/getJS", "js_parse", "页面抽 JS 链接"),
    ("ffuf/ffuf", "fuzz_url", "内容发现/模糊（非被动）"),
    ("OJ/gobuster", "fuzz_url", "目录爆破"),
    ("epi052/feroxbuster", "fuzz_url", "递归内容发现"),
    ("s0md3v/Arjun", "param", "参数发现"),
    ("devanshbatham/ParamSpider", "param", "历史参数挖矿"),
    ("tomnomnom/unfurl", "url_util", "URL 解析侧车"),
    ("tomnomnom/qsreplace", "url_util", "查询串替换侧车"),
    ("s0md3v/uro", "url_util", "URL 去重压缩"),
    ("projectdiscovery/httpx", "alive", "探活（URL 步骤下游）"),
    ("sensepost/gowitness", "alive", "截图侧车"),
    ("gwen001/github-search", "code_search", "GitHub 代码搜域名/密钥"),
    ("gwen001/github-subdomains", "code_search", "GitHub 挖子域"),
    ("eth0izzle/shhgit", "code_search", "GitHub 秘密"),
    ("trufflesecurity/trufflehog", "code_search", "密钥扫描（可对 JS/仓）"),
    ("michenriksen/gitrob", "code_search", "GitHub org 敏感文件"),
    ("dxa4481/truffleHog", "code_search", "旧版 truffleHog"),
    ("aboul3la/Sublist3r", "overlap_subdomain", "含子域；本步不重当主干"),
    ("OWASP/Amass", "overlap_subdomain", "重叠；URL 步骤不整仓"),
    ("projectdiscovery/subfinder", "overlap_subdomain", "步骤3主干；本步不重跑"),
    ("EnableSecurity/wafw00f", "side", "WAF 识别侧车"),
    ("blechschmidt/massdns", "side", "解析侧车"),
    ("ProjectAnte/dnsgen", "side", "置换侧车"),
    ("dwisiswant0/crlfuzz", "fuzz_url", "CRLF 模糊（窄）"),
    ("KathanP19/JsPrime", "js_parse", "JS 分析"),
    ("hahwul/dalfox", "fuzz_url", "参数 XSS 向（后置）"),
    ("lc/subjs", "js_parse", "子域相关 JS URL"),
    ("003random/getJS", "js_parse", "getJS fork/相关"),
    ("m4ll0k/BBTz", "js_parse", "BB 工具集含 JS"),
    ("swisskyrepo/PayloadsAllTheThings", "dict", "载荷字典侧车"),
    ("danielmiessler/RobotsDisallowed", "hist_url", "robots 路径字典"),
    ("1N3/IntruderPayloads", "dict", "Intruder 字典"),
    ("cyberspace/urlcrazy", "side", "域名变形"),
    ("initstring/cloud_enum", "side", "云枚举侧车"),
    ("RhinoSecurityLabs/GCPBucketBrute", "side", "云桶"),
    ("initstring/linkedin2username", "side", "非 URL 发现"),
    ("laramies/theHarvester", "overlap_subdomain", "多源含 URL；本步不整仓"),
    ("smicallef/spiderfoot", "platform", "平台型；验角色"),
    ("yogeshojha/rengine", "platform", "编排含爬虫"),
    ("six2dez/reconftw", "platform", "编排含 gau/katana"),
    ("Tuhinshubhra/CORScanner", "side", "CORS"),
    ("s0md3v/Corsy", "side", "CORS"),
    ("m4ll0k/Atlas", "crawl", "爬虫/发现"),
    ("jaeles-project/jaeles", "side", "扫描器非本步主干"),
    ("projectdiscovery/nuclei", "side", "模板扫描后置"),
    ("owasp-amass/amass", "overlap_subdomain", "Amass 新路径"),
    ("tomnomnom/hacks", "url_util", "小工具集含 URL 处理"),
    ("lc/commonspeak2", "dict", "词表"),
    ("assetnote/wordlists", "dict", "词表"),
    ("fuzzdb-project/fuzzdb", "dict", "FuzzDB"),
    ("Bo0oM/fuzz.txt", "dict", "短字典"),
    ("random-robbie/bruteforce-lists", "dict", "爆破列表"),
]


def gh_repo(full_name: str) -> dict | None:
    url = f"https://api.github.com/repos/{full_name}"
    req = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json", "User-Agent": "step3b-catalog"})
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            j = json.loads(resp.read().decode())
        return {
            "full_name": j.get("full_name") or full_name,
            "stars": j.get("stargazers_count") or 0,
            "description": (j.get("description") or "")[:200],
            "html_url": j.get("html_url"),
            "language": j.get("language"),
            "archived": bool(j.get("archived")),
        }
    except Exception as e:
        return {"full_name": full_name, "stars": None, "description": "", "html_url": f"https://github.com/{full_name}", "error": str(e)[:120]}


def main() -> None:
    items = []
    seen = set()
    for full, role, note in SEED:
        key = full.lower()
        if key in seen:
            continue
        seen.add(key)
        meta = gh_repo(full) or {}
        meta["role"] = role
        meta["note"] = note
        items.append(meta)
        print(f"{len(items):02d} {full} stars={meta.get('stars')} role={role}", flush=True)
        time.sleep(0.35)  # unauth ~60/h polite; logged token would be faster
        if len(items) >= 55:
            break

    roles: dict[str, int] = {}
    for it in items:
        roles[it["role"]] = roles.get(it["role"], 0) + 1

    out = {
        "title": "URL/JS/页面内发现开源目录",
        "step_id": "3b",
        "step_name": "URL/JS/页面发现（与步骤3子域并行，不是步骤5.5）",
        "total": len(items),
        "role_counts": roles,
        "trunk_recommendation": {
            "hist_url": "projectdiscovery/urlfinder 或 lc/gau（二选一）",
            "crawl": "projectdiscovery/katana",
            "js_parse": "BishopFox/jsluice（外冗 csprecon / xnLinkFinder）",
            "avoid": "同派叠满 gau+waymore+urlfinder；本步不当 subfinder/amass 第二套",
        },
        "items": items,
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    print("wrote", OUT, "n=", len(items))


if __name__ == "__main__":
    main()
