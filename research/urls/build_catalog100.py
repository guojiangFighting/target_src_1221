#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""步骤3b：URL/JS/页面发现 — 100 开源目录（策展种子）。

星数由内置浏览器 GitHub 登录态同域 fetch 回填（见 enrich_catalog100_browser.md / CDP）。
也可：把 browser 导出的 enrich_raw.json 喂给本脚本 --merge。
"""
from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "catalog_100.json"
ENRICH = ROOT / "out_verify" / "catalog100_enrich.json"

# (full_name, role, idea_tag, note)
# idea_tag: 优秀思路标签，供选型提炼
SEED: list[tuple[str, str, str, str]] = [
    # —— hist_url 历史 URL ——
    ("lc/gau", "hist_url", "multi_provider_passive", "Wayback/OTX/CC/URLScan 多源被动"),
    ("tomnomnom/waybackurls", "hist_url", "single_source_simple", "Wayback 单库、极简"),
    ("xnl-h4ck3r/waymore", "hist_url", "deep_passive_heavy", "被动更深更重；与 gau 同派勿双开"),
    ("projectdiscovery/urlfinder", "hist_url", "pd_passive_cli", "PD 被动 URL CLI"),
    ("bp0lr/gauplus", "hist_url", "gau_fork", "gau 增强（archived）"),
    ("IAmStoxe/urlgrab", "hist_url", "hist_grab", "历史 URL 抓取"),
    ("lc/urlfinder", "hist_url", "name_collide", "注意与 PD urlfinder 区分"),
    ("shelld3v/spiderfoot", "hist_url", "platform_module", "平台内嵌历史源（验角色）"),
    ("jomidos/gau", "hist_url", "gau_fork", "gau fork"),
    ("cgboal/sonar-search", "hist_url", "dataset_side", "Rapid7 正向 DNS 数据集侧车"),
    # —— crawl 爬虫 ——
    ("projectdiscovery/katana", "crawl", "modern_crawl_jc", "现代爬虫；-jc JS；可接 httpx 种子"),
    ("jaeles-project/gospider", "crawl", "fast_crawl", "快速爬虫"),
    ("hakluke/hakrawler", "crawl", "light_crawl", "轻量爬虫"),
    ("s0md3v/Photon", "crawl", "intel_crawl", "情报向爬虫"),
    ("1N3/BlackWidow", "crawl", "classic_crawl", "经典爬虫"),
    ("m4ll0k/Atlas", "crawl", "crawl_discover", "爬虫/发现"),
    ("pintu-/crawlergo", "crawl", "browser_crawl", "浏览器引擎爬（重）"),
    ("Qianlitp/crawlergo", "crawl", "browser_crawl", "crawlergo 常见路径"),
    ("0ang3el/aem-hacker", "crawl", "vertical_aem", "AEM 专项窄域"),
    ("sensepost/wikto", "crawl", "classic_crawl", "经典 Web 爬/扫描侧"),
    # —— crawl_js / 页面抽链 ——
    ("Threezh1/JSFinder", "crawl_js", "page_js_hosts", "页面+JS 抽 URL/子域"),
    ("tomnomnom/getJS", "crawl_js", "extract_js_links", "页面抽 JS 链接"),
    ("003random/getJS", "crawl_js", "extract_js_links", "getJS 相关"),
    ("lc/subjs", "crawl_js", "js_from_hosts", "从主机发现 JS URL"),
    ("Krypt0Mux/GENTLENESS", "crawl_js", "js_crawl_set", "JS 相关集合侧车"),
    # —— js_parse JS 解析 ——
    ("BishopFox/jsluice", "js_parse", "ast_urls_secrets", "AST 抽 URL/密钥"),
    ("GerbenJavado/LinkFinder", "js_parse", "regex_endpoints", "JS 端点提取经典"),
    ("xnl-h4ck3r/xnLinkFinder", "js_parse", "linkfinder_plus", "LinkFinder 增强"),
    ("m4ll0k/SecretFinder", "js_parse", "js_secrets", "JS 敏感信息"),
    ("KathanP19/JsPrime", "js_parse", "js_analyze", "JS 分析"),
    ("m4ll0k/BBTz", "js_parse", "bb_toolkit_js", "BB 工具集含 JS"),
    ("digininja/JSParser", "js_parse", "js_parser", "JS 解析"),
    ("bahayonghang/jsfinder", "js_parse", "js_finder_cn", "JS 发现中文圈"),
    ("PubPeeth/JSMiner", "js_parse", "js_mine", "JS 挖矿端点"),
    ("nicolasragot/jshunter", "js_parse", "js_hunt", "JS 狩猎"),
    ("enriquesuarez/js-endpoint-tracker", "js_parse", "endpoint_track", "端点追踪"),
    ("hahwul/jwt-hack", "js_parse", "jwt_side", "JWT 侧车非主干"),
    # —— url_util 归一/处理 ——
    ("s0md3v/uro", "url_util", "url_dedupe", "URL 去重压缩（类本工具 canonicalize）"),
    ("tomnomnom/unfurl", "url_util", "url_parse", "URL 字段拆解"),
    ("tomnomnom/qsreplace", "url_util", "query_replace", "查询串替换"),
    ("tomnomnom/hacks", "url_util", "small_utils", "小工具集"),
    ("lc/gau", "url_util", "dup_skip", "（占位避免重复，构建时去重）"),  # will dedupe
    ("dwisiswant0/unew", "url_util", "unique_lines", "行级去重"),
    ("bp0lr/gauplus", "url_util", "dup_skip2", "占位"),
    ("ffuf/ffuf", "url_util", "dup_role_fix", "角色在 fuzz；util 误标会洗掉"),
    # —— alive 探活 ——
    ("projectdiscovery/httpx", "alive", "live_probe_seed", "探活→爬虫种子（P0）"),
    ("sensepost/gowitness", "alive", "screenshot", "截图侧车"),
    ("projectdiscovery/nuclei", "alive", "template_scan_post", "模板扫描后置"),
    ("tomnomnom/meg", "alive", "path_probe", "多路径探活"),
    ("ProjectDiscovery/httpx", "alive", "dup_case", "大小写路径重复会去重"),
    # —— param / 参数 ——
    ("s0md3v/Arjun", "param", "param_discover", "参数发现（后置）"),
    ("devanshbatham/ParamSpider", "param", "hist_params", "历史参数挖矿"),
    ("tomnomnom/gf", "param", "pattern_classify", "URL 模式分类（漏洞向后置）"),
    ("1ndianl33t/Gf-Patterns", "param", "gf_patterns", "gf 模式库"),
    # —— fuzz_url 内容发现（默认关）——
    ("ffuf/ffuf", "fuzz_url", "content_fuzz", "内容发现；本步默认关"),
    ("OJ/gobuster", "fuzz_url", "dir_bust", "目录爆破"),
    ("epi052/feroxbuster", "fuzz_url", "recursive_content", "递归内容发现"),
    ("dwisiswant0/crlfuzz", "fuzz_url", "crlf_narrow", "CRLF 窄域"),
    ("hahwul/dalfox", "fuzz_url", "xss_param_post", "参数 XSS 后置"),
    ("maurosoria/dirsearch", "fuzz_url", "dir_search", "目录搜索"),
    ("v0re/dirb", "fuzz_url", "dirb_classic", "经典 dirb"),
    # —— code_search 代码侧端点 ——
    ("gwen001/github-search", "code_search", "gh_code_endpoints", "GitHub 代码搜域名/密钥"),
    ("gwen001/github-endpoints", "code_search", "gh_endpoints", "GitHub 端点（若存在）"),
    ("gwen001/github-subdomains", "code_search", "gh_subs", "GitHub 挖子域"),
    ("eth0izzle/shhgit", "code_search", "gh_secrets", "GitHub 秘密"),
    ("trufflesecurity/trufflehog", "code_search", "secret_scan", "密钥扫描可对 JS/仓"),
    ("dxa4481/truffleHog", "code_search", "secret_scan_old", "旧版 truffleHog"),
    ("michenriksen/gitrob", "code_search", "org_sensitive", "org 敏感文件"),
    # —— platform 编排（验思路不整仓）——
    ("six2dez/reconftw", "platform", "pipeline_urlchecks", "urlchecks：被动+katana+JSA+uro/urless"),
    ("yogeshojha/rengine", "platform", "orchestrate_crawl", "编排含爬虫"),
    ("smicallef/spiderfoot", "platform", "osint_platform", "OSINT 平台"),
    ("projectdiscovery/cloudlist", "platform", "cloud_enum_side", "云枚举侧车"),
    ("OWASP/Amass", "overlap_subdomain", "overlap_sub", "子域重叠；本步不整仓"),
    ("projectdiscovery/subfinder", "overlap_subdomain", "step3_trunk", "步骤3主干；本步不重跑"),
    ("aboul3la/Sublist3r", "overlap_subdomain", "overlap_sub", "含子域"),
    ("laramies/theHarvester", "overlap_subdomain", "overlap_multi", "多源含 URL；不整仓"),
    ("owasp-amass/amass", "overlap_subdomain", "amass_new_path", "Amass 新路径"),
    # —— dict / 侧车 ——
    ("danielmiessler/SecLists", "dict", "wordlists", "字典侧车"),
    ("assetnote/wordlists", "dict", "wordlists", "词表"),
    ("fuzzdb-project/fuzzdb", "dict", "fuzzdb", "FuzzDB"),
    ("Bo0oM/fuzz.txt", "dict", "short_dict", "短字典"),
    ("swisskyrepo/PayloadsAllTheThings", "dict", "payloads", "载荷字典"),
    ("lc/commonspeak2", "dict", "commonspeak", "词表"),
    ("danielmiessler/RobotsDisallowed", "dict", "robots_paths", "robots 路径字典→可当 known-files"),
    ("random-robbie/bruteforce-lists", "dict", "brute_lists", "爆破列表"),
    # —— 补充 hist / crawl / js 优秀仓 ——
    ("ozguralp/godigger", "hist_url", "multi_dig", "多源 URL/子域挖掘"),
    ("Josue87/gotator", "side", "permutation", "排列生成侧车"),
    ("ProjectAnte/dnsgen", "side", "permutation", "置换侧车"),
    ("blechschmidt/massdns", "side", "resolve_side", "解析侧车"),
    ("EnableSecurity/wafw00f", "side", "waf_detect", "WAF 识别"),
    ("Tuhinshubhra/CORScanner", "side", "cors", "CORS"),
    ("s0md3v/Corsy", "side", "cors", "CORS"),
    ("jaeles-project/jaeles", "side", "scanner_post", "扫描器后置"),
    ("initstring/cloud_enum", "side", "cloud_enum", "云枚举"),
    ("RhinoSecurityLabs/GCPBucketBrute", "side", "cloud_bucket", "云桶"),
    ("cyberspace/urlcrazy", "side", "typo_domain", "域名变形"),
    ("pielco11/fav-up", "side", "favicon", "favicon 侧车"),
    ("punk-security/dnsReaper", "side", "takeover", "接管侧车"),
    ("EdOverflow/can-i-take-over-xyz", "side", "takeover_fingerprints", "接管指纹"),
    ("haccer/subjack", "side", "takeover", "子域接管"),
    ("mwcampbell/urlcrazy", "side", "typo_alt", "urlcrazy 备选路径"),
    ("codingo/Interlace", "side", "parallel_runner", "并行调度侧车"),
    ("xnl-h4ck3r/urless", "url_util", "url_dedupe_filter", "reconftw 常用去噪"),
    ("s0md3v/uro", "url_util", "dup_uro", "重复会去重"),
    ("tomnomnom/waybackurls", "hist_url", "dup_wb", "重复会去重"),
    ("projectdiscovery/katana", "crawl", "dup_katana", "重复会去重"),
    ("projectdiscovery/httpx", "alive", "dup_httpx", "重复会去重"),
    ("BishopFox/jsluice", "js_parse", "dup_jsluice", "重复会去重"),
    ("six2dez/reconftw", "platform", "dup_reconftw", "重复会去重"),
    # 额外确保凑满独特 100+ 候选
    ("0xInfection/tidos-framework", "platform", "old_framework", "综合框架验角色"),
    ("screetsec/Sudomy", "platform", "recon_framework", "侦察框架"),
    ("lanjelot/patator", "fuzz_url", "multi_module_brute", "多模块爆破"),
    ("vladko312/SSTImap", "fuzz_url", "ssti_post", "SSTI 后置"),
    ("epinna/tplmap", "fuzz_url", "ssti_post", "模板注入后置"),
    ("swisskyrepo/SSRFmap", "fuzz_url", "ssrf_post", "SSRF 后置"),
    ("swisskyrepo/PayloadsAllTheThings", "dict", "dup_payloads", "重复会去重"),
    ("m4ll0k/GooFuzz", "hist_url", "dork_urls", "Google dork 挖 URL"),
    ("nsonaniya2010/SubDomainizer", "crawl_js", "cloud_js_subs", "JS/云服务抽子域"),
    ("aboul3la/Sublist3r", "overlap_subdomain", "dup_sublist3r", "重复会去重"),
    ("TheRook/subbrute", "overlap_subdomain", "bruteforce_sub", "子域爆破重叠"),
    ("guelfoweb/knock", "overlap_subdomain", "knockpy", "子域工具"),
    ("rbsec/dnscan", "overlap_subdomain", "dns_scan", "DNS 扫描"),
    ("infosec-us-team/offensive-vscode", "side", "editor_side", "编辑器侧车"),
    ("zaproxy/zaproxy", "platform", "zap_crawl", "ZAP 含爬虫模块"),
    ("wpscanteam/wpscan", "side", "cms_vertical", "CMS 专项"),
    ("sullo/nikto", "side", "web_scanner", "Web 扫描后置"),
    ("sqlmapproject/sqlmap", "fuzz_url", "sqli_post", "SQL 注入后置"),
    ("commixproject/commix", "fuzz_url", "cmdi_post", "命令注入后置"),
]


def load_enrich(path: Path) -> dict[str, dict]:
    if not path.exists():
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, dict) and "items" in data:
        items = data["items"]
    elif isinstance(data, list):
        items = data
    else:
        items = data.get("repos", [])
    out: dict[str, dict] = {}
    for it in items:
        fn = (it.get("full_name") or it.get("repo") or "").strip()
        if fn:
            out[fn.lower()] = it
    return out


def build(enrich: dict[str, dict]) -> dict:
    items: list[dict] = []
    seen: set[str] = set()
    for full, role, idea, note in SEED:
        key = full.lower()
        if key in seen:
            continue
        seen.add(key)
        meta = {
            "id": len(items) + 1,
            "full_name": full,
            "role": role,
            "idea_tag": idea,
            "note": note,
            "html_url": f"https://github.com/{full}",
            "stars": None,
            "description": "",
            "language": None,
            "archived": None,
            "stars_source": "pending",
        }
        en = enrich.get(key)
        if en:
            if en.get("stars") is not None:
                meta["stars"] = en.get("stars")
                meta["stars_source"] = en.get("stars_source") or "browser_login"
            if en.get("description"):
                meta["description"] = str(en["description"])[:200]
            if en.get("language"):
                meta["language"] = en["language"]
            if en.get("archived") is not None:
                meta["archived"] = bool(en["archived"])
            if en.get("error"):
                meta["error"] = en["error"]
            if en.get("full_name"):
                meta["full_name"] = en["full_name"]
        items.append(meta)
        if len(items) >= 100:
            break

    # 若种子去重后不足 100，用补充列表继续（理论上 SEED 够）
    role_counts = dict(Counter(i["role"] for i in items))
    idea_counts = dict(Counter(i["idea_tag"] for i in items))

    trunk = {
        "hist_url": "lc/gau（或 urlfinder 二选一）；稀疏时 CDX 并集；勿叠 waymore",
        "alive": "projectdiscovery/httpx 作爬虫种子（reconftw/PD 标配）",
        "crawl": "projectdiscovery/katana：-jc + depth3 + -iqp/-aff/-pc；种子用活站非裸根域",
        "js_parse": "BishopFox/jsluice 可选；勿与 LinkFinder 默认双开",
        "url_util": "内置 canonicalize（对齐 uro/urless）；可选 uro",
        "from_platforms": [
            "reconftw urlchecks：被动∪katana∪JSA → urless/uro → gf（gf 后置）",
            "katana -jc / known-files / 活站种子",
            "gau 多 provider；失败/稀疏用 CDX",
        ],
        "avoid": [
            "gau+waymore+urlfinder 三被动全开",
            "未探活就对海量子域全量 katana",
            "本步当 subfinder/amass/ffuf 第二套",
        ],
    }

    return {
        "title": "步骤3b URL/JS/页面内发现 — 100 开源目录",
        "step_id": "3b",
        "step_name": "URL/JS/页面发现（与步骤3子域并行，不是5.5）",
        "total": len(items),
        "stars_note": "优先内置浏览器 GitHub 登录态同域 fetch 回填",
        "role_counts": role_counts,
        "idea_tag_counts": idea_counts,
        "trunk_recommendation": trunk,
        "items": items,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--merge", type=Path, default=ENRICH, help="浏览器回填 JSON")
    ap.add_argument("-o", type=Path, default=OUT)
    args = ap.parse_args()
    enrich = load_enrich(args.merge)
    doc = build(enrich)
    args.o.write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")
    filled = sum(1 for i in doc["items"] if i.get("stars") is not None)
    print(
        json.dumps(
            {
                "wrote": str(args.o),
                "total": doc["total"],
                "stars_filled": filled,
                "roles": doc["role_counts"],
            },
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
