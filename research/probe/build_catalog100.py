#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""步骤7：探活后指纹/截图/归类 — 100 开源目录。"""
from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "catalog_100.json"
ENRICH = ROOT / "out_verify" / "catalog100_enrich.json"

# Exactly curated list; pad carefully to 100 unique full_names
SEED: list[tuple[str, str, str, str]] = [
    # probe
    ("projectdiscovery/httpx", "probe", "http_tech_json", "探活+tech-detect+可选截图主干"),
    ("tomnomnom/httprobe", "probe", "http_thin", "瘦探活"),
    ("projectdiscovery/tlsx", "probe", "tls_side", "TLS 侧车"),
    ("projectdiscovery/nuclei", "finger", "nuclei_tech", "tech 模板补扫；CVE 全量后置"),
    ("projectdiscovery/nuclei-templates", "finger", "nuclei_tpl", "技术探测模板"),
    # fingerprint
    ("rverton/webanalyze", "finger", "wappalyzer_cli", "Wappalyzer CLI"),
    ("urbanadventurer/WhatWeb", "finger", "whatweb", "主动指纹，勿与 httpx tech 全量叠"),
    ("AliasIO/wappalyzer", "finger", "wappalyzer_src", "Wappalyzer 数据集"),
    ("wappalyzer/wappalyzer", "finger", "wappalyzer_org", "Wappalyzer 组织仓"),
    ("EdgeSecurityTeam/EHole", "finger", "ehole_cn", "国产指纹主库候选"),
    ("zhzyker/dismap", "finger", "dismap", "指纹识别"),
    ("EnableSecurity/wafw00f", "finger", "waf", "WAF 识别"),
    ("Tuhinshubhra/CMSeeK", "finger", "cms", "CMS 专项"),
    ("wpscanteam/wpscan", "finger", "wp", "WP 后置"),
    ("droope/droopescan", "finger", "drupal", "Drupal 后置"),
    ("rezasp/joomscan", "finger", "joomla", "Joomla 后置"),
    ("0x727/FingerprintHub", "finger", "fp_hub", "指纹规则集"),
    ("TideSec/TideFinger", "finger", "tidefinger", "指纹"),
    ("Becivells/iconhash", "finger", "iconhash", "图标哈希"),
    ("pielco11/fav-up", "finger", "favicon_shodan", "favicon 测绘"),
    ("devanshbatham/FavFreak", "finger", "favfreak", "favicon 归并"),
    ("RetireJS/retire.js", "finger", "retirejs", "JS 库过期"),
    ("dolevf/graphw00f", "finger", "graphql", "GraphQL 指纹"),
    ("s0md3v/Corsy", "finger", "cors", "CORS"),
    ("chenjj/CORScanner", "finger", "cors_scan", "CORS 扫描"),
    ("lcvvvv/kscan", "finger", "kscan", "资产探测含指纹"),
    ("chainreactors/gogo", "finger", "gogo", "端口+指纹"),
    ("projectdiscovery/uncover", "finger", "uncover_meta", "测绘弱指纹"),
    ("achillean/shodan-python", "finger", "shodan", "Shodan SDK"),
    ("jaeles-project/jaeles", "finger", "jaeles", "签名扫描后置"),
    ("sullo/nikto", "finger", "nikto", "扫描后置"),
    ("swisskyrepo/GraphQLmap", "finger", "graphqlmap", "GraphQL"),
    ("rahulsoibam/favicon-hash", "finger", "mmh3", "favicon mmh3"),
    ("yzddmr6/WebPocket", "finger", "webpocket", "指纹"),
    ("Like-Falling-Leaves/Glass", "finger", "glass", "测绘/指纹"),
    # screenshot
    ("sensepost/gowitness", "shot", "gowitness", "截图主干候选"),
    ("michenriksen/aquatone", "shot", "aquatone", "已归档，不新选"),
    ("FortyNorthSecurity/EyeWitness", "shot", "eyewitness", "截图同质"),
    ("byt3bl33d3r/WitnessMe", "shot", "witnessme", "截图同质"),
    ("vladocar/screenshoteer", "shot", "screenshoteer", "截图 CLI"),
    ("chromedp/chromedp", "shot", "chromedp", "无头浏览器库"),
    ("puppeteer/puppeteer", "shot", "puppeteer", "截图引擎"),
    ("microsoft/playwright", "shot", "playwright", "截图引擎"),
    # classify
    ("tomnomnom/gf", "classify", "gf", "模式归类"),
    ("1ndianl33t/Gf-Patterns", "classify", "gf_patterns", "gf 模式"),
    ("bugcrowd/vulnerability-rating-taxonomy", "classify", "vrt", "归类 taxonomy"),
    ("projectdiscovery/notify", "classify", "notify", "结果通知"),
    ("BishopFox/jsluice", "classify", "jsluice", "JS 提取（3b 重叠）"),
    ("GerbenJavado/LinkFinder", "classify", "linkfinder", "JS 链接（3b）"),
    ("xnl-h4ck3r/xnLinkFinder", "classify", "xnlink", "链接提取"),
    ("m4ll0k/SecretFinder", "classify", "secretfinder", "JS 密钥"),
    ("ffuf/ffuf", "classify", "fuzz_post", "内容发现后置"),
    ("OJ/gobuster", "classify", "dir_post", "目录后置"),
    ("epi052/feroxbuster", "classify", "ferox", "目录后置"),
    ("maurosoria/dirsearch", "classify", "dirsearch", "目录后置"),
    ("assetnote/kiterunner", "classify", "api_post", "API 发现后置"),
    ("s0md3v/Arjun", "classify", "param_post", "参数后置"),
    ("hahwul/dalfox", "classify", "xss_post", "XSS 后置"),
    ("dwisiswant0/crlfuzz", "classify", "crlf", "CRLF 后置"),
    ("sqlmapproject/sqlmap", "classify", "sqlmap", "注入后置"),
    ("swisskyrepo/PayloadsAllTheThings", "classify", "payloads", "载荷侧"),
    ("danielmiessler/SecLists", "classify", "seclists", "字典侧"),
    ("Bo0oM/fuzz.txt", "classify", "fuzz_txt", "短字典"),
    ("assetnote/wordlists", "classify", "wl", "词表"),
    ("trufflesecurity/trufflehog", "classify", "secret", "密钥侧"),
    ("eth0izzle/shhgit", "classify", "shhgit", "密钥侧"),
    ("projectdiscovery/interactsh", "classify", "oast", "OAST 后置"),
    ("projectdiscovery/cvemap", "classify", "cvemap", "CVE 映射"),
    ("OWASP/www-project-web-security-testing-guide", "classify", "wstg", "测试指南"),
    ("payloadbox/xss-payload-list", "classify", "xss_list", "XSS 列表"),
    # platforms
    ("six2dez/reconftw", "platform", "pipe_httpx_shot", "httpx+截图流水线"),
    ("yogeshojha/rengine", "platform", "rengine", "编排含 tech/截图"),
    ("blacklanternsecurity/bbot", "platform", "bbot", "模块化 http/截图"),
    ("j3ssie/osmedeus", "platform", "osmedeus", "可关 web 模块"),
    ("screetsec/Sudomy", "platform", "sudomy", "单嵌截图"),
    ("Tencent/Mars", "platform", "mars", "平台指纹"),
    ("w-digital-scanner/w13scan", "platform", "w13", "扫描平台"),
    ("smicallef/spiderfoot", "platform", "spiderfoot", "OSINT 平台"),
    ("zaproxy/zaproxy", "platform", "zap", "ZAP"),
    ("chaitin/xray", "platform", "xray", "后置扫描"),
    ("knownsec/pocsuite3", "platform", "pocsuite", "POC 后置"),
    ("codingo/Interlace", "platform", "interlace", "并行调度"),
    ("projectdiscovery/cloudlist", "platform", "cloudlist", "云清单"),
    ("nccgroup/ScoutSuite", "platform", "scout", "云审计"),
    ("toniblyx/prowler", "platform", "prowler", "云审计"),
    ("initstring/cloud_enum", "platform", "cloud_enum", "云枚举"),
    ("sa7mon/S3Scanner", "platform", "s3", "S3"),
    ("s0md3v/Striker", "platform", "striker", "信息收集"),
    ("Tuhinshubhra/RED_HAWK", "platform", "redhawk", "信息收集"),
    ("laramies/theHarvester", "platform", "harvester", "OSINT"),
    ("0xInfection/tidos-framework", "platform", "tidos", "旧框架"),
    ("OWASP/Amass", "platform", "amass", "不整仓当步骤7"),
    ("zan8in/afrog", "platform", "afrog", "漏洞后置"),
    ("shadow1ng/fscan", "platform", "fscan", "综合（步骤6重叠）"),
    ("Qianlitp/crawlergo", "probe", "crawlergo", "浏览器爬（3b）"),
    ("projectdiscovery/katana", "probe", "katana", "爬（3b）"),
    ("lc/gau", "probe", "gau", "历史 URL（3b）"),
    ("jaeles-project/gospider", "probe", "gospider", "爬（3b）"),
    ("hakluke/hakrawler", "probe", "hakrawler", "爬（3b）"),
    ("s0md3v/Photon", "probe", "photon", "爬/线索"),
    ("projectdiscovery/subfinder", "probe", "subfinder", "步骤3重叠"),
    ("projectdiscovery/dnsx", "probe", "dnsx", "步骤6重叠"),
    ("projectdiscovery/naabu", "probe", "naabu", "步骤6重叠"),
    ("projectdiscovery/cdncheck", "finger", "cdncheck", "步骤6重叠"),
    ("zaproxy/zap-extensions", "platform", "zap_ext", "ZAP 扩展"),
    ("PortSwigger/turbo-intruder", "classify", "turbo", "Intruder 后置"),
    ("Ignitetechnologies/Mindmap", "classify", "mindmap", "思维导图"),
    ("FofaInfo/Awesome-FOFA", "finger", "fofa", "FOFA 资料"),
    ("aquasecurity/trivy", "finger", "trivy", "扫描后置"),
    ("anchore/grype", "finger", "grype", "漏洞后置"),
]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--merge-enrich", action="store_true")
    args = ap.parse_args()

    seen: set[str] = set()
    rows: list[tuple[str, str, str, str]] = []
    for full, role, tag, note in SEED:
        if full in seen:
            continue
        seen.add(full)
        rows.append((full, role, tag, note))
    assert len(rows) >= 100, len(rows)
    rows = rows[:100]

    enrich: dict = {}
    if args.merge_enrich and ENRICH.exists():
        enrich = json.loads(ENRICH.read_text(encoding="utf-8"))

    items = []
    for i, (full, role, tag, note) in enumerate(rows, 1):
        e = enrich.get(full) or {}
        items.append(
            {
                "id": i,
                "full_name": full,
                "role": role,
                "idea_tag": tag,
                "note": note,
                "html_url": f"https://github.com/{full}",
                "stars": e.get("stars"),
                "archived": e.get("archived"),
                "stars_source": e.get("stars_source"),
            }
        )

    roles = Counter(x["role"] for x in items)
    catalog = {
        "title": "步骤7 探活后指纹/截图/归类 — 100 开源目录",
        "step_id": "7",
        "step_name": "探活之后的指纹、截图、归类",
        "total": len(items),
        "stars_filled": sum(1 for x in items if x.get("stars") is not None),
        "role_counts": dict(roles),
        "trunk_recommendation": {
            "probe_finger": "projectdiscovery/httpx（-td -title -sc -json，限速）",
            "finger_gap": "EHole 仅补扫未识别（可选）",
            "screenshot": "httpx -ss 或 gowitness 二选一",
            "classify": "status/tech/title 分桶 + 可选 favicon",
            "pipeline": "urls → httpx(tech) → buckets → optional screenshot",
            "avoid": [
                "whatweb+webanalyze+httpx tech 三开",
                "三套截图工具",
                "本步全量 nuclei CVE / 目录爆破",
            ],
        },
        "excellent_ideas": [
            {
                "from": "reconftw / Pentest Book / defektive",
                "idea": "httpx 一次取 title/status/tech；截图可关",
                "adopt": "httpx 主干；--screenshot 显式",
            },
            {
                "from": "方法论冗余页",
                "idea": "截图同质不冗余；指纹主库+未识别补库",
                "adopt": "单截图引擎；EHole gap-fill",
            },
            {
                "from": "FavFreak",
                "idea": "favicon 哈希归并",
                "adopt": "--favicon-group 可选",
            },
            {
                "from": "Bug Bounty Playbook",
                "idea": "按 tech 优先 CMS/后台",
                "adopt": "buckets cms/admin/login/api/other",
            },
        ],
        "blogs": [
            {
                "title": "HTTP Probing & Screenshots",
                "url": "https://defektive.github.io/docs/pentest-handbook/recon/http-probing-and-screenshots/",
                "takeaway": "httpx 元数据 → 截图画廊分桶",
            },
            {
                "title": "Tech Fingerprinting",
                "url": "https://bugbounty.info/Recon/Tech-Fingerprinting",
                "takeaway": "httpx -td 首轮；CDN 污染指纹",
            },
            {
                "title": "reconFTW Web Analysis",
                "url": "https://docs.reconftw.com/modules/web-analysis",
                "takeaway": "固化 httpx flags；截图变更哈希；限速",
            },
            {
                "title": "Webs recon | Pentest Book",
                "url": "https://www.pentest-book.com/recon/webs-recon",
                "takeaway": "httpx + gowitness 最短路径",
            },
            {
                "title": "Bug bounty recon workflow",
                "url": "https://hackmd.io/9Koh9dJwRtWqieoVMOX6XA",
                "takeaway": "指纹后按 CMS 分流专项工具",
            },
        ],
        "items": items,
    }
    OUT.write_text(json.dumps(catalog, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"wrote {OUT} total={len(items)} roles={dict(roles)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
