#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""步骤6：IP/CDN/网段/端口 — 100 开源目录种子。星数由浏览器登录态回填。"""
from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "catalog_100.json"
ENRICH = ROOT / "out_verify" / "catalog100_enrich.json"

# (full_name, role, idea_tag, note)
SEED: list[tuple[str, str, str, str]] = [
    # resolve
    ("projectdiscovery/dnsx", "resolve", "dns_resolve_json", "DNS 解析主干，JSON 输出 A/AAAA/CNAME"),
    ("projectdiscovery/dnsx", "resolve", "dup", "dup"),
    ("blechschmidt/massdns", "resolve", "mass_resolve", "海量解析引擎"),
    ("d3mondev/puredns", "resolve", "wildcard_filter", "解析+泛解析过滤"),
    ("ProjectAnte/dnsgen", "resolve", "perm_side", "置换侧车非本步主干"),
    ("tomnomnom/assetfinder", "resolve", "overlap_sub", "子域重叠"),
    # cdn
    ("projectdiscovery/cdncheck", "cdn", "cdn_waf_filter", "CDN/WAF 判定过滤主干"),
    ("Frichetten/gcp-cdn", "cdn", "cdn_vendor", "云CDN侧"),
    ("v2fly/domain-list-community", "cdn", "domain_list", "域名列表侧车"),
    ("misakai-au/cdnfinder", "cdn", "cdn_finder", "CDN 发现"),
    ("Wubbleu/cdnCheck", "cdn", "cdn_check_alt", "CDN检查备选"),
    ("zhzyker/cdncheck", "cdn", "cdn_fork", "cdncheck相关"),
    # asn / net
    ("projectdiscovery/asnmap", "asn_net", "org_asn_cidr", "组织/ASN/IP→网段"),
    ("j3ssie/metabigor", "asn_net", "asn_low_key", "ASN/网段少依赖key"),
    ("projectdiscovery/mapcidr", "asn_net", "cidr_expand", "CIDR 展开/切片"),
    ("hakluke/hakip2host", "asn_net", "ip_to_host", "IP反查主机"),
    ("SpiderLabs/HostHunter", "asn_net", "osint_ptr", "OSINT IP→主机名"),
    ("aboutsecurity/rptn", "asn_net", "ptr_side", "PTR侧车"),
    ("pirate/ip2asn", "asn_net", "ip_asn", "IP→ASN"),
    ("nitefood/asn", "asn_net", "asn_lookup", "ASN查询"),
    ("fathyb/carbonyl", "asn_net", "side_noise", "无关占位将替换"),
    # port scan
    ("projectdiscovery/naabu", "port", "port_engine_pd", "端口引擎主干候选"),
    ("robertdavidgraham/masscan", "port", "port_fast", "极速端口扫描"),
    ("RustScan/RustScan", "port", "port_rust_fast", "Rust 快速端口"),
    ("nmap/nmap", "port", "port_nmap", "服务识别金标准后置"),
    ("chainreactors/gogo", "port", "port_finger", "端口+服务识别"),
    ("Adminisme/ServerScan", "port", "port_cn", "国产端口扫描"),
    ("lcvvvv/kscan", "port", "port_finger_cn", "资产探测含端口"),
    ("shadow1ng/fscan", "port", "intranet_scan", "内网综合（外冗）"),
    ("4ra1n/Gosint", "port", "port_side", "端口侧"),
    ("zan8in/afrog", "port", "vuln_post", "漏洞后置"),
    ("CTF-MissFeng/bayonet", "port", "port_cn2", "端口工具"),
    ("T3st0r-GitHub/nacs", "port", "port_alt", "端口备选"),
    # alive after port
    ("projectdiscovery/httpx", "alive", "http_probe", "HTTP 探活信息量大"),
    ("tomnomnom/httprobe", "alive", "http_thin", "瘦探活"),
    ("sensepost/gowitness", "alive", "screenshot", "截图侧车→步骤7"),
    ("projectdiscovery/nuclei", "alive", "template_post", "模板扫描后置"),
    ("ffuf/ffuf", "alive", "content_post", "内容发现后置"),
    # platform ideas
    ("six2dez/reconftw", "platform", "pipeline_cdn_port", "流水线含CDN分流+端口"),
    ("yogeshojha/rengine", "platform", "orch_port", "编排含端口"),
    ("smicallef/spiderfoot", "platform", "osint_ip", "OSINT含IP模块"),
    ("projectdiscovery/cloudlist", "platform", "cloud_inventory", "云资产清单（需账号）"),
    ("Tencent/Mars", "platform", "cn_platform", "平台共识CDN后端口"),
    ("w-digital-scanner/w13scan", "platform", "scan_plat", "扫描平台"),
    ("0xbug/K8sXray", "platform", "k8s_side", "K8s侧车"),
    # whois / ip intel
    ("likexian/whois", "ip_intel", "whois_lib", "WHOIS库"),
    ("rfc1036/whois", "ip_intel", "whois_cli", "WHOIS CLI"),
    ("jsonwhoisapi/whois-json", "ip_intel", "whois_json", "WHOIS JSON"),
    ("undeadops/ipinfo", "ip_intel", "ipinfo", "IP情报"),
    ("ipinfo/cli", "ip_intel", "ipinfo_cli", "ipinfo CLI"),
    ("maxmind/geoip-api-python", "ip_intel", "geoip", "GeoIP"),
    ("oschwald/geoip2-golang", "ip_intel", "geoip_go", "GeoIP Go"),
    ("lynxbat/ip2location", "ip_intel", "ip2loc", "IP定位"),
    # cloud / waf detect
    ("EnableSecurity/wafw00f", "cdn", "waf_detect", "WAF识别"),
    ("EnableSecurity/wafw00f", "cdn", "dup_waf", "dup"),
    ("vector-wlc/HFish", "cdn", "honeypot_side", "蜜罐侧"),
    ("0xInfection/tidos-framework", "platform", "old_fw", "综合框架验角色"),
    ("screetsec/Sudomy", "platform", "recon_fw", "侦察框架"),
    ("blacklanternsecurity/bbot", "platform", "bbot_modules", "模块化含IP/ASN"),
    ("OWASP/Amass", "asn_net", "amass_asn", "Amass含ASN（不整仓当步骤6）"),
    ("projectdiscovery/subfinder", "resolve", "overlap_step3", "步骤3；本步不重跑"),
    ("projectdiscovery/httpx", "alive", "dup_httpx", "dup"),
    ("projectdiscovery/naabu", "port", "dup_naabu", "dup"),
    ("projectdiscovery/cdncheck", "cdn", "dup_cdn", "dup"),
    ("projectdiscovery/asnmap", "asn_net", "dup_asn", "dup"),
    ("projectdiscovery/mapcidr", "asn_net", "dup_map", "dup"),
    ("robertdavidgraham/masscan", "port", "dup_mass", "dup"),
    ("RustScan/RustScan", "port", "dup_rust", "dup"),
    ("nmap/nmap", "port", "dup_nmap", "dup"),
    # more fill
    ("zmap/zmap", "port", "internet_wide", "互联网级扫描（研究向）"),
    ("zmap/zgrab2", "port", "banner_grab", "Banner抓取"),
    ("zmap/zannotate", "ip_intel", "annotate", "IP标注"),
    ("zmap/zdns", "resolve", "zdns", "批量DNS"),
    ("c-skills/ddtool", "port", "port_misc", "杂项"),
    ("trimstray/htrace.sh", "cdn", "http_trace", "HTTP追踪/CDN线索"),
    ("lyrasis/cdn-detect", "cdn", "cdn_detect", "CDN检测"),
    ("A3sal0n/CdnFinder", "cdn", "cdn_finder2", "CDN Finder"),
    ("christophetd/CloudFlair", "cdn", "cf_origin", "Cloudflare源站挖掘"),
    ("mandatoryprogrammer/cloudflare_enum", "cdn", "cf_enum", "CF枚举"),
    ("haccer/subjack", "cdn", "takeover", "接管侧车"),
    ("EdOverflow/can-i-take-over-xyz", "cdn", "takeover_fp", "接管指纹"),
    ("punk-security/dnsReaper", "cdn", "takeover2", "DNS接管"),
    ("pielco11/fav-up", "ip_intel", "favicon_hash", "favicon测绘侧"),
    ("secdec/identitytheft", "ip_intel", "side", "侧车"),
    ("laramies/theHarvester", "ip_intel", "osint_ip2", "含IP相关模块"),
    ("aboul3la/Sublist3r", "resolve", "overlap_sub2", "子域重叠"),
    ("guelfoweb/knock", "resolve", "overlap_sub3", "子域重叠"),
    ("Findomain/Findomain", "resolve", "overlap_sub4", "子域重叠"),
    ("owasp-amass/amass", "asn_net", "amass_path", "Amass路径"),
    ("j3ssie/osmedeus", "platform", "osmedeus", "编排含扫描"),
    ("codingo/Interlace", "platform", "parallel", "并行调度"),
    ("epi052/feroxbuster", "alive", "content_post2", "内容后置"),
    ("OJ/gobuster", "alive", "content_post3", "内容后置"),
    ("maurosoria/dirsearch", "alive", "content_post4", "内容后置"),
    ("sullo/nikto", "alive", "scanner_post", "扫描后置"),
    ("sqlmapproject/sqlmap", "alive", "sqli_post", "注入后置"),
    ("projectdiscovery/tlsx", "alive", "tls_probe", "TLS探活侧车"),
    ("projectdiscovery/uncover", "ip_intel", "mapping_ip", "测绘IP面（步骤45；本步可消费其IP）"),
    ("achillean/shodan-python", "ip_intel", "shodan_sdk", "Shodan SDK"),
    ("Fosowl/shodan-eye", "ip_intel", "shodan_eye", "Shodan工具"),
    ("s0md3v/Photon", "alive", "crawl_overlap", "爬虫重叠步骤3b"),
    ("projectdiscovery/katana", "alive", "crawl_overlap2", "爬虫重叠"),
    ("lc/gau", "alive", "hist_overlap", "历史URL重叠"),
    ("tomnomnom/meg", "alive", "path_probe", "多路径探活"),
    ("sensepost/gowitness", "alive", "dup_gw", "dup"),
    ("Adminisme/ServerScan", "port", "dup_ss", "dup"),
    ("lcvvvv/kscan", "port", "dup_ks", "dup"),
    ("shadow1ng/fscan", "port", "dup_fs", "dup"),
    ("chainreactors/gogo", "port", "dup_gogo", "dup"),
    ("j3ssie/metabigor", "asn_net", "dup_meta", "dup"),
    ("SpiderLabs/HostHunter", "asn_net", "dup_hh", "dup"),
    ("hakluke/hakip2host", "asn_net", "dup_h2h", "dup"),
    ("christophetd/CloudFlair", "cdn", "dup_cf", "dup"),
    ("trimstray/htrace.sh", "cdn", "dup_ht", "dup"),
    ("zmap/zmap", "port", "dup_zmap", "dup"),
    ("zmap/zgrab2", "port", "dup_zgrab", "dup"),
    ("ipinfo/cli", "ip_intel", "dup_ipi", "dup"),
    ("six2dez/reconftw", "platform", "dup_rftw", "dup"),
    ("blacklanternsecurity/bbot", "platform", "dup_bbot", "dup"),
    ("wpscanteam/wpscan", "alive", "cms_post", "CMS后置"),
    ("zaproxy/zaproxy", "platform", "zap", "ZAP平台"),
    ("danielmiessler/SecLists", "port", "port_lists", "端口/服务字典侧车"),
    ("Bo0oM/fuzz.txt", "port", "short_dict", "短字典侧车"),
    ("assetnote/wordlists", "port", "wl_side", "词表侧车"),
    ("initstring/cloud_enum", "asn_net", "cloud_enum", "云枚举"),
    ("RhinoSecurityLabs/GCPBucketBrute", "asn_net", "cloud_bucket", "云桶"),
    ("sa7mon/S3Scanner", "asn_net", "s3_scan", "S3扫描"),
    ("nccgroup/ScoutSuite", "platform", "cloud_audit", "云审计（需账号）"),
    ("toniblyx/prowler", "platform", "cloud_audit2", "云审计"),
]


def load_enrich(path: Path) -> dict[str, dict]:
    if not path.exists():
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    items = data.get("items") if isinstance(data, dict) else data
    out: dict[str, dict] = {}
    for it in items or []:
        fn = (it.get("full_name") or it.get("repo") or "").strip()
        if fn:
            out[fn.lower()] = it
    return out


def build(enrich: dict[str, dict]) -> dict:
    items: list[dict] = []
    seen: set[str] = set()
    for full, role, idea, note in SEED:
        key = full.lower()
        if key in seen or idea.startswith("dup"):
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
            "archived": None,
            "stars_source": "pending",
        }
        en = enrich.get(key)
        if en:
            meta["stars"] = en.get("stars")
            meta["archived"] = en.get("archived")
            meta["stars_source"] = en.get("stars_source") or "browser_login"
            if en.get("error"):
                meta["error"] = en["error"]
            if en.get("full_name"):
                meta["full_name"] = en["full_name"]
                meta["html_url"] = f"https://github.com/{en['full_name']}"
        items.append(meta)
        if len(items) >= 100:
            break

    trunk = {
        "resolve": "projectdiscovery/dnsx（必选）",
        "cdn": "projectdiscovery/cdncheck（必选过滤）",
        "port": "projectdiscovery/naabu；无则 nmap --top-ports（只留一个引擎）",
        "alive": "projectdiscovery/httpx（对开放端口可选）",
        "asn_net": "asnmap 或 metabigor（可选开关；扩展后对照范围，CDN IP 不进 C 段）",
        "pipeline": "dnsx → cdncheck →（非CDN）port → httpx；asnmap 单独 --asn",
        "avoid": [
            "masscan+naabu+RustScan+nmap 全开",
            "对 CDN IP 扫 C 段",
            "本步重跑 subfinder/amass/katana",
        ],
    }
    return {
        "title": "步骤6 IP/CDN/网段/端口 — 100 开源目录",
        "step_id": "6",
        "step_name": "IP、CDN、网段、端口（解析分流后端口；与测绘步骤正交）",
        "total": len(items),
        "stars_note": "内置浏览器 GitHub 登录态同域 fetch 回填",
        "role_counts": dict(Counter(i["role"] for i in items)),
        "trunk_recommendation": trunk,
        "items": items,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--merge", type=Path, default=ENRICH)
    ap.add_argument("-o", type=Path, default=OUT)
    args = ap.parse_args()
    doc = build(load_enrich(args.merge))
    args.o.parent.mkdir(parents=True, exist_ok=True)
    args.o.write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")
    filled = sum(1 for i in doc["items"] if i.get("stars") is not None)
    print(json.dumps({"wrote": str(args.o), "total": doc["total"], "stars_filled": filled, "roles": doc["role_counts"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
