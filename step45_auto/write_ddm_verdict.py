#!/usr/bin/env python3
import json
from pathlib import Path

p = Path(__file__).resolve().parent / "out_verify" / "daydaymap_huolala"
cert = json.loads((p / "cert_pass_summary.json").read_text(encoding="utf-8"))
final = {
    "probe": "huolala.cn",
    "org_from_tlsx": "深圳货拉拉科技有限公司",
    "engine": "daydaymap",
    "key_works": True,
    "syntax": {
        "ok": [
            'domain=',
            'domain.root=',
            'cert="组织名"',
            'cert.subject.cn=',
            'cert="品牌词"',
        ],
        "member_only_2003": ["cert.subject.org", "cert.org", "org.name", "icp.name"],
        "rate_limit_note": "连打易出现 code 2004，需间隔重试",
    },
    "overlap_from_fetched_sample": cert,
    "verdict": {
        "supports_step45_design": True,
        "domain_query_works": True,
        "cert_org_via_cert_string_works": True,
        "cert_adds_unique_ips": cert["overlap_ips"]["cert_only_n"] > 0,
        "cert_adds_unique_ip_ports": cert["overlap_ip_ports"]["cert_only_n"] > 0,
        "hostnames_mostly_from_domain": cert["overlap_hosts"]["cert_only_n"] == 0,
        "note": (
            "步骤4 domain∪cert=组织名 在 DayDayMap 成立："
            "cert 面补大量独有 IP/端口；主机名仍主要靠 domain 查询。"
        ),
    },
}
(p / "FINAL_VERDICT.json").write_text(
    json.dumps(final, ensure_ascii=False, indent=2), encoding="utf-8"
)
print(json.dumps(final["verdict"], ensure_ascii=False, indent=2))
print(
    "ips cert_only",
    cert["overlap_ips"]["cert_only_n"],
    "both",
    cert["overlap_ips"]["both_n"],
    "ip_ports cert_only",
    cert["overlap_ip_ports"]["cert_only_n"],
)
