#!/usr/bin/env python3
"""测绘限额对策调研：合并已有 catalog + 扩展名单，抽样抓 README 关键词，输出报告。

不做 150 次 ls-remote（易卡/易限流）；以角色目录 + 代表项目证据为主。
"""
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

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "out_verify" / "quota_research"
OUT.mkdir(parents=True, exist_ok=True)

# 100+：步骤4-5 catalog + 测绘/聚合/平台扩展（含全平台客户端）
CAT = json.loads((ROOT / "catalog_100.json").read_text(encoding="utf-8"))
EXTRA = [
    {"repo": "wenject/xl-search", "role": "mapping_B", "why": "多Key额度对账/加权轮询"},
    {"repo": "xiaoyi510/fofax", "role": "mapping_A", "why": "FOFA 客户端"},
    {"repo": "ExpLangcn/ThunderSearch", "role": "mapping_B", "why": "多引擎搜索"},
    {"repo": "fofapro/fofa-py", "role": "mapping_A", "why": "FOFA SDK"},
    {"repo": "FofaInfo/GoFOFA", "role": "mapping_A", "why": "FOFA Go"},
    {"repo": "SpenserCai/Hunter-SDK", "role": "mapping_A", "why": "Hunter SDK"},
    {"repo": "Explorer1092/quake_sdk", "role": "mapping_A", "why": "Quake SDK"},
    {"repo": "zoomeye-ai/zoomeye-python", "role": "mapping_A", "why": "ZoomEye"},
    {"repo": "achillean/shodan-python", "role": "mapping_A", "why": "Shodan"},
    {"repo": "censys/censys-python", "role": "mapping_A", "why": "Censys"},
    {"repo": "netlas-io/netlas-python", "role": "mapping_A", "why": "Netlas"},
    {"repo": "onyphe/pyonyphe", "role": "mapping_A", "why": "Onyphe"},
    {"repo": "GreyNoise-Intelligence/pygreynoise", "role": "mapping_A", "why": "GreyNoise"},
    {"repo": "RuoJi6/fofa_quake_hunter_mcp", "role": "mapping_B", "why": "FOFA/Quake/Hunter/DayDayMap MCP"},
    {"repo": "yaklang/yakit", "role": "platform", "why": "综合平台含被动/测绘"},
    {"repo": "lcvvvv/kscan", "role": "platform", "why": "资产扫描"},
    {"repo": "shadow1ng/fscan", "role": "platform", "why": "内网/资产"},
    {"repo": "zan8in/afrog", "role": "platform", "why": "漏洞扫描编排"},
    {"repo": "chainreactors/gogo", "role": "asn_net", "why": "端口服务识别"},
    {"repo": "projectdiscovery/httpx", "role": "tls_live", "why": "探活侧车"},
    {"repo": "projectdiscovery/nuclei", "role": "platform", "why": "模板扫描"},
    {"repo": "six2dez/reconftw", "role": "platform", "why": "编排含 OSINT"},
    {"repo": "yogeshojha/rengine", "role": "platform", "why": "侦察平台"},
    {"repo": "Autumn-27/ScopeSentry", "role": "platform", "why": "测绘模块平台"},
    {"repo": "Aabyss-Team/ARL", "role": "platform", "why": "灯塔"},
    {"repo": "hanc00l/nemo_go", "role": "platform", "why": "资产平台"},
    {"repo": "fasnow/fine", "role": "platform", "why": "测绘+ICP"},
    {"repo": "w-digital-scanner/W12Scan", "role": "platform", "why": "资产引擎"},
    {"repo": "TideSec/TscanPlus", "role": "platform", "why": "资产发现"},
    {"repo": "0x727/ShuiZe_0x727", "role": "platform", "why": "一条龙"},
    {"repo": "SleepingBag945/dddd", "role": "mapping_B", "why": "Hunter/FOFA 拉目标"},
    {"repo": "burpheart/koko-moni", "role": "mapping_B", "why": "定时拉测绘（时间维）"},
    {"repo": "Kento-Sec/AsamF", "role": "mapping_B", "why": "多key余额选择"},
    {"repo": "projectdiscovery/uncover", "role": "mapping_B", "why": "多key随机+分引擎限速"},
    {"repo": "s7ckTeam/Glass", "role": "mapping_B", "why": "指纹+测绘"},
    {"repo": "dark-kingA/superSearchPlus", "role": "gui_plugin", "why": "浏览器聚合"},
    {"repo": "10cks/fofaEX", "role": "mapping_B", "why": "FOFA+导入鹰图夸克文件"},
    {"repo": "youmulijiang/octox", "role": "mapping_B", "why": "多引擎聚合"},
    {"repo": "ExpLangcn/InfoSearchAll", "role": "mapping_B", "why": "多测绘导出"},
    {"repo": "thinkoaa/Deadpool", "role": "mapping_B", "why": "测绘聚合"},
    {"repo": "FofaInfo/Awesome-FOFA", "role": "mapping_A", "why": "FOFA 生态索引"},
    {"repo": "fofapro/fofa-java", "role": "mapping_A", "why": "FOFA Java"},
]

# 代表项目：直接拉 raw README 做关键词证据（少量，避免卡死）
SAMPLE_READMES = [
    "projectdiscovery/uncover",
    "Kento-Sec/AsamF",
    "wenject/xl-search",
    "burpheart/koko-moni",
    "10cks/fofaEX",
    "SleepingBag945/dddd",
    "youmulijiang/octox",
    "ExpLangcn/InfoSearchAll",
    "RuoJi6/fofa_quake_hunter_mcp",
    "fofapro/fofa-py",
]

KEYWORDS = re.compile(
    r"rate.?limit|ratelimit|quota|credit|积分|限额|额度|多\s*key|multiple\s*key|"
    r"key\s*pool|轮询|轮换|random|sleep|delay|throttle|retry|cooldown|冷却|"
    r"provider-config|余额|F点|page_size|limit|定时|schedule|import|导入|"
    r"shodan-idb|daydaymap|fofa|hunter|quake|zoomeye|censys",
    re.I,
)

# 策略模式（调研归纳，附代表项目）
STRATEGIES = [
    {
        "id": "S1_multi_key_random",
        "name": "多 Key 列表 + 随机选用",
        "how": "同一引擎配置多个 key，每次请求随机挑一个，摊薄单账号 QPS/日额度。",
        "platforms": ["all"],
        "examples": ["projectdiscovery/uncover"],
        "pros": "实现简单、与 uncover 原生兼容",
        "cons": "不管余额，可能打到已耗尽的 key",
    },
    {
        "id": "S2_multi_key_balance",
        "name": "多 Key + 查余额后选用",
        "how": "搜索前 info 接口查积分/余额，只选仍有额度的 key；失败切换。",
        "platforms": ["fofa", "hunter", "quake", "zoomeye", "shodan"],
        "examples": ["Kento-Sec/AsamF", "wenject/xl-search"],
        "pros": "浪费少、可对账",
        "cons": "info 本身可能扣分（如部分 Hunter）；实现复杂",
    },
    {
        "id": "S3_weighted_cooldown",
        "name": "额度加权轮询 + 失败冷却",
        "how": "按剩余额度加权选 key；429/额度错误进入冷却队列，自动切换。",
        "platforms": ["fofa", "hunter", "quake", "zoomeye", "shodan", "0.zone"],
        "examples": ["wenject/xl-search"],
        "pros": "生产级账号池",
        "cons": "状态机重，要持久化账本",
    },
    {
        "id": "S4_engine_ratelimit",
        "name": "分引擎硬编码/可配限速",
        "how": "每个引擎独立 token bucket（如 FOFA 1/s、Hunter 15/s、PublicWWW 1/min）。",
        "platforms": ["all"],
        "examples": ["projectdiscovery/uncover"],
        "pros": "直接降低 429/2004",
        "cons": "不解决日积分耗尽，只解决 QPS",
    },
    {
        "id": "S5_retry_backoff",
        "name": "失败重试 + 退避",
        "how": "retryablehttp / 指数退避；限额错误换 key 或休眠。",
        "platforms": ["all"],
        "examples": ["projectdiscovery/uncover", "多数 SDK"],
        "pros": "抗抖动",
        "cons": "对硬限额只能拖延",
    },
    {
        "id": "S6_result_limit_page",
        "name": "默认小 limit / 分页可控",
        "how": "默认只拉 100 条或一页；显式 -p/-l 才加深，避免一次掏空积分。",
        "platforms": ["fofa", "hunter", "quake", "zoomeye", "daydaymap"],
        "examples": ["projectdiscovery/uncover", "Kento-Sec/AsamF"],
        "pros": "省额度、可预测",
        "cons": "覆盖不全需人工加深",
    },
    {
        "id": "S7_schedule_monitor",
        "name": "定时低频拉新（时间维）",
        "how": "不实时扫满，按 cron 增量监控，把额度摊到天/周。",
        "platforms": ["fofa", "hunter", "quake", "zoomeye", "threatbook"],
        "examples": ["burpheart/koko-moni"],
        "pros": "适合打新/追踪更新",
        "cons": "不适合一次性全集",
    },
    {
        "id": "S8_file_import_offline",
        "name": "平台导出文件导入（绕过实时 API）",
        "how": "Web 控制台导 CSV/Excel，工具导入鹰图/夸克/FOFA 文件再加工。",
        "platforms": ["fofa", "hunter", "quake"],
        "examples": ["10cks/fofaEX"],
        "pros": "不耗或少耗 API 额度",
        "cons": "人工步骤；难全自动",
    },
    {
        "id": "S9_engine_fallback",
        "name": "多引擎并查 / 无 key 面兜底",
        "how": "有 key 用测绘；无 key 用 crt.sh / shodan-idb / tlsx；引擎失败换下一个。",
        "platforms": ["all", "crtsh", "shodan-idb"],
        "examples": ["projectdiscovery/uncover", "本仓库 step45_collect"],
        "pros": "单平台挂了不整段停",
        "cons": "数据面不完全等价",
    },
    {
        "id": "S10_query_dedupe_cache",
        "name": "查询去重与结果缓存",
        "how": "相同 syntax 不重复打；本地缓存 TTL；跨轮 diff 只查新条件。",
        "platforms": ["all"],
        "examples": ["平台型 ARL/nemo/ScopeSentry（常见设计）", "打新流水线"],
        "pros": "长期省额度最多",
        "cons": "要落盘与失效策略",
    },
    {
        "id": "S11_account_tier_aware",
        "name": "按会员档限制 page_size/最大条数",
        "how": "注册/高级/终身不同上限（如 Quake 500/5000/10000），代码按档截断。",
        "platforms": ["quake", "fofa", "hunter", "daydaymap"],
        "examples": ["Kento-Sec/AsamF"],
        "pros": "少触发超额错误",
        "cons": "要维护各平台档位表",
    },
    {
        "id": "S12_syntax_split",
        "name": "大查询拆小（按子公司/网段/时间）",
        "how": "超大 cert/org 条件切开，降低单次返回与扣费，也利于限流。",
        "platforms": ["fofa", "hunter", "quake", "daydaymap"],
        "examples": ["方法论：超大集团按子公司切开", "本仓库 DESIGN"],
        "pros": "控额度 + 控噪声",
        "cons": "编排复杂",
    },
]


def opener():
    proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY")
    handlers: list[Any] = []
    if proxy:
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    handlers.append(urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    return urllib.request.build_opener(*handlers)


def fetch_readme(op, repo: str) -> str:
    for branch in ("main", "master"):
        url = f"https://raw.githubusercontent.com/{repo}/{branch}/README.md"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "src-quota-research"})
            with op.open(req, timeout=25) as r:
                return r.read().decode("utf-8", errors="replace")[:80000]
        except Exception:
            continue
    return ""


def build_catalog() -> list[dict[str, Any]]:
    items = []
    seen = set()
    for t in CAT["tools"]:
        repo = t["repo"]
        if repo in seen:
            continue
        seen.add(repo)
        items.append({"repo": repo, "role": t["role"], "why": t.get("why", ""), "source": "catalog_100"})
    for t in EXTRA:
        if t["repo"] in seen:
            continue
        seen.add(t["repo"])
        items.append({**t, "source": "quota_extra"})
    return items


def main() -> None:
    catalog = build_catalog()
    (OUT / "catalog_100plus.json").write_text(
        json.dumps({"total": len(catalog), "items": catalog}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    print(f"catalog={len(catalog)}", flush=True)

    op = opener()
    evidence = []
    for repo in SAMPLE_READMES:
        print(f"readme {repo}", flush=True)
        text = fetch_readme(op, repo)
        hits = sorted(set(m.group(0).lower() for m in KEYWORDS.finditer(text)))[:40]
        evidence.append(
            {
                "repo": repo,
                "readme_len": len(text),
                "keyword_hits": hits,
                "has_multi_key": bool(re.search(r"multiple\s*api\s*key|多\s*key|多个key|key.*\[", text, re.I)),
                "has_rate": bool(re.search(r"rate.?limit|限速|限额|额度|积分", text, re.I)),
                "has_schedule": bool(re.search(r"定时|cron|schedule|monitor", text, re.I)),
                "has_import": bool(re.search(r"导入|import.*csv|鹰图|夸克", text, re.I)),
            }
        )
        time.sleep(0.4)

    (OUT / "readme_evidence.json").write_text(
        json.dumps(evidence, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    (OUT / "strategies.json").write_text(
        json.dumps(STRATEGIES, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    # 推荐给本仓库的落地组合
    recommendation = {
        "for_step45_auto": [
            "S1 + S4：uncover provider 多 DAYDAYMAP/FOFA key + 引擎限速（已有能力）",
            "S6：默认 limit 小，打新加深再升",
            "S9：daydaymap 失败 → crt.sh/tlsx 半程不停",
            "S10：queries 哈希缓存 + 跨轮 diff（打新主收益）",
            "S7：可选定时任务，忌每日全量掏空",
            "S8：额度紧时人工导出 + 导入管道作旁路",
            "S2/S3：账号变多后再做余额加权（xl-search/AsamF 思路）",
        ],
        "daydaymap_note": "实测连打易 2004；会员字段 2003；应用 S4 间隔 + S6 分页 + S10 缓存",
        "platforms_in_scope": [
            "fofa",
            "hunter",
            "quake",
            "zoomeye",
            "shodan",
            "censys",
            "daydaymap",
            "netlas",
            "onyphe",
            "greynoise",
            "criminalip",
            "publicwww",
            "hunterhow",
            "odin",
            "binaryedge",
            "driftnet",
            "nerdydata",
            "modat",
            "0.zone",
            "threatbook",
        ],
    }
    (OUT / "recommendation.json").write_text(
        json.dumps(recommendation, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    # HTML
    strat_rows = "".join(
        f"<tr><td><code>{s['id']}</code></td><td>{s['name']}</td><td>{s['how']}</td>"
        f"<td>{', '.join(s['examples'])}</td><td>{s['pros']}</td><td>{s['cons']}</td></tr>"
        for s in STRATEGIES
    )
    ev_rows = "".join(
        f"<tr><td>{e['repo']}</td><td>{e['readme_len']}</td>"
        f"<td>{'Y' if e['has_multi_key'] else '-'}</td>"
        f"<td>{'Y' if e['has_rate'] else '-'}</td>"
        f"<td>{'Y' if e['has_schedule'] else '-'}</td>"
        f"<td>{'Y' if e['has_import'] else '-'}</td>"
        f"<td>{', '.join(e['keyword_hits'][:12])}</td></tr>"
        for e in evidence
    )
    html = f"""<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8"><title>测绘限额对策调研</title>
<style>
body{{font:15px/1.55 Segoe UI,PingFang SC,Microsoft YaHei,sans-serif;margin:0;background:#f6f5f2;color:#1c1b19}}
main{{max-width:1100px;margin:0 auto;padding:28px 18px 64px}}
h1{{font-size:24px}} .muted{{color:#5e5a54}}
.card{{background:#fff;border:1px solid #e4e0d8;border-radius:12px;padding:14px 16px;margin:12px 0}}
table{{width:100%;border-collapse:collapse;background:#fff;border:1px solid #e4e0d8;font-size:13px}}
th,td{{padding:7px 8px;border-top:1px solid #e4e0d8;vertical-align:top;text-align:left}}
th{{color:#5e5a54}} code{{background:#f0eee8;padding:1px 4px;border-radius:4px}}
</style></head><body><main>
<h1>测绘平台限额：开源怎么解决（100+ 目录 + 策略归纳）</h1>
<p class="muted">目录 {len(catalog)} 项（catalog_100 ∪ 扩展）。未对全部做 ls-remote（易卡）；策略来自代表项目 README/源码与既有验证。</p>
<div class="card">
<p><strong>结论：</strong>开源没有「破解限额」银弹，而是组合：<b>多 key 池</b>、<b>分引擎限速</b>、<b>小 limit/分页</b>、<b>定时增量</b>、<b>导出导入旁路</b>、<b>无 key 面兜底</b>、<b>查询缓存</b>。</p>
<p>本仓库优先落地：uncover 多 key + 限速 + 默认小 limit + tlsx/crt.sh 兜底 + 查询缓存/打新 diff；账号多了再上余额加权。</p>
</div>
<h2>12 种对策</h2>
<table><thead><tr><th>ID</th><th>策略</th><th>做法</th><th>代表</th><th>优点</th><th>代价</th></tr></thead>
<tbody>{strat_rows}</tbody></table>
<h2>README 抽样证据</h2>
<table><thead><tr><th>仓库</th><th>README</th><th>多Key</th><th>限额/速</th><th>定时</th><th>导入</th><th>关键词</th></tr></thead>
<tbody>{ev_rows}</tbody></table>
</main></body></html>
"""
    report = ROOT.parent / "src-asset-mapping-quota.html"
    report.write_text(html, encoding="utf-8")
    print("wrote", report)
    print(json.dumps(recommendation, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
