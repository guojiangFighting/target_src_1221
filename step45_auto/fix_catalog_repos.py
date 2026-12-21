#!/usr/bin/env python3
import json
import os
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
cat_path = ROOT / "catalog_100.json"
cat = json.loads(cat_path.read_text(encoding="utf-8"))

fixes = {
    13: ("fofapro/fofa-py", "mapping_A", "FOFA 官方 Python SDK"),
    15: ("RuoJi6/fofa_quake_hunter_mcp", "mapping_B", "FOFA/Quake/Hunter/DayDayMap MCP 聚合"),
    16: ("0x727/FoFa_Viewer", "gui_plugin", "FOFA 桌面查看器"),
    17: ("FofaInfo/Awesome-FOFA", "mapping_A", "FOFA 生态/语法与工具索引"),
    18: ("zoomeye-ai/zoomeye-python", "mapping_A", "ZoomEye 新版 Python 客户端"),
    21: ("Explorer1092/quake_sdk", "mapping_A", "Quake Python SDK"),
    22: ("SpenserCai/Hunter-SDK", "mapping_A", "奇安信 Hunter SDK"),
    23: ("ThreatBook/x_python_sdk", "mapping_A", "微步 X 情报 Python SDK"),
    24: ("binaryedgeio/python-sdk", "mapping_A", "BinaryEdge Python SDK"),
    26: ("CriminalIPInc/Python-SDK", "mapping_A", "CriminalIP Python SDK"),
    29: ("fullhuntio/python", "mapping_A", "FullHunt Python 客户端"),
    30: ("SecurityTrails/github-action", "mapping_A", "SecurityTrails 相关集成（需 key）"),
    47: ("Matty9191/ssl-cert-check", "tls_live", "SSL 证书检查脚本"),
    53: ("FofaInfo/fofa-api", "mapping_A", "FOFA API 相关仓库"),
}

by_id = {t["id"]: t for t in cat["tools"]}
for i, (repo, role, why) in fixes.items():
    old = by_id[i].get("repo")
    by_id[i]["repo"] = repo
    by_id[i]["role"] = role
    by_id[i]["why"] = why
    by_id[i]["replaced_from"] = old

cat_path.write_text(json.dumps(cat, ensure_ascii=False, indent=2), encoding="utf-8")
print("catalog updated", len(fixes))

proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY")
env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}


def check(repo: str) -> tuple[str, str]:
    cmd = ["git"]
    if proxy:
        cmd += ["-c", f"http.proxy={proxy}"]
    cmd += ["ls-remote", "--heads", f"https://github.com/{repo}.git"]
    p = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        env=env,
    )
    if p.returncode == 0 and p.stdout.strip():
        return "REPO_OK", p.stdout.splitlines()[0][:80]
    err = p.stderr or ""
    if "not found" in err.lower():
        return "REPO_404", err[:160]
    return "REPO_ERR", err[:160]


results = []
for i, (repo, role, why) in fixes.items():
    st, detail = check(repo)
    print(f"{i:03d} {st} {repo}")
    results.append({"id": i, "repo": repo, "role": role, "status": st, "detail": detail})
    time.sleep(0.25)

out = ROOT / "out_verify" / "repo_fix_recheck.json"
out.write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")
ok = sum(1 for r in results if r["status"] == "REPO_OK")
print(f"recheck ok {ok}/{len(results)}")
