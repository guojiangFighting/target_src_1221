#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
步骤 1–2 自动化：主体名单 → 备案根域名 / APP / 小程序。

默认引擎：bin/icpcli.exe；也可用 --engine ymicp（需先启动 bin/icpApi-rs.exe）。

工信部前有创宇盾：同出口高频会返回「当前访问已被创宇盾拦截」，
或 token 接口直接吐 HTML，表现为「打码失败… invalid character '<'」。
这不是偶发解析 bug。HG-ha/ICP_Query 对拦截 IP 拉黑约 5 分钟。
本脚本会：
1) 识别上述错误；
2) 持久化上次请求 / 上次拦截时间；
3) 每次发请求前确认距上次请求、距上次拦截都已过足够间隔，不够就睡满再发。
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent
WORKSPACE = ROOT.parent
if str(WORKSPACE) not in sys.path:
    sys.path.insert(0, str(WORKSPACE))

from common.bins import which_tool  # noqa: E402

BIN = WORKSPACE / "tools" / "bin"
DEFAULT_ICPCLI = which_tool("icpcli", BIN) or (BIN / "icpcli")
DEFAULT_CFG = BIN / "icpcli-config.yml"
DEFAULT_STATE = WORKSPACE / "data" / ".icp_rate_state.json"
TYPES = ("web", "app", "mapp", "kapp")

# 对齐 ICP_Query：创宇盾拦截后出口冷却约 5 分钟
DEFAULT_WAF_COOLDOWN_SEC = 300.0
# 对齐 ICPQuery-MCP 量级：约 5 次/分钟，默认两次请求至少隔 12 秒
DEFAULT_MIN_INTERVAL_SEC = 12.0
DEFAULT_WAF_RETRIES = 3

WAF_MARKERS = (
    "创宇盾",
    "当前访问已被创宇盾拦截",
    "当前访问疑似黑客攻击",
    "invalid character '<'",
    "打码失败",
    "获取token失败",
    "解析token响应失败",
)


class ChuanyuShieldError(RuntimeError):
    """工信部前创宇盾 / token 被拦。"""


def load_entities(path: Path) -> list[str]:
    lines = []
    for raw in path.read_text(encoding="utf-8-sig").splitlines():
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        lines.append(s)
    seen: set[str] = set()
    out: list[str] = []
    for x in lines:
        if x in seen:
            continue
        seen.add(x)
        out.append(x)
    return out


def ensure_outdir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    return path


def looks_like_waf(text: str) -> bool:
    t = text or ""
    return any(m in t for m in WAF_MARKERS)


class RateGate:
    """跨进程记住上次请求 / 上次拦截时间，发请求前睡满间隔。"""

    def __init__(
        self,
        state_path: Path,
        min_interval_sec: float = DEFAULT_MIN_INTERVAL_SEC,
        waf_cooldown_sec: float = DEFAULT_WAF_COOLDOWN_SEC,
    ) -> None:
        self.state_path = state_path
        self.min_interval_sec = float(min_interval_sec)
        self.waf_cooldown_sec = float(waf_cooldown_sec)
        self.state = self._load()

    def _load(self) -> dict[str, Any]:
        if not self.state_path.exists():
            return {"last_request_at": 0.0, "last_block_at": 0.0, "last_block_msg": ""}
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
            return {
                "last_request_at": float(data.get("last_request_at") or 0),
                "last_block_at": float(data.get("last_block_at") or 0),
                "last_block_msg": str(data.get("last_block_msg") or ""),
            }
        except (OSError, json.JSONDecodeError, TypeError, ValueError):
            return {"last_request_at": 0.0, "last_block_at": 0.0, "last_block_msg": ""}

    def _save(self) -> None:
        """原子写；Windows 上多进程同时写同一 state 会 WinError 32，加重试。"""
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(self.state, ensure_ascii=False, indent=2)
        tmp = self.state_path.with_suffix(".tmp")
        last_err: Exception | None = None
        for attempt in range(10):
            try:
                tmp.write_text(payload, encoding="utf-8")
                os.replace(tmp, self.state_path)
                return
            except OSError as exc:
                last_err = exc
                # WinError 32：文件被另一跑次占用
                time.sleep(0.08 * (attempt + 1))
        try:
            self.state_path.write_text(payload, encoding="utf-8")
        except OSError:
            if last_err:
                raise last_err
            raise

    def _sleep_needed(self, needed: float, reason: str) -> None:
        if needed <= 0:
            return
        print(
            f"[rate] 距上次间隔不足，还需等待 {needed:.1f}s（{reason}）",
            flush=True,
        )
        time.sleep(needed)

    def wait_before_request(self) -> None:
        now = time.time()
        last_req = float(self.state.get("last_request_at") or 0)
        last_block = float(self.state.get("last_block_at") or 0)

        # 1) 普通最小间隔：确认这次距离上次请求够久
        gap_req = now - last_req
        if last_req > 0 and gap_req < self.min_interval_sec:
            self._sleep_needed(
                self.min_interval_sec - gap_req,
                f"min_interval={self.min_interval_sec}s, last_request_ago={gap_req:.1f}s",
            )
            now = time.time()

        # 2) 创宇盾冷却：确认这次距离上次拦截够久（ICP_Query ≈ 5 分钟）
        if last_block > 0:
            gap_block = now - last_block
            if gap_block < self.waf_cooldown_sec:
                msg = self.state.get("last_block_msg") or "创宇盾"
                self._sleep_needed(
                    self.waf_cooldown_sec - gap_block,
                    f"waf_cooldown={self.waf_cooldown_sec}s, last_block_ago={gap_block:.1f}s, msg={msg[:80]}",
                )

    def mark_request(self) -> None:
        self.state["last_request_at"] = time.time()
        self._save()

    def mark_block(self, msg: str) -> None:
        self.state["last_block_at"] = time.time()
        self.state["last_block_msg"] = (msg or "")[:300]
        self.state["last_request_at"] = self.state["last_block_at"]
        self._save()
        print(
            f"[waf] 已记录创宇盾拦截，冷却 {self.waf_cooldown_sec:.0f}s 后才允许下一次请求",
            flush=True,
        )


def raise_if_waf(text: str, prefix: str = "") -> None:
    if looks_like_waf(text):
        raise ChuanyuShieldError(f"{prefix}{text[:400]}")


def assert_ok(payload: dict[str, Any]) -> None:
    code = payload.get("code")
    success = payload.get("success")
    msg = str(payload.get("msg") or payload.get("message") or "")
    blob = json.dumps(payload, ensure_ascii=False)
    if looks_like_waf(msg) or looks_like_waf(blob):
        raise ChuanyuShieldError(f"ICP 查询被创宇盾拦截 code={code} msg={msg}")
    if success is False or (code is not None and code != 200):
        raise RuntimeError(f"ICP 查询失败 code={code} msg={msg}")


def pages_of(payload: dict[str, Any]) -> tuple[int, int, list[dict[str, Any]]]:
    assert_ok(payload)
    params = payload.get("params") or {}
    total = int(params.get("total") or 0)
    pages = int(params.get("pages") or 0)
    lst = params.get("list") or []
    if pages <= 0 and total > 0:
        size = int(params.get("pageSize") or params.get("size") or 26) or 26
        pages = (total + size - 1) // size
    if pages <= 0 and lst:
        pages = 1
    return total, pages, lst


def icpcli_query(
    name: str,
    kind: str,
    page: int,
    size: int,
    icpcli: Path,
    cfg: Path,
) -> dict[str, Any]:
    cmd = [
        str(icpcli),
        "-c",
        str(cfg),
        "query",
        name,
        "-t",
        kind,
        "--page",
        str(page),
        "--size",
        str(size),
    ]
    r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8")
    text = (r.stdout or "").strip() or (r.stderr or "").strip()
    raise_if_waf(text, prefix="icpcli: ")
    if r.returncode != 0:
        # 出口码非 0 也可能是 WAF，再扫一遍 stderr/stdout 拼接
        raise_if_waf(f"{r.stdout}\n{r.stderr}", prefix="icpcli: ")
        raise RuntimeError(f"icpcli exit {r.returncode}: {text[:400]}")
    if not text.startswith("{"):
        raise_if_waf(text, prefix="icpcli non-json: ")
        raise RuntimeError(f"icpcli non-json: {text[:400]}")
    return json.loads(text)


def ymicp_query(name: str, kind: str, page: int, size: int, base: str) -> dict[str, Any]:
    q = urllib.parse.quote(name)
    url = f"{base.rstrip('/')}/query/{kind}?search={q}&pageNum={page}&pageSize={size}"
    req = urllib.request.Request(url, headers={"User-Agent": "step12-auto/1.0"})
    with urllib.request.urlopen(req, timeout=90) as resp:
        raw = resp.read().decode("utf-8", errors="replace")
    raise_if_waf(raw, prefix="ymicp: ")
    return json.loads(raw)


def query_with_gate(
    gate: RateGate,
    engine: str,
    name: str,
    kind: str,
    page: int,
    size: int,
    icpcli: Path,
    cfg: Path,
    ymicp_base: str,
    waf_retries: int,
) -> dict[str, Any]:
    last_err: Exception | None = None
    attempts = max(1, waf_retries + 1)
    for attempt in range(1, attempts + 1):
        gate.wait_before_request()
        gate.mark_request()
        try:
            if engine == "icpcli":
                return icpcli_query(name, kind, page, size, icpcli, cfg)
            return ymicp_query(name, kind, page, size, ymicp_base)
        except ChuanyuShieldError as e:
            last_err = e
            gate.mark_block(str(e))
            if attempt >= attempts:
                break
            # wait_before_request 会按 last_block_at 睡满冷却；这里只提示重试
            print(
                f"[waf] 第 {attempt}/{attempts} 次命中创宇盾，将等待冷却后重试",
                flush=True,
            )
        except urllib.error.HTTPError as e:
            body = ""
            try:
                body = e.read().decode("utf-8", errors="replace")
            except Exception:
                body = str(e)
            if looks_like_waf(body) or looks_like_waf(str(e)):
                last_err = ChuanyuShieldError(body or str(e))
                gate.mark_block(str(last_err))
                if attempt >= attempts:
                    break
                print(
                    f"[waf] 第 {attempt}/{attempts} 次 HTTP 拦截，将等待冷却后重试",
                    flush=True,
                )
                continue
            raise
    assert last_err is not None
    raise last_err


def fetch_all(
    name: str,
    kind: str,
    engine: str,
    size: int,
    gate: RateGate,
    icpcli: Path,
    cfg: Path,
    ymicp_base: str,
    waf_retries: int,
) -> dict[str, Any]:
    first = query_with_gate(
        gate, engine, name, kind, 1, size, icpcli, cfg, ymicp_base, waf_retries
    )
    total, pages, items = pages_of(first)
    all_items = list(items)
    for page in range(2, pages + 1):
        payload = query_with_gate(
            gate, engine, name, kind, page, size, icpcli, cfg, ymicp_base, waf_retries
        )
        _, _, more = pages_of(payload)
        all_items.extend(more)

    seen: set[str] = set()
    uniq: list[dict[str, Any]] = []
    for it in all_items:
        key = (
            it.get("domain")
            or it.get("serviceName")
            or it.get("serviceLicence")
            or json.dumps(it, ensure_ascii=False, sort_keys=True)
        )
        if key in seen:
            continue
        seen.add(key)
        uniq.append(it)
    return {
        "entity": name,
        "type": kind,
        "total_reported": total,
        "pages_reported": pages,
        "fetched": len(uniq),
        "items": uniq,
    }


def extract_roots(web_items: list[dict[str, Any]]) -> list[str]:
    roots: list[str] = []
    seen: set[str] = set()
    for it in web_items:
        d = (it.get("domain") or "").strip().lower()
        if not d or d in seen:
            continue
        seen.add(d)
        roots.append(d)
    return roots


def extract_names(items: list[dict[str, Any]]) -> list[str]:
    names: list[str] = []
    seen: set[str] = set()
    for it in items:
        n = (it.get("serviceName") or "").strip()
        if not n or n in seen:
            continue
        seen.add(n)
        names.append(n)
    return names


def write_outputs(outdir: Path, entity_results: list[dict[str, Any]]) -> None:
    roots: list[str] = []
    apps: list[str] = []
    mapps: list[str] = []
    kapps: list[str] = []
    rows: list[dict[str, str]] = []

    for er in entity_results:
        entity = er["entity"]
        by_type = er["by_type"]
        web = by_type.get("web", {}).get("items") or []
        app = by_type.get("app", {}).get("items") or []
        mapp = by_type.get("mapp", {}).get("items") or []
        kapp = by_type.get("kapp", {}).get("items") or []

        for d in extract_roots(web):
            roots.append(d)
            rows.append(
                {
                    "entity": entity,
                    "asset_type": "root_domain",
                    "value": d,
                    "licence": next(
                        (
                            (x.get("serviceLicence") or x.get("mainLicence") or "")
                            for x in web
                            if (x.get("domain") or "").lower() == d
                        ),
                        "",
                    ),
                }
            )
        for n in extract_names(app):
            apps.append(n)
            rows.append({"entity": entity, "asset_type": "app", "value": n, "licence": ""})
        for n in extract_names(mapp):
            mapps.append(n)
            rows.append(
                {"entity": entity, "asset_type": "miniprogram", "value": n, "licence": ""}
            )
        for n in extract_names(kapp):
            kapps.append(n)
            rows.append({"entity": entity, "asset_type": "quickapp", "value": n, "licence": ""})

    def uniq(seq: list[str]) -> list[str]:
        s: set[str] = set()
        o: list[str] = []
        for x in seq:
            if x in s:
                continue
            s.add(x)
            o.append(x)
        return o

    roots_u, apps_u, mapps_u, kapps_u = uniq(roots), uniq(apps), uniq(mapps), uniq(kapps)
    (outdir / "roots.txt").write_text("\n".join(roots_u) + ("\n" if roots_u else ""), encoding="utf-8")
    (outdir / "apps.txt").write_text("\n".join(apps_u) + ("\n" if apps_u else ""), encoding="utf-8")
    (outdir / "miniprograms.txt").write_text(
        "\n".join(mapps_u) + ("\n" if mapps_u else ""), encoding="utf-8"
    )
    (outdir / "quickapps.txt").write_text(
        "\n".join(kapps_u) + ("\n" if kapps_u else ""), encoding="utf-8"
    )
    (outdir / "raw.json").write_text(
        json.dumps(entity_results, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    with (outdir / "assets.csv").open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["entity", "asset_type", "value", "licence"])
        w.writeheader()
        w.writerows(rows)

    summary = {
        "entities": len(entity_results),
        "root_domains": len(roots_u),
        "apps": len(apps_u),
        "miniprograms": len(mapps_u),
        "quickapps": len(kapps_u),
        "files": [
            "roots.txt",
            "apps.txt",
            "miniprograms.txt",
            "quickapps.txt",
            "assets.csv",
            "raw.json",
        ],
    }
    (outdir / "summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(json.dumps(summary, ensure_ascii=False, indent=2))


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="步骤1-2：主体名单 → ICP 根域名/APP/小程序")
    p.add_argument("-f", "--entities", type=Path, required=True, help="主体全称文件，一行一个")
    p.add_argument("-o", "--outdir", type=Path, default=ROOT / "out", help="输出目录")
    p.add_argument(
        "--engine",
        choices=("icpcli", "ymicp"),
        default="icpcli",
        help="默认 icpcli；ymicp 需先启动 bin/icpApi-rs.exe",
    )
    p.add_argument("--types", default="web,app,mapp", help="逗号分隔：web,app,mapp,kapp")
    p.add_argument("--size", type=int, default=26, help="每页条数，最大 26")
    p.add_argument(
        "--min-interval",
        type=float,
        default=DEFAULT_MIN_INTERVAL_SEC,
        help=f"两次请求最小间隔秒（默认 {DEFAULT_MIN_INTERVAL_SEC}）",
    )
    p.add_argument(
        "--waf-cooldown",
        type=float,
        default=DEFAULT_WAF_COOLDOWN_SEC,
        help=f"创宇盾拦截后冷却秒（默认 {DEFAULT_WAF_COOLDOWN_SEC}，对齐 ICP_Query 约 5 分钟）",
    )
    p.add_argument(
        "--waf-retries",
        type=int,
        default=DEFAULT_WAF_RETRIES,
        help="命中创宇盾后，冷却期满再重试的次数",
    )
    p.add_argument(
        "--state",
        type=Path,
        default=DEFAULT_STATE,
        help="请求/拦截时间戳状态文件，用于确认距上次间隔足够",
    )
    p.add_argument("--icpcli", type=Path, default=DEFAULT_ICPCLI)
    p.add_argument("--config", type=Path, default=DEFAULT_CFG)
    p.add_argument("--ymicp-base", default="http://127.0.0.1:16181")
    p.add_argument("--run-id", default="", help="跑次 ID，结束时写入 PostgreSQL")
    # 兼容旧参数名：映射到 min-interval
    p.add_argument(
        "--delay",
        type=float,
        default=None,
        help=argparse.SUPPRESS,
    )
    return p.parse_args()


def main() -> int:
    args = parse_args()
    if args.delay is not None:
        args.min_interval = args.delay

    entities = load_entities(args.entities)
    if not entities:
        print("主体文件为空", file=sys.stderr)
        return 2
    kinds = [k.strip() for k in args.types.split(",") if k.strip()]
    for k in kinds:
        if k not in TYPES:
            print(f"未知类型: {k}", file=sys.stderr)
            return 2
    if args.engine == "icpcli":
        if not args.icpcli.exists():
            print(f"找不到 icpcli: {args.icpcli}", file=sys.stderr)
            return 2
        if not args.config.exists():
            print(f"找不到配置: {args.config}", file=sys.stderr)
            return 2
    else:
        u = urlparse(args.ymicp_base)
        host = u.hostname or "127.0.0.1"
        port = u.port or 16181
        try:
            with socket.create_connection((host, port), timeout=3):
                pass
        except OSError as e:
            print(
                f"ymicp 未就绪 ({args.ymicp_base}): {e}\n请先运行 bin/icpApi-rs.exe",
                file=sys.stderr,
            )
            return 2

    gate = RateGate(
        state_path=args.state,
        min_interval_sec=max(0.0, args.min_interval),
        waf_cooldown_sec=max(0.0, args.waf_cooldown),
    )
    print(
        f"[rate] min_interval={gate.min_interval_sec}s waf_cooldown={gate.waf_cooldown_sec}s "
        f"state={args.state}",
        flush=True,
    )

    outdir = ensure_outdir(args.outdir)
    results: list[dict[str, Any]] = []
    for i, entity in enumerate(entities, 1):
        print(f"[{i}/{len(entities)}] {entity}", flush=True)
        by_type: dict[str, Any] = {}
        for kind in kinds:
            try:
                by_type[kind] = fetch_all(
                    entity,
                    kind,
                    args.engine,
                    min(max(args.size, 1), 26),
                    gate,
                    args.icpcli,
                    args.config,
                    args.ymicp_base,
                    max(0, args.waf_retries),
                )
                print(
                    f"  {kind}: reported={by_type[kind]['total_reported']} "
                    f"fetched={by_type[kind]['fetched']}",
                    flush=True,
                )
            except (
                ChuanyuShieldError,
                RuntimeError,
                urllib.error.URLError,
                TimeoutError,
                json.JSONDecodeError,
            ) as e:
                by_type[kind] = {
                    "entity": entity,
                    "type": kind,
                    "error": str(e),
                    "error_type": type(e).__name__,
                    "items": [],
                    "total_reported": 0,
                    "pages_reported": 0,
                    "fetched": 0,
                }
                print(f"  {kind}: ERROR {type(e).__name__}: {e}", flush=True)
        results.append({"entity": entity, "by_type": by_type})

    write_outputs(outdir, results)
    from common.persist import finish_collector

    finish_collector("12", outdir, getattr(args, "run_id", "") or "")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
