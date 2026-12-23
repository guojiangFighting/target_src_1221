#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""步骤7：探活后指纹、归类。

流水线:
  urls/hosts → httpx(-td -title -sc -server -json, 限速, HTTP+HTTPS)
            → WAF/泛响应去噪
            → 按 title/tech/正文分桶（主机名关键词仅疑似）
            → 可选 favicon mmh3 归并
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import struct
import subprocess
import sys
import time
from collections import defaultdict
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent
WORKSPACE = ROOT.parent
if str(WORKSPACE) not in sys.path:
    sys.path.insert(0, str(WORKSPACE))
BIN = WORKSPACE / "tools" / "bin"
BUILTIN_FINGER = ROOT / "finger_builtin.json"

from common.bins import which_tool  # noqa: E402
from common.http_classify import (  # noqa: E402
    apply_quality,
    classify_bucket,
    is_confirmed_live,
    is_display_eligible,
    is_waf_or_block,
    mark_catchall,
)

# 归类关键字（title / tech / url）
ADMIN_RE = re.compile(
    r"admin|manage|console|dashboard|jenkins|grafana|kibana|phpmyadmin|nacos|apollo|rancher|k8s|kubernetes",
    re.I,
)
LOGIN_RE = re.compile(r"login|signin|sign-in|auth|sso|oauth|passport|cas\b", re.I)
CMS_TECH = re.compile(
    r"wordpress|drupal|joomla|magento|shopify|typo3|discuz|dedecms|thinkphp|laravel|spring|struts|tomcat|weblogic|jboss|exchange|owa|sharepoint",
    re.I,
)
API_RE = re.compile(r"\bapi\b|graphql|swagger|openapi|/v\d+/", re.I)


def which(name: str) -> Path | None:
    found = which_tool(name, BIN)
    if found and name == "httpx" and "Scripts" in str(found) and "python" in str(found).lower():
        return None
    return found


def run_cmd(cmd: list[str], timeout: int = 600, cwd: Path | None = None) -> tuple[int, str, str]:
    try:
        p = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            stdin=subprocess.DEVNULL,
            cwd=str(cwd) if cwd else None,
        )
        return p.returncode, p.stdout or "", p.stderr or ""
    except FileNotFoundError:
        return 127, "", "not found"
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout or b""
        err = exc.stderr or b""
        if isinstance(out, bytes):
            out = out.decode("utf-8", "replace")
        if isinstance(err, bytes):
            err = err.decode("utf-8", "replace")
        return 124, out or "", (err or "") + "\ntimeout"


def load_targets(path: Path | None, extras: list[str], max_n: int) -> list[str]:
    items: list[str] = []
    if path and path.exists():
        for raw in path.read_text(encoding="utf-8-sig").splitlines():
            s = raw.strip()
            if not s or s.startswith("#"):
                continue
            items.append(s)
    items.extend(extras)
    # normalize: bare host → try https later via httpx scheme probe
    out: list[str] = []
    seen: set[str] = set()
    for s in items:
        if "://" not in s:
            s = s.split("/")[0].split(":")[0]
        key = s.lower().rstrip("/")
        if key and key not in seen:
            seen.add(key)
            out.append(s if "://" in s else s.lower().rstrip("."))
    if max_n > 0:
        out = out[:max_n]
    return out


def ensure_urls(targets: list[str], dual: bool = True) -> list[str]:
    """主机与 URL 均扩成 HTTP+HTTPS 双候选。"""
    from urllib.parse import urlunsplit

    urls: list[str] = []
    for t in targets:
        if re.match(r"^https?://", t, re.I):
            urls.append(t)
            if dual:
                p = urlparse(t)
                other = "http" if (p.scheme or "").lower() == "https" else "https"
                urls.append(urlunsplit((other, p.netloc, p.path or "/", p.query, "")))
        else:
            host = t.split("/")[0]
            urls.append(f"https://{host}")
            if dual:
                urls.append(f"http://{host}")
    return list(dict.fromkeys(urls))


def run_httpx(
    urls: list[str],
    out_jsonl: Path,
    rate: int,
    threads: int,
    screenshot: bool,
    shot_dir: Path | None,
    timeout: int,
    favicon: bool = False,
    include_response: bool = False,
) -> list[dict[str, Any]]:
    httpx = which("httpx")
    if not httpx:
        print("  [httpx] missing", flush=True)
        return []
    if "Scripts" in str(httpx) and "python" in str(httpx).lower():
        alt = which("httpx")
        if alt.exists():
            httpx = alt
        else:
            print("  [httpx] need PD binary, not python httpx", flush=True)
            return []
    infile = out_jsonl.parent / "_httpx_in.txt"
    infile.write_text("\n".join(urls) + "\n", encoding="utf-8")
    cmd = [
        str(httpx),
        "-l",
        str(infile),
        "-silent",
        "-nc",
        "-json",
        "-title",
        "-status-code",
        "-tech-detect",
        "-web-server",
        "-content-length",
        "-follow-redirects",
        "-timeout",
        str(timeout),
        "-retries",
        "1",
        "-rate-limit",
        str(max(5, rate)),
        "-threads",
        str(max(1, threads)),
    ]
    if favicon:
        cmd.append("-favicon")
    if include_response:
        cmd.append("-irr")
    print(
        f"  [httpx] urls={len(urls)} rate={rate} threads={threads} "
        f"favicon={favicon} irr={include_response}",
        flush=True,
    )
    to = max(300, 8 * max(1, len(urls)))
    code, out, err = run_cmd(cmd, timeout=to)
    rows: list[dict[str, Any]] = []
    lines: list[str] = []
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        lines.append(line)
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    out_jsonl.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    if code not in (0, 1) and not rows:
        print(f"  [httpx] exit={code} {err[-200:]}", flush=True)
    return rows


def techs_of(row: dict[str, Any]) -> list[str]:
    t = row.get("tech") or row.get("technologies") or row.get("techs") or []
    if isinstance(t, str):
        return [x.strip() for x in t.split(",") if x.strip()]
    if isinstance(t, list):
        return [str(x) for x in t]
    return []


def favicon_of(row: dict[str, Any]) -> Any:
    for k in ("favicon", "favicon_hash", "favicon-mmh3", "favicon_mmh3"):
        if row.get(k) is not None and row.get(k) != "":
            return row.get(k)
    return None


def classify_row(row: dict[str, Any]) -> dict[str, Any]:
    url = str(row.get("url") or row.get("input") or "")
    title = str(row.get("title") or "")
    status = row.get("status_code") or row.get("status-code") or row.get("status")
    server = str(row.get("webserver") or row.get("server") or "")
    techs = techs_of(row)
    packed = {
        "url": url,
        "title": title,
        "status_code": status,
        "webserver": server,
        "tech": techs,
        "content_length": row.get("content_length") or row.get("content-length"),
        "body": row.get("body") or row.get("raw") or "",
        "failed": bool(row.get("failed")),
    }
    bucket, reasons, confidence = classify_bucket(packed)
    live = is_confirmed_live(packed)
    out = {
        "url": url,
        "status_code": status,
        "title": title,
        "webserver": server,
        "tech": techs,
        "bucket": bucket,
        "reasons": reasons,
        "confidence": confidence,
        "live": live,
        "waf": is_waf_or_block(packed),
        "host": urlparse(url).hostname or "",
        "scheme": urlparse(url).scheme or "",
        "content_length": packed["content_length"],
        "failed": packed["failed"],
        "favicon": favicon_of(row),
        "gap_fill": None,
    }
    return apply_quality(out)


def load_finger_rules(extra: Path | None = None) -> list[dict[str, Any]]:
    """优先 bin/finger.json（完整 EHole 库），否则 finger_builtin.json。"""
    candidates = [
        extra,
        BIN / "finger.json",
        ROOT / "finger.json",
        BUILTIN_FINGER,
    ]
    for p in candidates:
        if not p or not p.exists():
            continue
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            print(f"  [finger] load fail {p}: {exc}", flush=True)
            continue
        rules = data.get("fingerprint") if isinstance(data, dict) else data
        if isinstance(rules, list) and rules:
            print(f"  [finger] rules={len(rules)} from {p.name}", flush=True)
            return [r for r in rules if isinstance(r, dict)]
    return []


def match_finger_rules(
    body: str,
    title: str,
    header: str,
    rules: list[dict[str, Any]],
) -> list[str]:
    hits: list[str] = []
    seen: set[str] = set()
    body_l = body or ""
    title_l = title or ""
    header_l = header or ""
    for rule in rules:
        cms = str(rule.get("cms") or "").strip()
        if not cms or cms in seen:
            continue
        method = str(rule.get("method") or "keyword").lower()
        if method not in ("keyword", "keywords", ""):
            continue
        loc = str(rule.get("location") or "body").lower()
        kws = rule.get("keyword") or rule.get("keywords") or []
        if isinstance(kws, str):
            kws = [kws]
        if not kws:
            continue
        if loc == "title":
            blob = title_l
        elif loc in ("header", "headers"):
            blob = header_l
        else:
            blob = body_l
        try:
            ok = all(str(k) in blob for k in kws if str(k))
        except Exception:  # noqa: BLE001
            ok = False
        if ok:
            seen.add(cms)
            hits.append(cms)
    return hits


def parse_ehole_output(text: str) -> dict[str, list[str]]:
    """解析 ehole 文本/JSON 输出 → url → cms 列表。

    v3 行格式示例: [ url | title | cms | status | length | server ]
    """
    out: dict[str, list[str]] = defaultdict(list)

    def _add(url: str, cms: str) -> None:
        cms = (cms or "").strip()
        if not url or not cms or cms.lower() in ("none", "null", "-", "n/a"):
            return
        out[url].append(cms)

    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            url = str(obj.get("url") or obj.get("Url") or obj.get("target") or "")
            cms = obj.get("cms") or obj.get("CMS") or obj.get("finger") or obj.get("title")
            if url and cms:
                if isinstance(cms, list):
                    for x in cms:
                        _add(url, str(x))
                else:
                    _add(url, str(cms))
            continue
        except json.JSONDecodeError:
            pass
        # [ url | title | cms | status | len | server ]
        m_pipe = re.match(
            r"^\[\s*(https?://[^|\]]+)\s*\|\s*([^|]*)\|\s*([^|]*)\|",
            line,
        )
        if m_pipe:
            _add(m_pipe.group(1).strip(), m_pipe.group(3).strip())
            continue
        # 常见: [cms] url
        m = re.search(r"https?://\S+", line)
        if not m:
            continue
        url = m.group(0).rstrip(",;")
        cms_m = re.search(r"\[([^\]]+)\]", line)
        if cms_m and "http" not in cms_m.group(1).lower():
            _add(url, cms_m.group(1).strip())
    return {k: list(dict.fromkeys(v)) for k, v in out.items()}


def run_ehole_binary(urls: list[str], work: Path) -> dict[str, list[str]]:
    ehole = which("ehole")
    if not ehole or not urls:
        return {}
    # finger.json / config.ini 在 bin/，必须 cwd=BIN
    if not (BIN / "finger.json").exists():
        print("  [ehole] missing bin/finger.json", flush=True)
        return {}
    work.mkdir(parents=True, exist_ok=True)
    infile = work / "_ehole_in.txt"
    infile.write_text("\n".join(urls) + "\n", encoding="utf-8")
    # EHole v3: finger -l ; 部分版本直接 -l
    attempts = [
        [str(ehole), "finger", "-l", str(infile.resolve())],
        [str(ehole), "-l", str(infile.resolve())],
        [str(ehole), "finger", "-f", str(infile.resolve())],
    ]
    for cmd in attempts:
        code, out, err = run_cmd(cmd, timeout=max(120, 20 * len(urls)), cwd=BIN)
        blob = (out or "") + "\n" + (err or "")
        parsed = parse_ehole_output(blob)
        print(f"  [ehole] cmd={' '.join(cmd[1:3])} exit={code} hits={len(parsed)}", flush=True)
        (work / "ehole_raw.txt").write_text(blob, encoding="utf-8")
        if parsed:
            return parsed
        # 有输出但无命中也算引擎可用，避免再试其它 CLI 形态刷屏
        if "https://" in blob or "http://" in blob:
            return {}
    return {}


def gap_fill_unknown(
    classified: list[dict[str, Any]],
    outdir: Path,
    rate: int,
    threads: int,
    timeout: int,
    finger_file: Path | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """仅对 unknown_tech 补指纹：优先 ehole.exe，否则内置/本地 finger.json + httpx -irr。"""
    unknowns = [r for r in classified if r.get("bucket") == "unknown_tech"]
    meta: dict[str, Any] = {
        "enabled": True,
        "unknown_in": len(unknowns),
        "engine": None,
        "hits": 0,
        "details": [],
    }
    if not unknowns:
        meta["engine"] = "skip"
        return classified, meta

    urls = [r["url"] for r in unknowns if r.get("url")]
    work = outdir / "gap_fill"
    work.mkdir(parents=True, exist_ok=True)

    by_url: dict[str, list[str]] = {}
    ehole_hits = run_ehole_binary(urls, work)
    if ehole_hits:
        meta["engine"] = "ehole"
        by_url = ehole_hits
    else:
        meta["engine"] = "builtin_finger+httpx_irr"
        rules = load_finger_rules(finger_file)
        if not rules:
            print("  [gap] no finger rules", flush=True)
            meta["engine"] = "none"
            return classified, meta
        rows = run_httpx(
            urls,
            work / "httpx_irr.jsonl",
            rate=max(5, min(rate, 40)),
            threads=max(1, min(threads, 10)),
            screenshot=False,
            shot_dir=None,
            timeout=timeout,
            favicon=False,
            include_response=True,
        )
        for row in rows:
            url = str(row.get("url") or row.get("input") or "")
            title = str(row.get("title") or "")
            body = str(row.get("body") or row.get("raw") or row.get("response") or "")
            # httpx -irr 可能把完整响应塞进 raw / response / body
            header = ""
            raw = str(row.get("raw") or row.get("response") or "")
            if raw and "\r\n\r\n" in raw:
                header, _, rest = raw.partition("\r\n\r\n")
                if not body:
                    body = rest
            elif raw and "\n\n" in raw:
                header, _, rest = raw.partition("\n\n")
                if not body:
                    body = rest
            if not body and not title:
                # 退路：用 title + tech 字段再匹配
                body = title
            hits = match_finger_rules(body, title, header, rules)
            if hits:
                by_url[url] = hits

    # 写回 classified
    details: list[dict[str, Any]] = []
    url_map = {r["url"]: r for r in classified}
    for url, cms_list in by_url.items():
        r = url_map.get(url)
        if not r:
            # host 级模糊匹配
            host = urlparse(url).hostname or ""
            r = next((x for x in classified if x.get("host") == host and x.get("bucket") == "unknown_tech"), None)
        if not r:
            continue
        old_tech = list(r.get("tech") or [])
        merged = list(dict.fromkeys(old_tech + cms_list))
        r["tech"] = merged
        r["gap_fill"] = {"engine": meta["engine"], "cms": cms_list}
        # 重新分桶：有 tech 则不再 unknown
        fake = {
            "url": r["url"],
            "title": r.get("title"),
            "status_code": r.get("status_code"),
            "webserver": r.get("webserver"),
            "tech": merged,
            "content_length": r.get("content_length"),
            "screenshot_path": r.get("screenshot_path"),
            "favicon": r.get("favicon"),
        }
        re_c = classify_row(fake)
        r["bucket"] = re_c["bucket"] if re_c["bucket"] != "unknown_tech" else "fingerprinted"
        r["reasons"] = list(r.get("reasons") or []) + [f"gap_fill:{meta['engine']}"]
        r["live"] = re_c["live"]
        apply_quality(r)
        details.append({"url": r["url"], "cms": cms_list, "bucket": r["bucket"]})
        print(f"  [gap] {r['url']} → {cms_list}", flush=True)

    meta["hits"] = len(details)
    meta["details"] = details
    (work / "gap_fill.json").write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
    return classified, meta


def favicon_groups_from_rows(classified: list[dict[str, Any]], out_json: Path) -> dict[str, list[str]]:
    """用 httpx -favicon 字段归并（优先于手写拉取）。"""
    groups: dict[str, list[str]] = defaultdict(list)
    items: list[dict[str, Any]] = []
    for r in classified:
        fv = r.get("favicon")
        if fv is None or fv == "":
            continue
        key = str(fv)
        groups[key].append(r["url"])
        items.append({"host": r.get("host"), "url": r.get("url"), "favicon": fv})
    out_json.write_text(
        json.dumps({"source": "httpx_-favicon", "groups": groups, "items": items}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return dict(groups)


def mmh3_favicon(data: bytes) -> int:
    """Shodan-compatible-ish favicon hash: base64 lines + murmur3 32."""
    import base64

    b64 = base64.encodebytes(data)  # noqa: S105 — not a password
    # murmurhash3 32-bit signed (simplified via hashlib is wrong; use struct+pure)
    try:
        import mmh3  # type: ignore

        return mmh3.hash(b64)
    except Exception:
        # fallback: stable non-shodan hash for grouping only
        h = hashlib.md5(b64).digest()
        return struct.unpack("<i", h[:4])[0]


def favicon_group(rows: list[dict[str, Any]], out_json: Path, delay: float = 0.3) -> dict[str, list[str]]:
    """可选：拉 /favicon.ico 做归并（无 mmh3 库则用 md5 分组）。"""
    import urllib.error
    import urllib.request

    groups: dict[str, list[str]] = defaultdict(list)
    meta: list[dict[str, Any]] = []
    hosts_done: set[str] = set()
    for r in rows:
        host = r.get("host") or ""
        url = r.get("url") or ""
        if not host or host in hosts_done:
            continue
        hosts_done.add(host)
        base = f"{urlparse(url).scheme}://{host}"
        fav = base + "/favicon.ico"
        try:
            req = urllib.request.Request(fav, headers={"User-Agent": "step7-collect/1.0"})
            with urllib.request.urlopen(req, timeout=6) as resp:
                data = resp.read(64_000)
            if len(data) < 16:
                continue
            hv = mmh3_favicon(data)
            key = str(hv)
            groups[key].append(url)
            meta.append({"host": host, "url": url, "favicon": fav, "hash": hv, "size": len(data)})
            print(f"  [favicon] {host} hash={hv}", flush=True)
        except Exception as exc:  # noqa: BLE001
            meta.append({"host": host, "error": f"{type(exc).__name__}"})
        if delay:
            time.sleep(delay)
    out_json.write_text(json.dumps({"groups": groups, "items": meta}, ensure_ascii=False, indent=2), encoding="utf-8")
    return dict(groups)


def run_gowitness(urls: list[str], out_dir: Path, threads: int = 4) -> bool:
    gw = which("gowitness")
    if not gw or not urls:
        return False
    out_dir.mkdir(parents=True, exist_ok=True)
    infile = out_dir / "_gw_in.txt"
    infile.write_text("\n".join(urls) + "\n", encoding="utf-8")
    # gowitness v3: scan file
    cmd = [str(gw), "scan", "file", "-f", str(infile), "--screenshot-path", str(out_dir), "--threads", str(threads)]
    code, out, err = run_cmd(cmd, timeout=max(300, 15 * len(urls)))
    print(f"  [gowitness] exit={code}", flush=True)
    if code != 0:
        # older CLI
        cmd2 = [str(gw), "file", "-f", str(infile), "-P", str(out_dir)]
        code2, _, err2 = run_cmd(cmd2, timeout=max(300, 15 * len(urls)))
        print(f"  [gowitness-legacy] exit={code2} {err2[-120:]}", flush=True)
        return code2 == 0
    return True


def write_buckets(outdir: Path, classified: list[dict[str, Any]]) -> dict[str, int]:
    by: dict[str, list[str]] = defaultdict(list)
    for r in classified:
        by[r["bucket"]].append(r["url"])
    counts = {k: len(v) for k, v in by.items()}
    bdir = outdir / "buckets"
    bdir.mkdir(parents=True, exist_ok=True)
    for name, urls in by.items():
        (bdir / f"{name}.txt").write_text("\n".join(urls) + ("\n" if urls else ""), encoding="utf-8")
    live = [r["url"] for r in classified if r.get("live")]
    display = [r["url"] for r in classified if is_display_eligible(r)]
    candidates = [
        r["url"]
        for r in classified
        if (not r.get("live")) and r.get("status_code") and r.get("bucket") not in ("waf", "catchall")
    ]
    https_live = [u for u in live if str(u).startswith("https://")]
    http_live = [u for u in live if str(u).startswith("http://")]
    (outdir / "live_urls.txt").write_text("\n".join(live) + ("\n" if live else ""), encoding="utf-8")
    (outdir / "display_urls.txt").write_text("\n".join(display) + ("\n" if display else ""), encoding="utf-8")
    (outdir / "candidate_urls.txt").write_text(
        "\n".join(candidates) + ("\n" if candidates else ""), encoding="utf-8"
    )
    (outdir / "https_live.txt").write_text(
        "\n".join(https_live) + ("\n" if https_live else ""), encoding="utf-8"
    )
    (outdir / "http_live.txt").write_text(
        "\n".join(http_live) + ("\n" if http_live else ""), encoding="utf-8"
    )
    (outdir / "classify.json").write_text(
        json.dumps(classified, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    return counts


def _httpx_row_count(path: Path) -> int:
    if not path.exists():
        return 0
    n = 0
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.strip():
            n += 1
    return n


def main() -> int:
    ap = argparse.ArgumentParser(description="步骤7：HTTP 探活 + 指纹 + 归类")
    ap.add_argument("-f", "--targets-file", type=Path, help="URL 或主机列表")
    ap.add_argument("-u", "--url", action="append", default=[])
    ap.add_argument("-o", "--outdir", type=Path, required=True)
    ap.add_argument("--max-targets", type=int, default=80)
    ap.add_argument("--rate-limit", type=int, default=40, help="httpx 每秒请求上限")
    ap.add_argument("--threads", type=int, default=20)
    ap.add_argument("--timeout", type=int, default=8)
    ap.add_argument(
        "--favicon-group",
        action="store_true",
        help="favicon 归并：优先 httpx -favicon，失败再手拉 /favicon.ico",
    )
    ap.add_argument(
        "--ehole-gap",
        action="store_true",
        help="仅对 unknown_tech 补指纹（ehole.exe 或内置 finger 规则）",
    )
    ap.add_argument(
        "--finger-file",
        type=Path,
        default=None,
        help="自定义 finger.json（EHole 格式）；默认 bin/finger.json 或 finger_builtin.json",
    )
    ap.add_argument("--no-dual-scheme", action="store_true", help="不自动扩 http+https")
    ap.add_argument("--run-id", default="", help="跑次 ID，结束时写入 PostgreSQL")
    args = ap.parse_args()

    targets = load_targets(args.targets_file, args.url, args.max_targets)
    if not targets:
        print("需要 -f 或 -u", file=sys.stderr)
        return 2

    outdir: Path = args.outdir
    if outdir.exists():
        for leftover in ("screenshots", "screenshots_gowitness"):
            p = outdir / leftover
            if p.exists():
                shutil.rmtree(p, ignore_errors=True)
    outdir.mkdir(parents=True, exist_ok=True)
    urls = ensure_urls(targets, dual=not args.no_dual_scheme)
    if args.max_targets > 0 and len(urls) > args.max_targets * 2:
        urls = urls[: args.max_targets * 2]

    tools = {k: str(which(k)) for k in ("httpx", "ehole")}
    print(f"[step7] targets={len(targets)} urls={len(urls)} tools={tools}", flush=True)

    print("[httpx] probe + tech-detect", flush=True)
    want_favicon = bool(args.favicon_group)
    rows = run_httpx(
        urls,
        outdir / "httpx.jsonl",
        rate=min(150, max(5, args.rate_limit)),
        threads=args.threads,
        screenshot=False,
        shot_dir=None,
        timeout=args.timeout,
        favicon=want_favicon,
    )
    print(f"  [httpx] response_rows={len(rows)}", flush=True)

    classified = [classify_row(r) for r in rows if not r.get("failed")]
    # URL 级去重：同 URL 留一条，优先 https 已在 ensure 中展开
    by_url: dict[str, dict[str, Any]] = {}
    for r in classified:
        key = str(r.get("url") or "").rstrip("/")
        if key and key not in by_url:
            by_url[key] = r
    classified = list(by_url.values()) if by_url else classified
    classified = mark_catchall(classified)
    classified = [apply_quality(r) for r in classified]

    gap_meta: dict[str, Any] = {"enabled": False}
    if args.ehole_gap:
        print("[gap] unknown_tech fingerprint fill", flush=True)
        classified, gap_meta = gap_fill_unknown(
            classified,
            outdir,
            rate=args.rate_limit,
            threads=args.threads,
            timeout=args.timeout,
            finger_file=args.finger_file,
        )

    counts = write_buckets(outdir, classified)
    print(f"  [classify] buckets={counts}", flush=True)

    fav_groups: dict[str, list[str]] = {}
    if args.favicon_group:
        print("[favicon] grouping", flush=True)
        fav_groups = favicon_groups_from_rows(classified, outdir / "favicon_groups.json")
        if not fav_groups:
            print("  [favicon] httpx 字段为空，回退手拉 /favicon.ico", flush=True)
            fav_groups = favicon_group(classified, outdir / "favicon_groups.json")

    confirmed = [r for r in classified if r.get("live")]
    display_n = sum(1 for r in classified if is_display_eligible(r))
    https_live = sum(1 for r in confirmed if str(r.get("url") or "").startswith("https://"))
    http_live = sum(1 for r in confirmed if str(r.get("url") or "").startswith("http://"))
    waf_n = sum(1 for r in classified if r.get("bucket") == "waf")
    catch_n = sum(1 for r in classified if r.get("bucket") == "catchall")
    cand_n = sum(1 for r in classified if r.get("confidence") == "candidate")
    quality_counts: dict[str, int] = {}
    for r in classified:
        qs = str(r.get("quality_state") or "active")
        quality_counts[qs] = quality_counts.get(qs, 0) + 1
    httpx_rows = _httpx_row_count(outdir / "httpx.jsonl")
    summary = {
        "step": "7",
        "status": "ok",
        "strategy": "httpx dual-scheme → WAF/catchall filter → classify → site quality",
        "targets_in": len(targets),
        "urls_probed": len(urls),
        "httpx_rows": httpx_rows,
        "classified": len(classified),
        "live": len(confirmed),
        "display_eligible": display_n,
        "quality_counts": quality_counts,
        "https_live": https_live,
        "http_live": http_live,
        "waf": waf_n,
        "catchall": catch_n,
        "candidates": cand_n,
        "bucket_counts": counts,
        "favicon_groups": len(fav_groups),
        "gap_fill": gap_meta,
        "rate_limit": args.rate_limit,
        "notes": [
            "指纹主干只用 httpx -tech-detect",
            "WAF/409/Cloudflare 拦截页、404、软404标题和默认欢迎页不算 confirmed live",
            "主表默认只展示 display_eligible：active / restricted / spa_shell / transient_block",
            "主机名关键词只产生 admin_candidate / login_candidate",
            "EHole/内置规则仅对 unknown_tech 桶补扫（--ehole-gap）",
        ],
        "tools": tools,
        "outputs": {
            "httpx": str(outdir / "httpx.jsonl"),
            "classify": str(outdir / "classify.json"),
            "live_urls": str(outdir / "live_urls.txt"),
            "display_urls": str(outdir / "display_urls.txt"),
            "https_live": str(outdir / "https_live.txt"),
            "http_live": str(outdir / "http_live.txt"),
            "buckets": str(outdir / "buckets"),
            "gap_fill": str(outdir / "gap_fill" / "gap_fill.json") if args.ehole_gap else None,
            "favicon": str(outdir / "favicon_groups.json") if args.favicon_group else None,
        },
    }
    live_file_n = len(
        [ln for ln in (outdir / "live_urls.txt").read_text(encoding="utf-8").splitlines() if ln.strip()]
    ) if (outdir / "live_urls.txt").exists() else 0
    classify_file = json.loads((outdir / "classify.json").read_text(encoding="utf-8"))
    checks = {
        "classify_eq_summary": len(classify_file) == summary["classified"],
        "live_eq_summary": live_file_n == summary["live"],
        "https_http_eq_live": summary["https_live"] + summary["http_live"] == summary["live"],
        "targets_le_max": args.max_targets <= 0 or len(targets) <= args.max_targets,
    }
    summary["consistency"] = checks
    if not all(checks.values()):
        summary["status"] = "failed"
        print(f"  [consistency] FAIL {checks}", flush=True)
    (outdir / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(
        json.dumps(
            {
                "live": summary["live"],
                "display_eligible": display_n,
                "https_live": https_live,
                "http_live": http_live,
                "classified": len(classified),
                "buckets": counts,
                "gap_hits": gap_meta.get("hits"),
                "favicon_groups": len(fav_groups),
                "consistency": checks,
                "outdir": str(outdir),
            },
            ensure_ascii=False,
        )
    )
    from common.persist import finish_collector

    finish_collector("7", outdir, getattr(args, "run_id", "") or "")
    return 0 if summary["status"] == "ok" else 4


if __name__ == "__main__":
    raise SystemExit(main())
