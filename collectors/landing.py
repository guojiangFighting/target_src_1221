#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""步骤6：IP、CDN、网段、端口。

启发式（来自 100 仓调研 IDEAS_RATE_CDN.md）:
  1) 被动优先 / 默认可关主动扫 — 降频、降误伤
  2) CDN 多信号分级 — cdncheck 未命中 ≠ 真实源站
  3) 候选须校验（TLS SAN / Host）才升 verified_origin
  4) 只对候选/已验证源站慢扫与扩 C 段
  5) 真实 IP 反查（InternetDB/TLS SAN/PTR）→ 同根域回灌

用法:
  python step6_collect.py -f hosts.txt -o out                      # classify
  python step6_collect.py -f hosts.txt -o out --profile gentle     # +被动端口+源站校验+反查
  python step6_collect.py -f hosts.txt -o out --profile standard   # +限速主动扫
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
WORKSPACE = ROOT.parent
if str(WORKSPACE) not in sys.path:
    sys.path.insert(0, str(WORKSPACE))
BIN = WORKSPACE / "tools" / "bin"

try:
    from common.netguard import doh_resolve_hosts, fake_ip_ratio, is_untrusted_ip
except Exception:  # noqa: BLE001
    doh_resolve_hosts = None  # type: ignore[assignment]
    fake_ip_ratio = None  # type: ignore[assignment]
    is_untrusted_ip = None  # type: ignore[assignment]

try:
    from common.ip2host import (
        infer_roots,
        run_ip2host,
        tls_san_probe as shared_tls_san_probe,
        write_ip2host_outputs,
    )
except Exception:  # noqa: BLE001
    infer_roots = None  # type: ignore[assignment]
    run_ip2host = None  # type: ignore[assignment]
    shared_tls_san_probe = None  # type: ignore[assignment]
    write_ip2host_outputs = None  # type: ignore[assignment]

try:
    from common.host_ports import load_host_ports, urls_for_host_ports
except Exception:  # noqa: BLE001
    load_host_ports = None  # type: ignore[assignment]
    urls_for_host_ports = None  # type: ignore[assignment]

# CNAME 里常见 CDN/云加速关键字（cdncheck 漏标时的补充信号）
CDN_CNAME_HINTS = (
    "cloudflare",
    "cloudfront",
    "akamai",
    "akamaiedge",
    "edgekey",
    "edgesuite",
    "fastly",
    "cdn",
    "kunlun",
    "wscdns",
    "wscloudcdn",
    "cdngslb",
    "alicdn",
    "aliyuncs",
    "qiniudns",
    "qiniucdn",
    "myqcloud",
    "tencentcdn",
    "cdntip",
    "bdydns",
    "bcebos",
    "msecnd",
    "azureedge",
    "trafficmanager",
    "hwcdn",
    "cdn.cloudflare",
    "incapdns",
    "stackpath",
    "cdn77",
    "cachefly",
)


def which(name: str) -> Path | None:
    from common.bins import which_tool

    found = which_tool(name, BIN)
    if found and name == "httpx" and "Scripts" in str(found) and "python" in str(found).lower():
        found = None
    if found:
        return found
    if name == "httpx":
        p = shutil.which("httpx")
        return Path(p) if p else None
    return None


def run_cmd(cmd: list[str], timeout: int = 600) -> tuple[int, str, str]:
    try:
        p = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            stdin=subprocess.DEVNULL,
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


def load_hosts(path: Path | None, domains: list[str]) -> list[str]:
    items: list[str] = []
    if path and path.exists():
        for raw in path.read_text(encoding="utf-8-sig").splitlines():
            s = raw.strip()
            if s and not s.startswith("#"):
                s = re.sub(r"^https?://", "", s, flags=re.I).split("/")[0].split(":")[0]
                items.append(s.lower().rstrip("."))
    for d in domains:
        items.append(d.lower().rstrip("."))
    seen: set[str] = set()
    out: list[str] = []
    for h in items:
        if h and h not in seen:
            seen.add(h)
            out.append(h)
    return out


def is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def is_fake_or_private(ip: str) -> bool:
    if is_untrusted_ip is not None:
        return bool(is_untrusted_ip(ip))
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True
    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return True
    # Clash/V2Ray fake-ip 常用段
    if ip.startswith("198.18.") or ip.startswith("198.19."):
        return True
    return False


def run_dnsx(hosts: list[str], out_jsonl: Path, resolvers: str | None = None) -> list[dict[str, Any]]:
    dnsx = which("dnsx")
    meta_hosts = [h for h in hosts if not is_ip(h)]
    ip_only = [h for h in hosts if is_ip(h)]
    rows: list[dict[str, Any]] = []
    if not dnsx or not meta_hosts:
        for ip in ip_only:
            rows.append({"host": ip, "a": [ip]})
        return rows
    infile = out_jsonl.parent / "_dnsx_in.txt"
    infile.write_text("\n".join(meta_hosts) + "\n", encoding="utf-8")
    cmd = [
        str(dnsx),
        "-l",
        str(infile),
        "-a",
        "-aaaa",
        "-cname",
        "-resp",
        "-json",
        "-silent",
        "-nc",
    ]
    if resolvers:
        cmd += ["-r", resolvers]
    code, out, err = run_cmd(cmd, timeout=300)
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    out_jsonl.write_text(
        "\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + ("\n" if rows else ""),
        encoding="utf-8",
    )
    for ip in ip_only:
        rows.append({"host": ip, "a": [ip]})
    if code not in (0, 1) and not rows:
        print(f"  [dnsx] exit={code} {err[-200:]}", flush=True)
    return rows


def extract_cnames(row: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for key in ("cname", "cn", "all"):
        v = row.get(key)
        if isinstance(v, list):
            for x in v:
                s = str(x).lower().rstrip(".")
                if s and not is_ip(s) and re.search(r"[a-z]", s):
                    # filter raw DNS lines
                    if "IN" in s and "\t" in s:
                        continue
                    out.append(s)
        elif isinstance(v, str):
            s = v.lower().rstrip(".")
            if s and not is_ip(s):
                out.append(s)
    # dnsx raw sometimes embeds cname in "all"
    raw = row.get("raw") or row.get("all")
    if isinstance(raw, list):
        for line in raw:
            m = re.search(r"\bIN\s+CNAME\s+(\S+)", str(line), re.I)
            if m:
                out.append(m.group(1).lower().rstrip("."))
    return list(dict.fromkeys(out))


def ips_and_meta_from_dnsx(
    rows: list[dict[str, Any]],
) -> tuple[dict[str, set[str]], dict[str, set[str]], dict[str, list[str]]]:
    """Returns ip->hosts, host->ips, host->cnames."""
    ip_hosts: dict[str, set[str]] = defaultdict(set)
    host_ips: dict[str, set[str]] = defaultdict(set)
    host_cnames: dict[str, list[str]] = {}
    for r in rows:
        host = (r.get("host") or r.get("hostname") or "").lower().rstrip(".")
        cnames = extract_cnames(r)
        if host:
            host_cnames[host] = cnames
        addrs: list[str] = []
        for key in ("a", "aaaa"):
            v = r.get(key)
            if isinstance(v, list):
                addrs.extend(str(x).strip().strip("[]") for x in v)
            elif isinstance(v, str):
                addrs.append(v.strip().strip("[]"))
        if not addrs and is_ip(host):
            addrs = [host]
        for a in addrs:
            if is_ip(a):
                ip_hosts[a].add(host or a)
                if host:
                    host_ips[host].add(a)
    return ip_hosts, host_ips, host_cnames


def run_cdncheck(ips: list[str], out_jsonl: Path) -> dict[str, dict[str, Any]]:
    cdncheck = which("cdncheck")
    result: dict[str, dict[str, Any]] = {ip: {"ip": ip, "cdn": False} for ip in ips}
    if not cdncheck or not ips:
        return result
    infile = out_jsonl.parent / "_cdn_in.txt"
    infile.write_text("\n".join(ips) + "\n", encoding="utf-8")
    cmd = [str(cdncheck), "-i", str(infile), "-j", "-silent"]
    code, out, err = run_cmd(cmd, timeout=180)
    if code != 0 and not out:
        cmd = [str(cdncheck), "-i", str(infile), "-silent"]
        code, out, err = run_cmd(cmd, timeout=180)
    lines_out: list[str] = []
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        lines_out.append(line)
        try:
            j = json.loads(line)
            ip = str(j.get("ip") or j.get("host") or j.get("input") or "")
            if not ip:
                continue
            cdn = bool(j.get("cdn") or j.get("waf") or j.get("cloud"))
            result[ip] = {
                "ip": ip,
                "cdn": cdn,
                "cdn_name": j.get("cdn_name") or j.get("waf_name") or j.get("cloud_name"),
                "raw": j,
            }
        except json.JSONDecodeError:
            m = re.match(r"^(\S+)", line)
            if m and is_ip(m.group(1)):
                ip = m.group(1)
                cdn = "[" in line or "cdn" in line.lower()
                result[ip] = {"ip": ip, "cdn": cdn, "line": line}
    out_jsonl.write_text("\n".join(lines_out) + ("\n" if lines_out else ""), encoding="utf-8")
    return result


def cname_looks_cdn(cnames: list[str]) -> str | None:
    for cn in cnames:
        low = cn.lower()
        for hint in CDN_CNAME_HINTS:
            if hint in low:
                return hint
    return None


def classify_ips(
    ips: list[str],
    ip_hosts: dict[str, set[str]],
    host_cnames: dict[str, list[str]],
    cdn_map: dict[str, dict[str, Any]],
    shared_threshold: int,
) -> list[dict[str, Any]]:
    """多信号分级，避免「cdncheck 未命中 = 真实 IP」。"""
    rows: list[dict[str, Any]] = []
    for ip in ips:
        hosts = sorted(ip_hosts.get(ip, []))
        reasons: list[str] = []
        conf = "candidate_origin"
        cc = cdn_map.get(ip) or {}
        if is_fake_or_private(ip):
            conf = "untrusted"
            reasons.append("fake_or_private")
        if cc.get("cdn"):
            conf = "cdn_confirmed"
            reasons.append(f"cdncheck:{cc.get('cdn_name') or 'yes'}")
        # CNAME 线索：解析到该 IP 的任一主机
        hit_hint = None
        for h in hosts:
            hint = cname_looks_cdn(host_cnames.get(h, []))
            if hint:
                hit_hint = hint
                break
        if hit_hint:
            reasons.append(f"cname:{hit_hint}")
            if conf == "candidate_origin":
                conf = "cdn_suspect"
            elif conf == "untrusted":
                pass
        # 大量主机共用同一 IP → 更像 CDN/SLB，不能当源站扫 C 段
        if len(hosts) >= shared_threshold:
            reasons.append(f"shared_hosts:{len(hosts)}>={shared_threshold}")
            if conf == "candidate_origin":
                conf = "cdn_suspect"
        rows.append(
            {
                "ip": ip,
                "confidence": conf,
                "reasons": reasons,
                "hosts": hosts,
                "host_count": len(hosts),
                "c24": c_class_net(ip),
                "cdncheck": bool(cc.get("cdn")),
                "cdn_name": cc.get("cdn_name"),
            }
        )
    return rows


def c_class_net(ip: str) -> str | None:
    try:
        addr = ipaddress.ip_address(ip)
        if addr.version != 4:
            return None
        parts = ip.split(".")
        return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
    except ValueError:
        return None


def run_naabu(
    ips: list[str],
    ports: str,
    out_file: Path,
    rate: int,
    host_delay: float,
) -> list[str]:
    naabu = which("naabu")
    if not naabu or not ips:
        return []
    hits: list[str] = []
    # 逐 IP 或小批，避免一次打爆
    batch_size = 1
    for i in range(0, len(ips), batch_size):
        batch = ips[i : i + batch_size]
        infile = out_file.parent / "_naabu_in.txt"
        infile.write_text("\n".join(batch) + "\n", encoding="utf-8")
        cmd = [
            str(naabu),
            "-l",
            str(infile),
            "-silent",
            "-nc",
            "-rate",
            str(max(10, rate)),
        ]
        if ports.lower() == "full":
            print("  [naabu] refuse full port sweep; use --top-ports N or -p list", flush=True)
            continue
        elif ports.isdigit():
            cmd += ["-top-ports", ports]
        else:
            cmd += ["-p", ports]
        code, out, err = run_cmd(cmd, timeout=300)
        for ln in out.splitlines():
            if ln.strip():
                hits.append(ln.strip())
        if host_delay > 0 and i + batch_size < len(ips):
            time.sleep(host_delay)
        if code not in (0, 1) and not out:
            print(f"  [naabu] exit={code} {err[-160:]}", flush=True)
    hits = list(dict.fromkeys(hits))
    out_file.write_text("\n".join(hits) + ("\n" if hits else ""), encoding="utf-8")
    return hits


def run_nmap_slow(
    ips: list[str],
    top: int,
    out_file: Path,
    timing: str,
    max_rate: int,
    host_delay: float,
    batch_size: int,
) -> list[str]:
    """限速 nmap：小批次、低 timing、max-rate、主机间隔。"""
    nmap = which("nmap")
    if not nmap or not ips:
        return []
    hits: list[str] = []
    batch_size = max(1, batch_size)
    timing = timing if timing in {"T0", "T1", "T2", "T3", "T4", "T5"} else "T2"
    for i in range(0, len(ips), batch_size):
        batch = ips[i : i + batch_size]
        cmd = [
            str(nmap),
            "-n",
            "-Pn",
            "--open",
            "--top-ports",
            str(top),
            f"-{timing}",
            "--max-rate",
            str(max(5, max_rate)),
            "--unprivileged",
            "-oG",
            "-",
            *batch,
        ]
        print(
            f"  [nmap] batch {i // batch_size + 1}/{(len(ips) + batch_size - 1) // batch_size} "
            f"hosts={batch} {timing} max-rate={max_rate}",
            flush=True,
        )
        code, out, err = run_cmd(cmd, timeout=max(120, 60 * len(batch)))
        if code != 0 and "QUITTING" in (err or ""):
            print(f"  [nmap] err={err[:200]}", flush=True)
        for line in out.splitlines():
            if not line.startswith("Host:"):
                continue
            m = re.search(r"Host:\s+(\S+)", line)
            if not m:
                continue
            ip = m.group(1)
            ports_part = line.split("Ports:")[-1] if "Ports:" in line else ""
            for pm in re.finditer(r"(\d+)/open/", ports_part):
                hits.append(f"{ip}:{pm.group(1)}")
        if host_delay > 0 and i + batch_size < len(ips):
            time.sleep(host_delay)
    hits = list(dict.fromkeys(hits))
    out_file.write_text("\n".join(hits) + ("\n" if hits else ""), encoding="utf-8")
    return hits


def run_httpx_targets(targets: list[str], out_jsonl: Path) -> list[str]:
    httpx = which("httpx")
    if not httpx or not targets:
        return []
    if "Scripts" in str(httpx) and "python" in str(httpx).lower():
        alt = which("httpx")
        if alt.exists():
            httpx = alt
        else:
            print("  [httpx] PD binary missing; skip", flush=True)
            return []
    infile = out_jsonl.parent / "_httpx_in.txt"
    infile.write_text("\n".join(targets) + "\n", encoding="utf-8")
    cmd = [
        str(httpx),
        "-l",
        str(infile),
        "-silent",
        "-nc",
        "-timeout",
        "5",
        "-retries",
        "1",
        "-rate-limit",
        "20",
        "-json",
    ]
    code, out, err = run_cmd(cmd, timeout=300)
    urls: list[str] = []
    lines: list[str] = []
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        lines.append(line)
        try:
            j = json.loads(line)
            u = j.get("url") or j.get("input")
            if u:
                urls.append(str(u))
        except json.JSONDecodeError:
            if line.startswith("http"):
                urls.append(line)
    out_jsonl.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return list(dict.fromkeys(urls))


def _pdcp_key() -> str:
    return (os.environ.get("PDCP_API_KEY") or "").strip()


def _seed_ip(seed: str) -> str | None:
    if is_ip(seed):
        ip = seed
    else:
        ip = ""
        if doh_resolve_hosts is not None:
            try:
                rows = doh_resolve_hosts([seed])
            except Exception:  # noqa: BLE001
                rows = []
            for row in rows or []:
                for cand in row.get("a") or row.get("A") or []:
                    if cand and (is_untrusted_ip is None or not is_untrusted_ip(str(cand))):
                        ip = str(cand)
                        break
                if ip:
                    break
        if not ip:
            try:
                ip = socket.gethostbyname(seed)
            except OSError:
                return None
    if is_untrusted_ip is not None and is_untrusted_ip(ip):
        return None
    return ip


def ripestat_prefix(seed: str) -> str | None:
    ip = _seed_ip(seed)
    if not ip:
        return None
    url = "https://stat.ripe.net/data/network-info/data.json?" + urllib.parse.urlencode({"resource": ip})
    req = urllib.request.Request(url, headers={"User-Agent": "src-targetsGet-step6/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            payload = json.loads(resp.read().decode("utf-8", "replace"))
    except Exception:  # noqa: BLE001
        return None
    prefix = str(((payload or {}).get("data") or {}).get("prefix") or "").strip()
    return prefix or None


def run_asnmap(seeds: list[str], out_file: Path) -> list[str]:
    if not seeds:
        return []
    cidrs: list[str] = []
    asnmap = which("asnmap")
    use_asnmap = bool(asnmap and _pdcp_key())
    if asnmap and not use_asnmap:
        print("  [asnmap] 未配置 PDCP_API_KEY，改用 RIPEstat 取前缀", flush=True)
    for s in seeds[:10]:
        got = False
        if use_asnmap:
            cmd = [str(asnmap), "-i" if is_ip(s) else "-d", s, "-silent"]
            code, out, err = run_cmd(cmd, timeout=120)
            blob = f"{out}\n{err}"
            if "PDCP" in blob or "api key" in blob.lower():
                print(f"  [asnmap] {blob.strip()[:160]}", flush=True)
                use_asnmap = False
            else:
                for line in out.splitlines():
                    t = line.strip()
                    if t and ("/" in t or is_ip(t)):
                        cidrs.append(t)
                        got = True
            time.sleep(1.0)
        if not got:
            prefix = ripestat_prefix(s)
            if prefix:
                cidrs.append(prefix)
                print(f"  [ripestat] {s} -> {prefix}", flush=True)
    cidrs = list(dict.fromkeys(cidrs))
    out_file.write_text("\n".join(cidrs) + ("\n" if cidrs else ""), encoding="utf-8")
    return cidrs


def apply_profile(args: argparse.Namespace) -> None:
    """启发式档位：classify=只分级；gentle=被动+校验+反查；standard=再加慢扫。"""
    profile = (args.profile or "classify").lower()
    if profile == "gentle":
        args.passive_ports = True
        args.verify_origin = True
        args.ip2host = True
        if not args.scan_ports:
            args.max_rate = min(args.max_rate, 20)
            args.host_delay = max(args.host_delay, 3.0)
    elif profile == "standard":
        args.passive_ports = True
        args.verify_origin = True
        args.ip2host = True
        args.scan_ports = True
        args.max_rate = min(args.max_rate, 30)
        args.host_delay = max(args.host_delay, 3.0)
        args.nmap_timing = args.nmap_timing or "T2"
        if str(args.top_ports) == "20" or not args.top_ports:
            args.top_ports = "20"
    # classify: 保持默认（不扫、不强制被动）
    # 硬顶：防止误把 rate 拉爆
    args.max_rate = max(5, min(int(args.max_rate), 100))
    args.batch_size = max(1, min(int(args.batch_size), 5))
    if str(args.top_ports).isdigit():
        args.top_ports = str(max(1, min(int(args.top_ports), 100)))
    args.ip2host_max_ips = max(5, min(int(getattr(args, "ip2host_max_ips", 40) or 40), 80))


def tls_san_probe(ip: str, host: str, timeout: float = 4.0) -> dict[str, Any]:
    """对候选 IP 做 TLS(SNI=host)，看证书是否覆盖该主机 — CloudFlair/Revelar 共识的轻量版。"""
    if shared_tls_san_probe is not None:
        return shared_tls_san_probe(ip, host, timeout=timeout)
    # 极端情况下 common.ip2host 不可用时的兜底（仍用 DER）
    out: dict[str, Any] = {"ip": ip, "host": host, "ok": False, "sans": [], "error": None}
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((ip, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                der = ssock.getpeercert(binary_form=True)
        if not der:
            out["error"] = "empty_der"
            return out
        out["error"] = "der_parser_unavailable"
    except Exception as exc:  # noqa: BLE001 — 探测失败很常见
        out["error"] = f"{type(exc).__name__}: {exc}"[:160]
    return out


def verify_origin_candidates(
    classified: list[dict[str, Any]],
    delay: float = 0.8,
    max_probe: int = 40,
    extra_hosts: dict[str, list[str]] | None = None,
) -> list[dict[str, Any]]:
    """仅对 candidate_origin 做校验；命中则升为 verified_origin。

    SNI 主机来源：dnsx 关联主机名 ∪ InternetDB hostnames（IP 直输时的启发式）。
    """
    probes: list[dict[str, Any]] = []
    n = 0
    extra_hosts = extra_hosts or {}
    for row in classified:
        if row.get("confidence") != "candidate_origin":
            continue
        ip = row["ip"]
        hosts = [h for h in row.get("hosts") or [] if h and not is_ip(h)]
        for h in extra_hosts.get(ip) or []:
            if h and not is_ip(h) and h not in hosts:
                hosts.append(h)
        if not hosts:
            continue
        if n >= max_probe:
            break
        # 尝试最多 2 个主机名，避免拖太久
        matched = False
        last: dict[str, Any] | None = None
        for host in hosts[:2]:
            print(f"  [verify] {ip} SNI={host}", flush=True)
            result = tls_san_probe(ip, host)
            probes.append(result)
            last = result
            n += 1
            if result.get("ok"):
                row["confidence"] = "verified_origin"
                row.setdefault("reasons", []).append("tls_san_match")
                row["origin_verify"] = result
                matched = True
                break
            if delay > 0:
                time.sleep(delay)
        if not matched and last is not None:
            row.setdefault("reasons", []).append("verify_no_san_match")
            row["origin_verify"] = last
        elif matched and delay > 0:
            time.sleep(delay)
    return probes


def passive_ports_internetdb(
    ips: list[str],
    out_jsonl: Path,
    delay: float = 1.0,
    max_ips: int = 50,
) -> tuple[list[str], dict[str, list[str]]]:
    """被动端口：Shodan InternetDB（无需 key）— reconftw/naabu passive 思路。

    同时返回 ip→hostnames，供后续 TLS 校验当 SNI 启发式。
    """
    hits: list[str] = []
    host_hints: dict[str, list[str]] = {}
    lines: list[str] = []
    for ip in ips[:max_ips]:
        url = f"https://internetdb.shodan.io/{ip}"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "step6-collect/1.0"})
            with urllib.request.urlopen(req, timeout=8) as resp:
                body = resp.read().decode("utf-8", "replace")
            j = json.loads(body)
            ports = j.get("ports") or []
            hns = [str(h).lower().rstrip(".") for h in (j.get("hostnames") or []) if h]
            host_hints[ip] = hns
            lines.append(
                json.dumps(
                    {"ip": ip, "ports": ports, "cpes": j.get("cpes"), "hostnames": hns},
                    ensure_ascii=False,
                )
            )
            for p in ports:
                hits.append(f"{ip}:{p}")
            print(
                f"  [passive] {ip} ports={ports[:12]}{'...' if len(ports) > 12 else ''} "
                f"hosts={hns[:3]}",
                flush=True,
            )
        except urllib.error.HTTPError as e:
            if e.code == 404:
                lines.append(json.dumps({"ip": ip, "ports": [], "note": "not_indexed"}, ensure_ascii=False))
            else:
                lines.append(json.dumps({"ip": ip, "error": f"HTTP {e.code}"}, ensure_ascii=False))
                print(f"  [passive] {ip} HTTP {e.code}", flush=True)
        except Exception as exc:  # noqa: BLE001
            lines.append(json.dumps({"ip": ip, "error": str(exc)[:120]}, ensure_ascii=False))
            print(f"  [passive] {ip} err={type(exc).__name__}", flush=True)
        if delay > 0:
            time.sleep(delay)
    out_jsonl.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return list(dict.fromkeys(hits)), host_hints


def write_grade_outputs(
    outdir: Path,
    classified: list[dict[str, Any]],
) -> tuple[dict[str, list[str]], list[str]]:
    by_conf: dict[str, list[str]] = defaultdict(list)
    for row in classified:
        by_conf[row["confidence"]].append(row["ip"])
    buckets = {
        "cdn_confirmed": sorted(by_conf.get("cdn_confirmed", [])),
        "cdn_suspect": sorted(by_conf.get("cdn_suspect", [])),
        "candidate_origin": sorted(by_conf.get("candidate_origin", [])),
        "verified_origin": sorted(by_conf.get("verified_origin", [])),
        "untrusted": sorted(by_conf.get("untrusted", [])),
    }
    for name, lst in buckets.items():
        (outdir / f"ips_{name}.txt").write_text(
            "\n".join(lst) + ("\n" if lst else ""), encoding="utf-8"
        )
    cdn_all = sorted(set(buckets["cdn_confirmed"]) | set(buckets["cdn_suspect"]))
    # ips_real = 已验证 ∪ 候选（仍非 CDN）；verified 优先列出
    real = buckets["verified_origin"] + [
        ip for ip in buckets["candidate_origin"] if ip not in set(buckets["verified_origin"])
    ]
    (outdir / "ips_cdn.txt").write_text("\n".join(cdn_all) + ("\n" if cdn_all else ""), encoding="utf-8")
    (outdir / "ips_real.txt").write_text("\n".join(real) + ("\n" if real else ""), encoding="utf-8")
    # C 段：verified 优先，否则 candidate；禁止 CDN
    seed_for_net = buckets["verified_origin"] or buckets["candidate_origin"]
    nets = sorted({n for ip in seed_for_net if (n := c_class_net(ip))})
    (outdir / "nets_c_real.txt").write_text("\n".join(nets) + ("\n" if nets else ""), encoding="utf-8")
    (outdir / "ip_classify.json").write_text(
        json.dumps(classified, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    return buckets, nets


def main() -> int:
    ap = argparse.ArgumentParser(
        description="步骤6：启发式 IP/CDN 分级 + 被动/校验 + 可选限速端口"
    )
    ap.add_argument("-d", "--domain", action="append", default=[])
    ap.add_argument("-f", "--hosts-file", type=Path)
    ap.add_argument("-o", "--outdir", type=Path, required=True)
    ap.add_argument(
        "--profile",
        choices=("classify", "gentle", "standard"),
        default="classify",
        help="classify=只分级；gentle=+被动端口+源站校验；standard=再加慢扫",
    )
    ap.add_argument(
        "--scan-ports",
        action="store_true",
        help="显式开启主动端口扫描（默认关闭）",
    )
    ap.add_argument(
        "--passive-ports",
        action="store_true",
        help="对候选 IP 查 InternetDB 被动端口（不发 SYN）",
    )
    ap.add_argument(
        "--verify-origin",
        action="store_true",
        help="对 candidate_origin 做 TLS SAN 校验，命中升 verified_origin",
    )
    ap.add_argument(
        "--ip2host",
        action="store_true",
        help="对 verified/candidate IP 反查域名（InternetDB/TLS/PTR）并同根域回灌",
    )
    ap.add_argument(
        "--no-ip2host",
        action="store_true",
        help="关闭 IP 反查（覆盖 gentle/standard 默认开启）",
    )
    ap.add_argument(
        "--roots-file",
        type=Path,
        help="已知根域文件，用于反查归属过滤；缺省则从输入主机推断",
    )
    ap.add_argument(
        "--ip2host-max-ips",
        type=int,
        default=40,
        help="反查最多探测的真实 IP 数（硬顶 80）",
    )
    ap.add_argument(
        "--top-ports",
        default="20",
        help="主动扫描 top-ports（默认 20，硬顶 100）",
    )
    ap.add_argument("--httpx", action="store_true")
    ap.add_argument("--asn", action="store_true")
    ap.add_argument(
        "--scan-cdn",
        action="store_true",
        help="危险：也对 cdn_confirmed 扫端口（默认否）",
    )
    ap.add_argument(
        "--scan-suspect",
        action="store_true",
        help="也对 cdn_suspect 扫端口（默认只扫 verified/candidate）",
    )
    ap.add_argument("--max-hosts", type=int, default=200)
    ap.add_argument(
        "--shared-threshold",
        type=int,
        default=8,
        help="同 IP 主机数 ≥ 此值标为 cdn_suspect",
    )
    ap.add_argument("--nmap-timing", default="T2", help="nmap timing，默认 T2")
    ap.add_argument("--max-rate", type=int, default=30, help="包速率上限（硬顶 100）")
    ap.add_argument("--host-delay", type=float, default=3.0, help="两批扫描间隔秒")
    ap.add_argument("--batch-size", type=int, default=1, help="每批主机数")
    ap.add_argument(
        "--resolvers",
        default="8.8.8.8,1.1.1.1,114.114.114.114",
        help="dnsx -r；system=系统解析",
    )
    ap.add_argument(
        "--dnsx-jsonl",
        type=Path,
        help="跳过 dnsx，直接使用已有解析 JSONL（用于 DoH 等绕过 fake-ip）",
    )
    ap.add_argument(
        "--extra-ips-file",
        type=Path,
        help="测绘等旁路得到的 IP，并入分级与反查（仍走 CDN/假 IP 过滤）",
    )
    ap.add_argument(
        "--extra-ip-hosts",
        type=Path,
        help="IP→主机名 JSON（测绘 hostnames），给 extra IP 补 SNI/归属线索",
    )
    ap.add_argument(
        "--extra-ports-file",
        type=Path,
        help="测绘旁路得到的 ip:port，并入被动端口清单（InternetDB 失败时仍可用）",
    )
    ap.add_argument(
        "--extra-host-ports-file",
        type=Path,
        help="测绘得到的 host:port，挂到主机名后供探活；IP 端口只作落点观测",
    )
    ap.add_argument("--run-id", default="", help="跑次 ID，结束时写入 PostgreSQL")
    args = ap.parse_args()
    apply_profile(args)
    if args.no_ip2host:
        args.ip2host = False

    hosts = load_hosts(args.hosts_file, args.domain)
    if not hosts and not args.dnsx_jsonl:
        print("需要 -f hosts.txt 或 -d host 或 --dnsx-jsonl", file=sys.stderr)
        return 2
    if args.max_hosts > 0 and hosts:
        hosts = hosts[: args.max_hosts]

    outdir: Path = args.outdir
    outdir.mkdir(parents=True, exist_ok=True)

    tools = {k: str(which(k)) for k in ("dnsx", "cdncheck", "naabu", "nmap", "httpx", "asnmap")}
    tool_names = {k: (Path(v).name if v and v != "None" else None) for k, v in tools.items()}
    print(
        f"[step6] profile={args.profile} hosts={len(hosts)} "
        f"scan_ports={args.scan_ports} passive={args.passive_ports} "
        f"verify={args.verify_origin} ip2host={args.ip2host} tools={tool_names}",
        flush=True,
    )

    if args.dnsx_jsonl and args.dnsx_jsonl.exists():
        print(f"[dnsx] load pre-resolved {args.dnsx_jsonl}", flush=True)
        dns_rows = []
        for line in args.dnsx_jsonl.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                dns_rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        # 复制到 outdir 便于审计
        (outdir / "dnsx.jsonl").write_text(
            args.dnsx_jsonl.read_text(encoding="utf-8"), encoding="utf-8"
        )
        if not hosts:
            hosts = [
                str(r.get("host") or "").lower().rstrip(".")
                for r in dns_rows
                if r.get("host")
            ]
            hosts = list(dict.fromkeys(h for h in hosts if h))
        ratio = fake_ip_ratio(dns_rows) if fake_ip_ratio is not None else 0.0
        if ratio >= 0.2 and doh_resolve_hosts is not None and hosts:
            print(f"  [dns] jsonl fake-IP ratio={ratio:.2%} → DoH fallback", flush=True)
            dns_rows = doh_resolve_hosts([h for h in hosts if not is_ip(h)])
            (outdir / "dnsx.jsonl").write_text(
                "\n".join(json.dumps(r, ensure_ascii=False) for r in dns_rows) + ("\n" if dns_rows else ""),
                encoding="utf-8",
            )
    else:
        print("[dnsx] resolving (+cname)", flush=True)
        resolvers = (
            None
            if args.resolvers.strip().lower() in ("", "system", "none")
            else args.resolvers.strip()
        )
        dns_rows = run_dnsx(hosts, outdir / "dnsx.jsonl", resolvers=resolvers)
        ratio = 0.0
        if fake_ip_ratio is not None:
            ratio = fake_ip_ratio(dns_rows)
        else:
            ips_tmp = []
            for row in dns_rows:
                ips_tmp.extend(row.get("a") or [])
            if ips_tmp:
                ratio = sum(1 for ip in ips_tmp if is_fake_or_private(str(ip))) / len(ips_tmp)
        if ratio >= 0.2 and doh_resolve_hosts is not None:
            print(f"  [dns] fake-IP ratio={ratio:.2%} → DoH fallback", flush=True)
            dns_rows = doh_resolve_hosts([h for h in hosts if not is_ip(h)])
            (outdir / "dnsx.jsonl").write_text(
                "\n".join(json.dumps(r, ensure_ascii=False) for r in dns_rows) + ("\n" if dns_rows else ""),
                encoding="utf-8",
            )
    ip_hosts, host_ips, host_cnames = ips_and_meta_from_dnsx(dns_rows)
    ips = sorted(ip for ip in ip_hosts.keys() if not is_fake_or_private(ip))
    fake_n = sum(1 for ip in ip_hosts.keys() if is_fake_or_private(ip))
    dns_status = "ok"
    if fake_n and not ips:
        dns_status = "failed"
        print("  [dns] 全部解析为 fake/private IP，步骤降级失败", flush=True)
    elif fake_n:
        dns_status = "degraded"
        print(
            f"  [dns] WARN dropped {fake_n} fake/private IPs — 勿当真实源站",
            flush=True,
        )
    extra_ips: list[str] = []
    if args.extra_ips_file and args.extra_ips_file.exists():
        extra_ips = [
            x.strip()
            for x in args.extra_ips_file.read_text(encoding="utf-8", errors="replace").splitlines()
            if x.strip() and not x.strip().startswith("#")
        ]
    extra_map: dict[str, list[str]] = {}
    if args.extra_ip_hosts and args.extra_ip_hosts.exists():
        try:
            raw_map = json.loads(args.extra_ip_hosts.read_text(encoding="utf-8"))
            if isinstance(raw_map, dict):
                extra_map = {str(k): list(v) if isinstance(v, list) else [] for k, v in raw_map.items()}
        except json.JSONDecodeError:
            extra_map = {}
    added_extra = 0
    for ip in extra_ips:
        if is_fake_or_private(ip):
            continue
        extra_hosts = [h for h in extra_map.get(ip, []) if h]
        if extra_hosts:
            ip_hosts.setdefault(ip, set()).update(extra_hosts)
        if ip not in ips:
            ips.append(ip)
            added_extra += 1
        elif extra_hosts:
            ip_hosts.setdefault(ip, set()).update(extra_hosts)
    ips = sorted(set(ips))
    if added_extra:
        print(f"  [map] extra测绘 IP +{added_extra} → trusted_ips={len(ips)}", flush=True)
    print(f"  [dns] trusted_ips={len(ips)}", flush=True)
    (outdir / "ips_all.txt").write_text("\n".join(ips) + ("\n" if ips else ""), encoding="utf-8")

    print("[cdn] multi-signal classify", flush=True)
    cdn_map = run_cdncheck(ips, outdir / "cdncheck.jsonl")
    classified = classify_ips(
        ips, ip_hosts, host_cnames, cdn_map, shared_threshold=max(2, args.shared_threshold)
    )
    # 先按分级拿候选，供被动/校验（校验后会再写盘）
    pre = defaultdict(list)
    for row in classified:
        pre[row["confidence"]].append(row["ip"])
    pre_candidate = sorted(pre.get("candidate_origin", []))
    print(
        f"  [cdn] pre-verify confirmed={len(pre.get('cdn_confirmed', []))} "
        f"suspect={len(pre.get('cdn_suspect', []))} "
        f"candidate={len(pre_candidate)} untrusted={len(pre.get('untrusted', []))}",
        flush=True,
    )

    passive_hits: list[str] = []
    idb_hosts: dict[str, list[str]] = {}
    if args.passive_ports:
        targets = pre_candidate
        if targets:
            print(f"[passive] InternetDB for {len(targets[:50])} candidate IPs", flush=True)
            passive_hits, idb_hosts = passive_ports_internetdb(
                targets, outdir / "ports_passive.jsonl", delay=1.0
            )
            (outdir / "ports_passive.txt").write_text(
                "\n".join(passive_hits) + ("\n" if passive_hits else ""), encoding="utf-8"
            )
            print(f"  [passive] hits={len(passive_hits)}", flush=True)
        else:
            print("[passive] no candidate IPs", flush=True)

    extra_ports: list[str] = []
    if args.extra_ports_file and args.extra_ports_file.exists():
        extra_ports = [
            x.strip()
            for x in args.extra_ports_file.read_text(encoding="utf-8", errors="replace").splitlines()
            if x.strip() and not x.strip().startswith("#") and ":" in x.strip()
        ]
        if extra_ports:
            before = len(passive_hits)
            passive_hits = list(dict.fromkeys(passive_hits + extra_ports))
            (outdir / "ports_passive.txt").write_text(
                "\n".join(passive_hits) + ("\n" if passive_hits else ""), encoding="utf-8"
            )
            print(
                f"  [map] extra测绘 ports +{len(passive_hits) - before} → passive={len(passive_hits)}",
                flush=True,
            )

    host_port_lines: list[str] = []
    if args.extra_host_ports_file and args.extra_host_ports_file.exists():
        raw_hp = [
            x.strip()
            for x in args.extra_host_ports_file.read_text(encoding="utf-8", errors="replace").splitlines()
            if x.strip()
        ]
        host_port_lines = load_host_ports(raw_hp) if load_host_ports else raw_hp
        (outdir / "host_ports.txt").write_text(
            "\n".join(host_port_lines) + ("\n" if host_port_lines else ""),
            encoding="utf-8",
        )
        print(f"  [map] host:port {len(host_port_lines)}", flush=True)
    elif not (outdir / "host_ports.txt").exists():
        (outdir / "host_ports.txt").write_text("", encoding="utf-8")

    verify_probes: list[dict[str, Any]] = []
    if args.verify_origin:
        print("[verify] TLS SAN on candidate_origin (CloudFlair-style light)", flush=True)
        verify_probes = verify_origin_candidates(
            classified, delay=0.8, extra_hosts=idb_hosts
        )
        (outdir / "origin_verify.json").write_text(
            json.dumps(verify_probes, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        print(
            f"  [verify] probed={len(verify_probes)} "
            f"matched={sum(1 for p in verify_probes if p.get('ok'))}",
            flush=True,
        )

    buckets, nets = write_grade_outputs(outdir, classified)
    cdn_confirmed = buckets["cdn_confirmed"]
    cdn_suspect = buckets["cdn_suspect"]
    candidate = buckets["candidate_origin"]
    verified = buckets["verified_origin"]
    untrusted = buckets["untrusted"]

    print(
        f"  [grade] confirmed={len(cdn_confirmed)} suspect={len(cdn_suspect)} "
        f"candidate={len(candidate)} verified={len(verified)} untrusted={len(untrusted)}",
        flush=True,
    )

    ip2host_result: dict[str, Any] = {}
    new_hosts_from_ip: list[str] = []
    if args.ip2host and run_ip2host is not None and infer_roots is not None:
        # 只对真实源站候选反查；CDN 不进
        seed_ips = list(verified or []) + [
            ip for ip in candidate if ip not in set(verified or [])
        ]
        explicit_roots: list[str] = []
        if args.roots_file and args.roots_file.exists():
            explicit_roots = load_hosts(args.roots_file, [])
        roots = infer_roots(hosts, explicit_roots)
        seed_cap = args.ip2host_max_ips
        seed_ips = seed_ips[:seed_cap]
        missing_idb = [ip for ip in seed_ips if ip not in idb_hosts]
        if missing_idb:
            print(
                f"[ip2host] fill InternetDB hostnames for {len(missing_idb)} seed IPs",
                flush=True,
            )
            _, extra_idb = passive_ports_internetdb(
                missing_idb,
                outdir / "ip2host_internetdb.jsonl",
                delay=0.8,
                max_ips=len(missing_idb),
            )
            idb_hosts.update(extra_idb)
        ip_dns_hosts = {
            row["ip"]: [h for h in (row.get("hosts") or []) if h and not is_ip(h)]
            for row in classified
            if row.get("ip")
        }
        print(
            f"[ip2host] reverse lookup seeds={len(seed_ips)} roots={len(roots)}",
            flush=True,
        )
        ip2host_result = run_ip2host(
            seed_ips,
            roots=roots,
            known_hosts=hosts,
            idb_host_map=idb_hosts,
            ip_dns_hosts=ip_dns_hosts,
            do_ptr=True,
            do_tls=True,
            max_ips=seed_cap,
            delay=0.35,
        )
        # 回灌主机硬顶：避免一次反查撑爆后续扫描
        feedback_host_cap = max(20, min(int(args.max_hosts or 200), 200))
        all_new = list(ip2host_result.get("new_owned_hosts") or [])
        new_hosts_from_ip = all_new[:feedback_host_cap]
        ip2host_result["new_owned_hosts"] = new_hosts_from_ip
        ip2host_result["new_owned_truncated"] = all_new[feedback_host_cap:]
        if write_ip2host_outputs is not None:
            write_ip2host_outputs(outdir, ip2host_result)
        print(
            f"  [ip2host] owned={len(ip2host_result.get('owned_hosts') or [])} "
            f"new={len(new_hosts_from_ip)} "
            f"related={len(ip2host_result.get('related_hosts') or [])} "
            f"sources={ip2host_result.get('source_hits')}",
            flush=True,
        )
        # 有限回灌：新主机再解析一轮，扩 IP 分级（不再二次反查，防爆炸）
        if new_hosts_from_ip:
            print(f"[ip2host] resolve {len(new_hosts_from_ip)} new owned hosts", flush=True)
            feedback_jsonl = outdir / "ip2host_feedback_dnsx.jsonl"
            more_rows = run_dnsx(
                new_hosts_from_ip,
                feedback_jsonl,
                None if args.resolvers == "system" else args.resolvers,
            )
            if more_rows and fake_ip_ratio is not None and fake_ip_ratio(more_rows) >= 0.2:
                if doh_resolve_hosts is not None:
                    print("  [ip2host] feedback fake-IP high → DoH", flush=True)
                    more_rows = doh_resolve_hosts(new_hosts_from_ip)
                    feedback_jsonl.write_text(
                        "\n".join(json.dumps(r, ensure_ascii=False) for r in more_rows)
                        + ("\n" if more_rows else ""),
                        encoding="utf-8",
                    )
            more_ip_hosts, _, more_cnames = ips_and_meta_from_dnsx(more_rows)
            for ip, hs in more_ip_hosts.items():
                ip_hosts.setdefault(ip, set()).update(hs)
            for h, cs in more_cnames.items():
                prev = host_cnames.setdefault(h, [])
                for c in cs:
                    if c not in prev:
                        prev.append(c)
            known_ip_set = set(ips)
            fresh_ips = sorted(
                ip
                for ip in more_ip_hosts.keys()
                if ip not in known_ip_set and not is_fake_or_private(ip)
            )
            fresh_ip_cap = max(10, min(seed_cap, 40))
            fresh_ips = fresh_ips[:fresh_ip_cap]
            if fresh_ips:
                print(f"  [ip2host] new IPs from feedback={len(fresh_ips)}", flush=True)
                more_cdn = run_cdncheck(fresh_ips, outdir / "ip2host_feedback_cdncheck.jsonl")
                more_classified = classify_ips(
                    fresh_ips,
                    ip_hosts,
                    host_cnames,
                    more_cdn,
                    shared_threshold=max(2, args.shared_threshold),
                )
                classified.extend(more_classified)
                ips = list(dict.fromkeys(ips + fresh_ips))
                (outdir / "ips_all.txt").write_text(
                    "\n".join(ips) + ("\n" if ips else ""), encoding="utf-8"
                )
                buckets, nets = write_grade_outputs(outdir, classified)
                cdn_confirmed = buckets["cdn_confirmed"]
                cdn_suspect = buckets["cdn_suspect"]
                candidate = buckets["candidate_origin"]
                verified = buckets["verified_origin"]
                untrusted = buckets["untrusted"]
            hosts = list(dict.fromkeys(hosts + new_hosts_from_ip))
            (outdir / "hosts_expanded.txt").write_text(
                "\n".join(hosts) + ("\n" if hosts else ""), encoding="utf-8"
            )
    elif args.ip2host and run_ip2host is None:
        print("[ip2host] module unavailable, skipped", flush=True)

    # 端口目标：verified 优先，否则 candidate
    prefer_scan = verified or candidate
    scan_ips: list[str] = []
    if args.scan_ports:
        scan_ips = list(prefer_scan)
        if args.scan_suspect:
            scan_ips = sorted(set(scan_ips) | set(cdn_suspect))
        if args.scan_cdn:
            scan_ips = sorted(set(scan_ips) | set(cdn_confirmed) | set(cdn_suspect))
        scan_ips = [ip for ip in scan_ips if not is_fake_or_private(ip)]

    port_hits: list[str] = []
    port_engine: str | None = None
    ports_file = outdir / "ports.txt"
    if not args.scan_ports:
        print("[port] active scan skipped (default). Use --profile standard or --scan-ports.", flush=True)
        # 被动结果可写入 ports.txt 方便下游
        ports_file.write_text(
            "\n".join(passive_hits) + ("\n" if passive_hits else ""), encoding="utf-8"
        )
        port_engine = "passive_only" if passive_hits else "disabled_default"
        port_hits = list(passive_hits)
    elif not scan_ips:
        print("[port] no verified/candidate IPs to scan", flush=True)
        ports_file.write_text(
            "\n".join(passive_hits) + ("\n" if passive_hits else ""), encoding="utf-8"
        )
        port_engine = "skipped_no_candidates"
        port_hits = list(passive_hits)
    else:
        print(
            f"[port] slow active scan targets={len(scan_ips)} "
            f"timing={args.nmap_timing} max-rate={args.max_rate} "
            f"host-delay={args.host_delay}s batch={args.batch_size}",
            flush=True,
        )
        if which("naabu"):
            port_engine = "naabu"
            port_hits = run_naabu(
                scan_ips,
                str(args.top_ports),
                ports_file,
                rate=args.max_rate,
                host_delay=args.host_delay,
            )
        elif which("nmap"):
            port_engine = "nmap"
            top = int(args.top_ports) if str(args.top_ports).isdigit() else 20
            port_hits = run_nmap_slow(
                scan_ips,
                top,
                ports_file,
                timing=args.nmap_timing,
                max_rate=args.max_rate,
                host_delay=args.host_delay,
                batch_size=args.batch_size,
            )
        else:
            print("  [port] naabu/nmap missing", flush=True)
            ports_file.write_text("", encoding="utf-8")
            port_engine = "missing"
        # 合并被动
        if passive_hits:
            port_hits = list(dict.fromkeys(passive_hits + port_hits))
            ports_file.write_text("\n".join(port_hits) + ("\n" if port_hits else ""), encoding="utf-8")
        if not ports_file.exists():
            ports_file.write_text("", encoding="utf-8")
        print(f"  [port] engine={port_engine} hits={len(port_hits)}", flush=True)

    live_urls: list[str] = []
    if args.httpx:
        print("[httpx] probing hostnames first, then host:port / ip:port", flush=True)
        httpx_targets: list[str] = []
        for h in hosts:
            httpx_targets.append(f"https://{h}")
            httpx_targets.append(f"http://{h}")
        if host_port_lines and urls_for_host_ports:
            httpx_targets.extend(urls_for_host_ports(host_port_lines))
        httpx_targets.extend(port_hits)
        httpx_targets = list(dict.fromkeys(httpx_targets))
        live_urls = run_httpx_targets(httpx_targets, outdir / "httpx.jsonl")
        (outdir / "live_urls.txt").write_text(
            "\n".join(live_urls) + ("\n" if live_urls else ""), encoding="utf-8"
        )

    asn_cidrs: list[str] = []
    if args.asn:
        print("[asnmap] only from verified/candidate seeds", flush=True)
        seeds = (verified or candidate)[:10]
        asn_cidrs = run_asnmap(seeds, outdir / "asn_cidrs.txt") if seeds else []
        print(f"  [asnmap] cidrs={len(asn_cidrs)}", flush=True)

    conf_counts = dict(Counter(r["confidence"] for r in classified))
    summary = {
        "step": "6",
        "status": dns_status,
        "heuristic": (
            "passive-first → multi-signal CDN grade → TLS-SAN verify → "
            "ip2host reverse on verified/candidate → optional slow active scan"
        ),
        "profile": args.profile,
        "strategy": "dnsx → CDN grade → verify/passive → ip2host → optional slow port",
        "hosts_in": len(hosts),
        "ips_total": len(ips),
        "confidence_counts": conf_counts,
        "ips_cdn_confirmed": len(cdn_confirmed),
        "ips_cdn_suspect": len(cdn_suspect),
        "ips_candidate_origin": len(candidate),
        "ips_verified_origin": len(verified),
        "ips_untrusted": len(untrusted),
        "nets_c_candidate": len(nets),
        "ports_passive": len(passive_hits),
        "ports_open": len(port_hits),
        "host_ports": len(host_port_lines),
        "live_urls": len(live_urls),
        "asn_cidrs": len(asn_cidrs),
        "ip2host": bool(args.ip2host),
        "ip2host_owned": len(ip2host_result.get("owned_hosts") or []),
        "ip2host_new": len(new_hosts_from_ip),
        "ip2host_related": len(ip2host_result.get("related_hosts") or []),
        "ip2host_sources": ip2host_result.get("source_hits") or {},
        "port_engine": port_engine,
        "scan_ports": bool(args.scan_ports),
        "passive_ports": bool(args.passive_ports),
        "verify_origin": bool(args.verify_origin),
        "rate_limits": {
            "nmap_timing": args.nmap_timing,
            "max_rate": args.max_rate,
            "host_delay": args.host_delay,
            "batch_size": args.batch_size,
            "top_ports": args.top_ports,
            "max_rate_hard_cap": 100,
            "top_ports_hard_cap": 100,
        },
        "notes": [
            "cdncheck 未命中 ≠ 真实源站；看 confidence / verified_origin",
            "默认不主动扫；--profile gentle|standard 或 --scan-ports",
            "C 段只从 verified（优先）或 candidate 生成",
            "主动扫 rate 硬顶 100 pps，top-ports 硬顶 100",
            "ip2host 仅对 verified/candidate；CDN IP 不反查；related 不进主池",
        ],
        "tools": tools,
        "outputs": {
            "ip_classify": str(outdir / "ip_classify.json"),
            "ips_verified_origin": str(outdir / "ips_verified_origin.txt"),
            "ips_candidate_origin": str(outdir / "ips_candidate_origin.txt"),
            "ports": str(outdir / "ports.txt"),
            "ports_passive": str(outdir / "ports_passive.txt"),
            "origin_verify": str(outdir / "origin_verify.json"),
            "hosts_from_ip": str(outdir / "hosts_from_ip.txt"),
            "ip2host": str(outdir / "ip2host.json"),
        },
    }
    (outdir / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(
        json.dumps(
            {
                "profile": args.profile,
                "ips_total": len(ips),
                "cdn_confirmed": len(cdn_confirmed),
                "cdn_suspect": len(cdn_suspect),
                "candidate_origin": len(candidate),
                "verified_origin": len(verified),
                "untrusted": len(untrusted),
                "scan_ports": args.scan_ports,
                "ports_open": len(port_hits),
                "outdir": str(outdir),
            },
            ensure_ascii=False,
        )
    )
    from common.persist import finish_collector

    finish_collector("6", args.outdir, getattr(args, "run_id", "") or "")
    return 3 if dns_status == "failed" else 0


if __name__ == "__main__":
    raise SystemExit(main())
