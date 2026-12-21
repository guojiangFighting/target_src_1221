#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""用 Cloudflare DoH 解析主机，绕过本机 fake-ip，输出 dnsx 兼容 JSONL。"""
from __future__ import annotations

import argparse
import json
import time
import urllib.parse
import urllib.request
from pathlib import Path


def doh_query(name: str, qtype: str = "A", timeout: float = 8.0) -> dict:
    url = (
        "https://cloudflare-dns.com/dns-query?"
        + urllib.parse.urlencode({"name": name, "type": qtype})
    )
    req = urllib.request.Request(url, headers={"Accept": "application/dns-json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", "replace"))


def resolve_host(host: str) -> dict:
    a: list[str] = []
    aaaa: list[str] = []
    cname: list[str] = []
    for qtype, bucket in (("A", a), ("AAAA", aaaa)):
        try:
            j = doh_query(host, qtype)
        except Exception as exc:  # noqa: BLE001
            return {"host": host, "error": f"{type(exc).__name__}: {exc}"}
        for ans in j.get("Answer") or []:
            t = ans.get("type")
            data = str(ans.get("data") or "").rstrip(".")
            if t == 5:  # CNAME
                cname.append(data.lower())
            elif t == 1 and qtype == "A":
                a.append(data)
            elif t == 28 and qtype == "AAAA":
                aaaa.append(data)
        time.sleep(0.05)
    row: dict = {"host": host, "resolver": ["cloudflare-doh"]}
    if a:
        row["a"] = list(dict.fromkeys(a))
    if aaaa:
        row["aaaa"] = list(dict.fromkeys(aaaa))
    if cname:
        row["cname"] = list(dict.fromkeys(cname))
    return row


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("-f", "--hosts-file", type=Path, required=True)
    ap.add_argument("-o", "--out", type=Path, required=True)
    ap.add_argument("--max-hosts", type=int, default=80)
    args = ap.parse_args()
    hosts = []
    for raw in args.hosts_file.read_text(encoding="utf-8-sig").splitlines():
        s = raw.strip().lower().rstrip(".")
        if s and not s.startswith("#"):
            hosts.append(s)
    hosts = list(dict.fromkeys(hosts))
    if args.max_hosts > 0:
        hosts = hosts[: args.max_hosts]
    rows = []
    for i, h in enumerate(hosts, 1):
        row = resolve_host(h)
        rows.append(row)
        ips = (row.get("a") or []) + (row.get("aaaa") or [])
        print(f"[{i}/{len(hosts)}] {h} -> {ips[:3]} cname={row.get('cname', [])[:1]}", flush=True)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(
        "\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + "\n",
        encoding="utf-8",
    )
    ok = sum(1 for r in rows if r.get("a") or r.get("aaaa"))
    print(json.dumps({"hosts": len(hosts), "resolved": ok, "out": str(args.out)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
