#!/usr/bin/env python3
import base64
import json
import os
import ssl
import urllib.request
from pathlib import Path

KEY = os.environ.get("DAYDAYMAP_API_KEY") or ""
OUT = Path(__file__).resolve().parent / "out_verify" / "daydaymap_huolala"
OUT.mkdir(parents=True, exist_ok=True)

queries = [
    'domain="huolala.cn"',
    'domain.root="huolala.cn"',
    'cert.subject.org="深圳货拉拉科技有限公司"',
    'cert.org="深圳货拉拉科技有限公司"',
    'cert.subject.cn="huolala.cn"',
    'cert.subject.cn="*.huolala.cn"',
    'cert="深圳货拉拉科技有限公司"',
    'cert="huolala"',
    'ip="119.23.81.166"',
    'domain="www.huolala.cn"',
    'org.name="深圳货拉拉科技有限公司"',
    'icp.name="深圳货拉拉科技有限公司"',
]


def opener():
    proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY")
    handlers = []
    if proxy:
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    handlers.append(urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    return urllib.request.build_opener(*handlers)


def main() -> None:
    if not KEY:
        raise SystemExit("DAYDAYMAP_API_KEY missing")
    op = opener()
    url = "https://www.daydaymap.com/api/v1/raymap/search/all"
    results = []
    for q in queries:
        body = json.dumps(
            {
                "page": 1,
                "page_size": 5,
                "keyword": base64.b64encode(q.encode("utf-8")).decode("ascii"),
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=body,
            headers={
                "Content-Type": "application/json",
                "api-key": KEY,
                "User-Agent": "src-step45",
            },
            method="POST",
        )
        try:
            with op.open(req, timeout=60) as r:
                data = json.loads(r.read().decode("utf-8", errors="replace"))
        except Exception as e:
            print("FAIL", q, e)
            results.append({"q": q, "error": str(e)})
            continue
        total = (data.get("data") or {}).get("total")
        lst = (data.get("data") or {}).get("list") or []
        print(f"code={data.get('code')} msg={data.get('msg')} total={total} n={len(lst)} q={q}")
        sample = None
        if lst:
            item = lst[0]
            sample = {
                "domain": item.get("domain"),
                "ip": item.get("ip"),
                "port": item.get("port"),
                "title": item.get("title"),
                "service": item.get("service"),
            }
            print("  sample", sample)
        results.append(
            {
                "q": q,
                "code": data.get("code"),
                "msg": data.get("msg"),
                "total": total,
                "n": len(lst),
                "sample": sample,
            }
        )
    (OUT / "syntax_probe.json").write_text(
        json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8"
    )


if __name__ == "__main__":
    main()
