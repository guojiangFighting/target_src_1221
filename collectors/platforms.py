#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""平台面：GitHub / Gitee / Postman / SwaggerHub / Apifox 公开资产收集。"""
from __future__ import annotations

import argparse
import base64
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
WORKSPACE = ROOT.parent
if str(WORKSPACE) not in sys.path:
    sys.path.insert(0, str(WORKSPACE))

from common.assets import dedupe_hosts, dedupe_urls, read_lines, write_lines  # noqa: E402
from common.platform_extract import (  # noqa: E402
    company_hit_has_scope,
    dump_jsonl,
    extract_apifox_urls,
    extract_from_json,
    extract_hosts,
    extract_urls,
    filter_scoped,
    github_raw_url,
    leak_hints,
    openapi_hosts_and_urls,
    swaggerhub_spec_urls,
)
from common.runtime import load_dotenv  # noqa: E402

USER_AGENT = "src-targetsGet-plat/1.0 (+authorized asset recon)"
GITHUB_LANGS = ("JSON", "JavaScript", "Python", "Java", "Go", "YAML", "Markdown", "XML")
MAX_BODY = 1_500_000


def utc_now() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def github_tokens() -> list[str]:
    raw = (os.environ.get("GITHUB_TOKENS") or os.environ.get("GITHUB_TOKEN") or "").strip()
    out: list[str] = []
    for part in raw.replace("\n", ",").split(","):
        tok = part.strip()
        if tok and tok not in out:
            out.append(tok)
    return out


def http_request(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    data: bytes | None = None,
    timeout: int = 20,
    method: str | None = None,
) -> tuple[int, dict[str, str], str]:
    req_headers = {"User-Agent": USER_AGENT, "Accept": "application/json, text/plain, */*"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(MAX_BODY + 1)
            body = raw[:MAX_BODY].decode("utf-8", errors="replace")
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return int(resp.status), hdrs, body
    except urllib.error.HTTPError as exc:
        raw = exc.read(MAX_BODY) if exc.fp else b""
        body = raw.decode("utf-8", errors="replace")
        hdrs = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
        return int(exc.code), hdrs, body
    except Exception as exc:  # noqa: BLE001
        return 0, {}, str(exc)


class Collector:
    def __init__(
        self,
        roots: list[str],
        entities: list[str],
        outdir: Path,
        *,
        enable_github: bool,
        enable_gitee: bool,
        enable_postman: bool,
        enable_swaggerhub: bool,
        enable_apifox: bool,
        github_queries: int,
        raw_files: int,
        postman_collections: int,
        gitee_pages: int,
        swagger_specs: int,
        apifox_docs: int,
    ) -> None:
        self.roots = roots
        self.entities = entities
        self.outdir = outdir
        self.enable = {
            "github": enable_github,
            "gitee": enable_gitee,
            "postman": enable_postman,
            "swaggerhub": enable_swaggerhub,
            "apifox": enable_apifox,
        }
        self.github_queries = github_queries
        self.raw_files = raw_files
        self.postman_collections = postman_collections
        self.gitee_pages = gitee_pages
        self.swagger_specs = swagger_specs
        self.apifox_docs = apifox_docs
        self.tokens = github_tokens()
        self.token_i = 0
        self.by_source: dict[str, list[str]] = defaultdict(list)
        self.urls_by_source: dict[str, list[str]] = defaultdict(list)
        self.evidence: list[dict[str, Any]] = []
        self.rejected: list[dict[str, Any]] = []
        self.leaks: list[dict[str, Any]] = []
        self.source_health: dict[str, dict[str, Any]] = {}
        self.doc_seeds: list[str] = []
        self.github_sleep = 6.5
        self.raw_fetched = 0
        self.postman_fetched = 0

    def add_text(
        self,
        source: str,
        text: str,
        *,
        query: str,
        evidence_url: str,
        extra: dict[str, Any] | None = None,
        require_scope_for_company: bool = False,
    ) -> None:
        if require_scope_for_company and not company_hit_has_scope(text, self.roots):
            self.rejected.append(
                {
                    "source": source,
                    "query": query,
                    "evidence_url": evidence_url,
                    "reason": "company_hit_without_scoped_host",
                }
            )
            return
        scoped = filter_scoped(extract_hosts(text), extract_urls(text), self.roots)
        self.rejected.extend({**row, "source": source, "query": query} for row in scoped["rejected"])
        for host in scoped["hosts"]:
            if host not in self.by_source[source]:
                self.by_source[source].append(host)
            self.evidence.append(
                {
                    "kind": "host",
                    "value": host,
                    "source": source,
                    "query": query,
                    "evidence_url": evidence_url,
                    "seen_at": utc_now(),
                    **(extra or {}),
                }
            )
        for url in scoped["urls"]:
            if url not in self.urls_by_source[source]:
                self.urls_by_source[source].append(url)
            self.evidence.append(
                {
                    "kind": "url",
                    "value": url,
                    "source": source,
                    "query": query,
                    "evidence_url": evidence_url,
                    "seen_at": utc_now(),
                    **(extra or {}),
                }
            )
        for hint in leak_hints(text):
            self.leaks.append(
                {
                    "hint": hint,
                    "source": source,
                    "query": query,
                    "evidence_url": evidence_url,
                    "seen_at": utc_now(),
                }
            )
        for doc in extract_apifox_urls(text):
            if doc not in self.doc_seeds:
                self.doc_seeds.append(doc)

    def github_headers(self) -> dict[str, str]:
        headers = {
            "Accept": "application/vnd.github.text-match+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if self.tokens:
            headers["Authorization"] = "Bearer " + self.tokens[self.token_i % len(self.tokens)]
        return headers

    def rotate_token(self) -> None:
        if self.tokens:
            self.token_i = (self.token_i + 1) % len(self.tokens)

    def run_github(self) -> None:
        health = {"status": "skipped", "count": 0, "queries": 0, "raw_files": 0, "reason": ""}
        if not self.enable["github"]:
            health["reason"] = "profile"
            self.source_health["github"] = health
            return
        if not self.tokens:
            health["reason"] = "missing_token"
            self.source_health["github"] = health
            print("  [github] skipped: missing GITHUB_TOKEN", flush=True)
            return
        queries_left = max(1, self.github_queries)
        attempted = False
        failed = False
        truncated = False
        for root in self.roots:
            if queries_left <= 0:
                truncated = True
                break
            base_q = f'"{root}"'
            queue = [base_q]
            seen_q: set[str] = set()
            while queue and queries_left > 0:
                q = queue.pop(0)
                if q in seen_q:
                    continue
                seen_q.add(q)
                attempted = True
                queries_left -= 1
                health["queries"] += 1
                time.sleep(self.github_sleep)
                url = "https://api.github.com/search/code?" + urllib.parse.urlencode(
                    {"q": q, "per_page": 100, "page": 1}
                )
                code, hdrs, body = http_request(url, headers=self.github_headers())
                if code in {403, 429}:
                    self.rotate_token()
                    time.sleep(8)
                    code, hdrs, body = http_request(url, headers=self.github_headers())
                if code != 200:
                    failed = True
                    health["reason"] = f"http_{code}"
                    print(f"  [github] query failed http={code}", flush=True)
                    break
                try:
                    payload = json.loads(body)
                except json.JSONDecodeError:
                    failed = True
                    health["reason"] = "bad_json"
                    break
                total = int(payload.get("total_count") or 0)
                items = payload.get("items") or []
                if total > 1000 and q == base_q:
                    for lang in GITHUB_LANGS:
                        queue.append(f'{base_q} language:{lang}')
                    truncated = True
                for item in items:
                    if not isinstance(item, dict):
                        continue
                    html_url = str(item.get("html_url") or "")
                    fragments = []
                    for match in item.get("text_matches") or []:
                        if isinstance(match, dict) and match.get("fragment"):
                            fragments.append(str(match["fragment"]))
                    text = "\n".join(fragments)
                    repo = ((item.get("repository") or {}) if isinstance(item.get("repository"), dict) else {})
                    extra = {
                        "repo": str(repo.get("full_name") or ""),
                        "path": str(item.get("path") or ""),
                    }
                    if text:
                        self.add_text("github", text, query=q, evidence_url=html_url, extra=extra)
                    if html_url and self.raw_fetched < self.raw_files:
                        raw_url = github_raw_url(html_url)
                        time.sleep(0.2)
                        rcode, _, rbody = http_request(
                            raw_url,
                            headers={"Accept": "text/plain", "Authorization": self.github_headers().get("Authorization", "")},
                        )
                        self.raw_fetched += 1
                        health["raw_files"] += 1
                        if rcode == 200 and rbody:
                            self.add_text("github", rbody, query=q, evidence_url=html_url, extra=extra)
        health["count"] = len(self.by_source.get("github") or [])
        if not attempted:
            health["status"] = "skipped"
        elif failed and health["count"] == 0:
            health["status"] = "degraded"
        elif failed or truncated:
            health["status"] = "degraded" if failed else "ok"
            if truncated:
                health["truncated"] = True
        else:
            health["status"] = "ok" if health["count"] or health["queries"] else "empty"
        self.source_health["github"] = health
        print(f"  [github] hosts={health['count']} queries={health['queries']}", flush=True)

    def run_gitee(self) -> None:
        health = {"status": "skipped", "count": 0, "pages": 0, "reason": ""}
        if not self.enable["gitee"]:
            health["reason"] = "profile"
            self.source_health["gitee"] = health
            return
        token = (os.environ.get("GITEE_TOKEN") or "").strip()
        attempted = False
        failed = False
        repos: list[str] = []
        queries = list(self.roots) + [e for e in self.entities if e]
        for query in queries:
            for page in range(1, max(1, self.gitee_pages) + 1):
                attempted = True
                health["pages"] += 1
                params = {"q": query, "page": page, "per_page": 20}
                if token:
                    params["access_token"] = token
                url = "https://gitee.com/api/v5/search/issues?" + urllib.parse.urlencode(params)
                time.sleep(0.8)
                code, _, body = http_request(url)
                if code != 200:
                    failed = True
                    health["reason"] = f"http_{code}"
                    break
                try:
                    items = json.loads(body)
                except json.JSONDecodeError:
                    failed = True
                    health["reason"] = "bad_json"
                    break
                if not isinstance(items, list) or not items:
                    break
                company_query = query not in self.roots
                for item in items:
                    if not isinstance(item, dict):
                        continue
                    text = f"{item.get('title') or ''}\n{item.get('body') or ''}"
                    html_url = str(item.get("html_url") or "")
                    repo = item.get("repository") if isinstance(item.get("repository"), dict) else {}
                    full_name = str(repo.get("full_name") or "")
                    extra = {"repo": full_name}
                    self.add_text(
                        "gitee",
                        text,
                        query=query,
                        evidence_url=html_url,
                        extra=extra,
                        require_scope_for_company=company_query,
                    )
                    if full_name and full_name not in repos:
                        repos.append(full_name)
        readme_budget = min(12, max(4, self.gitee_pages * 3))
        for full_name in repos[:readme_budget]:
            params = {}
            if token:
                params["access_token"] = token
            url = f"https://gitee.com/api/v5/repos/{full_name}/readme"
            if params:
                url += "?" + urllib.parse.urlencode(params)
            time.sleep(0.5)
            code, _, body = http_request(url)
            if code != 200:
                continue
            text = body
            try:
                payload = json.loads(body)
                if isinstance(payload, dict) and payload.get("content"):
                    raw = str(payload.get("content") or "")
                    if str(payload.get("encoding") or "") == "base64":
                        text = base64.b64decode(raw).decode("utf-8", errors="replace")
                    else:
                        text = raw
                    html_url = str(payload.get("html_url") or f"https://gitee.com/{full_name}")
                else:
                    html_url = f"https://gitee.com/{full_name}"
            except json.JSONDecodeError:
                html_url = f"https://gitee.com/{full_name}"
            self.add_text(
                "gitee",
                text,
                query=full_name,
                evidence_url=html_url,
                extra={"repo": full_name, "path": "README"},
            )
        health["count"] = len(self.by_source.get("gitee") or [])
        health["repos"] = len(repos)
        if not attempted:
            health["status"] = "skipped"
        elif failed and health["count"] == 0:
            health["status"] = "degraded"
        elif failed:
            health["status"] = "degraded"
        else:
            health["status"] = "ok" if health["count"] else "empty"
        self.source_health["gitee"] = health
        print(f"  [gitee] hosts={health['count']} pages={health['pages']}", flush=True)

    def _postman_search(self, query: str) -> list[dict[str, Any]]:
        payload = {
            "service": "search",
            "method": "POST",
            "path": "/search-all",
            "body": {
                "queryIndices": [
                    "collaboration.workspace",
                    "runtime.collection",
                    "runtime.request",
                ],
                "queryText": query,
                "size": 25,
                "from": 0,
                "clientTraceId": "",
                "queryAllIndices": False,
                "domain": "public",
            },
        }
        code, _, body = http_request(
            "https://www.postman.com/_api/ws/proxy",
            headers={
                "Content-Type": "application/json",
                "X-Entity-Team-Id": "0",
                "Accept": "application/json",
            },
            data=json.dumps(payload).encode("utf-8"),
            method="POST",
        )
        if code != 200:
            get_url = "https://www.postman.com/_api/ws/proxy?" + urllib.parse.urlencode(
                {"requestPath": "/search/collections", "q": query, "type": "all"}
            )
            code, _, body = http_request(get_url)
        if code != 200:
            raise RuntimeError(f"postman_http_{code}")
        data = json.loads(body)
        raw_rows: list[dict[str, Any]] = []
        if isinstance(data, dict):
            block = data.get("data")
            if isinstance(block, list):
                raw_rows.extend(x for x in block if isinstance(x, dict))
            elif isinstance(block, dict):
                for key in (
                    "collection",
                    "collections",
                    "request",
                    "requests",
                    "workspace",
                    "workspaces",
                ):
                    items = block.get(key) or []
                    if isinstance(items, dict):
                        items = items.get("data") or items.get("hits") or items.get("collections") or []
                    if not isinstance(items, list):
                        continue
                    for item in items:
                        if isinstance(item, dict):
                            raw_rows.append(item)
        elif isinstance(data, list):
            raw_rows.extend(x for x in data if isinstance(x, dict))
        rows: list[dict[str, Any]] = []
        for item in raw_rows:
            doc = item.get("document") if isinstance(item.get("document"), dict) else None
            row = dict(doc or item)
            if item.get("score") is not None:
                row["_score"] = item.get("score")
            rows.append(row)
        return rows

    def _postman_collection(self, coll_id: str) -> Any:
        urls = [
            f"https://www.getpostman.com/collections/{coll_id}",
            f"https://www.postman.com/_api/collection/{coll_id}",
        ]
        for url in urls:
            code, _, body = http_request(url)
            if code != 200:
                continue
            try:
                payload = json.loads(body)
            except json.JSONDecodeError:
                return {"raw": body}
            if isinstance(payload, dict) and isinstance(payload.get("data"), dict):
                inner = payload["data"]
                if inner.get("item") or inner.get("info") or inner.get("requests"):
                    return inner
            if isinstance(payload, dict) and (payload.get("item") or payload.get("info") or payload.get("requests")):
                return payload
            if payload:
                return payload
        return None

    def run_postman(self) -> None:
        health = {"status": "skipped", "count": 0, "collections": 0, "reason": ""}
        if not self.enable["postman"]:
            health["reason"] = "profile"
            self.source_health["postman"] = health
            return
        attempted = False
        failed = False
        queries = list(self.roots) + [e for e in self.entities if e]
        seen_ids: set[str] = set()
        for query in queries:
            attempted = True
            try:
                time.sleep(0.6)
                rows = self._postman_search(query)
            except Exception as exc:  # noqa: BLE001
                failed = True
                health["reason"] = str(exc)
                print(f"  [postman] search failed: {exc}", flush=True)
                break
            company_query = query not in self.roots
            for row in rows:
                blob = json.dumps(row, ensure_ascii=False)
                coll_id = str(
                    row.get("id")
                    or row.get("collectionId")
                    or (row.get("document") or {}).get("id")
                    or ""
                )
                entity = str(row.get("entityType") or row.get("type") or "").lower()
                evidence_url = str(
                    row.get("href")
                    or row.get("url")
                    or (f"https://www.postman.com/search?q={urllib.parse.quote(query)}")
                )
                self.add_text(
                    "postman",
                    blob,
                    query=query,
                    evidence_url=evidence_url,
                    extra={"collection": coll_id, "entity": entity},
                    require_scope_for_company=company_query,
                )
                fetch_collection = entity in {"", "collection"} or (
                    not entity and bool(coll_id) and "://" not in str(row.get("url") or "")
                )
                if (
                    fetch_collection
                    and coll_id
                    and coll_id not in seen_ids
                    and self.postman_fetched < self.postman_collections
                ):
                    seen_ids.add(coll_id)
                    time.sleep(0.4)
                    payload = self._postman_collection(coll_id)
                    self.postman_fetched += 1
                    health["collections"] += 1
                    if payload is None:
                        continue
                    hosts, urls, text = extract_from_json(payload)
                    self.add_text(
                        "postman",
                        text or json.dumps(payload, ensure_ascii=False),
                        query=query,
                        evidence_url=f"https://www.postman.com/_api/collection/{coll_id}",
                        extra={"collection": coll_id},
                        require_scope_for_company=company_query,
                    )
                    _ = hosts, urls
        health["count"] = len(self.by_source.get("postman") or [])
        if not attempted:
            health["status"] = "skipped"
        elif failed and health["count"] == 0:
            health["status"] = "degraded"
        elif failed:
            health["status"] = "degraded"
        else:
            health["status"] = "ok" if health["count"] else "empty"
        self.source_health["postman"] = health
        print(f"  [postman] hosts={health['count']} collections={health['collections']}", flush=True)

    def run_swaggerhub(self) -> None:
        health = {"status": "skipped", "count": 0, "specs": 0, "reason": ""}
        if not self.enable["swaggerhub"]:
            health["reason"] = "profile"
            self.source_health["swaggerhub"] = health
            return
        attempted = False
        failed = False
        queries = list(self.roots) + [e for e in self.entities if e]
        fetched = 0
        for query in queries:
            attempted = True
            url = "https://api.swaggerhub.com/specs?" + urllib.parse.urlencode(
                {"query": query, "limit": 10, "specType": "API"}
            )
            time.sleep(0.5)
            code, _, body = http_request(url)
            if code != 200:
                failed = True
                health["reason"] = f"http_{code}"
                break
            try:
                payload = json.loads(body)
            except json.JSONDecodeError:
                failed = True
                health["reason"] = "bad_json"
                break
            company_query = query not in self.roots
            spec_urls = swaggerhub_spec_urls(payload)
            for spec_url in spec_urls:
                if fetched >= self.swagger_specs:
                    break
                time.sleep(0.4)
                scode, _, sbody = http_request(spec_url, headers={"Accept": "application/json"})
                fetched += 1
                health["specs"] += 1
                if scode != 200:
                    continue
                try:
                    spec = json.loads(sbody)
                except json.JSONDecodeError:
                    spec = {"raw": sbody}
                hosts, urls = openapi_hosts_and_urls(spec if isinstance(spec, dict) else {})
                text = sbody + "\n" + "\n".join(urls)
                self.add_text(
                    "swaggerhub",
                    text,
                    query=query,
                    evidence_url=spec_url,
                    require_scope_for_company=company_query,
                )
                _ = hosts
        health["count"] = len(self.by_source.get("swaggerhub") or [])
        if not attempted:
            health["status"] = "skipped"
        elif failed and health["count"] == 0:
            health["status"] = "degraded"
        elif failed:
            health["status"] = "degraded"
        else:
            health["status"] = "ok" if health["count"] else "empty"
        self.source_health["swaggerhub"] = health
        print(f"  [swaggerhub] hosts={health['count']} specs={health['specs']}", flush=True)

    def run_apifox(self) -> None:
        health = {"status": "skipped", "count": 0, "docs": 0, "reason": ""}
        if not self.enable["apifox"]:
            health["reason"] = "profile"
            self.source_health["apifox"] = health
            return
        docs = list(self.doc_seeds)[: max(0, self.apifox_docs)]
        if not docs:
            health["status"] = "empty"
            health["reason"] = "no_public_doc_seed"
            self.source_health["apifox"] = health
            print("  [apifox] no public doc seed", flush=True)
            return
        failed = False
        for doc in docs:
            time.sleep(0.4)
            code, _, body = http_request(doc, headers={"Accept": "text/html, application/json"})
            health["docs"] += 1
            if code != 200:
                failed = True
                continue
            self.add_text("apifox", body, query=doc, evidence_url=doc)
        health["count"] = len(self.by_source.get("apifox") or [])
        if failed and health["count"] == 0:
            health["status"] = "degraded"
        elif failed:
            health["status"] = "degraded"
        else:
            health["status"] = "ok" if health["count"] else "empty"
        self.source_health["apifox"] = health
        print(f"  [apifox] hosts={health['count']} docs={health['docs']}", flush=True)

    def write(self) -> dict[str, Any]:
        self.outdir.mkdir(parents=True, exist_ok=True)
        hosts = dedupe_hosts([h for rows in self.by_source.values() for h in rows])
        urls = dedupe_urls([u for rows in self.urls_by_source.values() for u in rows])
        write_lines(self.outdir / "hosts.txt", hosts)
        write_lines(self.outdir / "urls.txt", urls)
        write_lines(self.outdir / "hosts_unresolved.txt", hosts)
        (self.outdir / "by_source.json").write_text(
            json.dumps({k: v for k, v in self.by_source.items()}, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        (self.outdir / "evidence.jsonl").write_text(dump_jsonl(self.evidence), encoding="utf-8")
        (self.outdir / "rejected.jsonl").write_text(dump_jsonl(self.rejected[:2000]), encoding="utf-8")
        (self.outdir / "leaks.jsonl").write_text(dump_jsonl(self.leaks), encoding="utf-8")
        attempted = [
            name
            for name, info in self.source_health.items()
            if info.get("status") not in {"skipped"}
        ]
        degraded = [
            name
            for name, info in self.source_health.items()
            if info.get("status") == "degraded"
        ]
        status = "ok"
        if not attempted:
            status = "skipped"
        elif degraded:
            status = "degraded"
        summary = {
            "status": status,
            "hosts": len(hosts),
            "urls": len(urls),
            "leaks": len(self.leaks),
            "rejected": len(self.rejected),
            "source_health": self.source_health,
            "note": "平台抽出的主机尚未解析；泄露只保留类型和证据链接。",
        }
        (self.outdir / "summary.json").write_text(
            json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        return summary


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="平台面收集")
    ap.add_argument("-f", "--roots-file", type=Path, required=True)
    ap.add_argument("-o", "--outdir", type=Path, required=True)
    ap.add_argument("--entities", type=Path, default=None)
    ap.add_argument("--github", action="store_true")
    ap.add_argument("--gitee", action="store_true")
    ap.add_argument("--postman", action="store_true")
    ap.add_argument("--swaggerhub", action="store_true")
    ap.add_argument("--apifox", action="store_true")
    ap.add_argument("--github-queries", type=int, default=8)
    ap.add_argument("--raw-files", type=int, default=40)
    ap.add_argument("--postman-collections", type=int, default=15)
    ap.add_argument("--gitee-pages", type=int, default=2)
    ap.add_argument("--swagger-specs", type=int, default=8)
    ap.add_argument("--apifox-docs", type=int, default=8)
    ap.add_argument("--run-id", default="", help="跑次 ID，结束时写入 PostgreSQL")
    return ap.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    load_dotenv()
    args = parse_args(argv)
    roots = dedupe_hosts(read_lines(args.roots_file))
    entities = read_lines(args.entities) if args.entities else []
    if not roots:
        print("缺少根域", file=sys.stderr)
        return 2
    enabled = any([args.github, args.gitee, args.postman, args.swaggerhub, args.apifox])
    collector = Collector(
        roots,
        entities,
        args.outdir,
        enable_github=args.github if enabled else True,
        enable_gitee=args.gitee if enabled else True,
        enable_postman=args.postman if enabled else True,
        enable_swaggerhub=args.swaggerhub,
        enable_apifox=args.apifox,
        github_queries=max(1, args.github_queries),
        raw_files=max(0, args.raw_files),
        postman_collections=max(0, args.postman_collections),
        gitee_pages=max(1, args.gitee_pages),
        swagger_specs=max(0, args.swagger_specs),
        apifox_docs=max(0, args.apifox_docs),
    )
    print(f"[plat] roots={len(roots)} entities={len(entities)}", flush=True)
    collector.run_github()
    collector.run_gitee()
    collector.run_postman()
    collector.run_swaggerhub()
    collector.run_apifox()
    summary = collector.write()
    print(
        f"[plat] status={summary['status']} hosts={summary['hosts']} urls={summary['urls']}",
        flush=True,
    )
    from common.persist import finish_collector

    finish_collector("plat", args.outdir, getattr(args, "run_id", "") or "")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
