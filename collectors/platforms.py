#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""平台面：代码托管、公开代码搜索、API 文档站的公开资产收集。"""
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
    doc_source_of,
    dump_jsonl,
    extract_doc_urls,
    extract_from_json,
    extract_hosts,
    extract_urls,
    filter_scoped,
    github_raw_url,
    leak_hints,
    openapi_hosts_and_urls,
    parse_sourcegraph_stream,
    strip_html,
    swaggerhub_spec_urls,
    swaggerhub_url_allowed,
)
from common.runtime import load_dotenv  # noqa: E402

USER_AGENT = "src-targetsGet-plat/1.0 (+authorized asset recon)"
GITHUB_LANGS = ("JSON", "JavaScript", "Python", "Java", "Go", "YAML", "Markdown", "XML")
MAX_BODY = 1_500_000
RETRYABLE_HTTP = {0, 408, 425, 429, 500, 502, 503, 504}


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


def _retry_wait(code: int, body: str, attempt: int) -> float:
    text = (body or "").lower()
    if code in {403, 429} or "rate limit" in text:
        return min(32.0, 8.0 * (attempt + 1))
    return min(12.0, 1.5 * (2**attempt))


def http_request_retry(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    data: bytes | None = None,
    timeout: int = 20,
    method: str | None = None,
    attempts: int = 4,
) -> tuple[int, dict[str, str], str]:
    last = (0, {}, "")
    for i in range(max(1, attempts)):
        code, hdrs, body = http_request(
            url, headers=headers, data=data, timeout=timeout, method=method
        )
        last = (code, hdrs, body)
        retryable = code in RETRYABLE_HTTP or (
            code == 403 and "rate limit" in (body or "").lower()
        )
        if not retryable or i + 1 >= attempts:
            return last
        time.sleep(_retry_wait(code, body, i))
    return last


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
        enable_gitlab: bool = False,
        enable_sourcegraph: bool = False,
        enable_grepapp: bool = False,
        enable_gitcode: bool = False,
        gitlab_projects: int = 8,
        sourcegraph_queries: int = 6,
        grepapp_queries: int = 6,
        gitcode_repos: int = 8,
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
            "gitlab": enable_gitlab,
            "sourcegraph": enable_sourcegraph,
            "grepapp": enable_grepapp,
            "gitcode": enable_gitcode,
        }
        self.github_queries = github_queries
        self.raw_files = raw_files
        self.postman_collections = postman_collections
        self.gitee_pages = gitee_pages
        self.swagger_specs = swagger_specs
        self.apifox_docs = apifox_docs
        self.gitlab_projects = gitlab_projects
        self.sourcegraph_queries = sourcegraph_queries
        self.grepapp_queries = grepapp_queries
        self.gitcode_repos = gitcode_repos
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
        for doc in extract_doc_urls(text):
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
        ok_pages = 0
        repos: list[str] = []
        # 主体名更容易命中公开 issue；根域检索放后面，降低前半段被限流后整源失败的概率。
        queries = [e for e in self.entities if e] + list(self.roots)
        for query in queries:
            for page in range(1, max(1, self.gitee_pages) + 1):
                attempted = True
                health["pages"] += 1
                params = {"q": query, "page": page, "per_page": 20}
                if token:
                    params["access_token"] = token
                url = "https://gitee.com/api/v5/search/issues?" + urllib.parse.urlencode(params)
                time.sleep(1.6)
                code, _, body = http_request_retry(url)
                if code != 200:
                    failed = True
                    health["reason"] = f"http_{code}"
                    print(f"  [gitee] query failed q={query!r} page={page} http={code}", flush=True)
                    break
                try:
                    items = json.loads(body)
                except json.JSONDecodeError:
                    failed = True
                    health["reason"] = "bad_json"
                    break
                ok_pages += 1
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
            time.sleep(0.8)
            code, _, body = http_request_retry(url, attempts=3)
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
        health["ok_pages"] = ok_pages
        if not attempted:
            health["status"] = "skipped"
        elif failed and ok_pages == 0:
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
            code, _, body = http_request_retry(url)
            if code != 200:
                failed = True
                health["reason"] = f"http_{code}"
                continue
            try:
                payload = json.loads(body)
            except json.JSONDecodeError:
                failed = True
                health["reason"] = "bad_json"
                continue
            company_query = query not in self.roots
            spec_urls = swaggerhub_spec_urls(payload)
            for spec_url in spec_urls:
                if fetched >= self.swagger_specs:
                    break
                if not swaggerhub_url_allowed(spec_url):
                    continue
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

    def _search_terms(self) -> list[str]:
        terms: list[str] = []
        for raw in list(self.roots) + [e for e in self.entities if e]:
            text = str(raw or "").strip()
            if text and text not in terms:
                terms.append(text)
            if text in self.roots and "." in text:
                label = text.split(".", 1)[0].strip()
                if label and label not in terms:
                    terms.append(label)
        return terms

    def _gitlab_headers(self) -> dict[str, str]:
        token = (os.environ.get("GITLAB_TOKEN") or "").strip()
        if not token:
            return {}
        return {"PRIVATE-TOKEN": token}

    def _gitcode_token(self) -> str:
        return (
            os.environ.get("GITCODE_TOKEN")
            or os.environ.get("ATOMGIT_TOKEN")
            or ""
        ).strip()

    def _gitcode_headers(self) -> dict[str, str]:
        token = self._gitcode_token()
        if not token:
            return {"Accept": "application/json"}
        return {"Accept": "application/json", "Authorization": "Bearer " + token}

    def run_gitlab(self) -> None:
        health = {"status": "skipped", "count": 0, "projects": 0, "reason": ""}
        if not self.enable["gitlab"]:
            health["reason"] = "profile"
            self.source_health["gitlab"] = health
            return
        attempted = False
        failed = False
        # GitLab.com 对带点根域和较长中文主体检索目前会 500，改用根域主标签。
        queries: list[str] = []
        for root in self.roots:
            label = root.split(".", 1)[0].strip()
            if label and label not in queries:
                queries.append(label)
        for entity in self.entities:
            text = str(entity or "").strip()
            if text and text not in queries:
                queries.append(text)
        seen: set[int] = set()
        headers = self._gitlab_headers()
        ok_queries = 0
        for query in queries:
            if ok_queries and any("\u4e00" <= ch <= "\u9fff" for ch in query):
                continue
            attempted = True
            url = "https://gitlab.com/api/v4/projects?" + urllib.parse.urlencode(
                {
                    "search": query,
                    "simple": "true",
                    "per_page": min(20, max(1, self.gitlab_projects)),
                    "visibility": "public",
                }
            )
            time.sleep(1.2)
            code, _, body = http_request_retry(url, headers=headers, attempts=3)
            if code != 200:
                print(f"  [gitlab] search failed q={query!r} http={code}", flush=True)
                failed = True
                health["reason"] = f"http_{code}"
                continue
            try:
                items = json.loads(body)
            except json.JSONDecodeError:
                failed = True
                health["reason"] = "bad_json"
                continue
            if not isinstance(items, list):
                continue
            ok_queries += 1
            company_query = query not in self.roots
            for item in items:
                if not isinstance(item, dict):
                    continue
                pid = item.get("id")
                if not isinstance(pid, int) or pid in seen:
                    continue
                if health["projects"] >= self.gitlab_projects:
                    break
                seen.add(pid)
                health["projects"] += 1
                web_url = str(item.get("web_url") or "")
                blob = json.dumps(item, ensure_ascii=False)
                self.add_text(
                    "gitlab",
                    blob,
                    query=query,
                    evidence_url=web_url,
                    extra={"repo": str(item.get("path_with_namespace") or "")},
                    require_scope_for_company=company_query,
                )
                branch = str(item.get("default_branch") or "main")
                readme = (
                    f"https://gitlab.com/api/v4/projects/{pid}/repository/files/"
                    f"README.md/raw?ref={urllib.parse.quote(branch)}"
                )
                time.sleep(0.4)
                rcode, _, rbody = http_request_retry(
                    readme, headers={**headers, "Accept": "text/plain"}, attempts=3
                )
                if rcode == 200 and rbody:
                    self.add_text(
                        "gitlab",
                        rbody,
                        query=query,
                        evidence_url=web_url or readme,
                        extra={"repo": str(item.get("path_with_namespace") or ""), "path": "README.md"},
                        require_scope_for_company=company_query,
                    )
        token = (os.environ.get("GITLAB_TOKEN") or "").strip()
        if token:
            for root in self.roots:
                url = "https://gitlab.com/api/v4/search?" + urllib.parse.urlencode(
                    {"scope": "blobs", "search": root}
                )
                time.sleep(1.2)
                code, _, body = http_request_retry(url, headers=headers)
                if code != 200:
                    failed = True
                    health["reason"] = f"blob_http_{code}"
                    continue
                try:
                    blobs = json.loads(body)
                except json.JSONDecodeError:
                    continue
                if not isinstance(blobs, list):
                    continue
                for blob in blobs[:20]:
                    if not isinstance(blob, dict):
                        continue
                    text = str(blob.get("data") or "")
                    evidence = str(blob.get("path") or "")
                    self.add_text(
                        "gitlab",
                        text,
                        query=root,
                        evidence_url=evidence,
                        extra={"path": str(blob.get("path") or "")},
                    )
        health["count"] = len(self.by_source.get("gitlab") or [])
        health["ok_queries"] = ok_queries
        if not attempted:
            health["status"] = "skipped"
        elif ok_queries == 0:
            health["status"] = "degraded"
        else:
            health["status"] = "ok" if health["count"] else "empty"
            if failed:
                health["partial_fail"] = True
        self.source_health["gitlab"] = health
        print(f"  [gitlab] hosts={health['count']} projects={health['projects']}", flush=True)

    def run_sourcegraph(self) -> None:
        health = {"status": "skipped", "count": 0, "queries": 0, "matches": 0, "reason": ""}
        if not self.enable["sourcegraph"]:
            health["reason"] = "profile"
            self.source_health["sourcegraph"] = health
            return
        attempted = False
        failed = False
        queries = list(self.roots)[: max(1, self.sourcegraph_queries)]
        raw_budget = min(12, max(4, self.sourcegraph_queries * 2))
        raw_fetched = 0
        for query in queries:
            attempted = True
            health["queries"] += 1
            q = f'"{query}" count:12'
            url = "https://sourcegraph.com/.api/search/stream?" + urllib.parse.urlencode(
                {"q": q, "v": "V3"}
            )
            time.sleep(1.0)
            code, _, body = http_request_retry(
                url, headers={"Accept": "text/event-stream"}, timeout=40, attempts=3
            )
            if code != 200:
                failed = True
                health["reason"] = f"http_{code}"
                print(f"  [sourcegraph] query failed q={query!r} http={code}", flush=True)
                continue
            matches = parse_sourcegraph_stream(body)
            health["matches"] += len(matches)
            for match in matches:
                repo = match.get("repository") or ""
                path = match.get("path") or ""
                evidence = f"https://sourcegraph.com/{repo}/-/blob/{path}" if repo and path else url
                text = match.get("text") or ""
                if text:
                    self.add_text(
                        "sourcegraph",
                        text,
                        query=query,
                        evidence_url=evidence,
                        extra={"repo": repo, "path": path},
                    )
                if repo and path and raw_fetched < raw_budget:
                    raw_url = f"https://sourcegraph.com/{repo}/-/raw/{path}"
                    time.sleep(0.3)
                    rcode, _, rbody = http_request(
                        raw_url, headers={"Accept": "text/plain"}, timeout=20
                    )
                    raw_fetched += 1
                    if rcode == 200 and rbody:
                        self.add_text(
                            "sourcegraph",
                            rbody,
                            query=query,
                            evidence_url=evidence,
                            extra={"repo": repo, "path": path},
                        )
        health["count"] = len(self.by_source.get("sourcegraph") or [])
        health["raw_files"] = raw_fetched
        if not attempted:
            health["status"] = "skipped"
        elif failed and health["count"] == 0:
            health["status"] = "degraded"
        elif failed:
            health["status"] = "degraded"
        else:
            health["status"] = "ok" if health["count"] else "empty"
        self.source_health["sourcegraph"] = health
        print(
            f"  [sourcegraph] hosts={health['count']} queries={health['queries']} matches={health['matches']}",
            flush=True,
        )

    def run_grepapp(self) -> None:
        health = {"status": "skipped", "count": 0, "queries": 0, "hits": 0, "reason": ""}
        if not self.enable["grepapp"]:
            health["reason"] = "profile"
            self.source_health["grepapp"] = health
            return
        attempted = False
        failed = False
        queries = list(self.roots)[: max(1, self.grepapp_queries)]
        headers = {
            "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36",
            "Accept": "application/json",
        }
        for query in queries:
            attempted = True
            health["queries"] += 1
            url = "https://grep.app/api/search?" + urllib.parse.urlencode({"q": query})
            time.sleep(1.4)
            code, _, body = http_request_retry(url, headers=headers, attempts=4)
            if code != 200:
                failed = True
                health["reason"] = f"http_{code}"
                print(f"  [grepapp] query failed q={query!r} http={code}", flush=True)
                continue
            try:
                payload = json.loads(body)
            except json.JSONDecodeError:
                failed = True
                health["reason"] = "bad_json"
                continue
            hits = ((payload.get("hits") or {}) if isinstance(payload, dict) else {}).get("hits") or []
            if not isinstance(hits, list):
                continue
            health["hits"] += len(hits)
            for hit in hits:
                if not isinstance(hit, dict):
                    continue
                repo_raw = hit.get("repo")
                if isinstance(repo_raw, dict):
                    repo = str(repo_raw.get("raw") or repo_raw.get("name") or "")
                else:
                    repo = str(repo_raw or "")
                path_raw = hit.get("path")
                if isinstance(path_raw, dict):
                    path = str(path_raw.get("raw") or "")
                else:
                    path = str(path_raw or "")
                content = hit.get("content")
                snippet = ""
                if isinstance(content, dict):
                    snippet = str(content.get("snippet") or "")
                elif content:
                    snippet = str(content)
                text = strip_html(snippet)
                evidence = (
                    f"https://github.com/{repo}/blob/master/{path}"
                    if repo and path
                    else f"https://grep.app/search?q={urllib.parse.quote(query)}"
                )
                self.add_text(
                    "grepapp",
                    text + "\n" + repo + "\n" + path,
                    query=query,
                    evidence_url=evidence,
                    extra={"repo": repo, "path": path},
                )
        health["count"] = len(self.by_source.get("grepapp") or [])
        if not attempted:
            health["status"] = "skipped"
        elif failed and health["count"] == 0:
            health["status"] = "degraded"
        elif failed:
            health["status"] = "degraded"
        else:
            health["status"] = "ok" if health["count"] else "empty"
        self.source_health["grepapp"] = health
        print(f"  [grepapp] hosts={health['count']} queries={health['queries']} hits={health['hits']}", flush=True)

    def run_gitcode(self) -> None:
        health = {"status": "skipped", "count": 0, "repos": 0, "reason": ""}
        if not self.enable["gitcode"]:
            health["reason"] = "profile"
            self.source_health["gitcode"] = health
            return
        token = self._gitcode_token()
        if not token:
            health["reason"] = "missing_token"
            self.source_health["gitcode"] = health
            print("  [gitcode] skipped: missing GITCODE_TOKEN", flush=True)
            return
        attempted = False
        failed = False
        queries = self._search_terms()
        headers = self._gitcode_headers()
        seen: set[str] = set()
        for query in queries:
            attempted = True
            url = "https://api.atomgit.com/api/v5/search/repositories?" + urllib.parse.urlencode(
                {"q": query, "per_page": min(20, max(1, self.gitcode_repos)), "page": 1}
            )
            time.sleep(1.0)
            code, _, body = http_request_retry(url, headers=headers)
            if code != 200:
                failed = True
                health["reason"] = f"http_{code}"
                print(f"  [gitcode] search failed q={query!r} http={code}", flush=True)
                continue
            try:
                items = json.loads(body)
            except json.JSONDecodeError:
                failed = True
                health["reason"] = "bad_json"
                continue
            if not isinstance(items, list):
                continue
            company_query = query not in self.roots
            for item in items:
                if not isinstance(item, dict):
                    continue
                full_name = str(item.get("full_name") or "")
                if not full_name or full_name in seen:
                    continue
                if health["repos"] >= self.gitcode_repos:
                    break
                seen.add(full_name)
                health["repos"] += 1
                web_url = str(item.get("web_url") or item.get("html_url") or "")
                self.add_text(
                    "gitcode",
                    json.dumps(item, ensure_ascii=False),
                    query=query,
                    evidence_url=web_url,
                    extra={"repo": full_name},
                    require_scope_for_company=company_query,
                )
                readme = f"https://api.atomgit.com/api/v5/repos/{full_name}/readme"
                time.sleep(0.4)
                rcode, _, rbody = http_request_retry(readme, headers=headers, attempts=3)
                if rcode != 200:
                    continue
                text = rbody
                try:
                    payload = json.loads(rbody)
                    if isinstance(payload, dict) and payload.get("content"):
                        raw = str(payload.get("content") or "")
                        if str(payload.get("encoding") or "") == "base64":
                            text = base64.b64decode(raw).decode("utf-8", errors="replace")
                        else:
                            text = raw
                except json.JSONDecodeError:
                    pass
                self.add_text(
                    "gitcode",
                    text,
                    query=query,
                    evidence_url=web_url or readme,
                    extra={"repo": full_name, "path": "README"},
                    require_scope_for_company=company_query,
                )
        health["count"] = len(self.by_source.get("gitcode") or [])
        if not attempted:
            health["status"] = "skipped"
        elif failed and health["count"] == 0:
            health["status"] = "degraded"
        elif failed:
            health["status"] = "degraded"
        else:
            health["status"] = "ok" if health["count"] else "empty"
        self.source_health["gitcode"] = health
        print(f"  [gitcode] hosts={health['count']} repos={health['repos']}", flush=True)

    def _showdoc_text(self, url: str) -> str:
        parsed = urllib.parse.urlsplit(url)
        host = (parsed.hostname or "").lower()
        if "showdoc" not in host:
            return ""
        qs = urllib.parse.parse_qs(parsed.query)
        page_id = (qs.get("page_id") or [""])[0]
        chunks: list[str] = []
        headers = {"Accept": "application/json", "Referer": "https://www.showdoc.com.cn/"}
        token = (os.environ.get("SHOWDOC_TOKEN") or "").strip()
        if token:
            headers["Cookie"] = "cookie_token=" + token
        if page_id:
            api = "https://www.showdoc.com.cn/server/index.php?" + urllib.parse.urlencode(
                {"s": "/api/page/info", "page_id": page_id}
            )
            if token:
                api += "&user_token=" + urllib.parse.quote(token)
            code, _, body = http_request(api, headers=headers)
            if code == 200:
                chunks.append(body)
        path = (parsed.path or "/").strip("/")
        item_key = path.split("/")[0] if path else ""
        if item_key and item_key not in {"server", "home", "web"}:
            api = "https://www.showdoc.com.cn/server/index.php?" + urllib.parse.urlencode(
                {"s": "/api/item/info", "item_id": item_key}
            )
            code, _, body = http_request(api, headers=headers)
            if code == 200:
                chunks.append(body)
                try:
                    payload = json.loads(body)
                except json.JSONDecodeError:
                    payload = {}
                data = payload.get("data") if isinstance(payload, dict) else {}
                pages = []
                if isinstance(data, dict) and isinstance(data.get("menu"), dict):
                    pages = data["menu"].get("pages") or []
                for page in pages[:8]:
                    if not isinstance(page, dict):
                        continue
                    pid = str(page.get("page_id") or "")
                    if not pid:
                        continue
                    papi = "https://www.showdoc.com.cn/server/index.php?" + urllib.parse.urlencode(
                        {"s": "/api/page/info", "page_id": pid}
                    )
                    time.sleep(0.2)
                    pcode, _, pbody = http_request(papi, headers=headers)
                    if pcode == 200:
                        chunks.append(pbody)
        return "\n".join(chunks)

    def _apipost_text(self, url: str) -> str:
        parsed = urllib.parse.urlsplit(url)
        host = (parsed.hostname or "").lower()
        if "apipost" not in host:
            return ""
        issue_id = ""
        parts = [p for p in (parsed.path or "").split("/") if p]
        if "detail" in parts:
            idx = parts.index("detail")
            if idx + 1 < len(parts):
                issue_id = parts[idx + 1]
        qs = urllib.parse.parse_qs(parsed.query)
        issue_id = issue_id or (qs.get("issue_id") or qs.get("url") or [""])[0]
        if not issue_id:
            return ""
        api = "https://docs.apipost.net/doc/preview?" + urllib.parse.urlencode({"issue_id": issue_id})
        code, _, body = http_request(api, headers={"Accept": "application/json"})
        return body if code == 200 else ""

    def run_apifox(self) -> None:
        health = {"status": "skipped", "count": 0, "docs": 0, "reason": "", "by_kind": {}}
        if not self.enable["apifox"]:
            health["reason"] = "profile"
            self.source_health["apifox"] = health
            return
        docs = list(self.doc_seeds)[: max(0, self.apifox_docs)]
        if not docs:
            health["status"] = "empty"
            health["reason"] = "no_public_doc_seed"
            self.source_health["apifox"] = health
            print("  [docs] no public doc seed", flush=True)
            return
        failed = False
        kinds: dict[str, int] = {}
        for doc in docs:
            source = doc_source_of(doc)
            kinds[source] = kinds.get(source, 0) + 1
            time.sleep(0.4)
            code, _, body = http_request(doc, headers={"Accept": "text/html, application/json"})
            health["docs"] += 1
            extra_text = ""
            if source == "showdoc":
                extra_text = self._showdoc_text(doc)
            elif source == "apipost":
                extra_text = self._apipost_text(doc)
            blob = "\n".join(x for x in (body if code == 200 else "", extra_text) if x)
            if not blob:
                failed = True
                continue
            self.add_text(source, blob, query=doc, evidence_url=doc)
        health["by_kind"] = kinds
        health["count"] = sum(len(self.by_source.get(name) or []) for name in kinds)
        if failed and health["count"] == 0:
            health["status"] = "degraded"
        elif failed:
            health["status"] = "degraded"
        else:
            health["status"] = "ok" if health["count"] else "empty"
        self.source_health["apifox"] = health
        print(f"  [docs] hosts={health['count']} docs={health['docs']} kinds={kinds}", flush=True)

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
    ap.add_argument("--gitlab", action="store_true")
    ap.add_argument("--sourcegraph", action="store_true")
    ap.add_argument("--grepapp", action="store_true")
    ap.add_argument("--gitcode", action="store_true")
    ap.add_argument("--github-queries", type=int, default=8)
    ap.add_argument("--raw-files", type=int, default=40)
    ap.add_argument("--postman-collections", type=int, default=15)
    ap.add_argument("--gitee-pages", type=int, default=2)
    ap.add_argument("--swagger-specs", type=int, default=8)
    ap.add_argument("--apifox-docs", type=int, default=8)
    ap.add_argument("--gitlab-projects", type=int, default=8)
    ap.add_argument("--sourcegraph-queries", type=int, default=6)
    ap.add_argument("--grepapp-queries", type=int, default=6)
    ap.add_argument("--gitcode-repos", type=int, default=8)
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
    enabled = any(
        [
            args.github,
            args.gitee,
            args.postman,
            args.swaggerhub,
            args.apifox,
            args.gitlab,
            args.sourcegraph,
            args.grepapp,
            args.gitcode,
        ]
    )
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
        enable_gitlab=args.gitlab if enabled else True,
        enable_sourcegraph=args.sourcegraph if enabled else True,
        enable_grepapp=args.grepapp if enabled else True,
        enable_gitcode=args.gitcode if enabled else True,
        gitlab_projects=max(0, args.gitlab_projects),
        sourcegraph_queries=max(1, args.sourcegraph_queries),
        grepapp_queries=max(1, args.grepapp_queries),
        gitcode_repos=max(0, args.gitcode_repos),
    )
    print(f"[plat] roots={len(roots)} entities={len(entities)}", flush=True)
    collector.run_github()
    collector.run_gitee()
    collector.run_gitlab()
    collector.run_gitcode()
    collector.run_sourcegraph()
    collector.run_grepapp()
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
