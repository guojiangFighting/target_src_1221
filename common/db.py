#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""PostgreSQL 连接、迁移与通用读写。"""
from __future__ import annotations

import json
import os
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterable, Iterator

from common.runtime import env_str, load_dotenv, runs_dir, utc_now

WORKSPACE = Path(__file__).resolve().parents[1]
SCHEMA_PATH = Path(__file__).resolve().parent / "schema.sql"

_LOCK = threading.RLock()
_MIGRATED = False


class DatabaseUnavailable(RuntimeError):
    pass


def database_url() -> str:
    load_dotenv()
    return env_str("DATABASE_URL")


def db_enabled() -> bool:
    if env_str("SRC_DB_DISABLE").lower() in {"1", "true", "yes"}:
        return False
    return bool(database_url())


def tracks_outdir(outdir: Path) -> bool:
    """只把 data/runs 下的正式跑次写入权威库，避免单测临时目录污染。"""
    if not db_enabled():
        return False
    try:
        resolved = Path(outdir).resolve()
        root = runs_dir().resolve()
        return resolved == root or root in resolved.parents
    except OSError:
        return False


def require_db() -> str:
    url = database_url()
    if not url:
        raise DatabaseUnavailable("未配置 DATABASE_URL，Asset Desk 需要 PostgreSQL")
    return url


def _connect():
    import psycopg
    from psycopg.rows import dict_row

    url = require_db()
    try:
        return psycopg.connect(url, row_factory=dict_row, autocommit=False)
    except Exception as exc:  # noqa: BLE001
        raise DatabaseUnavailable(f"无法连接 PostgreSQL: {exc}") from exc


@contextmanager
def connection() -> Iterator[Any]:
    conn = _connect()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def execute(sql: str, params: Iterable[Any] | None = None) -> None:
    with connection() as conn:
        conn.execute(sql, tuple(params or ()))


def fetch_all(sql: str, params: Iterable[Any] | None = None) -> list[dict[str, Any]]:
    with connection() as conn:
        cur = conn.execute(sql, tuple(params or ()))
        return list(cur.fetchall() or [])


def fetch_one(sql: str, params: Iterable[Any] | None = None) -> dict[str, Any] | None:
    rows = fetch_all(sql, params)
    return rows[0] if rows else None


def fetch_val(sql: str, params: Iterable[Any] | None = None) -> Any:
    row = fetch_one(sql, params)
    if not row:
        return None
    return next(iter(row.values()))


def migrate() -> None:
    global _MIGRATED
    with _LOCK:
        if _MIGRATED:
            return
        sql = SCHEMA_PATH.read_text(encoding="utf-8")
        statements = [part.strip() for part in sql.split(";") if part.strip()]
        with connection() as conn:
            for stmt in statements:
                cleaned = "\n".join(
                    line for line in stmt.splitlines() if not line.strip().startswith("--")
                ).strip()
                if cleaned:
                    conn.execute(cleaned)
            conn.execute(
                """
                INSERT INTO schema_meta(key, value) VALUES ('version', '1')
                ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value
                """
            )
            conn.execute(
                """
                INSERT INTO schedule(id) VALUES (1)
                ON CONFLICT (id) DO NOTHING
                """
            )
        _MIGRATED = True


def ensure_ready() -> None:
    require_db()
    migrate()


def ping() -> dict[str, Any]:
    ensure_ready()
    row = fetch_one("SELECT current_database() AS db, current_user AS usr, now() AS ts")
    return row or {}


def jsonb(value: Any) -> str:
    return json.dumps(value if value is not None else {}, ensure_ascii=False)


def as_json(value: Any, default: Any = None) -> Any:
    if value is None:
        return default
    if isinstance(value, (dict, list)):
        return value
    if isinstance(value, str):
        try:
            return json.loads(value)
        except json.JSONDecodeError:
            return default
    return value


def ensure_run(
    run_id: str,
    *,
    target_id: str = "",
    target_key: str = "",
    subject: str = "",
    profile: str = "",
    status: str = "",
    outdir: str = "",
    started_at: str = "",
    finished_at: str = "",
    error: str = "",
    pipeline_state: dict[str, Any] | None = None,
    summary: dict[str, Any] | None = None,
    target_meta: dict[str, Any] | None = None,
) -> None:
    ensure_ready()
    execute(
        """
        INSERT INTO runs(
            run_id, target_id, target_key, subject, profile, status, outdir,
            started_at, finished_at, error, pipeline_state, summary, target_meta
        ) VALUES (
            %s, %s, %s, %s, %s, %s, %s,
            %s, %s, %s, %s::jsonb, %s::jsonb, %s::jsonb
        )
        ON CONFLICT (run_id) DO UPDATE SET
            target_id = COALESCE(NULLIF(EXCLUDED.target_id, ''), runs.target_id),
            target_key = COALESCE(NULLIF(EXCLUDED.target_key, ''), runs.target_key),
            subject = COALESCE(NULLIF(EXCLUDED.subject, ''), runs.subject),
            profile = COALESCE(NULLIF(EXCLUDED.profile, ''), runs.profile),
            status = COALESCE(NULLIF(EXCLUDED.status, ''), runs.status),
            outdir = COALESCE(NULLIF(EXCLUDED.outdir, ''), runs.outdir),
            started_at = COALESCE(NULLIF(EXCLUDED.started_at, ''), runs.started_at),
            finished_at = COALESCE(NULLIF(EXCLUDED.finished_at, ''), runs.finished_at),
            error = COALESCE(EXCLUDED.error, runs.error),
            pipeline_state = CASE
                WHEN EXCLUDED.pipeline_state = '{}'::jsonb THEN runs.pipeline_state
                ELSE EXCLUDED.pipeline_state
            END,
            summary = CASE
                WHEN EXCLUDED.summary = '{}'::jsonb THEN runs.summary
                ELSE EXCLUDED.summary
            END,
            target_meta = CASE
                WHEN EXCLUDED.target_meta = '{}'::jsonb THEN runs.target_meta
                ELSE EXCLUDED.target_meta
            END
        """,
        (
            run_id,
            target_id,
            target_key,
            subject,
            profile,
            status,
            outdir,
            started_at or utc_now(),
            finished_at,
            error,
            jsonb(pipeline_state or {}),
            jsonb(summary or {}),
            jsonb(target_meta or {}),
        ),
    )


def upsert_stage(
    run_id: str,
    stage: str,
    *,
    status: str = "",
    skipped: bool = False,
    input_hash: str = "",
    error: str = "",
    summary: dict[str, Any] | None = None,
) -> None:
    ensure_ready()
    ensure_run(run_id)
    execute(
        """
        INSERT INTO run_stages(run_id, stage, status, skipped, input_hash, error, summary, updated_at)
        VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb, %s)
        ON CONFLICT (run_id, stage) DO UPDATE SET
            status = EXCLUDED.status,
            skipped = EXCLUDED.skipped,
            input_hash = EXCLUDED.input_hash,
            error = EXCLUDED.error,
            summary = EXCLUDED.summary,
            updated_at = EXCLUDED.updated_at
        """,
        (run_id, stage, status, skipped, input_hash, error, jsonb(summary or {}), utc_now()),
    )


def get_stage(run_id: str, stage: str) -> dict[str, Any] | None:
    ensure_ready()
    return fetch_one(
        "SELECT * FROM run_stages WHERE run_id = %s AND stage = %s",
        (run_id, stage),
    )


def replace_roots(run_id: str, roots: Iterable[str], *, kind: str = "root") -> None:
    ensure_ready()
    ensure_run(run_id)
    with connection() as conn:
        conn.execute("DELETE FROM run_roots WHERE run_id = %s AND kind = %s", (run_id, kind))
        for raw in roots:
            root = str(raw or "").strip().lower().rstrip(".")
            if not root:
                continue
            conn.execute(
                """
                INSERT INTO run_roots(run_id, root, kind) VALUES (%s, %s, %s)
                ON CONFLICT DO NOTHING
                """,
                (run_id, root, kind),
            )


def list_roots(run_id: str, *, kind: str = "root") -> list[str]:
    ensure_ready()
    rows = fetch_all(
        "SELECT root FROM run_roots WHERE run_id = %s AND kind = %s ORDER BY root",
        (run_id, kind),
    )
    return [str(r["root"]) for r in rows]


def upsert_hosts(
    run_id: str,
    hosts: Iterable[str],
    *,
    source: str,
    stage: str = "",
    in_pool: bool = False,
) -> int:
    ensure_ready()
    ensure_run(run_id)
    rows: list[tuple[str, str, bool]] = []
    seen: set[str] = set()
    for raw in hosts:
        host = str(raw or "").strip().lower().rstrip(".")
        if not host or host in seen:
            continue
        seen.add(host)
        rows.append((run_id, host, in_pool))
    if not rows:
        return 0
    with connection() as conn:
        with conn.cursor() as cur:
            cur.executemany(
                """
                INSERT INTO hosts(run_id, host, in_pool) VALUES (%s, %s, %s)
                ON CONFLICT (run_id, host) DO UPDATE SET
                    in_pool = hosts.in_pool OR EXCLUDED.in_pool
                """,
                rows,
            )
            cur.executemany(
                """
                INSERT INTO host_sources(run_id, host, source, stage)
                VALUES (%s, %s, %s, %s)
                ON CONFLICT DO NOTHING
                """,
                [(run_id, host, source, stage) for _, host, _ in rows],
            )
    return len(rows)


def list_hosts(run_id: str, *, source: str | None = None, in_pool: bool | None = None) -> list[str]:
    ensure_ready()
    sql = "SELECT DISTINCT h.host FROM hosts h"
    params: list[Any] = [run_id]
    where = ["h.run_id = %s"]
    if source:
        sql += " JOIN host_sources s ON s.run_id = h.run_id AND s.host = h.host"
        where.append("s.source = %s")
        params.append(source)
    if in_pool is not None:
        where.append("h.in_pool = %s")
        params.append(in_pool)
    sql += " WHERE " + " AND ".join(where) + " ORDER BY h.host"
    return [str(r["host"]) for r in fetch_all(sql, params)]


def host_source_map(run_id: str) -> dict[str, list[str]]:
    ensure_ready()
    out: dict[str, list[str]] = {}
    for row in fetch_all(
        "SELECT host, source FROM host_sources WHERE run_id = %s ORDER BY host, source",
        (run_id,),
    ):
        out.setdefault(str(row["host"]), []).append(str(row["source"]))
    return out


def upsert_urls(
    run_id: str,
    urls: Iterable[str],
    *,
    source: str,
    stage: str = "",
    in_pool: bool = False,
    live: bool = False,
    display_eligible: bool = False,
) -> int:
    from common.assets import normalize_host

    ensure_ready()
    ensure_run(run_id)
    rows: list[tuple[str, str, str, bool, bool, bool]] = []
    seen: set[str] = set()
    for raw in urls:
        url = str(raw or "").strip()
        if not url or url in seen:
            continue
        seen.add(url)
        host = normalize_host(url) or ""
        rows.append((run_id, url, host, in_pool, live, display_eligible))
    if not rows:
        return 0
    with connection() as conn:
        with conn.cursor() as cur:
            cur.executemany(
                """
                INSERT INTO urls(run_id, url, host, in_pool, live, display_eligible)
                VALUES (%s, %s, %s, %s, %s, %s)
                ON CONFLICT (run_id, url) DO UPDATE SET
                    host = COALESCE(NULLIF(EXCLUDED.host, ''), urls.host),
                    in_pool = urls.in_pool OR EXCLUDED.in_pool,
                    live = urls.live OR EXCLUDED.live,
                    display_eligible = urls.display_eligible OR EXCLUDED.display_eligible
                """,
                rows,
            )
            cur.executemany(
                """
                INSERT INTO url_sources(run_id, url, source, stage)
                VALUES (%s, %s, %s, %s)
                ON CONFLICT DO NOTHING
                """,
                [(run_id, url, source, stage) for _, url, _, _, _, _ in rows],
            )
    return len(rows)


def list_urls(
    run_id: str,
    *,
    source: str | None = None,
    in_pool: bool | None = None,
    live: bool | None = None,
) -> list[str]:
    ensure_ready()
    sql = "SELECT DISTINCT u.url FROM urls u"
    params: list[Any] = [run_id]
    where = ["u.run_id = %s"]
    if source:
        sql += " JOIN url_sources s ON s.run_id = u.run_id AND s.url = u.url"
        where.append("s.source = %s")
        params.append(source)
    if in_pool is not None:
        where.append("u.in_pool = %s")
        params.append(in_pool)
    if live is not None:
        where.append("u.live = %s")
        params.append(live)
    sql += " WHERE " + " AND ".join(where) + " ORDER BY u.url"
    return [str(r["url"]) for r in fetch_all(sql, params)]


def replace_cert_hosts(run_id: str, items: Iterable[tuple[str, str]]) -> None:
    ensure_ready()
    ensure_run(run_id)
    with connection() as conn:
        conn.execute("DELETE FROM cert_hosts WHERE run_id = %s", (run_id,))
        for host, source in items:
            h = str(host or "").strip().lower().rstrip(".")
            src = str(source or "crtsh").strip() or "crtsh"
            if not h:
                continue
            conn.execute(
                """
                INSERT INTO cert_hosts(run_id, host, source) VALUES (%s, %s, %s)
                ON CONFLICT DO NOTHING
                """,
                (run_id, h, src),
            )


def list_cert_hosts(run_id: str) -> list[str]:
    ensure_ready()
    rows = fetch_all(
        "SELECT DISTINCT host FROM cert_hosts WHERE run_id = %s ORDER BY host",
        (run_id,),
    )
    return [str(r["host"]) for r in rows]


def replace_host_ports(run_id: str, items: Iterable[str], *, source: str = "") -> None:
    ensure_ready()
    ensure_run(run_id)
    with connection() as conn:
        if source:
            conn.execute(
                "DELETE FROM host_ports WHERE run_id = %s AND source = %s",
                (run_id, source),
            )
        else:
            conn.execute("DELETE FROM host_ports WHERE run_id = %s", (run_id,))
        for raw in items:
            hp = str(raw or "").strip()
            if not hp:
                continue
            conn.execute(
                """
                INSERT INTO host_ports(run_id, hostport, source) VALUES (%s, %s, %s)
                ON CONFLICT DO NOTHING
                """,
                (run_id, hp, source),
            )


def list_host_ports(run_id: str) -> list[str]:
    ensure_ready()
    rows = fetch_all(
        "SELECT DISTINCT hostport FROM host_ports WHERE run_id = %s ORDER BY hostport",
        (run_id,),
    )
    return [str(r["hostport"]) for r in rows]


def replace_classify(run_id: str, rows: Iterable[dict[str, Any]]) -> None:
    from common.assets import normalize_host

    ensure_ready()
    ensure_run(run_id)
    with connection() as conn:
        conn.execute("DELETE FROM classify_rows WHERE run_id = %s", (run_id,))
        for row in rows:
            if not isinstance(row, dict):
                continue
            url = str(row.get("url") or "").strip()
            if not url:
                continue
            host = str(row.get("host") or "") or (normalize_host(url) or "")
            conn.execute(
                """
                INSERT INTO classify_rows(run_id, url, host, payload)
                VALUES (%s, %s, %s, %s::jsonb)
                ON CONFLICT (run_id, url) DO UPDATE SET
                    host = EXCLUDED.host,
                    payload = EXCLUDED.payload
                """,
                (run_id, url, host, jsonb(row)),
            )


def list_classify(run_id: str) -> list[dict[str, Any]]:
    ensure_ready()
    out: list[dict[str, Any]] = []
    for row in fetch_all(
        "SELECT payload FROM classify_rows WHERE run_id = %s ORDER BY url",
        (run_id,),
    ):
        payload = as_json(row.get("payload"), {})
        if isinstance(payload, dict):
            out.append(payload)
    return out


def replace_evidence(run_id: str, rows: Iterable[dict[str, Any]]) -> None:
    ensure_ready()
    ensure_run(run_id)
    with connection() as conn:
        conn.execute("DELETE FROM evidence WHERE run_id = %s", (run_id,))
        for row in rows:
            if not isinstance(row, dict):
                continue
            conn.execute(
                """
                INSERT INTO evidence(run_id, kind, value, host, source, evidence_url, payload)
                VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb)
                """,
                (
                    run_id,
                    str(row.get("kind") or ""),
                    str(row.get("value") or ""),
                    str(row.get("host") or ""),
                    str(row.get("source") or ""),
                    str(row.get("evidence_url") or row.get("url") or ""),
                    jsonb(row),
                ),
            )


def list_evidence(run_id: str) -> list[dict[str, Any]]:
    ensure_ready()
    out: list[dict[str, Any]] = []
    for row in fetch_all(
        "SELECT payload FROM evidence WHERE run_id = %s ORDER BY id",
        (run_id,),
    ):
        payload = as_json(row.get("payload"), {})
        if isinstance(payload, dict):
            out.append(payload)
    return out


def save_snapshot(run_id: str, snap: dict[str, Any]) -> None:
    ensure_ready()
    ensure_run(run_id)
    execute(
        """
        INSERT INTO snapshots(
            run_id, target_key, profile, scope_hash, complete_scope,
            pipeline_status, captured_at, payload
        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s::jsonb)
        ON CONFLICT (run_id) DO UPDATE SET
            target_key = EXCLUDED.target_key,
            profile = EXCLUDED.profile,
            scope_hash = EXCLUDED.scope_hash,
            complete_scope = EXCLUDED.complete_scope,
            pipeline_status = EXCLUDED.pipeline_status,
            captured_at = EXCLUDED.captured_at,
            payload = EXCLUDED.payload
        """,
        (
            run_id,
            str(snap.get("target_key") or ""),
            str(snap.get("profile") or ""),
            str(snap.get("scope_hash") or ""),
            bool(snap.get("complete_scope")),
            str(snap.get("pipeline_status") or ""),
            str(snap.get("captured_at") or utc_now()),
            jsonb(snap),
        ),
    )


def load_snapshot(run_id: str) -> dict[str, Any] | None:
    ensure_ready()
    row = fetch_one("SELECT payload FROM snapshots WHERE run_id = %s", (run_id,))
    if not row:
        return None
    payload = as_json(row.get("payload"), None)
    return payload if isinstance(payload, dict) else None


def find_prev_complete_snapshot(
    *,
    target_key: str,
    scope_hash: str,
    exclude_run_id: str,
) -> dict[str, Any] | None:
    ensure_ready()
    row = fetch_one(
        """
        SELECT payload FROM snapshots
        WHERE target_key = %s
          AND scope_hash = %s
          AND complete_scope = TRUE
          AND pipeline_status IN ('ok', 'degraded')
          AND run_id <> %s
        ORDER BY captured_at DESC NULLS LAST, run_id DESC
        LIMIT 1
        """,
        (target_key, scope_hash, exclude_run_id),
    )
    if not row:
        return None
    payload = as_json(row.get("payload"), None)
    return payload if isinstance(payload, dict) else None


def save_diff(run_id: str, diff: dict[str, Any]) -> None:
    ensure_ready()
    ensure_run(run_id)
    execute(
        """
        INSERT INTO diffs(run_id, payload) VALUES (%s, %s::jsonb)
        ON CONFLICT (run_id) DO UPDATE SET payload = EXCLUDED.payload
        """,
        (run_id, jsonb(diff)),
    )


def load_diff(run_id: str) -> dict[str, Any] | None:
    ensure_ready()
    row = fetch_one("SELECT payload FROM diffs WHERE run_id = %s", (run_id,))
    if not row:
        return None
    payload = as_json(row.get("payload"), None)
    return payload if isinstance(payload, dict) else None


def get_run(run_id: str) -> dict[str, Any] | None:
    ensure_ready()
    row = fetch_one("SELECT * FROM runs WHERE run_id = %s", (run_id,))
    if not row:
        return None
    row["pipeline_state"] = as_json(row.get("pipeline_state"), {})
    row["summary"] = as_json(row.get("summary"), {})
    row["target_meta"] = as_json(row.get("target_meta"), {})
    return row


def list_run_rows() -> list[dict[str, Any]]:
    ensure_ready()
    rows = fetch_all("SELECT * FROM runs ORDER BY COALESCE(started_at, run_id) DESC")
    for row in rows:
        row["pipeline_state"] = as_json(row.get("pipeline_state"), {})
        row["summary"] = as_json(row.get("summary"), {})
        row["target_meta"] = as_json(row.get("target_meta"), {})
    return rows


def replace_queue(pending: list[dict[str, Any]], running: list[str]) -> None:
    ensure_ready()
    with connection() as conn:
        conn.execute("DELETE FROM queue_jobs")
        for idx, item in enumerate(pending, start=1):
            rid = str(item.get("id") or "")
            if not rid:
                continue
            conn.execute(
                """
                INSERT INTO queue_jobs(run_id, status, profile, target_id, scheduled, position, payload, updated_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb, %s)
                """,
                (
                    rid,
                    "queued",
                    str(item.get("profile") or ""),
                    str(item.get("target_id") or ""),
                    bool(item.get("scheduled")),
                    idx,
                    jsonb(item),
                    utc_now(),
                ),
            )
        for rid in running:
            conn.execute(
                """
                INSERT INTO queue_jobs(run_id, status, payload, updated_at)
                VALUES (%s, 'running', %s::jsonb, %s)
                ON CONFLICT (run_id) DO UPDATE SET status = 'running', updated_at = EXCLUDED.updated_at
                """,
                (str(rid), jsonb({"id": rid}), utc_now()),
            )


def load_queue() -> dict[str, Any]:
    ensure_ready()
    pending: list[dict[str, Any]] = []
    running: list[str] = []
    for row in fetch_all("SELECT * FROM queue_jobs ORDER BY COALESCE(position, 9999), run_id"):
        status = str(row.get("status") or "")
        rid = str(row.get("run_id") or "")
        if status == "running":
            running.append(rid)
            continue
        payload = as_json(row.get("payload"), {})
        if not isinstance(payload, dict):
            payload = {}
        pending.append(
            {
                "id": rid,
                "profile": row.get("profile") or payload.get("profile") or "",
                "target_id": row.get("target_id") or payload.get("target_id") or "",
                "scheduled": bool(row.get("scheduled") or payload.get("scheduled")),
            }
        )
    return {"pending": pending, "running": running}


def classified_counts() -> dict[str, int]:
    ensure_ready()
    out: dict[str, int] = {}
    for row in fetch_all("SELECT run_id, COUNT(*) AS n FROM classify_rows GROUP BY run_id"):
        out[str(row["run_id"])] = int(row["n"] or 0)
    return out


def list_complete_snapshots() -> list[dict[str, Any]]:
    ensure_ready()
    rows = fetch_all(
        """
        SELECT s.run_id, s.target_key, s.profile, s.scope_hash, s.complete_scope,
               s.pipeline_status, s.captured_at, s.payload, r.subject, r.status, r.target_id
        FROM snapshots s
        JOIN runs r ON r.run_id = s.run_id
        WHERE s.complete_scope = TRUE AND s.pipeline_status IN ('ok', 'degraded')
        ORDER BY s.captured_at DESC NULLS LAST, s.run_id DESC
        """
    )
    for row in rows:
        row["payload"] = as_json(row.get("payload"), {})
    return rows


def latest_run_for_key(target_key: str, target_id: str = "") -> dict[str, Any] | None:
    ensure_ready()
    if target_id:
        row = fetch_one(
            """
            SELECT * FROM runs
            WHERE target_id = %s
            ORDER BY COALESCE(finished_at, started_at, run_id) DESC
            LIMIT 1
            """,
            (target_id,),
        )
        if row:
            row["pipeline_state"] = as_json(row.get("pipeline_state"), {})
            row["summary"] = as_json(row.get("summary"), {})
            row["target_meta"] = as_json(row.get("target_meta"), {})
            return row
    if not target_key:
        return None
    row = fetch_one(
        """
        SELECT * FROM runs
        WHERE target_key = %s
        ORDER BY COALESCE(finished_at, started_at, run_id) DESC
        LIMIT 1
        """,
        (target_key,),
    )
    if not row:
        return None
    row["pipeline_state"] = as_json(row.get("pipeline_state"), {})
    row["summary"] = as_json(row.get("summary"), {})
    row["target_meta"] = as_json(row.get("target_meta"), {})
    return row


def stage_has_results(run_id: str, stage: str) -> bool:
    ensure_ready()
    if stage in {"12", "icp"}:
        return bool(list_roots(run_id))
    if stage in {"3", "subdomains"}:
        return bool(list_hosts(run_id, source="subdomain"))
    if stage in {"3b", "urls"}:
        return bool(list_urls(run_id, source="urljs") or list_hosts(run_id, source="urljs"))
    if stage in {"3bjs"}:
        return bool(list_hosts(run_id, source="js") or list_urls(run_id, source="js_api"))
    if stage in {"plat", "platforms"}:
        return bool(list_hosts(run_id, source="plat") or list_urls(run_id, source="plat") or list_evidence(run_id))
    if stage in {"45", "certs"}:
        return bool(list_cert_hosts(run_id) or list_hosts(run_id, source="step45"))
    if stage in {"45js", "certs_js"}:
        return True
    if stage == "merge":
        return bool(list_hosts(run_id, in_pool=True) or list_urls(run_id, in_pool=True))
    if stage in {"6", "landing"}:
        return bool(list_urls(run_id, source="landing") or list_host_ports(run_id))
    if stage == "daxin":
        return get_stage(run_id, "daxin") is not None
    if stage in {"7", "probe"}:
        return bool(list_classify(run_id))
    return get_stage(run_id, stage) is not None


def reset_migrated_flag() -> None:
    global _MIGRATED
    _MIGRATED = False
