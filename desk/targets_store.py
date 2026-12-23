#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""目标资产台账：公司全称或根域，以及每日增量调度配置。"""
from __future__ import annotations

import json
import re
import sys
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent
WORKSPACE = ROOT.parent
if str(WORKSPACE) not in sys.path:
    sys.path.insert(0, str(WORKSPACE))

from common.runtime import atomic_write_json, data_dir, load_dotenv, read_json, utc_now  # noqa: E402
from common import db  # noqa: E402

load_dotenv()

DOMAIN_RE = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$",
    re.I,
)


def store_path() -> Path:
    return data_dir() / "targets.json"


def schedule_path() -> Path:
    return data_dir() / "schedule.json"


def _read_json(path: Path, default: Any) -> Any:
    if not path.exists():
        return default
    try:
        return read_json(path)
    except Exception:  # noqa: BLE001
        bak = path.with_suffix(path.suffix + ".bak")
        if bak.exists():
            try:
                return read_json(bak)
            except Exception:  # noqa: BLE001
                return default
        return default


def _write_json(path: Path, data: Any) -> None:
    if path.exists():
        try:
            path.replace(path.with_suffix(path.suffix + ".bak"))
        except Exception:  # noqa: BLE001
            pass
    atomic_write_json(path, data)


def normalize_domain(raw: str) -> str | None:
    s = (raw or "").strip().lower()
    if not s:
        return None
    if "://" in s:
        s = urlparse(s).hostname or ""
    s = s.split("/")[0].split(":")[0].strip(".")
    if s.startswith("*."):
        s = s[2:]
    if DOMAIN_RE.match(s):
        return s
    return None


def query_lines(text: str) -> list[str]:
    blob = (text or "").replace(",", "\n").replace(";", "\n")
    out: list[str] = []
    for raw in blob.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line in out:
            continue
        out.append(line)
    return out


def parse_target_input(text: str) -> dict[str, list[str]]:
    entities: list[str] = []
    roots: list[str] = []
    blob = (text or "").replace(",", "\n").replace(";", "\n")
    for raw in blob.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        domain = normalize_domain(line)
        if domain:
            if domain not in roots:
                roots.append(domain)
        elif line not in entities:
            entities.append(line)
    return {"entities": entities, "roots": roots}


def target_key(entities: list[str], roots: list[str]) -> str:
    ents = ",".join(sorted({x.strip() for x in entities if x.strip()}))
    rs = ",".join(sorted({x.strip().lower() for x in roots if x.strip()}))
    return f"e:{ents}|r:{rs}"


def _target_from_row(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": row.get("id"),
        "name": row.get("name"),
        "key": row.get("key"),
        "entities": db.as_json(row.get("entities"), []),
        "roots": db.as_json(row.get("roots"), []),
        "profile": row.get("profile") or "deep",
        "daily": bool(row.get("daily")),
        "created_at": row.get("created_at") or "",
        "updated_at": row.get("updated_at") or "",
        "last_run_id": row.get("last_run_id") or "",
        "last_run_at": row.get("last_run_at") or "",
        "last_scheduled_date": row.get("last_scheduled_date") or "",
    }


def import_legacy_ledger() -> None:
    if not db.db_enabled():
        return
    db.ensure_ready()
    existing = db.fetch_val("SELECT COUNT(*) AS n FROM targets")
    if int(existing or 0) == 0:
        data = _read_json(store_path(), {"targets": []})
        items = data.get("targets") if isinstance(data, dict) else data
        for item in items or []:
            if isinstance(item, dict) and item.get("id"):
                _upsert_target_row(item)
    sched_row = db.fetch_one("SELECT last_trigger_date, time FROM schedule WHERE id = 1")
    if sched_row and not str(sched_row.get("last_trigger_date") or "") and schedule_path().exists():
        legacy = _read_json(schedule_path(), {})
        if isinstance(legacy, dict) and legacy:
            db.execute(
                """
                INSERT INTO schedule(id, enabled, time, timezone, profile, last_trigger_date)
                VALUES (1, %s, %s, %s, %s, %s)
                ON CONFLICT (id) DO UPDATE SET
                    enabled = EXCLUDED.enabled,
                    time = EXCLUDED.time,
                    timezone = EXCLUDED.timezone,
                    profile = EXCLUDED.profile,
                    last_trigger_date = EXCLUDED.last_trigger_date
                """,
                (
                    bool(legacy.get("enabled", True)),
                    str(legacy.get("time") or "00:00"),
                    str(legacy.get("timezone") or "Asia/Shanghai"),
                    str(legacy.get("profile") or "deep"),
                    str(legacy.get("last_trigger_date") or ""),
                ),
            )


def _upsert_target_row(item: dict[str, Any]) -> None:
    db.execute(
        """
        INSERT INTO targets(
            id, name, key, entities, roots, profile, daily,
            created_at, updated_at, last_run_id, last_run_at, last_scheduled_date
        ) VALUES (%s, %s, %s, %s::jsonb, %s::jsonb, %s, %s, %s, %s, %s, %s, %s)
        ON CONFLICT (id) DO UPDATE SET
            name = EXCLUDED.name,
            key = EXCLUDED.key,
            entities = EXCLUDED.entities,
            roots = EXCLUDED.roots,
            profile = EXCLUDED.profile,
            daily = EXCLUDED.daily,
            updated_at = EXCLUDED.updated_at,
            last_run_id = EXCLUDED.last_run_id,
            last_run_at = EXCLUDED.last_run_at,
            last_scheduled_date = EXCLUDED.last_scheduled_date
        """,
        (
            item.get("id"),
            item.get("name") or "",
            item.get("key") or "",
            db.jsonb(item.get("entities") or []),
            db.jsonb(item.get("roots") or []),
            item.get("profile") or "deep",
            bool(item.get("daily", True)),
            item.get("created_at") or utc_now(),
            item.get("updated_at") or utc_now(),
            item.get("last_run_id") or "",
            item.get("last_run_at") or "",
            item.get("last_scheduled_date") or "",
        ),
    )


def load_targets() -> list[dict[str, Any]]:
    if db.db_enabled():
        db.ensure_ready()
        import_legacy_ledger()
        rows = db.fetch_all("SELECT * FROM targets ORDER BY created_at, id")
        return [_target_from_row(r) for r in rows]
    data = _read_json(store_path(), {"targets": []})
    items = data.get("targets") if isinstance(data, dict) else data
    return [x for x in (items or []) if isinstance(x, dict)]


def save_targets(items: list[dict[str, Any]]) -> None:
    if db.db_enabled():
        db.ensure_ready()
        keep = {str(x.get("id")) for x in items if x.get("id")}
        with db.connection() as conn:
            if keep:
                conn.execute("DELETE FROM targets WHERE NOT (id = ANY(%s))", (list(keep),))
            else:
                conn.execute("DELETE FROM targets")
        for item in items:
            _upsert_target_row(item)
        return
    _write_json(store_path(), {"updated_at": utc_now(), "targets": items})


def load_schedule() -> dict[str, Any]:
    default = {
        "enabled": True,
        "time": "00:00",
        "timezone": "Asia/Shanghai",
        "profile": "deep",
        "last_trigger_date": "",
    }
    if db.db_enabled():
        db.ensure_ready()
        import_legacy_ledger()
        row = db.fetch_one("SELECT * FROM schedule WHERE id = 1") or {}
        data = {
            "enabled": bool(row.get("enabled", True)),
            "time": str(row.get("time") or "00:00"),
            "timezone": str(row.get("timezone") or "Asia/Shanghai"),
            "profile": str(row.get("profile") or "deep"),
            "last_trigger_date": str(row.get("last_trigger_date") or ""),
        }
        return data
    data = _read_json(schedule_path(), default)
    if not isinstance(data, dict):
        data = {}
    data.setdefault("enabled", True)
    data.setdefault("time", "00:00")
    data.setdefault("timezone", "Asia/Shanghai")
    data.setdefault("profile", "deep")
    data.setdefault("last_trigger_date", "")
    return data


def save_schedule(data: dict[str, Any]) -> dict[str, Any]:
    cur = load_schedule()
    cur.update(data or {})
    time_s = str(cur.get("time") or "00:00")
    if not re.match(r"^\d{1,2}:\d{2}$", time_s):
        time_s = "00:00"
    hh, mm = [int(x) for x in time_s.split(":")]
    hh = min(23, max(0, hh))
    mm = min(59, max(0, mm))
    cur["time"] = f"{hh:02d}:{mm:02d}"
    cur["enabled"] = bool(cur.get("enabled"))
    cur["profile"] = str(cur.get("profile") or "deep")
    cur["timezone"] = str(cur.get("timezone") or "Asia/Shanghai")
    if db.db_enabled():
        db.ensure_ready()
        db.execute(
            """
            INSERT INTO schedule(id, enabled, time, timezone, profile, last_trigger_date)
            VALUES (1, %s, %s, %s, %s, %s)
            ON CONFLICT (id) DO UPDATE SET
                enabled = EXCLUDED.enabled,
                time = EXCLUDED.time,
                timezone = EXCLUDED.timezone,
                profile = EXCLUDED.profile,
                last_trigger_date = EXCLUDED.last_trigger_date
            """,
            (cur["enabled"], cur["time"], cur["timezone"], cur["profile"], cur["last_trigger_date"]),
        )
        return cur
    _write_json(schedule_path(), cur)
    return cur


def upsert_target(
    *,
    query: str,
    daily: bool = True,
    profile: str = "deep",
) -> dict[str, Any]:
    parsed = parse_target_input(query)
    if not parsed["entities"] and not parsed["roots"]:
        raise ValueError("请填写公司全称或根域名")
    key = target_key(parsed["entities"], parsed["roots"])
    items = load_targets()
    for item in items:
        if item.get("key") == key:
            item["daily"] = bool(daily)
            item["profile"] = profile or item.get("profile") or "deep"
            item["updated_at"] = utc_now()
            save_targets(items)
            return item
    name = parsed["entities"][0] if parsed["entities"] else parsed["roots"][0]
    item = {
        "id": "tgt_" + uuid.uuid4().hex[:10],
        "name": name,
        "key": key,
        "entities": parsed["entities"],
        "roots": parsed["roots"],
        "profile": profile or "deep",
        "daily": bool(daily),
        "created_at": utc_now(),
        "updated_at": utc_now(),
        "last_run_id": "",
        "last_run_at": "",
        "last_scheduled_date": "",
    }
    items.append(item)
    save_targets(items)
    return item


def update_target(target_id: str, patch: dict[str, Any]) -> dict[str, Any] | None:
    items = load_targets()
    for item in items:
        if item.get("id") != target_id:
            continue
        if "daily" in patch:
            item["daily"] = bool(patch["daily"])
        if "profile" in patch and patch["profile"]:
            item["profile"] = str(patch["profile"])
        if "name" in patch and str(patch["name"]).strip():
            item["name"] = str(patch["name"]).strip()
        item["updated_at"] = utc_now()
        save_targets(items)
        return item
    return None


def mark_target_run(target_id: str, run_id: str, scheduled_date: str = "") -> None:
    items = load_targets()
    for item in items:
        if item.get("id") != target_id:
            continue
        item["last_run_id"] = run_id
        item["last_run_at"] = utc_now()
        if scheduled_date:
            item["last_scheduled_date"] = scheduled_date
        item["updated_at"] = utc_now()
        save_targets(items)
        return


def find_target(target_id: str) -> dict[str, Any] | None:
    for item in load_targets():
        if item.get("id") == target_id:
            return item
    return None


def delete_target(target_id: str) -> bool:
    items = load_targets()
    kept = [x for x in items if x.get("id") != target_id]
    if len(kept) == len(items):
        return False
    save_targets(kept)
    return True
