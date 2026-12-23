#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Asset Desk 前端 API：FastAPI + 静态页。

  python api_server.py
  # → http://127.0.0.1:8788
"""
from __future__ import annotations

import csv
import json
import os
import queue
import threading
import time
import traceback
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import sys

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

ROOT = Path(__file__).resolve().parent
WORKSPACE = ROOT.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(WORKSPACE) not in sys.path:
    sys.path.insert(0, str(WORKSPACE))

from pipeline import PROFILES, Pipeline, RunConfig  # noqa: E402
from common.assets import normalize_host  # noqa: E402
from common.layout import artifact, canonical_stage, stage_dir  # noqa: E402
from common.bins import which_tool  # noqa: E402
from common.http_classify import apply_quality, is_display_eligible  # noqa: E402
from common.pathsafety import is_within, safe_run_name  # noqa: E402
from common.progress import build_progress  # noqa: E402
from common.rank import HIGH_LABELS  # noqa: E402
from common.runtime import (  # noqa: E402
    api_token,
    atomic_write_json,
    bind_host,
    bind_port,
    data_dir,
    is_loopback_host,
    load_dotenv,
    now_local,
    read_json,
    require_safe_bind,
    runs_dir,
    tz_name,
)
from common import db  # noqa: E402
from common.persist import ensure_run_imported, import_existing_runs, inventory_bundle  # noqa: E402
from common.pg_local import ensure_local_postgres  # noqa: E402

load_dotenv()
from targets_store import (  # noqa: E402
    delete_target,
    find_target,
    load_schedule,
    load_targets,
    mark_target_run,
    parse_target_input,
    query_lines,
    save_schedule,
    target_key,
    update_target,
    upsert_target,
)

RUNS = runs_dir()
WEB = ROOT / "web"
DATA = data_dir()
RUNS.mkdir(parents=True, exist_ok=True)

app = FastAPI(title="SRC Asset Pipeline Step8", version="0.4.0")
API_TOKEN = api_token()

_lock = threading.RLock()
_runs: dict[str, dict[str, Any]] = {}
_pending_cfg: dict[str, RunConfig] = {}
_queue_order: list[str] = []  # 等待中的 run_id，FIFO
_job_q: queue.Queue[str | None] = queue.Queue()
_dispatcher_started = False
_scheduler_started = False
_recovered = False


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _rel_source(outdir: Path, path: Path) -> str:
    try:
        return str(path.relative_to(outdir)).replace("\\", "/")
    except ValueError:
        return path.name


def _run_dir(run_id: str) -> Path:
    name = safe_run_name(run_id)
    if not name:
        raise HTTPException(400, "invalid run_id")
    outdir = (RUNS / name).resolve()
    if not is_within(RUNS, outdir):
        raise HTTPException(400, "invalid run_id")
    return outdir


@app.middleware("http")
async def _local_guard(request: Request, call_next):
    client = request.client.host if request.client else ""
    allow_remote = (os.environ.get("STEP8_ALLOW_REMOTE") or "").strip() in {"1", "true", "yes"}
    if not allow_remote and not is_loopback_host(bind_host()):
        allow_remote = True
    if not allow_remote and client not in ("127.0.0.1", "::1", "localhost"):
        return JSONResponse({"detail": "localhost only"}, status_code=403)
    token = API_TOKEN
    if token and request.url.path.startswith("/api/"):
        got = request.headers.get("x-step8-token") or request.query_params.get("token") or ""
        if got != token:
            return JSONResponse({"detail": "missing or invalid token"}, status_code=401)
    if allow_remote and request.url.path.startswith("/api/") and not token:
        return JSONResponse({"detail": "remote access requires STEP8_TOKEN"}, status_code=401)
    return await call_next(request)


def _queue_snapshot_unlocked() -> dict[str, Any]:
    running = [rid for rid, r in _runs.items() if r.get("status") == "running"]
    queued = list(_queue_order)
    return {
        "running": running,
        "queued": queued,
        "depth": len(queued),
        "note": "可同时创建多个 deep 任务；执行器串行跑，避免 ICP 限流文件互撞",
    }


def _queue_snapshot() -> dict[str, Any]:
    with _lock:
        return _queue_snapshot_unlocked()


def _ensure_dispatcher() -> None:
    global _dispatcher_started
    with _lock:
        if _dispatcher_started:
            return
        _dispatcher_started = True
    threading.Thread(target=_dispatcher_loop, name="step8-dispatcher", daemon=True).start()


def _dispatcher_loop() -> None:
    """单 worker：队列里可堆积多条 deep，但同一时刻只执行一条。"""
    while True:
        run_id = _job_q.get()
        if run_id is None:
            break
        with _lock:
            cfg = _pending_cfg.pop(run_id, None)
            if run_id in _queue_order:
                _queue_order.remove(run_id)
            status = (_runs.get(run_id) or {}).get("status")
        if cfg is None or status == "cancelled":
            _append_log(run_id, "[queue] 已取消，跳过执行")
            _job_q.task_done()
            continue
        _run_one(run_id, cfg)
        _job_q.task_done()


class StartRequest(BaseModel):
    profile: str = "deep"
    entities_text: str = ""
    roots_text: str = ""
    targets_text: str = ""
    query: str = ""
    force: bool = False
    keep_going: bool = True
    only: str = ""
    skip: str = ""
    from_step: str | None = None
    dry_run: bool = False
    max_hosts: int | None = Field(default=None, ge=1, le=5000)
    max_urls: int | None = Field(default=None, ge=1, le=5000)
    run_name: str = ""
    target_id: str = ""
    daily: bool = True
    scheduled: bool = False


class TargetRequest(BaseModel):
    query: str
    daily: bool = True
    profile: str = "deep"
    start: bool = True
    force: bool = False
    split: bool = False


class TargetPatch(BaseModel):
    daily: bool | None = None
    profile: str | None = None
    name: str | None = None


class SchedulePatch(BaseModel):
    enabled: bool | None = None
    time: str | None = None
    timezone: str | None = None
    profile: str | None = None


def _append_log(run_id: str, line: str) -> None:
    log_path = None
    with _lock:
        r = _runs.get(run_id)
        if not r:
            return
        r["logs"].append(f"{utc_now()} {line}")
        if len(r["logs"]) > 4000:
            r["logs"] = r["logs"][-3000:]
        log_path = Path(r["outdir"]) / "console.log"
    if log_path is None:
        return
    try:
        with log_path.open("a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception:  # noqa: BLE001
        pass


def _run_one(run_id: str, cfg: RunConfig) -> None:
    def log(msg: str) -> None:
        _append_log(run_id, msg)

    try:
        with _lock:
            _runs[run_id]["status"] = "running"
            _runs[run_id]["queue_position"] = 0
            left = len(_queue_order)
        log(f"[queue] 开始执行；队列剩余 {left}（可继续提交 deep 入队）")
        pipe = Pipeline(cfg, log=log)
        state = pipe.run()
        with _lock:
            _runs[run_id]["status"] = state.get("status", "ok")
            _runs[run_id]["state"] = state
            _runs[run_id]["finished_at"] = utc_now()
    except Exception as exc:  # noqa: BLE001
        tb = traceback.format_exc()
        log(f"ERROR: {exc}")
        log(tb)
        failed_state = {
            "run_id": run_id,
            "status": "failed",
            "profile": cfg.profile,
            "error": str(exc),
            "finished_at": utc_now(),
        }
        sp = cfg.outdir / "pipeline_state.json"
        if sp.exists():
            try:
                disk = read_json(sp)
                if isinstance(disk, dict):
                    disk.update(failed_state)
                    failed_state = disk
            except Exception:  # noqa: BLE001
                pass
        try:
            atomic_write_json(sp, failed_state)
            atomic_write_json(
                cfg.outdir / "progress.json",
                _public_progress(build_progress({"status": "failed", "error": str(exc)})),
            )
        except Exception:  # noqa: BLE001
            pass
        with _lock:
            _runs[run_id]["status"] = "failed"
            _runs[run_id]["error"] = str(exc)
            _runs[run_id]["finished_at"] = utc_now()
            _runs[run_id]["state"] = failed_state
    _persist_queue()


def _db_query() -> bool:
    if not db.db_enabled():
        return False
    try:
        return RUNS.resolve() == runs_dir().resolve()
    except OSError:
        return False


def _queue_state_path() -> Path:
    return DATA / "queue_state.json"


def _public_progress(prog: dict[str, Any]) -> dict[str, Any]:
    stages = []
    for row in prog.get("stages") or []:
        stages.append({"label": row.get("label") or "资产收集", "status": row.get("status") or "pending"})
    return {
        "status": prog.get("status"),
        "percent": prog.get("percent") or 0,
        "current": prog.get("current") or "正在启动资产收集",
        "active": list(prog.get("active") or []),
        "stages": stages,
    }


def _progress_for(outdir: Path, status_hint: str = "") -> dict[str, Any]:
    st_path = outdir / "pipeline_state.json"
    state: dict[str, Any] = {}
    if st_path.exists():
        try:
            state = read_json(st_path) or {}
        except Exception:  # noqa: BLE001
            state = {}
    if not state:
        p = outdir / "progress.json"
        if p.exists():
            try:
                return _public_progress(read_json(p))
            except Exception:  # noqa: BLE001
                pass
    if status_hint and not state.get("status"):
        state["status"] = status_hint
    if status_hint == "queued":
        state["status"] = "queued"
    return _public_progress(build_progress(state))


def _cfg_payload(run_id: str, cfg: RunConfig, extra: dict[str, Any] | None = None) -> dict[str, Any]:
    payload = {
        "id": run_id,
        "profile": cfg.profile,
        "force": cfg.force,
        "keep_going": cfg.keep_going,
        "only": sorted(cfg.only),
        "skip": sorted(cfg.skip),
        "from_step": cfg.from_step,
        "dry_run": cfg.dry_run,
        "max_hosts": cfg.max_hosts,
        "max_urls": cfg.max_urls,
        "entities": bool(cfg.entities),
        "roots": bool(cfg.roots),
        "targets": bool(cfg.targets),
    }
    if extra:
        payload.update(extra)
    return payload


def _cfg_from_outdir(outdir: Path) -> RunConfig | None:
    meta_path = outdir / "run_config.json"
    meta: dict[str, Any] = {}
    if meta_path.exists():
        try:
            meta = read_json(meta_path)
        except Exception:  # noqa: BLE001
            meta = {}
    entities = outdir / "entities.txt"
    roots = outdir / "roots_input.txt"
    targets = outdir / "targets_input.txt"
    if not entities.exists() and not roots.exists() and not (outdir / "roots.txt").exists():
        return None
    return RunConfig(
        outdir=outdir,
        profile=str(meta.get("profile") or "deep"),
        entities=entities if entities.exists() else None,
        roots=roots if roots.exists() else ((outdir / "roots.txt") if (outdir / "roots.txt").exists() else None),
        force=bool(meta.get("force")),
        keep_going=bool(meta.get("keep_going", True)),
        only=set(meta.get("only") or []),
        skip=set(meta.get("skip") or []),
        from_step=meta.get("from_step"),
        dry_run=bool(meta.get("dry_run")),
        max_hosts=meta.get("max_hosts"),
        max_urls=meta.get("max_urls"),
        targets=targets if targets.exists() else None,
    )


def _persist_queue() -> None:
    with _lock:
        pending = []
        for rid in _queue_order:
            cfg = _pending_cfg.get(rid)
            rec = dict(_runs.get(rid) or {})
            pending.append(
                {
                    "id": rid,
                    "profile": rec.get("profile"),
                    "target_id": rec.get("target_id") or "",
                    "scheduled": bool(rec.get("scheduled")),
                }
            )
            if cfg:
                pending[-1]["profile"] = cfg.profile
        running = [rid for rid, r in _runs.items() if r.get("status") == "running"]
        blob = {"updated_at": utc_now(), "pending": pending, "running": running}
    if _db_query():
        try:
            db.replace_queue(pending, running)
            return
        except Exception:  # noqa: BLE001
            pass
    try:
        atomic_write_json(_queue_state_path(), blob)
    except Exception:  # noqa: BLE001
        pass


def _enqueue_prepared(
    run_id: str,
    cfg: RunConfig,
    *,
    target_id: str = "",
    scheduled: bool = False,
    title: str = "",
) -> dict[str, Any]:
    outdir = cfg.outdir
    atomic_write_json(outdir / "run_config.json", _cfg_payload(run_id, cfg, {"target_id": target_id, "scheduled": scheduled, "title": title}))
    _ensure_dispatcher()
    with _lock:
        _queue_order.append(run_id)
        pos = len(_queue_order)
        running = any(r.get("status") == "running" for r in _runs.values())
        _runs[run_id] = {
            "id": run_id,
            "status": "queued",
            "profile": cfg.profile,
            "outdir": str(outdir),
            "started_at": utc_now(),
            "finished_at": None,
            "logs": [f"{utc_now()} [queue] 已入队 position={pos} profile={cfg.profile}"],
            "state": {},
            "error": None,
            "queue_position": pos,
            "target_id": target_id,
            "scheduled": scheduled,
            "title": title,
        }
        _pending_cfg[run_id] = cfg
    # 先落盘再入队，避免执行器与入队同时写同一状态文件
    atomic_write_json(
        outdir / "pipeline_state.json",
        {
            "run_id": run_id,
            "status": "queued",
            "profile": cfg.profile,
            "queue_position": pos,
            "started_at": utc_now(),
        },
    )
    atomic_write_json(outdir / "progress.json", _public_progress(build_progress({"status": "queued"})))
    _job_q.put(run_id)
    _persist_queue()
    if target_id:
        mark_target_run(target_id, run_id, scheduled_date=now_local().strftime("%Y-%m-%d") if scheduled else "")
    return {
        "id": run_id,
        "outdir": str(outdir),
        "status": "queued",
        "queue_position": pos,
        "message": (
            f"已创建{'并开始' if not running and pos == 1 else '并排队'}："
            f"队列位置 {pos}。"
            "可继续提交更多目标；执行器同一时刻只跑一条。"
        ),
    }


def _write_target_files(outdir: Path, entities: list[str], roots: list[str], meta: dict[str, Any]) -> tuple[Path | None, Path | None]:
    entities_path = None
    roots_path = None
    if entities:
        entities_path = outdir / "entities.txt"
        entities_path.write_text("\n".join(entities) + "\n", encoding="utf-8")
    if roots:
        roots_path = outdir / "roots_input.txt"
        roots_path.write_text("\n".join(roots) + "\n", encoding="utf-8")
    atomic_write_json(outdir / "target.json", meta)
    return entities_path, roots_path


def _recover_queue() -> None:
    global _recovered
    if _recovered:
        return
    _recovered = True
    recovered: list[str] = []
    if not RUNS.exists():
        return
    saved = {}
    if _db_query():
        try:
            saved = db.load_queue()
        except Exception:  # noqa: BLE001
            saved = {}
    if not saved:
        qp = _queue_state_path()
        if qp.exists():
            try:
                saved = read_json(qp)
            except Exception:  # noqa: BLE001
                saved = {}
    wanted = []
    for item in saved.get("pending") or []:
        if isinstance(item, dict) and item.get("id"):
            wanted.append(str(item["id"]))
    for rid in saved.get("running") or []:
        if rid not in wanted:
            wanted.append(str(rid))
    # 磁盘上仍标记 queued/running 的跑次也纳入，避免状态文件丢失
    for p in RUNS.iterdir():
        if not p.is_dir() or p.name.startswith("_dry"):
            continue
        st = p / "pipeline_state.json"
        if not st.exists():
            continue
        try:
            status = str((read_json(st) or {}).get("status") or "")
        except Exception:  # noqa: BLE001
            continue
        if status in {"queued", "running"} and p.name not in wanted:
            wanted.append(p.name)
    for rid in wanted:
        try:
            outdir = _run_dir(rid)
        except HTTPException:
            continue
        if not outdir.exists():
            continue
        st_path = outdir / "pipeline_state.json"
        try:
            disk_status = str((read_json(st_path) or {}).get("status") or "") if st_path.exists() else ""
        except Exception:  # noqa: BLE001
            disk_status = ""
        if disk_status in {"cancelled", "ok", "degraded", "failed"}:
            continue
        cfg = _cfg_from_outdir(outdir)
        if cfg is None:
            continue
        meta = {}
        rc = outdir / "run_config.json"
        if rc.exists():
            try:
                meta = read_json(rc)
            except Exception:  # noqa: BLE001
                meta = {}
        # 中断后续跑：不强制全量重来，已完成步骤走缓存
        cfg.force = False
        _enqueue_prepared(
            rid,
            cfg,
            target_id=str(meta.get("target_id") or ""),
            scheduled=bool(meta.get("scheduled")),
            title=str(meta.get("title") or ""),
        )
        recovered.append(rid)
        _append_log(rid, "[queue] 进程恢复后重新入队，已完成阶段走缓存")
    if recovered:
        print(f"[recover] requeued {len(recovered)} runs", flush=True)


def _tool_health() -> dict[str, Any]:
    bins = {
        "icpcli": which_tool("icpcli"),
        "subfinder": which_tool("subfinder"),
        "dnsx": which_tool("dnsx"),
        "httpx": which_tool("httpx"),
        "katana": which_tool("katana"),
        "gau": which_tool("gau"),
        "uncover": which_tool("uncover"),
    }
    out = {k: bool(v) for k, v in bins.items()}
    out["shodan"] = bool((os.environ.get("SHODAN_API_KEY") or "").strip())
    out["github"] = bool((os.environ.get("GITHUB_TOKEN") or os.environ.get("GITHUB_TOKENS") or "").strip())
    out["gitee"] = bool((os.environ.get("GITEE_TOKEN") or "").strip())
    out["gitlab"] = bool((os.environ.get("GITLAB_TOKEN") or "").strip())
    out["gitcode"] = bool((os.environ.get("GITCODE_TOKEN") or os.environ.get("ATOMGIT_TOKEN") or "").strip())
    out["fofa"] = bool((os.environ.get("FOFA_KEY") or os.environ.get("FOFA_API_KEY") or "").strip())
    out["daydaymap"] = bool((os.environ.get("DAYDAYMAP_API_KEY") or "").strip())
    out["hunter"] = bool((os.environ.get("HUNTER_API_KEY") or "").strip())
    out["quake"] = bool((os.environ.get("QUAKE_TOKEN") or "").strip())
    out["zoomeye"] = bool((os.environ.get("ZOOMEYE_API_KEY") or "").strip())
    out["censys"] = bool(
        (os.environ.get("CENSYS_API_ID") or os.environ.get("CENSYS_API_TOKEN") or "").strip()
        and (os.environ.get("CENSYS_API_SECRET") or os.environ.get("CENSYS_ORGANIZATION_ID") or "").strip()
    )
    out["jsluice"] = bool(which_tool("jsluice"))
    out["tlsx"] = bool(which_tool("tlsx"))
    return out


def _should_fire_schedule() -> tuple[bool, str]:
    sched = load_schedule()
    now = now_local()
    today = now.strftime("%Y-%m-%d")
    last = str(sched.get("last_trigger_date") or "")
    if not last:
        # 首次启动只记账，避免测试阶段下午一开机就把每日任务全跑一遍
        sched["last_trigger_date"] = today
        save_schedule(sched)
        return False, today
    if not sched.get("enabled"):
        return False, today
    if last == today:
        return False, today
    hh, mm = [int(x) for x in str(sched.get("time") or "00:00").split(":")]
    due = now.replace(hour=hh, minute=mm, second=0, microsecond=0)
    if now >= due:
        return True, today
    return False, today


def _run_daily_schedule() -> dict[str, Any]:
    fire, today = _should_fire_schedule()
    if not fire:
        return {"fired": False, "date": today, "queued": []}
    sched = load_schedule()
    queued: list[str] = []
    for item in load_targets():
        if not item.get("daily"):
            continue
        if str(item.get("last_scheduled_date") or "") == today:
            continue
        try:
            started = _start_target_run(item, force=True, scheduled=True)
            queued.append(started["id"])
        except Exception as exc:  # noqa: BLE001
            print(f"[schedule] {item.get('id')} failed: {exc}", flush=True)
    sched["last_trigger_date"] = today
    save_schedule(sched)
    return {"fired": True, "date": today, "queued": queued}


def _scheduler_loop() -> None:
    while True:
        try:
            _run_daily_schedule()
        except Exception as exc:  # noqa: BLE001
            print(f"[schedule] {exc}", flush=True)
        time.sleep(20)


def _ensure_scheduler() -> None:
    global _scheduler_started
    with _lock:
        if _scheduler_started:
            return
        _scheduler_started = True
    threading.Thread(target=_scheduler_loop, name="step8-scheduler", daemon=True).start()


def _start_target_run(item: dict[str, Any], *, force: bool, scheduled: bool) -> dict[str, Any]:
    profile = str(item.get("profile") or load_schedule().get("profile") or "deep")
    if profile not in PROFILES:
        profile = "deep"
    run_id = time.strftime("%Y%m%d_%H%M%S") + "_" + uuid.uuid4().hex[:6]
    outdir = _run_dir(run_id)
    outdir.mkdir(parents=True, exist_ok=True)
    entities = list(item.get("entities") or [])
    roots = list(item.get("roots") or [])
    meta = {
        "id": item.get("id"),
        "name": item.get("name"),
        "key": item.get("key") or target_key(entities, roots),
        "entities": entities,
        "roots": roots,
        "profile": profile,
        "scheduled": scheduled,
    }
    entities_path, roots_path = _write_target_files(outdir, entities, roots, meta)
    cfg = RunConfig(
        outdir=outdir,
        profile=profile,
        entities=entities_path,
        roots=roots_path,
        force=force or scheduled,
        keep_going=True,
    )
    return _enqueue_prepared(
        run_id,
        cfg,
        target_id=str(item.get("id") or ""),
        scheduled=scheduled,
        title=str(item.get("name") or ""),
    )


@app.on_event("startup")
def _on_startup() -> None:
    require_safe_bind()
    ensure_local_postgres()
    db.require_db()
    db.ensure_ready()
    from targets_store import import_legacy_ledger

    import_legacy_ledger()
    import_existing_runs(RUNS)
    _recover_queue()
    _ensure_dispatcher()
    _ensure_scheduler()


@app.get("/api/health")
def health() -> dict[str, Any]:
    q = _queue_snapshot()
    return {
        "ok": True,
        "profiles": list(PROFILES),
        "time": utc_now(),
        "local_time": now_local().isoformat(timespec="seconds"),
        "timezone": tz_name(),
        "bind": f"{bind_host()}:{bind_port()}",
        "queue": q,
        "tools": _tool_health(),
        "schedule": load_schedule(),
        "database": db.ping() if db.db_enabled() else {"ok": False},
    }


@app.get("/api/queue")
def get_queue() -> dict[str, Any]:
    return _queue_snapshot()


@app.get("/api/profiles")
def profiles() -> dict[str, Any]:
    return PROFILES


@app.get("/api/runs")
def list_runs() -> list[dict[str, Any]]:
    # 内存 + 磁盘；含已分桶资产的跑次（如导入的 huolala）排前面
    items: list[dict[str, Any]] = []
    with _lock:
        for rid, r in _runs.items():
            items.append(
                {
                    "id": rid,
                    "status": r.get("status"),
                    "profile": r.get("profile"),
                    "started_at": r.get("started_at"),
                    "finished_at": r.get("finished_at"),
                    "outdir": r.get("outdir"),
                    "queue_position": r.get("queue_position"),
                    "classified": 0,
                    "featured": False,
                    "title": r.get("title") or "",
                    "target_id": r.get("target_id") or "",
                    "progress": _progress_for(Path(r.get("outdir") or ""), str(r.get("status") or "")),
                }
            )
    if _db_query():
        counts = db.classified_counts()
        for row in db.list_run_rows():
            rid = str(row.get("run_id") or "")
            if not rid or any(i["id"] == rid for i in items):
                continue
            classified = int(counts.get(rid) or 0)
            items.append(
                {
                    "id": rid,
                    "status": row.get("status") or "unknown",
                    "profile": row.get("profile") or "",
                    "started_at": row.get("started_at") or "",
                    "finished_at": row.get("finished_at") or "",
                    "outdir": row.get("outdir") or str(RUNS / rid),
                    "classified": classified,
                    "featured": classified > 0,
                    "title": row.get("subject") or "",
                    "target_id": row.get("target_id") or "",
                    "progress": _progress_for(Path(row.get("outdir") or (RUNS / rid)), str(row.get("status") or "")),
                }
            )
    for p in sorted(RUNS.glob("*"), key=lambda x: x.stat().st_mtime, reverse=True):
        if _db_query():
            break
        if not p.is_dir():
            continue
        if any(i["id"] == p.name for i in items):
            continue
        st = p / "pipeline_state.json"
        status = "unknown"
        profile = ""
        if st.exists():
            try:
                data = read_json(st)
                status = data.get("status", status)
                profile = data.get("profile", "")
            except Exception:  # noqa: BLE001
                pass
        classified = 0
        cj = artifact(p, "7", "classify.json")
        if cj.exists():
            try:
                raw = json.loads(cj.read_text(encoding="utf-8"))
                if isinstance(raw, list):
                    classified = len(raw)
            except Exception:  # noqa: BLE001
                pass
        title = ""
        started_at = ""
        tj = p / "target.json"
        if tj.exists():
            try:
                title = str((read_json(tj) or {}).get("name") or "")
            except Exception:  # noqa: BLE001
                title = ""
        if not title:
            ents = _read_lines(p / "entities.txt")
            roots_in = _read_lines(p / "roots_input.txt")
            title = ents[0] if ents else (roots_in[0] if roots_in else "")
        if st.exists():
            try:
                started_at = str((read_json(st) or {}).get("started_at") or "")
            except Exception:  # noqa: BLE001
                started_at = ""
        items.append(
            {
                "id": p.name,
                "status": status,
                "profile": profile,
                "started_at": started_at,
                "outdir": str(p),
                "classified": classified,
                "featured": classified > 0,
                "title": title,
                "mtime": p.stat().st_mtime,
                "progress": _progress_for(p, status),
            }
        )

    # 刷新排队位次
    with _lock:
        for i, rid in enumerate(_queue_order, start=1):
            if rid in _runs:
                _runs[rid]["queue_position"] = i
        for it in items:
            r = _runs.get(it["id"])
            if r and r.get("queue_position") is not None:
                it["queue_position"] = r.get("queue_position")

    live_items = [x for x in items if str(x.get("status") or "") in {"running", "queued"}]
    rest = [x for x in items if str(x.get("status") or "") not in {"running", "queued"}]
    rest_main = [
        x
        for x in rest
        if str(x.get("profile") or "") != "imported" and not str(x.get("id") or "").startswith("_")
    ]
    rest_old = [x for x in rest if x not in rest_main]
    rest_main.sort(
        key=lambda x: (
            0 if str(x.get("status") or "") == "cancelled" else 1,
            str(x.get("started_at") or x.get("id") or ""),
        ),
        reverse=True,
    )
    rest_old.sort(key=lambda x: str(x.get("id") or ""))
    return (live_items + rest_main + rest_old)[:50]


def _active_run(run_id: str, outdir: Path) -> bool:
    with _lock:
        rec = _runs.get(run_id)
        if rec and rec.get("status") in {"queued", "running"}:
            return True
        if run_id in _queue_order:
            return True
    st = outdir / "pipeline_state.json"
    if not outdir.exists() or not st.exists():
        return False
    try:
        status = str((read_json(st) or {}).get("status") or "")
    except Exception:  # noqa: BLE001
        return False
    return status in {"queued", "running"}


def _run_subject(outdir: Path, run_id: str) -> str:
    meta = read_json(outdir / "target.json") if (outdir / "target.json").exists() else {}
    if isinstance(meta, dict):
        entities = [str(x).strip() for x in (meta.get("entities") or []) if str(x).strip()]
        if entities:
            return "、".join(entities)
        if str(meta.get("name") or "").strip():
            return str(meta["name"]).strip()
    for name in ("entities.txt", "roots_input.txt", "roots.txt"):
        lines = _read_lines(outdir / name)
        if lines:
            return lines[0]
    return run_id


def _run_key(outdir: Path) -> str:
    meta = read_json(outdir / "target.json") if (outdir / "target.json").exists() else {}
    if isinstance(meta, dict) and meta.get("key"):
        return str(meta.get("key"))
    entities = [str(x).strip() for x in ((meta or {}).get("entities") or []) if str(x).strip()] if isinstance(meta, dict) else []
    roots = [str(x).strip() for x in ((meta or {}).get("roots") or []) if str(x).strip()] if isinstance(meta, dict) else []
    if not entities:
        entities = _read_lines(outdir / "entities.txt")
    if not roots:
        roots = _read_lines(outdir / "roots_input.txt") or _read_lines(outdir / "roots.txt")
    return target_key(entities, roots)


def _baseline_item(outdir: Path, *, baseline_ready: bool) -> dict[str, Any]:
    snap = {}
    if (outdir / "snapshot.json").exists():
        try:
            snap = read_json(outdir / "snapshot.json") or {}
        except Exception:  # noqa: BLE001
            snap = {}
    state = {}
    try:
        state = read_json(outdir / "pipeline_state.json") or {}
    except Exception:  # noqa: BLE001
        state = {}
    captured = str(
        snap.get("captured_at")
        or state.get("finished_at")
        or state.get("started_at")
        or ""
    )
    return {
        "subject": _run_subject(outdir, outdir.name),
        "run_id": outdir.name,
        "profile": str(snap.get("profile") or state.get("profile") or ""),
        "status": str(state.get("status") or snap.get("pipeline_status") or ""),
        "captured_at": captured,
        "baseline_ready": baseline_ready,
        "target_key": _run_key(outdir),
    }


def _latest_run_for_target(item: dict[str, Any]) -> Path | None:
    last_id = str(item.get("last_run_id") or "").strip()
    if last_id:
        cand = RUNS / last_id
        if cand.is_dir():
            return cand
    want = str(item.get("key") or "")
    latest: tuple[str, str, Path] | None = None
    if not RUNS.exists():
        return None
    for p in RUNS.iterdir():
        if not p.is_dir() or p.name.startswith("_"):
            continue
        if want and _run_key(p) != want:
            continue
        if not want and _run_subject(p, p.name) != str(item.get("name") or ""):
            continue
        state = {}
        try:
            state = read_json(p / "pipeline_state.json") or {}
        except Exception:  # noqa: BLE001
            state = {}
        stamp = str(state.get("finished_at") or state.get("started_at") or p.name)
        row = (stamp, p.name, p)
        if latest is None or row[:2] > latest[:2]:
            latest = row
    return latest[2] if latest else None


@app.get("/api/baselines")
def list_baselines() -> dict[str, Any]:
    groups: dict[str, dict[str, Any]] = {}
    if _db_query():
        for row in db.list_complete_snapshots():
            run_id = str(row.get("run_id") or "")
            outdir = RUNS / run_id
            item = {
                "subject": str(row.get("subject") or run_id),
                "run_id": run_id,
                "profile": str(row.get("profile") or ""),
                "status": str(row.get("status") or row.get("pipeline_status") or ""),
                "captured_at": str(row.get("captured_at") or ""),
                "baseline_ready": True,
                "target_key": str(row.get("target_key") or ""),
            }
            if outdir.exists():
                file_item = _baseline_item(outdir, baseline_ready=True)
                item["subject"] = str(file_item.get("subject") or item["subject"])
            subject = str(item.get("subject") or run_id)
            old = groups.get(subject)
            captured = str(item.get("captured_at") or "")
            if old is None or (captured, run_id) > (str(old.get("captured_at") or ""), str(old.get("run_id") or "")):
                groups[subject] = item
        seen_keys = {str(v.get("target_key") or "") for v in groups.values() if v.get("target_key")}
        seen_subjects = set(groups)
        for target in load_targets():
            name = str(target.get("name") or "").strip()
            key = str(target.get("key") or "")
            if not name:
                continue
            if name in seen_subjects or (key and key in seen_keys):
                continue
            latest = db.latest_run_for_key(key, str(target.get("id") or ""))
            if latest is None:
                groups[name] = {
                    "subject": name,
                    "run_id": "",
                    "profile": str(target.get("profile") or ""),
                    "status": "",
                    "captured_at": str(target.get("created_at") or ""),
                    "baseline_ready": False,
                    "target_key": key,
                }
                continue
            run_id = str(latest.get("run_id") or "")
            outdir = Path(str(latest.get("outdir") or (RUNS / run_id)))
            if outdir.exists():
                item = _baseline_item(outdir, baseline_ready=False)
            else:
                item = {
                    "subject": name,
                    "run_id": run_id,
                    "profile": str(latest.get("profile") or ""),
                    "status": str(latest.get("status") or ""),
                    "captured_at": str(latest.get("finished_at") or latest.get("started_at") or ""),
                    "baseline_ready": False,
                    "target_key": key,
                }
            item["subject"] = name
            groups[name] = item
        subjects = sorted(groups.values(), key=lambda x: (str(x.get("captured_at") or ""), str(x.get("run_id") or "")), reverse=True)
        return {"subjects": subjects}
    if RUNS.exists():
        for p in RUNS.iterdir():
            if not p.is_dir() or p.name.startswith("_"):
                continue
            if not (p / "snapshot.json").is_file():
                continue
            item = _baseline_item(p, baseline_ready=True)
            subject = str(item.get("subject") or p.name)
            old = groups.get(subject)
            captured = str(item.get("captured_at") or "")
            if old is None or (captured, p.name) > (str(old.get("captured_at") or ""), str(old.get("run_id") or "")):
                groups[subject] = item
    seen_keys = {str(v.get("target_key") or "") for v in groups.values() if v.get("target_key")}
    seen_subjects = set(groups)
    for target in load_targets():
        name = str(target.get("name") or "").strip()
        key = str(target.get("key") or "")
        if not name:
            continue
        if name in seen_subjects or (key and key in seen_keys):
            continue
        latest = _latest_run_for_target(target)
        if latest is None:
            groups[name] = {
                "subject": name,
                "run_id": "",
                "profile": str(target.get("profile") or ""),
                "status": "",
                "captured_at": str(target.get("created_at") or ""),
                "baseline_ready": False,
                "target_key": key,
            }
            continue
        item = _baseline_item(latest, baseline_ready=False)
        item["subject"] = name
        groups[name] = item
    subjects = sorted(groups.values(), key=lambda x: (str(x.get("captured_at") or ""), str(x.get("run_id") or "")), reverse=True)
    return {"subjects": subjects}


@app.post("/api/runs")
def start_run(body: StartRequest) -> dict[str, Any]:
    """创建任务：立刻入队。deep 可连建多条；后台串行执行。"""
    if body.profile not in PROFILES:
        raise HTTPException(400, f"unknown profile: {body.profile}")
    ents = body.entities_text.strip()
    roots = body.roots_text.strip()
    if body.query.strip():
        parsed = parse_target_input(body.query)
        if parsed["entities"] and not ents:
            ents = "\n".join(parsed["entities"])
        if parsed["roots"] and not roots:
            roots = "\n".join(parsed["roots"])
    if not ents and not roots:
        raise HTTPException(400, "请填写公司全称或根域名")

    with _lock:
        raw_name = body.run_name.strip()
        if raw_name:
            checked = safe_run_name(raw_name)
            if not checked:
                raise HTTPException(400, "run_name 只允许字母数字、下划线、连字符")
            run_id = checked
        else:
            run_id = time.strftime("%Y%m%d_%H%M%S") + "_" + uuid.uuid4().hex[:6]
        outdir = _run_dir(run_id)
        if body.force and _active_run(run_id, outdir):
            raise HTTPException(409, "该任务正在排队或执行，不能复用 run_id")
        if outdir.exists() and not body.force:
            run_id = run_id + "_" + uuid.uuid4().hex[:4]
            outdir = _run_dir(run_id)
        outdir.mkdir(parents=True, exist_ok=True)

        entities_path = None
        roots_path = None
        targets_path = None
        if ents:
            entities_path = outdir / "entities.txt"
            entities_path.write_text(ents + "\n", encoding="utf-8")
        if roots:
            roots_path = outdir / "roots_input.txt"
            roots_path.write_text(roots + "\n", encoding="utf-8")
        if body.targets_text.strip():
            targets_path = outdir / "targets_input.txt"
            targets_path.write_text(body.targets_text.strip() + "\n", encoding="utf-8")
        ent_list = [x.strip() for x in ents.splitlines() if x.strip()]
        root_list = [x.strip() for x in roots.splitlines() if x.strip()]
        atomic_write_json(
            outdir / "target.json",
            {
                "id": body.target_id,
                "name": (ent_list[0] if ent_list else (root_list[0] if root_list else run_id)),
                "key": target_key(ent_list, root_list),
                "entities": ent_list,
                "roots": root_list,
                "profile": body.profile,
                "scheduled": body.scheduled,
            },
        )

        only = {canonical_stage(x.strip()) for x in body.only.split(",") if x.strip()}
        skip = {canonical_stage(x.strip()) for x in body.skip.split(",") if x.strip()}
        cfg = RunConfig(
            outdir=outdir,
            profile=body.profile,
            entities=entities_path,
            roots=roots_path,
            force=body.force,
            keep_going=body.keep_going,
            only=only,
            skip=skip,
            from_step=canonical_stage(body.from_step) if body.from_step else None,
            dry_run=body.dry_run,
            max_hosts=body.max_hosts,
            max_urls=body.max_urls,
            targets=targets_path,
        )

        title = ent_list[0] if ent_list else (root_list[0] if root_list else run_id)
        return _enqueue_prepared(
            run_id,
            cfg,
            target_id=body.target_id,
            scheduled=body.scheduled,
            title=title,
        )


@app.post("/api/runs/{run_id}/cancel")
def cancel_run(run_id: str) -> dict[str, Any]:
    """取消仍在排队的任务；已 running 的不强制杀进程（避免半截 ICP）。"""
    with _lock:
        r = _runs.get(run_id)
        if not r:
            # 磁盘历史
            outdir = _run_dir(run_id)
            if not outdir.exists():
                raise HTTPException(404, "run not found")
            raise HTTPException(400, "该跑次不在内存队列中，无法取消")
        st = r.get("status")
        if st == "queued":
            r["status"] = "cancelled"
            r["finished_at"] = utc_now()
            r["error"] = "user cancelled while queued"
            _pending_cfg.pop(run_id, None)
            if run_id in _queue_order:
                _queue_order.remove(run_id)
            outdir = Path(r.get("outdir") or "")
            if outdir.exists():
                atomic_write_json(
                    outdir / "pipeline_state.json",
                    {
                        "run_id": run_id,
                        "status": "cancelled",
                        "profile": r.get("profile"),
                        "finished_at": utc_now(),
                    },
                )
            _append_log(run_id, "[queue] 用户取消排队任务")
            _persist_queue()
            return {"id": run_id, "status": "cancelled"}
        if st == "running":
            raise HTTPException(
                400,
                "任务已在执行中，当前版本不支持中途强杀（避免 ICP/扫描半截）。可等其结束或以后加 abort。",
            )
        raise HTTPException(400, f"状态为 {st}，无需取消")


@app.get("/api/runs/{run_id}")
def get_run(run_id: str) -> dict[str, Any]:
    with _lock:
        r = _runs.get(run_id)
        if r:
            return {
                "id": run_id,
                "status": r.get("status"),
                "profile": r.get("profile"),
                "outdir": r.get("outdir"),
                "started_at": r.get("started_at"),
                "finished_at": r.get("finished_at"),
                "error": r.get("error"),
                "state": r.get("state") or {},
                "log_lines": len(r.get("logs") or []),
                "queue_position": r.get("queue_position"),
                "title": r.get("title") or "",
                "progress": _progress_for(Path(r.get("outdir") or ""), str(r.get("status") or "")),
            }
    if _db_query():
        row = db.get_run(run_id)
        if row:
            outdir = Path(str(row.get("outdir") or _run_dir(run_id)))
            state = row.get("pipeline_state") if isinstance(row.get("pipeline_state"), dict) else {}
            return {
                "id": run_id,
                "status": row.get("status") or state.get("status") or "unknown",
                "profile": row.get("profile") or state.get("profile"),
                "outdir": str(outdir),
                "started_at": row.get("started_at"),
                "finished_at": row.get("finished_at"),
                "error": row.get("error"),
                "state": state,
                "log_lines": 0,
                "progress": _progress_for(outdir, str(row.get("status") or "")),
            }
    # disk
    outdir = _run_dir(run_id)
    if not outdir.exists():
        raise HTTPException(404, "run not found")
    st = outdir / "pipeline_state.json"
    state = {}
    if st.exists():
        state = read_json(st)
    return {
        "id": run_id,
        "status": state.get("status", "unknown"),
        "profile": state.get("profile"),
        "outdir": str(outdir),
        "state": state,
        "log_lines": 0,
        "progress": _progress_for(outdir, str(state.get("status") or "")),
    }


@app.get("/api/runs/{run_id}/logs")
def get_logs(run_id: str, offset: int = 0) -> dict[str, Any]:
    with _lock:
        r = _runs.get(run_id)
        if r:
            logs = r.get("logs") or []
            return {"offset": offset, "lines": logs[offset:], "total": len(logs)}
    log_path = _run_dir(run_id) / "console.log"
    if not log_path.exists():
        # fallback run.log concat
        return {"offset": offset, "lines": [], "total": 0}
    lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
    return {"offset": offset, "lines": lines[offset:], "total": len(lines)}


@app.get("/api/runs/{run_id}/summary")
def get_summary(run_id: str) -> dict[str, Any]:
    if _db_query():
        row = db.get_run(run_id)
        if row and isinstance(row.get("summary"), dict) and row.get("summary"):
            return row["summary"]
        if row and isinstance(row.get("pipeline_state"), dict) and row.get("pipeline_state"):
            return row["pipeline_state"]
    p = _run_dir(run_id) / "summary.json"
    if not p.exists():
        st = _run_dir(run_id) / "pipeline_state.json"
        if st.exists():
            return read_json(st)
        raise HTTPException(404, "summary not ready")
    return json.loads(p.read_text(encoding="utf-8"))


def _cert_hosts_of(outdir: Path) -> list[str]:
    hosts: list[str] = []
    by_source_path = artifact(outdir, "45", "by_source.json")
    if by_source_path.exists():
        try:
            by_source = json.loads(by_source_path.read_text(encoding="utf-8"))
            if isinstance(by_source, dict):
                for key in ("tlsx", "crtsh", "shodan"):
                    hosts.extend(str(x) for x in (by_source.get(key) or []) if x)
        except Exception:  # noqa: BLE001
            hosts = []
    if not hosts:
        hosts = _read_lines(artifact(outdir, "45", "hosts.txt"))
    return list(dict.fromkeys(h.strip().lower().rstrip(".") for h in hosts if h))


def _host_ports_of(outdir: Path) -> list[str]:
    return _read_lines(artifact(outdir, "6", "host_ports.txt")) or _read_lines(artifact(outdir, "45", "host_ports.txt"))


PLAT_SOURCES = {
    "github",
    "gitee",
    "gitlab",
    "gitcode",
    "sourcegraph",
    "grepapp",
    "postman",
    "swaggerhub",
    "apifox",
    "apipost",
    "showdoc",
    "eolink",
    "stoplight",
    "readme",
    "docs",
    "plat",
}


def _plat_index(outdir: Path) -> tuple[dict[str, list[str]], dict[str, str]]:
    sources: dict[str, list[str]] = {}
    evidence: dict[str, str] = {}
    by_source_path = artifact(outdir, "plat", "by_source.json")
    if by_source_path.exists():
        try:
            blob = json.loads(by_source_path.read_text(encoding="utf-8"))
            if isinstance(blob, dict):
                for src, items in blob.items():
                    if not isinstance(items, list):
                        continue
                    for item in items:
                        key = normalize_host(str(item)) or str(item).strip().lower()
                        if not key:
                            continue
                        bucket = sources.setdefault(key, [])
                        if src not in bucket:
                            bucket.append(str(src))
        except (OSError, json.JSONDecodeError):
            pass
    evidence_path = artifact(outdir, "plat", "evidence.jsonl")
    if evidence_path.exists():
        try:
            for line in evidence_path.read_text(encoding="utf-8", errors="replace").splitlines():
                if not line.strip():
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if str(rec.get("kind") or "") not in {"", "host"}:
                    value = str(rec.get("value") or "")
                    host = normalize_host(value)
                else:
                    host = normalize_host(str(rec.get("value") or ""))
                url = str(rec.get("evidence_url") or "").strip()
                if host and url and host not in evidence:
                    evidence[host] = url
        except OSError:
            pass
    return sources, evidence


def _backfill_cert_increment(outdir: Path, increment: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(increment, dict) or increment.get("cert_hosts"):
        return increment
    cert_hosts = _cert_hosts_of(outdir)
    host_ports = _host_ports_of(outdir)
    prev_certs: list[str] = []
    prev_ports: list[str] = []
    prev_id = increment.get("prev_run")
    if prev_id:
        try:
            prev_dir = _run_dir(str(prev_id))
            prev_certs = _cert_hosts_of(prev_dir)
            prev_ports = _host_ports_of(prev_dir)
        except HTTPException:
            prev_certs = []
            prev_ports = []
    added_certs = sorted(set(cert_hosts) - set(prev_certs))
    added_ports = sorted(set(host_ports) - set(prev_ports))
    out = dict(increment)
    out["cert_hosts"] = {
        "added": added_certs,
        "added_count": len(added_certs),
        "removed_count": len(set(prev_certs) - set(cert_hosts)),
    }
    out["host_ports"] = {
        "added": added_ports,
        "added_count": len(added_ports),
        "removed_count": len(set(prev_ports) - set(host_ports)),
    }
    return out


def _read_lines(path: Path) -> list[str]:
    if not path.exists():
        return []
    out: list[str] = []
    for raw in path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
        s = raw.strip()
        if s and not s.startswith("#"):
            out.append(s)
    return out


PRIORITY_BUCKETS = {"admin", "admin_candidate", "login", "login_candidate", "api", "auth_wall"}


def _is_priority_asset(asset: dict[str, Any]) -> bool:
    if asset.get("kind") == "web" and str(asset.get("bucket") or "") in PRIORITY_BUCKETS:
        return True
    host = str(asset.get("host") or "").lower().strip(".")
    return host.split(".", 1)[0] in HIGH_LABELS


REACH_LABELS = {"reachable": "可达", "unreachable": "不可达", "unprobed": "未探测"}
VALUE_LABELS = {"high": "高价值", "medium": "中价值", "low": "普通"}


def _asset_reach(asset: dict[str, Any]) -> str:
    status = asset.get("status")
    if status not in (None, ""):
        return "reachable"
    return "unreachable" if asset.get("probed") else "unprobed"


def _asset_value_score(asset: dict[str, Any], reach: str, priority: bool) -> int:
    score = 25 if reach == "reachable" else 0
    bucket = str(asset.get("bucket") or "")
    score += {
        "admin": 30,
        "api": 28,
        "login": 24,
        "auth_wall": 20,
        "admin_candidate": 18,
        "login_candidate": 16,
        "cms": 12,
        "other": 6,
        "unknown_tech": 4,
        "catchall": -10,
        "waf": -10,
    }.get(bucket, 0)
    host = str(asset.get("host") or "").lower().strip(".")
    if host.split(".", 1)[0] in HIGH_LABELS:
        score += 20
    if priority:
        score += 10
    try:
        status = int(asset.get("status"))
    except (TypeError, ValueError):
        status = None
    if status is not None:
        if 200 <= status < 300:
            score += 10
        elif 300 <= status < 400:
            score += 5
        elif status in (401, 403):
            score += 12
        elif status >= 500:
            score -= 5
    if str(asset.get("quality_state") or "") in {"waf", "catchall", "soft_404", "placeholder", "protocol_error", "evidence_only"}:
        score -= 15
    return max(0, min(100, score))


def _asset_value_level(score: int) -> str:
    if score >= 60:
        return "high"
    if score >= 30:
        return "medium"
    return "low"


GENERIC_DISCOVERY = {"host_pool", "classify", "url_pool", "landing", "merge"}
SOURCE_LABELS = {
    "root": "备案 icpcli",
    "icp": "备案 icpcli",
    "subdomain": "子域名收集",
    "crtsh": "crt.sh",
    "hackertarget": "HackerTarget",
    "otx": "AlienVault OTX",
    "urljs": "历史链接与爬取",
    "hist": "gau+cdx",
    "crawl": "katana",
    "js": "JS分析",
    "jsluice": "jsluice",
    "js_extract": "JS抽取",
    "js_hosts": "JS隐藏域",
    "js_api": "JS接口",
    "plat": "协作平台",
    "github": "GitHub",
    "gitee": "Gitee",
    "gitlab": "GitLab",
    "gitcode": "GitCode",
    "sourcegraph": "Sourcegraph",
    "grepapp": "grep.app",
    "postman": "Postman",
    "swaggerhub": "SwaggerHub",
    "apifox": "Apifox",
    "apipost": "ApiPost",
    "showdoc": "ShowDoc",
    "eolink": "Eolink",
    "stoplight": "Stoplight",
    "readme": "ReadMe",
    "docs": "公开文档",
    "step45": "证书测绘",
    "tlsx": "tlsx",
    "uncover": "uncover",
    "ip2host": "IP反查",
    "host_pool": "主机池汇总",
    "classify": "httpx探活",
}
HIDDEN_QUALITY_LABELS = {
    "soft_404": "软404",
    "placeholder": "占位页",
    "redirect_alias": "跳转别名",
    "protocol_error": "协议错误",
    "waf": "拦截页",
    "catchall": "泛响应",
    "evidence_only": "仅证据",
}


def discovery_label(src: str) -> str:
    raw = str(src or "").strip()
    if not raw:
        return ""
    if raw in SOURCE_LABELS:
        return SOURCE_LABELS[raw]
    if raw.startswith("subfinder:"):
        return "subfinder:" + raw.split(":", 1)[1]
    if raw.startswith("active:"):
        return "dnsx:" + raw.split(":", 1)[1]
    return raw


def _add_disc(bucket: dict[str, list[str]], key: str, src: str) -> None:
    if not key or not src:
        return
    items = bucket.setdefault(key, [])
    if src not in items:
        items.append(src)


def _ingest_named_items(
    path: Path,
    host_map: dict[str, list[str]],
    url_map: dict[str, list[str]] | None = None,
) -> None:
    if not path.exists():
        return
    try:
        blob = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return
    if not isinstance(blob, dict):
        return
    for src, items in blob.items():
        if not isinstance(items, list):
            continue
        label = str(src or "").strip()
        if not label:
            continue
        for item in items:
            text = str(item or "").strip()
            if not text:
                continue
            if url_map is not None and "://" in text:
                _add_disc(url_map, text, label)
            host = normalize_host(text)
            if host:
                _add_disc(host_map, host, label)


def file_discovery_maps(outdir: Path) -> tuple[dict[str, list[str]], dict[str, list[str]]]:
    hosts: dict[str, list[str]] = {}
    urls: dict[str, list[str]] = {}
    for raw in _read_lines(outdir / "roots.txt") or _read_lines(artifact(outdir, "12", "roots.txt")):
        host = normalize_host(raw)
        if host:
            _add_disc(hosts, host, "root")
    _ingest_named_items(artifact(outdir, "3", "by_source.json"), hosts, urls)
    for raw in _read_lines(artifact(outdir, "3", "subdomains.txt")):
        host = normalize_host(raw)
        if host and host not in hosts:
            _add_disc(hosts, host, "subdomain")
    _ingest_named_items(artifact(outdir, "3b", "by_source.json"), hosts, urls)
    for raw in _read_lines(artifact(outdir, "3b", "hosts_from_urljs.txt")):
        host = normalize_host(raw)
        if host:
            _add_disc(hosts, host, "urljs")
    for raw in _read_lines(artifact(outdir, "3b", "js_hosts.txt")):
        host = normalize_host(raw)
        if host:
            _add_disc(hosts, host, "js")
    _ingest_named_items(artifact(outdir, "plat", "by_source.json"), hosts, urls)
    for raw in _read_lines(artifact(outdir, "plat", "hosts.txt")):
        host = normalize_host(raw)
        if host:
            _add_disc(hosts, host, "plat")
    plat_sources, _ = _plat_index(outdir)
    for host, srcs in plat_sources.items():
        for src in srcs:
            _add_disc(hosts, host, src)
    _ingest_named_items(artifact(outdir, "45", "by_source.json"), hosts, urls)
    for raw in _read_lines(artifact(outdir, "45", "hosts.txt")):
        host = normalize_host(raw)
        if host:
            _add_disc(hosts, host, "step45")
    for raw in _read_lines(artifact(outdir, "6", "hosts_from_ip.txt")):
        host = normalize_host(raw)
        if host:
            _add_disc(hosts, host, "ip2host")
    return hosts, urls


def merge_source_maps(*maps: dict[str, list[str]] | None) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for mapping in maps:
        for key, srcs in (mapping or {}).items():
            for src in srcs:
                _add_disc(out, str(key), str(src))
    return out


COARSE_SOURCE_FINER = {
    "subdomain": lambda s: s.startswith("subfinder:") or s.startswith("active:") or s in {"crtsh", "hackertarget", "otx"},
    "urljs": lambda s: s in {"hist", "crawl"},
    "js": lambda s: s in {"jsluice", "js_extract", "js_hosts", "js_api"},
    "step45": lambda s: s in {"tlsx", "crtsh", "uncover"},
    "plat": lambda s: s
    in {
        "github",
        "gitee",
        "gitlab",
        "gitcode",
        "sourcegraph",
        "grepapp",
        "postman",
        "swaggerhub",
        "apifox",
        "apipost",
        "showdoc",
        "eolink",
        "stoplight",
        "readme",
        "docs",
    },
}


def visible_sources(srcs: list[str]) -> list[str]:
    cleaned: list[str] = []
    for src in srcs:
        if src and src not in GENERIC_DISCOVERY and src not in cleaned:
            cleaned.append(src)
    kept: list[str] = []
    for src in cleaned:
        finer = COARSE_SOURCE_FINER.get(src)
        if finer and any(finer(other) for other in cleaned if other != src):
            continue
        kept.append(src)
    return kept or [s for s in srcs if s]


def source_text(srcs: list[str]) -> str:
    labels: list[str] = []
    for src in visible_sources(srcs):
        lab = discovery_label(src)
        if lab and lab not in labels:
            labels.append(lab)
    return " · ".join(labels)


def icp_products(outdir: Path) -> dict[str, Any]:
    icp_dir = stage_dir(outdir, "12")
    apps: list[str] = []
    miniprograms: list[str] = []
    quickapps: list[str] = []
    by_entity: dict[str, dict[str, list[str]]] = {}
    entity_roots: dict[str, list[str]] = {}
    csv_path = icp_dir / "assets.csv"
    if csv_path.exists():
        try:
            with csv_path.open(encoding="utf-8-sig", newline="") as fh:
                for row in csv.DictReader(fh):
                    kind = str(row.get("asset_type") or "").strip()
                    value = str(row.get("value") or "").strip()
                    entity = str(row.get("entity") or "").strip()
                    if not value:
                        continue
                    bucket = by_entity.setdefault(
                        entity or "未归属",
                        {"apps": [], "miniprograms": [], "quickapps": [], "roots": []},
                    )
                    if kind == "app":
                        if value not in apps:
                            apps.append(value)
                        if value not in bucket["apps"]:
                            bucket["apps"].append(value)
                    elif kind == "miniprogram":
                        if value not in miniprograms:
                            miniprograms.append(value)
                        if value not in bucket["miniprograms"]:
                            bucket["miniprograms"].append(value)
                    elif kind == "quickapp":
                        if value not in quickapps:
                            quickapps.append(value)
                        if value not in bucket["quickapps"]:
                            bucket["quickapps"].append(value)
                    elif kind == "root_domain":
                        if value not in bucket["roots"]:
                            bucket["roots"].append(value)
                        if entity:
                            roots = entity_roots.setdefault(entity, [])
                            if value not in roots:
                                roots.append(value)
        except OSError:
            pass
    if not apps:
        apps = _read_lines(icp_dir / "apps.txt")
    if not miniprograms:
        miniprograms = _read_lines(icp_dir / "miniprograms.txt")
    if not quickapps:
        quickapps = _read_lines(icp_dir / "quickapps.txt")
    return {
        "apps": apps,
        "miniprograms": miniprograms,
        "quickapps": quickapps,
        "by_entity": by_entity,
        "entity_roots": entity_roots,
        "source": "备案 icpcli",
        "source_label": "备案 icpcli",
    }


def entity_for_host(host: str, entity_roots: dict[str, list[str]], entities: list[str]) -> str:
    best_entity = ""
    best_len = 0
    needle = (host or "").lower().rstrip(".")
    for entity, roots in (entity_roots or {}).items():
        for root in roots:
            item = str(root or "").lower().rstrip(".")
            if not item:
                continue
            if needle == item or needle.endswith("." + item):
                if len(item) > best_len:
                    best_entity = entity
                    best_len = len(item)
    if best_entity:
        return best_entity
    if len(entities) == 1:
        return entities[0]
    return ""


@app.get("/api/runs/{run_id}/inventory")
def get_inventory(run_id: str) -> dict[str, Any]:
    """给人看的资产清单：计数 + 分桶表 + 主机抽样，而不是文件路径堆。"""
    outdir = _run_dir(run_id)
    bundle = None
    if _db_query():
        ensure_run_imported(run_id, outdir)
        if db.get_run(run_id):
            bundle = inventory_bundle(run_id)
    if not outdir.exists() and not bundle:
        raise HTTPException(404, "run not found")

    host_pool = _read_lines(outdir / "merged" / "host_pool.txt")
    url_pool = _read_lines(outdir / "merged" / "url_pool.txt")
    subs = _read_lines(artifact(outdir, "3", "subdomains.txt"))
    hosts_3b = _read_lines(artifact(outdir, "3b", "hosts_from_urljs.txt"))
    js_hosts = _read_lines(artifact(outdir, "3b", "js_hosts.txt"))
    js_api = _read_lines(artifact(outdir, "3b", "js_api_urls.txt"))
    daxin_hosts = _read_lines(artifact(outdir, "daxin", "js_hosts.txt"))
    daxin_api = _read_lines(artifact(outdir, "daxin", "js_api_urls.txt"))
    js45_hosts = _read_lines(artifact(outdir, "45js", "js_hosts.txt"))
    js45_api = _read_lines(artifact(outdir, "45js", "js_api_urls.txt"))
    js_hosts = list(dict.fromkeys(js_hosts + js45_hosts + daxin_hosts))
    js_api = list(dict.fromkeys(js_api + js45_api + daxin_api))
    hosts_45 = _read_lines(artifact(outdir, "45", "hosts.txt"))
    hosts_plat = _read_lines(artifact(outdir, "plat", "hosts.txt"))
    urls_plat = _read_lines(artifact(outdir, "plat", "urls.txt"))
    plat_sources, plat_evidence = _plat_index(outdir)
    cert_hosts = _cert_hosts_of(outdir)
    host_ports = _host_ports_of(outdir)
    live_path = artifact(outdir, "7", "live_urls.txt")
    live = _read_lines(live_path)
    if not live:
        live_path = artifact(outdir, "6", "live_urls.txt")
        live = _read_lines(live_path)
    roots = _read_lines(outdir / "roots.txt")
    roots_input = _read_lines(outdir / "roots_input.txt")
    entities_input = _read_lines(outdir / "entities.txt")
    if not roots:
        roots = roots_input

    if bundle:
        host_pool = list(bundle.get("host_pool") or [])
        url_pool = list(bundle.get("url_pool") or [])
        subs = list(bundle.get("subs") or [])
        hosts_3b = list(bundle.get("hosts_3b") or [])
        js_hosts = list(bundle.get("js_hosts") or [])
        js_api = list(bundle.get("js_api") or [])
        hosts_45 = list(bundle.get("hosts_45") or [])
        hosts_plat = list(bundle.get("hosts_plat") or [])
        urls_plat = list(bundle.get("urls_plat") or [])
        plat_sources = dict(bundle.get("plat_sources") or {})
        plat_evidence = dict(bundle.get("plat_evidence") or {})
        cert_hosts = list(bundle.get("cert_hosts") or [])
        host_ports = list(bundle.get("host_ports") or [])
        live = list(bundle.get("live") or [])
        roots = list(bundle.get("roots") or [])
        roots_input = list((bundle.get("target_meta") or {}).get("roots") or [])
        entities_input = list(bundle.get("entities") or [])
        if not roots:
            roots = roots_input

    file_host_sources, file_url_sources = file_discovery_maps(outdir)
    host_sources = merge_source_maps(file_host_sources, (bundle or {}).get("host_sources") or {})
    url_sources = file_url_sources
    products = icp_products(outdir)
    entity_roots = dict(products.get("entity_roots") or {})

    classify: list[dict[str, Any]] = []
    if bundle:
        classify = list(bundle.get("classify") or [])
    classify_path = artifact(outdir, "7", "classify.json")
    if classify_path.exists() and not classify:
        try:
            raw = json.loads(classify_path.read_text(encoding="utf-8"))
            if isinstance(raw, list):
                classify = raw
        except Exception:  # noqa: BLE001
            classify = []

    buckets: dict[str, int] = {}
    for row in classify:
        b = str(row.get("bucket") or "other")
        buckets[b] = buckets.get(b, 0) + 1

    # 分桶文件兜底
    bdir = artifact(outdir, "7", "buckets")
    if bdir.exists() and not buckets:
        for p in bdir.glob("*.txt"):
            buckets[p.stem] = len(_read_lines(p))

    step7_summary = dict((bundle or {}).get("step7_summary") or {})
    s7 = artifact(outdir, "7", "summary.json")
    if s7.exists() and not step7_summary:
        try:
            step7_summary = json.loads(s7.read_text(encoding="utf-8"))
            if not buckets:
                buckets = dict(step7_summary.get("bucket_counts") or {})
        except Exception:  # noqa: BLE001
            pass

    classify_hosts: set[str] = set()
    assets: list[dict[str, Any]] = []
    quality_counts: dict[str, int] = {}
    for row in classify:
        apply_quality(row)
        h = normalize_host(str(row.get("host") or row.get("url") or "")) or str(row.get("host") or "").strip().lower()
        if h:
            classify_hosts.add(h)
        qs = str(row.get("quality_state") or "active")
        quality_counts[qs] = quality_counts.get(qs, 0) + 1
        url = str(row.get("url") or "")
        sources = list(host_sources.get(h) or [])
        for src in url_sources.get(url) or []:
            if src not in sources:
                sources.append(src)
        if not sources:
            sources = ["classify"]
        assets.append(
            {
                "kind": "web",
                "source": visible_sources(sources)[0] if visible_sources(sources) else "classify",
                "sources": visible_sources(sources),
                "source_label": source_text(sources) or discovery_label("classify"),
                "probed": True,
                "url": url,
                "host": h or "",
                "status": row.get("status_code"),
                "title": row.get("title") or "",
                "bucket": row.get("bucket") or "other",
                "confidence": row.get("confidence") or "",
                "live": bool(row.get("live")),
                "tech": row.get("tech") or [],
                "webserver": row.get("webserver") or "",
                "quality_state": qs,
                "quality_label": row.get("quality_label") or qs,
                "quality_reason": row.get("quality_reason") or "",
                "display_eligible": bool(is_display_eligible(row)),
                "platform_sources": plat_sources.get(h) or [],
                "evidence_url": plat_evidence.get(h) or "",
            }
        )

    probed_hosts: set[str] = set()
    for probe_file in (
        outdir / "merged" / "_step7_targets.txt",
        outdir / "merged" / "host_pool.txt",
    ):
        for raw in _read_lines(probe_file):
            h = normalize_host(raw)
            if h:
                probed_hosts.add(h)

    discovered: list[tuple[str, str]] = []
    seen_hosts: set[str] = set()
    for src, lines in (
        ("root", roots),
        ("subdomain", subs),
        ("urljs", hosts_3b),
        ("js", js_hosts),
        ("plat", hosts_plat),
        ("step45", hosts_45),
        ("host_pool", host_pool),
    ):
        for raw in lines:
            h = normalize_host(raw)
            if not h or h in seen_hosts:
                continue
            seen_hosts.add(h)
            discovered.append((h, src))

    for host, src in discovered:
        if host in classify_hosts:
            continue
        probed = host in probed_hosts
        sources = list(host_sources.get(host) or [])
        if src and src not in sources:
            sources.append(src)
        assets.append(
            {
                "kind": "host",
                "source": visible_sources(sources)[0] if visible_sources(sources) else src,
                "sources": visible_sources(sources) or ([src] if src else []),
                "source_label": source_text(sources) or discovery_label(src),
                "probed": probed,
                "url": "",
                "host": host,
                "status": None,
                "title": "",
                "bucket": "no_http" if probed else "unprobed",
                "confidence": "",
                "live": False,
                "tech": [],
                "webserver": "",
                "quality_state": "unprobed" if not probed else "evidence_only",
                "quality_label": "未探测" if not probed else "无响应",
                "quality_reason": "",
                "display_eligible": True,
                "platform_sources": plat_sources.get(host) or ([src] if src in PLAT_SOURCES or src == "plat" else []),
                "evidence_url": plat_evidence.get(host) or "",
            }
        )

    entities_for_tag = [str(x).strip() for x in entities_input if str(x).strip()]
    if not entity_roots and entities_for_tag and roots:
        entity_roots = {entities_for_tag[0]: list(roots)} if len(entities_for_tag) == 1 else {}
    for a in assets:
        a["entity"] = entity_for_host(str(a.get("host") or ""), entity_roots, entities_for_tag)
        a["priority"] = _is_priority_asset(a)
        reach = _asset_reach(a)
        score = _asset_value_score(a, reach, bool(a["priority"]))
        level = _asset_value_level(score)
        a["reach"] = reach
        a["reach_label"] = REACH_LABELS[reach]
        a["value_score"] = score
        a["value_level"] = level
        a["value_label"] = VALUE_LABELS[level]
    assets.sort(
        key=lambda a: (
            -int(a.get("value_score") or 0),
            0 if a.get("priority") else 1,
            0 if a.get("kind") == "web" else 1,
        )
    )

    buckets = {}
    for a in assets:
        b = str(a.get("bucket") or "other")
        buckets[b] = buckets.get(b, 0) + 1

    ip_summary: dict[str, Any] = {}
    if bundle and isinstance(bundle.get("ip_summary"), dict) and bundle.get("ip_summary"):
        s6data = bundle.get("ip_summary") or {}
        ip_summary = {
            "hosts_in": s6data.get("hosts_in"),
            "ips_total": s6data.get("ips_total"),
            "confidence_counts": s6data.get("confidence_counts"),
            "ports_open": s6data.get("ports_open") or s6data.get("ports_passive"),
            "profile": s6data.get("profile"),
        }
    s6 = artifact(outdir, "6", "summary_step6.json")
    if not s6.exists():
        s6 = artifact(outdir, "6", "summary.json")
    if s6.exists():
        try:
            s6data = json.loads(s6.read_text(encoding="utf-8"))
            ip_summary = {
                "hosts_in": s6data.get("hosts_in"),
                "ips_total": s6data.get("ips_total"),
                "confidence_counts": s6data.get("confidence_counts"),
                "ports_open": s6data.get("ports_open") or s6data.get("ports_passive"),
                "profile": s6data.get("profile"),
            }
        except Exception:  # noqa: BLE001
            pass

    target_meta = dict((bundle or {}).get("target_meta") or {})
    tj = outdir / "target.json"
    if tj.exists() and not target_meta:
        try:
            target_meta = read_json(tj) or {}
        except Exception:  # noqa: BLE001
            target_meta = {}
    increment = (bundle or {}).get("diff") if bundle else None
    diff_path = outdir / "diff.json"
    if diff_path.exists() and not increment:
        try:
            increment = json.loads(diff_path.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            increment = None
    if isinstance(increment, dict):
        display_now = {
            str(a.get("url") or "")
            for a in assets
            if a.get("kind") == "web" and a.get("display_eligible") and a.get("url")
        }
        live_added = list(((increment.get("live_urls") or {}).get("added") or []))
        display_added = list(((increment.get("display_urls") or {}).get("added") or []))
        if not display_added:
            display_added = [u for u in live_added if u in display_now]
        increment = dict(increment)
        increment["display_added"] = display_added
        increment["display_added_count"] = len(display_added)
        increment = _backfill_cert_increment(outdir, increment)
    daxin = (bundle or {}).get("daxin") if bundle else None
    daxin_path = artifact(outdir, "daxin", "summary.json")
    if daxin_path.exists() and not daxin:
        try:
            daxin = json.loads(daxin_path.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            daxin = None
    if isinstance(increment, dict) and isinstance(daxin, dict):
        increment = dict(increment)
        increment["daxin"] = {
            "mode": daxin.get("mode"),
            "prev_run": daxin.get("prev_run"),
            "new_hosts": daxin.get("new_hosts") or [],
            "probes": daxin.get("probes") or [],
            "status_counts": daxin.get("status_counts") or {},
            "js_api_urls": daxin.get("js_api_urls") or [],
            "js_hosts": daxin.get("js_hosts") or [],
            "new_hosts_capped": daxin.get("new_hosts_capped") or [],
            "new_hosts_truncated": daxin.get("new_hosts_truncated") or [],
            "change_queue": daxin.get("change_queue") or {},
            "maps_parsed": daxin.get("maps_parsed") or 0,
            "reachable": daxin.get("reachable"),
            "note": daxin.get("note"),
        }
    new_hosts: set[str] = set()
    new_certs: set[str] = set()
    new_urls: set[str] = set()
    new_ports: set[str] = set()
    has_prev = bool(isinstance(increment, dict) and increment.get("prev_run"))
    if has_prev:
        inc = increment or {}
        new_hosts.update(str(x) for x in ((inc.get("hosts") or {}).get("added") or []))
        new_hosts.update(str(x) for x in ((daxin or {}).get("new_hosts") or []))
        new_certs.update(str(x) for x in ((inc.get("cert_hosts") or {}).get("added") or []))
        for key in ("urls", "live_urls", "display_urls", "classified_urls"):
            new_urls.update(str(x) for x in ((inc.get(key) or {}).get("added") or []))
        for raw in (inc.get("host_ports") or {}).get("added") or []:
            port_host = str(raw).rsplit(":", 1)[0] if ":" in str(raw) else str(raw)
            if port_host:
                new_ports.add(port_host)
    for a in assets:
        types: list[str] = []
        host = str(a.get("host") or "")
        url = str(a.get("url") or "")
        if host in new_hosts:
            types.append("主机")
        if host in new_certs:
            types.append("证书")
        if url and url in new_urls:
            types.append("URL")
        if host in new_ports:
            types.append("端口")
        a["is_new"] = bool(types)
        a["new_types"] = types

    reach_counts: dict[str, int] = {}
    value_counts: dict[str, int] = {}
    for a in assets:
        reach_counts[str(a.get("reach") or "unprobed")] = reach_counts.get(str(a.get("reach") or "unprobed"), 0) + 1
        value_counts[str(a.get("value_level") or "low")] = value_counts.get(str(a.get("value_level") or "low"), 0) + 1
    new_assets = [a for a in assets if a.get("is_new")]

    title = str(target_meta.get("name") or "") or (
        "货拉拉已收集资产" if run_id.lower() == "huolala" else run_id
    )

    return {
        "run_id": run_id,
        "title": title,
        "target": target_meta,
        "input": {
            "entities": entities_input,
            "roots_input": roots_input,
            "from_icp": bool(entities_input) and not roots_input,
        },
        "increment": increment,
        "progress": _progress_for(outdir),
        "counts": {
            "roots": len(roots),
            "subdomains": len(subs),
            "hosts_3b": len(hosts_3b),
            "hosts_plat": len(hosts_plat),
            "urls_plat": len(urls_plat),
            "js_hosts": len(js_hosts),
            "js_api_urls": len(js_api),
            "daxin_new_hosts": len((daxin or {}).get("new_hosts") or []) if isinstance(daxin, dict) else 0,
            "daxin_reachable": (daxin or {}).get("reachable") if isinstance(daxin, dict) else None,
            "daxin_maps": (daxin or {}).get("maps_parsed") if isinstance(daxin, dict) else 0,
            "hosts_45": len(hosts_45),
            "cert_hosts": len(cert_hosts),
            "host_ports": len(host_ports),
            "host_pool": len(host_pool),
            "url_pool": len(url_pool),
            "live_urls": len(live),
            "https_live": step7_summary.get("https_live"),
            "http_live": step7_summary.get("http_live"),
            "classified": len(classify),
            "confirmed_live": step7_summary.get("live", len(live)),
            "display_eligible": sum(1 for a in assets if a.get("kind") == "web" and a.get("display_eligible")),
            "hidden_noise": sum(1 for a in assets if a.get("kind") == "web" and not a.get("display_eligible")),
            "apps": len(products.get("apps") or []),
            "miniprograms": len(products.get("miniprograms") or []),
            "quickapps": len(products.get("quickapps") or []),
            "candidates": step7_summary.get("candidates"),
            "hosts_inventory": len(assets),
            "probed": sum(1 for a in assets if a.get("probed")),
            "priority": sum(1 for a in assets if a.get("priority")),
            "reachable": reach_counts.get("reachable", 0),
            "unreachable": reach_counts.get("unreachable", 0),
            "unprobed": reach_counts.get("unprobed", 0),
            "high_value": value_counts.get("high", 0),
            "medium_value": value_counts.get("medium", 0),
            "low_value": value_counts.get("low", 0),
            "new_assets": len(new_assets),
            "new_priority": sum(1 for a in new_assets if a.get("priority")),
            "new_reachable": sum(1 for a in new_assets if a.get("reach") == "reachable"),
            "new_high_value": sum(1 for a in new_assets if a.get("value_level") == "high"),
            "new_hosts": len(new_hosts),
            "new_urls": len(new_urls),
            "new_certs": len(new_certs),
            "new_ports": len(new_ports),
        },
        "quality_counts": quality_counts,
        "noise_counts": {
            key: quality_counts.get(key, 0)
            for key in HIDDEN_QUALITY_LABELS
            if quality_counts.get(key, 0)
        },
        "noise_labels": HIDDEN_QUALITY_LABELS,
        "icp_products": {
            "apps": products.get("apps") or [],
            "miniprograms": products.get("miniprograms") or [],
            "quickapps": products.get("quickapps") or [],
            "by_entity": products.get("by_entity") or {},
            "source": products.get("source") or "备案 icpcli",
            "source_label": products.get("source_label") or "备案 icpcli",
        },
        "buckets": buckets,
        "ip_summary": ip_summary,
        "step7_status": step7_summary.get("status"),
        "roots": roots[:50],
        "assets": assets[:3000],
        "sources": {
            "host_pool": "merged/host_pool.txt",
            "platforms": "platforms/hosts.txt",
            "classify": _rel_source(outdir, classify_path) if classify else None,
            "live_urls": _rel_source(outdir, live_path) if live else None,
            "landing": _rel_source(outdir, s6) if ip_summary else None,
        },
    }


@app.get("/api/runs/{run_id}/progress")
def get_progress(run_id: str) -> dict[str, Any]:
    outdir = _run_dir(run_id)
    if not outdir.exists():
        raise HTTPException(404, "run not found")
    with _lock:
        hint = str((_runs.get(run_id) or {}).get("status") or "")
    return _progress_for(outdir, hint)


@app.get("/api/runs/{run_id}/diff")
def get_diff(run_id: str) -> dict[str, Any]:
    outdir = _run_dir(run_id)
    if _db_query():
        ensure_run_imported(run_id, outdir)
        data = db.load_diff(run_id)
        if isinstance(data, dict):
            return _backfill_cert_increment(outdir, data) if outdir.exists() else data
    p = outdir / "diff.json"
    if not p.exists():
        raise HTTPException(404, "diff not ready")
    data = json.loads(p.read_text(encoding="utf-8"))
    if isinstance(data, dict):
        return _backfill_cert_increment(outdir, data)
    return data


@app.get("/api/targets")
def api_list_targets() -> dict[str, Any]:
    items = load_targets()
    for item in items:
        rid = str(item.get("last_run_id") or "")
        if not rid:
            continue
        try:
            outdir = _run_dir(rid)
        except HTTPException:
            continue
        diff = db.load_diff(rid) if _db_query() else None
        diff_path = outdir / "diff.json"
        if diff is None and diff_path.exists():
            try:
                diff = json.loads(diff_path.read_text(encoding="utf-8"))
            except Exception:  # noqa: BLE001
                diff = None
        if isinstance(diff, dict):
            try:
                if outdir.exists():
                    diff = _backfill_cert_increment(outdir, diff)
                item["last_increment"] = {
                    "hosts_added": (diff.get("hosts") or {}).get("added_count"),
                    "cert_hosts_added": (diff.get("cert_hosts") or {}).get("added_count"),
                    "live_added": (diff.get("display_urls") or {}).get("added_count")
                    or (diff.get("live_urls") or {}).get("added_count"),
                    "urls_added": (diff.get("urls") or {}).get("added_count"),
                    "score": diff.get("score"),
                    "prev_run": diff.get("prev_run"),
                }
            except Exception:  # noqa: BLE001
                pass
    return {"targets": items, "schedule": load_schedule()}


@app.post("/api/targets")
def api_add_target(body: TargetRequest) -> dict[str, Any]:
    if body.profile not in PROFILES:
        raise HTTPException(400, f"unknown profile: {body.profile}")
    queries = query_lines(body.query) if body.split else [body.query]
    if body.split and not queries:
        raise HTTPException(400, "请填写公司全称或根域名")
    items: list[dict[str, Any]] = []
    runs: list[dict[str, Any]] = []
    try:
        for query in queries:
            item = upsert_target(query=query, daily=body.daily, profile=body.profile or "deep")
            items.append(item)
            if body.start:
                runs.append(_start_target_run(item, force=body.force, scheduled=False))
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return {
        "target": items[0] if items else None,
        "run": runs[0] if runs else None,
        "targets": items,
        "runs": runs,
    }


@app.patch("/api/targets/{target_id}")
def api_patch_target(target_id: str, body: TargetPatch) -> dict[str, Any]:
    patch = {k: v for k, v in body.model_dump().items() if v is not None}
    item = update_target(target_id, patch)
    if not item:
        raise HTTPException(404, "target not found")
    return item


@app.delete("/api/targets/{target_id}")
def api_delete_target(target_id: str) -> dict[str, Any]:
    if not delete_target(target_id):
        raise HTTPException(404, "target not found")
    return {"ok": True}


@app.post("/api/targets/{target_id}/collect")
def api_collect_target(target_id: str) -> dict[str, Any]:
    item = find_target(target_id)
    if not item:
        raise HTTPException(404, "target not found")
    return _start_target_run(item, force=True, scheduled=False)


@app.get("/api/schedule")
def api_get_schedule() -> dict[str, Any]:
    data = load_schedule()
    data["local_time"] = now_local().isoformat(timespec="seconds")
    data["timezone_effective"] = tz_name()
    return data


@app.put("/api/schedule")
def api_put_schedule(body: SchedulePatch) -> dict[str, Any]:
    patch = {k: v for k, v in body.model_dump().items() if v is not None}
    if "profile" in patch and patch["profile"] not in PROFILES:
        raise HTTPException(400, f"unknown profile: {patch['profile']}")
    saved = save_schedule(patch)
    saved["local_time"] = now_local().isoformat(timespec="seconds")
    return saved


@app.post("/api/schedule/run")
def api_run_schedule() -> dict[str, Any]:
    """测试用：立刻按每日增量规则入队，不等到配置时刻。"""
    sched = load_schedule()
    today = now_local().strftime("%Y-%m-%d")
    queued: list[str] = []
    for item in load_targets():
        if not item.get("daily"):
            continue
        started = _start_target_run(item, force=True, scheduled=True)
        queued.append(started["id"])
    sched["last_trigger_date"] = today
    save_schedule(sched)
    return {"fired": True, "date": today, "queued": queued}


@app.get("/api/runs/{run_id}/media")
def get_media(run_id: str, path: str):
    """安全读取跑次内文本产物。"""
    outdir = _run_dir(run_id)
    target = (outdir / path).resolve()
    if not is_within(outdir, target):
        raise HTTPException(400, "invalid path")
    if not target.exists() or not target.is_file():
        raise HTTPException(404, "not found")
    return FileResponse(target)


@app.get("/api/runs/{run_id}/artifacts")
def list_artifacts(run_id: str) -> dict[str, Any]:
    outdir = _run_dir(run_id)
    if not outdir.exists():
        raise HTTPException(404, "run not found")
    files: list[dict[str, Any]] = []
    for p in outdir.rglob("*"):
        if not p.is_file():
            continue
        rel = str(p.relative_to(outdir)).replace("\\", "/")
        if any(x in rel for x in ("__pycache__", ".pyc")):
            continue
        files.append({"path": rel, "size": p.stat().st_size})
    files.sort(key=lambda x: x["path"])
    return {"outdir": str(outdir), "files": files[:500], "count": len(files)}


@app.get("/api/runs/{run_id}/file")
def read_artifact(run_id: str, path: str) -> dict[str, Any]:
    outdir = _run_dir(run_id)
    target = (outdir / path).resolve()
    if not is_within(outdir, target):
        raise HTTPException(400, "invalid path")
    if not target.exists() or not target.is_file():
        raise HTTPException(404, "file not found")
    if target.stat().st_size > 2_000_000:
        raise HTTPException(400, "file too large to inline")
    text = target.read_text(encoding="utf-8", errors="replace")
    return {"path": path, "content": text}


@app.get("/")
def index() -> FileResponse:
    return FileResponse(WEB / "index.html")


if WEB.exists():
    app.mount("/static", StaticFiles(directory=str(WEB)), name="static")


def main() -> None:
    import uvicorn

    require_safe_bind()
    uvicorn.run(
        "api_server:app",
        host=bind_host(),
        port=bind_port(),
        reload=False,
        log_level="info",
    )


if __name__ == "__main__":
    main()
