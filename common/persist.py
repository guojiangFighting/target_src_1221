#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把跑次目录中的阶段产物导入 PostgreSQL。文件只作为导入源和工具缓存。"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterable

from common import db
from common.assets import normalize_host
from common.layout import artifact, stage_dir
from common.runtime import read_json, utc_now


def _lines(path: Path) -> list[str]:
    if not path.exists():
        return []
    return [ln.strip() for ln in path.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]


def _json(path: Path) -> Any:
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return None


def infer_run_id(outdir: Path, explicit: str = "") -> str:
    if explicit:
        return explicit
    # collectors 的 -o 通常是 runs/<id>/<stage>
    if outdir.parent.name and outdir.parent.parent.name == "runs":
        return outdir.parent.name
    if outdir.parent.name == "runs":
        return outdir.name
    return outdir.name


def persist_run_meta(outdir: Path, run_id: str = "") -> str:
    rid = infer_run_id(outdir if (outdir / "pipeline_state.json").exists() or (outdir / "target.json").exists() else outdir.parent, run_id)
    run_dir = outdir if (outdir / "pipeline_state.json").exists() or (outdir / "target.json").exists() else outdir.parent
    state = _json(run_dir / "pipeline_state.json") or {}
    summary = _json(run_dir / "summary.json") or {}
    meta = _json(run_dir / "target.json") or {}
    if not isinstance(state, dict):
        state = {}
    if not isinstance(summary, dict):
        summary = {}
    if not isinstance(meta, dict):
        meta = {}
    subject = str(meta.get("name") or "")
    if not subject:
        ents = meta.get("entities") or _lines(run_dir / "entities.txt")
        roots = meta.get("roots") or _lines(run_dir / "roots_input.txt") or _lines(run_dir / "roots.txt")
        subject = str((ents or roots or [rid])[0])
    db.ensure_run(
        rid,
        target_id=str(meta.get("id") or meta.get("target_id") or ""),
        target_key=str(meta.get("key") or ""),
        subject=subject,
        profile=str(meta.get("profile") or state.get("profile") or ""),
        status=str(state.get("status") or ""),
        outdir=str(run_dir),
        started_at=str(state.get("started_at") or ""),
        finished_at=str(state.get("finished_at") or ""),
        error=str(state.get("error") or ""),
        pipeline_state=state,
        summary=summary if isinstance(summary, dict) else {},
        target_meta=meta,
    )
    roots = _lines(run_dir / "roots.txt")
    if roots:
        db.replace_roots(rid, roots, kind="root")
    entities = _lines(run_dir / "entities.txt")
    if entities:
        db.replace_roots(rid, entities, kind="entity")
    return rid


def persist_stage_dir(run_id: str, stage: str, stage_outdir: Path) -> None:
    db.ensure_ready()
    db.ensure_run(run_id)
    summary = _json(stage_outdir / "summary.json") or _json(stage_outdir / "js_summary.json") or {}
    if not isinstance(summary, dict):
        summary = {}
    status = str(summary.get("status") or "ok")
    db.upsert_stage(run_id, stage, status=status, summary=summary)

    if stage in {"12", "icp"}:
        roots = _lines(stage_outdir / "roots.txt")
        if roots:
            db.replace_roots(run_id, roots, kind="root")
            db.upsert_hosts(run_id, roots, source="root", stage="12")
        return

    if stage in {"3", "subdomains"}:
        hosts = _lines(stage_outdir / "subdomains.txt")
        db.upsert_hosts(run_id, hosts, source="subdomain", stage="3")
        by_source = _json(stage_outdir / "by_source.json")
        if isinstance(by_source, dict):
            for src, items in by_source.items():
                db.upsert_hosts(run_id, items or [], source=str(src), stage="3")
        return

    if stage in {"3b", "3bjs", "urls"}:
        db.upsert_urls(run_id, _lines(stage_outdir / "urls.txt"), source="urljs", stage="3b")
        db.upsert_hosts(run_id, _lines(stage_outdir / "hosts_from_urljs.txt"), source="urljs", stage="3b")
        db.upsert_hosts(run_id, _lines(stage_outdir / "js_hosts.txt"), source="js", stage=stage)
        db.upsert_urls(run_id, _lines(stage_outdir / "js_urls.txt"), source="js", stage=stage)
        db.upsert_urls(run_id, _lines(stage_outdir / "js_api_urls.txt"), source="js_api", stage=stage)
        return

    if stage in {"plat", "platforms"}:
        db.upsert_hosts(run_id, _lines(stage_outdir / "hosts.txt"), source="plat", stage="plat")
        db.upsert_urls(run_id, _lines(stage_outdir / "urls.txt"), source="plat", stage="plat")
        by_source = _json(stage_outdir / "by_source.json")
        if isinstance(by_source, dict):
            for src, items in by_source.items():
                db.upsert_hosts(run_id, items or [], source=str(src), stage="plat")
        evidence = []
        ev_path = stage_outdir / "evidence.jsonl"
        if ev_path.exists():
            for line in ev_path.read_text(encoding="utf-8", errors="replace").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(row, dict):
                    evidence.append(row)
        if evidence:
            db.replace_evidence(run_id, evidence)
        return

    if stage in {"45", "certs"}:
        db.upsert_hosts(run_id, _lines(stage_outdir / "hosts.txt"), source="step45", stage="45")
        by_source = _json(stage_outdir / "by_source.json")
        cert_items: list[tuple[str, str]] = []
        if isinstance(by_source, dict):
            for src, items in by_source.items():
                for host in items or []:
                    cert_items.append((str(host), str(src)))
                db.upsert_hosts(run_id, items or [], source=str(src), stage="45")
        if cert_items:
            db.replace_cert_hosts(run_id, cert_items)
        orgs = _lines(stage_outdir / "orgs.txt")
        if orgs:
            with db.connection() as conn:
                conn.execute("DELETE FROM cert_orgs WHERE run_id = %s", (run_id,))
                for org in orgs:
                    conn.execute(
                        "INSERT INTO cert_orgs(run_id, org) VALUES (%s, %s) ON CONFLICT DO NOTHING",
                        (run_id, org),
                    )
        ports = _lines(stage_outdir / "host_ports.txt")
        if ports:
            db.replace_host_ports(run_id, ports, source="certs")
        return

    if stage in {"45js", "certs_js"}:
        db.upsert_hosts(run_id, _lines(stage_outdir / "js_hosts.txt"), source="js", stage="45js")
        db.upsert_urls(run_id, _lines(stage_outdir / "js_urls.txt"), source="js", stage="45js")
        db.upsert_urls(run_id, _lines(stage_outdir / "js_api_urls.txt"), source="js_api", stage="45js")
        return

    if stage == "merge":
        hosts = _lines(stage_outdir / "host_pool_all.txt") or _lines(stage_outdir / "host_pool.txt")
        db.upsert_hosts(run_id, hosts, source="host_pool", stage="merge", in_pool=True)
        urls = _lines(stage_outdir / "url_pool_all.txt") or _lines(stage_outdir / "url_pool.txt")
        db.upsert_urls(run_id, urls, source="url_pool", stage="merge", in_pool=True)
        return

    if stage in {"6", "landing"}:
        db.upsert_urls(run_id, _lines(stage_outdir / "live_urls.txt"), source="landing", stage="6", live=True)
        ports = _lines(stage_outdir / "host_ports.txt")
        if ports:
            db.replace_host_ports(run_id, ports, source="landing")
        ip_classify = _json(stage_outdir / "ip_classify.json")
        if isinstance(ip_classify, dict):
            with db.connection() as conn:
                conn.execute("DELETE FROM ips WHERE run_id = %s", (run_id,))
                rows = ip_classify.get("ips") if isinstance(ip_classify.get("ips"), list) else None
                if rows is None:
                    # 兼容 {ip: {...}} 或 {real:[], cdn:[]}
                    if all(isinstance(v, dict) for v in ip_classify.values()):
                        rows = [{"ip": k, **v} for k, v in ip_classify.items()]
                    else:
                        rows = []
                        for klass, items in ip_classify.items():
                            if isinstance(items, list):
                                for ip in items:
                                    rows.append({"ip": ip, "class": klass})
                for row in rows or []:
                    if isinstance(row, str):
                        ip, klass, payload = row, "", {"ip": row}
                    elif isinstance(row, dict):
                        ip = str(row.get("ip") or "")
                        klass = str(row.get("class") or row.get("klass") or row.get("confidence") or "")
                        payload = row
                    else:
                        continue
                    if not ip:
                        continue
                    conn.execute(
                        """
                        INSERT INTO ips(run_id, ip, klass, payload) VALUES (%s, %s, %s, %s::jsonb)
                        ON CONFLICT (run_id, ip) DO UPDATE SET klass = EXCLUDED.klass, payload = EXCLUDED.payload
                        """,
                        (run_id, ip, klass, db.jsonb(payload)),
                    )
        db.upsert_hosts(run_id, _lines(stage_outdir / "hosts_from_ip.txt"), source="ip2host", stage="6")
        return

    if stage == "daxin":
        db.upsert_hosts(run_id, _lines(stage_outdir / "new_hosts.txt"), source="daxin", stage="daxin")
        db.upsert_hosts(run_id, _lines(stage_outdir / "js_hosts.txt"), source="js", stage="daxin")
        db.upsert_urls(run_id, _lines(stage_outdir / "js_urls.txt"), source="js", stage="daxin")
        db.upsert_urls(run_id, _lines(stage_outdir / "js_api_urls.txt"), source="js_api", stage="daxin")
        return

    if stage in {"7", "probe"}:
        classify = _json(stage_outdir / "classify.json")
        if isinstance(classify, list):
            db.replace_classify(run_id, [r for r in classify if isinstance(r, dict)])
            live = [str(r.get("url")) for r in classify if isinstance(r, dict) and r.get("live") and r.get("url")]
            db.upsert_urls(run_id, live, source="probe", stage="7", live=True)
        db.upsert_urls(run_id, _lines(stage_outdir / "live_urls.txt"), source="probe", stage="7", live=True)
        db.upsert_urls(
            run_id,
            _lines(stage_outdir / "display_urls.txt"),
            source="display",
            stage="7",
            display_eligible=True,
        )
        return


def persist_run_dir(outdir: Path, run_id: str = "") -> str:
    rid = persist_run_meta(outdir, run_id or outdir.name)
    mapping = [
        ("12", "12"),
        ("3", "3"),
        ("3b", "3b"),
        ("3bjs", "3bjs"),
        ("plat", "plat"),
        ("45", "45"),
        ("45js", "45js"),
        ("merge", "merge"),
        ("6", "6"),
        ("daxin", "daxin"),
        ("7", "7"),
    ]
    for sid, stage in mapping:
        path = stage_dir(outdir, sid) if sid != "merge" else outdir / "merged"
        if sid == "merge":
            path = outdir / "merged"
        if path.exists():
            persist_stage_dir(rid, stage, path)
    snap = _json(outdir / "snapshot.json")
    partial = _json(outdir / "partial_snapshot.json")
    if isinstance(snap, dict):
        # 历史 snapshot.json 可能没有 complete_scope 字段，有完整快照文件即视为基线
        if snap.get("complete_scope") is None:
            snap = dict(snap)
            snap["complete_scope"] = True
            snap.setdefault("pipeline_status", "ok")
        db.save_snapshot(rid, snap)
    elif isinstance(partial, dict):
        partial = dict(partial)
        partial.setdefault("complete_scope", False)
        db.save_snapshot(rid, partial)
    diff = _json(outdir / "diff.json")
    if isinstance(diff, dict):
        db.save_diff(rid, diff)
    return rid


def persist_collector_output(stage: str, outdir: Path, run_id: str = "") -> str | None:
    if not db.db_enabled():
        return None
    # 单测和 /tmp 验证目录不进权威库，避免污染 Desk 跑次列表。
    if not db.tracks_outdir(outdir) and not db.tracks_outdir(Path(outdir).parent):
        return None
    db.ensure_ready()
    rid = infer_run_id(outdir, run_id)
    persist_stage_dir(rid, stage, outdir)
    return rid


def finish_collector(stage: str, outdir: Path, run_id: str = "") -> None:
    try:
        persist_collector_output(stage, Path(outdir), run_id)
    except Exception as exc:  # noqa: BLE001
        print(f"[db] persist {stage} failed: {exc}", flush=True)


def run_imported(run_id: str) -> bool:
    if not db.db_enabled():
        return False
    db.ensure_ready()
    row = db.get_run(run_id)
    if not row:
        return False
    n = db.fetch_val("SELECT COUNT(*) AS n FROM hosts WHERE run_id = %s", (run_id,))
    snaps = db.load_snapshot(run_id)
    return int(n or 0) > 0 or bool(snaps) or bool(row.get("summary"))


def ensure_run_imported(run_id: str, outdir: Path) -> None:
    if not db.db_enabled():
        return
    db.ensure_ready()
    if run_imported(run_id):
        return
    if outdir.exists():
        persist_run_dir(outdir, run_id)


def import_existing_runs(runs_root: Path | None = None) -> list[str]:
    from common.runtime import runs_dir

    root = Path(runs_root) if runs_root else runs_dir()
    imported: list[str] = []
    if not db.db_enabled() or not root.exists():
        return imported
    db.ensure_ready()
    for path in sorted(root.iterdir()):
        if not path.is_dir() or path.name.startswith("_"):
            continue
        persist_run_dir(path, path.name)
        imported.append(path.name)
    return imported


def inventory_bundle(run_id: str) -> dict[str, Any]:
    db.ensure_ready()
    run = db.get_run(run_id) or {}
    meta = run.get("target_meta") if isinstance(run.get("target_meta"), dict) else {}
    host_sources = db.host_source_map(run_id)
    plat_sources: dict[str, list[str]] = {}
    plat_evidence: dict[str, str] = {}
    for host, sources in host_sources.items():
        plats = [s for s in sources if s in {"github", "gitee", "postman", "swaggerhub", "apifox", "plat"}]
        if plats:
            plat_sources[host] = plats
    for rec in db.list_evidence(run_id):
        host = normalize_host(str(rec.get("host") or rec.get("value") or "")) or ""
        url = str(rec.get("evidence_url") or rec.get("url") or "").strip()
        if host and url and host not in plat_evidence:
            plat_evidence[host] = url
        src = str(rec.get("source") or "")
        if host and src:
            bucket = plat_sources.setdefault(host, [])
            if src not in bucket:
                bucket.append(src)
    classify = db.list_classify(run_id)
    live = db.list_urls(run_id, live=True)
    return {
        "run": run,
        "target_meta": meta,
        "host_pool": db.list_hosts(run_id, in_pool=True) or db.list_hosts(run_id),
        "url_pool": db.list_urls(run_id, in_pool=True) or db.list_urls(run_id),
        "subs": db.list_hosts(run_id, source="subdomain"),
        "hosts_3b": db.list_hosts(run_id, source="urljs"),
        "js_hosts": list(dict.fromkeys(db.list_hosts(run_id, source="js"))),
        "js_api": db.list_urls(run_id, source="js_api"),
        "hosts_45": db.list_hosts(run_id, source="step45") or db.list_cert_hosts(run_id),
        "hosts_plat": db.list_hosts(run_id, source="plat"),
        "urls_plat": db.list_urls(run_id, source="plat"),
        "plat_sources": plat_sources,
        "plat_evidence": plat_evidence,
        "cert_hosts": db.list_cert_hosts(run_id),
        "host_ports": db.list_host_ports(run_id),
        "live": live,
        "roots": db.list_roots(run_id, kind="root"),
        "entities": db.list_roots(run_id, kind="entity") or list(meta.get("entities") or []),
        "classify": classify,
        "diff": db.load_diff(run_id),
        "snapshot": db.load_snapshot(run_id),
        "daxin": (db.get_stage(run_id, "daxin") or {}).get("summary") or {},
        "step7_summary": (db.get_stage(run_id, "7") or {}).get("summary") or {},
        "ip_summary": (db.get_stage(run_id, "6") or {}).get("summary") or {},
        "host_sources": host_sources,
    }


def export_lines(path: Path, items: Iterable[str]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = "\n".join(str(x) for x in items if str(x).strip())
    path.write_text((text + "\n") if text else "", encoding="utf-8")
    return path
