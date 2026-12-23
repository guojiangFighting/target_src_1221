#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""打新（新资产）：快照与差异。漏洞验证不在本层。"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from common.layout import artifact, stage_dir


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _read_json(path: Path) -> Any:
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return None


def _lines(path: Path) -> list[str]:
    if not path.exists():
        return []
    return [ln.strip() for ln in path.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]


CERT_SOURCES = ("tlsx", "crtsh", "shodan")


def _cert_hosts(outdir: Path) -> list[str]:
    by_source = _read_json(artifact(outdir, "45", "by_source.json"))
    hosts: list[str] = []
    if isinstance(by_source, dict):
        for key in CERT_SOURCES:
            for item in by_source.get(key) or []:
                h = str(item).strip().lower().rstrip(".")
                if h:
                    hosts.append(h)
    if not hosts:
        hosts = _lines(artifact(outdir, "45", "hosts.txt"))
    return sorted(set(hosts))


def _host_ports(outdir: Path) -> list[str]:
    try:
        from common.host_ports import load_host_ports
    except Exception:  # noqa: BLE001
        load_host_ports = None  # type: ignore[assignment]
    lines = (
        _lines(artifact(outdir, "6", "host_ports.txt"))
        or _lines(artifact(outdir, "45", "host_ports.txt"))
        or _lines(outdir / "merged" / "host_ports.txt")
    )
    if load_host_ports is None:
        return sorted(set(lines))
    return load_host_ports(lines)


def _display_urls(outdir: Path, classify: Any) -> list[str]:
    listed = _lines(artifact(outdir, "7", "display_urls.txt"))
    if listed:
        return listed
    if not isinstance(classify, list):
        return []
    try:
        from common.http_classify import apply_quality, is_display_eligible
    except Exception:  # noqa: BLE001
        return []
    out: list[str] = []
    for row in classify:
        if not isinstance(row, dict) or not row.get("url"):
            continue
        apply_quality(row)
        if is_display_eligible(row):
            out.append(str(row.get("url")))
    return out


def build_snapshot(outdir: Path) -> dict[str, Any]:
    try:
        from common import db
        from common.persist import persist_run_dir

        if db.tracks_outdir(outdir):
            persist_run_dir(outdir, outdir.name)
            hosts = db.list_hosts(outdir.name, in_pool=True) or db.list_hosts(outdir.name)
            urls = db.list_urls(outdir.name, in_pool=True) or db.list_urls(outdir.name)
            live = db.list_urls(outdir.name, live=True)
            classify = db.list_classify(outdir.name)
            classified_urls = [str(r.get("url") or "") for r in classify if r.get("url")]
            display = [str(r.get("url")) for r in classify if r.get("url") and r.get("display_eligible")]
            if not display:
                display = _display_urls(outdir, classify)
            return {
                "kind": "asset_snapshot",
                "definition": "new_assets",
                "captured_at": utc_now(),
                "run_id": outdir.name,
                "hosts": sorted(set(hosts)),
                "cert_hosts": db.list_cert_hosts(outdir.name) or _cert_hosts(outdir),
                "host_ports": db.list_host_ports(outdir.name) or _host_ports(outdir),
                "urls": sorted(set(urls)),
                "live_urls": sorted(set(live)),
                "display_urls": sorted(set(display)),
                "classified_urls": sorted(set(classified_urls)),
            }
    except Exception:  # noqa: BLE001
        pass
    hosts = _lines(outdir / "merged" / "host_pool_all.txt") or _lines(outdir / "merged" / "host_pool.txt")
    urls = _lines(outdir / "merged" / "url_pool_all.txt") or _lines(outdir / "merged" / "url_pool.txt")
    live = _lines(artifact(outdir, "7", "live_urls.txt"))
    classify = _read_json(artifact(outdir, "7", "classify.json")) or []
    classified_urls = []
    if isinstance(classify, list):
        classified_urls = [str(r.get("url") or "") for r in classify if isinstance(r, dict) and r.get("url")]
    display = _display_urls(outdir, classify)
    return {
        "kind": "asset_snapshot",
        "definition": "new_assets",
        "captured_at": utc_now(),
        "run_id": outdir.name,
        "hosts": sorted(set(hosts)),
        "cert_hosts": _cert_hosts(outdir),
        "host_ports": _host_ports(outdir),
        "urls": sorted(set(urls)),
        "live_urls": sorted(set(live)),
        "display_urls": sorted(set(display)),
        "classified_urls": sorted(set(classified_urls)),
    }


def diff_snapshots(prev: dict[str, Any] | None, cur: dict[str, Any]) -> dict[str, Any]:
    def _set(d: dict[str, Any] | None, key: str) -> set[str]:
        if not d:
            return set()
        return set(d.get(key) or [])

    out: dict[str, Any] = {
        "kind": "asset_diff",
        "definition": "new_assets",
        "prev_run": (prev or {}).get("run_id"),
        "cur_run": cur.get("run_id"),
        "compared_at": utc_now(),
    }
    for key in ("hosts", "cert_hosts", "host_ports", "urls", "live_urls", "display_urls", "classified_urls"):
        a, b = _set(prev, key), _set(cur, key)
        added = sorted(b - a)
        removed = sorted(a - b)
        out[key] = {
            "added": added,
            "removed": removed,
            "added_count": len(added),
            "removed_count": len(removed),
            "unchanged_count": len(a & b),
        }
    display_added = out.get("display_urls", {}).get("added_count") or 0
    live_added = out["live_urls"]["added_count"]
    cert_added = (out.get("cert_hosts") or {}).get("added_count") or 0
    out["score"] = (
        out["hosts"]["added_count"] * 3
        + cert_added * 4
        + (display_added or live_added) * 5
        + out["urls"]["added_count"]
    )
    return out


def run_target_key(outdir: Path) -> str:
    meta = _read_json(outdir / "target.json")
    if isinstance(meta, dict) and meta.get("key"):
        return str(meta.get("key"))
    entities = _lines(outdir / "entities.txt")
    roots = _lines(outdir / "roots_input.txt") or _lines(outdir / "roots.txt")
    ents = ",".join(sorted({x.strip() for x in entities if x.strip()}))
    rs = ",".join(sorted({x.strip().lower() for x in roots if x.strip()}))
    return f"e:{ents}|r:{rs}"


def run_target_profile(outdir: Path) -> str:
    for name in ("target.json", "run_config.json", "pipeline_state.json"):
        data = _read_json(outdir / name)
        if isinstance(data, dict) and data.get("profile"):
            return str(data["profile"])
    return ""


def snapshot_scope(outdir: Path) -> tuple[str, str, str]:
    key = run_target_key(outdir)
    profile = run_target_profile(outdir)
    digest = hashlib.sha256(f"{key}|profile:{profile}".encode("utf-8")).hexdigest()[:16]
    return key, profile, digest


def find_prev_snapshot(outdir: Path, runs_root: Path) -> dict[str, Any] | None:
    try:
        from common import db

        if db.tracks_outdir(outdir) or db.tracks_outdir(runs_root):
            db.ensure_ready()
            key, _, want_scope = snapshot_scope(outdir)
            found = db.find_prev_complete_snapshot(
                target_key=key,
                scope_hash=want_scope,
                exclude_run_id=outdir.name,
            )
            if found:
                return found
    except Exception:  # noqa: BLE001
        pass
    key, _, want_scope = snapshot_scope(outdir)
    candidates: list[tuple[str, float, dict[str, Any]]] = []
    if runs_root.exists():
        for p in runs_root.iterdir():
            if not p.is_dir() or p.name == outdir.name:
                continue
            if p.name.startswith("_dry"):
                continue
            if run_target_key(p) != key:
                continue
            sp = p / "snapshot.json"
            if not sp.exists():
                continue
            snap = _read_json(sp)
            if not isinstance(snap, dict):
                continue
            if snap.get("complete_scope") is not True:
                continue
            if str(snap.get("pipeline_status") or "ok") not in {"ok", "degraded"}:
                continue
            if snap.get("scope_hash") != want_scope:
                continue
            candidates.append((str(snap.get("captured_at") or ""), sp.stat().st_mtime, snap))
    if not candidates:
        return None
    candidates.sort(key=lambda x: (x[0], x[1]), reverse=True)
    return candidates[0][2]


def write_snapshot_and_diff(
    outdir: Path,
    runs_root: Path,
    *,
    complete_scope: bool = True,
    pipeline_status: str = "ok",
    coverage: dict[str, Any] | None = None,
) -> dict[str, Any]:
    snap = build_snapshot(outdir)
    key, profile, scope = snapshot_scope(outdir)
    # 完整跑次即使部分源降级，也写成基线；后续跑次按这份库存打新。
    baseline_ok = bool(complete_scope and str(pipeline_status or "") in {"ok", "degraded"})
    snap["target_key"] = key
    snap["profile"] = profile
    snap["scope_hash"] = scope
    snap["complete_scope"] = baseline_ok
    snap["pipeline_status"] = pipeline_status
    snap["coverage"] = coverage or {}
    if baseline_ok:
        (outdir / "snapshot.json").write_text(json.dumps(snap, ensure_ascii=False, indent=2), encoding="utf-8")
    else:
        (outdir / "partial_snapshot.json").write_text(json.dumps(snap, ensure_ascii=False, indent=2), encoding="utf-8")
    prev = find_prev_snapshot(outdir, runs_root)
    diff = diff_snapshots(prev if isinstance(prev, dict) else None, snap)
    diff["target_key"] = key
    diff["scope_hash"] = scope
    diff["baseline_written"] = baseline_ok
    (outdir / "diff.json").write_text(json.dumps(diff, ensure_ascii=False, indent=2), encoding="utf-8")
    try:
        from common import db
        from common.persist import persist_run_dir

        if db.tracks_outdir(outdir):
            persist_run_dir(outdir, outdir.name)
            db.save_snapshot(outdir.name, snap)
            db.save_diff(outdir.name, diff)
    except Exception:  # noqa: BLE001
        pass
    return diff
