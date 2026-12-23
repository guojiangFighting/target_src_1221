#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""编排采集阶段，去重，可重跑。

用法:
  python pipeline.py --entities entities.txt -o ../data/runs/demo --profile standard
  python pipeline.py --roots roots.txt -o ../data/runs/demo --from-step 3 --profile quick
  python pipeline.py --roots roots.txt -o ../data/runs/demo --only landing,probe --force
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parent
WORKSPACE = ROOT.parent
PY = sys.executable
PIPELINE_VERSION = "8.11.0"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(WORKSPACE) not in sys.path:
    sys.path.insert(0, str(WORKSPACE))

from common.assets import (  # noqa: E402
    dedupe_hosts,
    dedupe_urls,
    file_sha256,
    inputs_hash,
    merge_host_files,
    normalize_host,
    read_lines,
    write_lines,
)
from common.layout import canonical_stage, stage_dir  # noqa: E402
from common.progress import build_progress  # noqa: E402
from common.rank import cap_ranked, rank_hosts, rank_urls  # noqa: E402
from common.runtime import atomic_write_json, load_dotenv  # noqa: E402
from common import db  # noqa: E402
from common.persist import export_lines, persist_run_meta, persist_stage_dir  # noqa: E402
from common.daxin import analyze_new_hosts, write_daxin_outputs  # noqa: E402
from common.host_ports import urls_for_host_ports  # noqa: E402
from common.snapshot import (  # noqa: E402
    build_snapshot,
    diff_snapshots,
    find_prev_snapshot,
    write_snapshot_and_diff,
)

load_dotenv()

STEP_SCRIPTS = {
    "12": WORKSPACE / "collectors" / "icp.py",
    "3": WORKSPACE / "collectors" / "subdomains.py",
    "3b": WORKSPACE / "collectors" / "urls.py",
    "plat": WORKSPACE / "collectors" / "platforms.py",
    "45": WORKSPACE / "collectors" / "certs.py",
    "6": WORKSPACE / "collectors" / "landing.py",
    "7": WORKSPACE / "collectors" / "probe.py",
}

STAGE_SEQ = ["12", "3", "3b", "plat", "3bjs", "45", "45js", "merge", "6", "daxin", "7"]

# 依赖：完成这些步骤后才能跑
DEPS: dict[str, list[str]] = {
    "12": [],
    "3": ["12"],
    "3b": ["12"],
    "plat": ["12"],
    "3bjs": ["3", "3b"],
    "45": ["12", "3"],
    "45js": ["45"],
    "merge": ["3", "3b", "plat", "3bjs", "45", "45js"],
    "6": ["merge"],
    "daxin": ["6"],
    "7": ["daxin"],
}

PROFILES: dict[str, dict[str, Any]] = {
    "quick": {
        "types": "web",
        "step3_resolve": False,
        "step3_active": False,
        "step3b": False,
        "step3b_js": False,
        "step3b_jsluice": False,
        "step3b_max_js": 0,
        "step3b_max_html": 0,
        "plat": False,
        "plat_github": False,
        "plat_gitee": False,
        "plat_postman": False,
        "plat_swaggerhub": False,
        "plat_apifox": False,
        "plat_gitlab": False,
        "plat_sourcegraph": False,
        "plat_grepapp": False,
        "plat_gitcode": False,
        "plat_github_queries": 0,
        "plat_raw_files": 0,
        "plat_postman_collections": 0,
        "plat_gitee_pages": 0,
        "plat_swagger_specs": 0,
        "plat_apifox_docs": 0,
        "plat_gitlab_projects": 0,
        "plat_sourcegraph_queries": 0,
        "plat_grepapp_queries": 0,
        "plat_gitcode_repos": 0,
        "step45": False,
        "step45_js": False,
        "step45_js_max_hosts": 0,
        "step6_profile": "classify",
        "step6_ip2host": False,
        "daxin": False,
        "daxin_max_hosts": 0,
        "step7_screenshot": False,
        "step7_ehole": False,
        "step7_favicon": False,
        "max_hosts": 80,
        "max_urls": 80,
    },
    "standard": {
        "types": "web,app,mapp",
        "step3_resolve": True,
        "step3_active": False,
        "step3b": True,
        "step3b_no_crawl": False,
        "step3b_depth": 2,
        "step3b_js": True,
        "step3b_jsluice": False,
        "step3b_max_js": 80,
        "step3b_max_html": 40,
        "plat": True,
        "plat_github": True,
        "plat_gitee": True,
        "plat_postman": True,
        "plat_swaggerhub": False,
        "plat_apifox": False,
        "plat_gitlab": True,
        "plat_sourcegraph": True,
        "plat_grepapp": True,
        "plat_gitcode": True,
        "plat_github_queries": 8,
        "plat_raw_files": 40,
        "plat_postman_collections": 15,
        "plat_gitee_pages": 2,
        "plat_swagger_specs": 0,
        "plat_apifox_docs": 0,
        "plat_gitlab_projects": 6,
        "plat_sourcegraph_queries": 4,
        "plat_grepapp_queries": 4,
        "plat_gitcode_repos": 6,
        "step45": True,
        "step45_uncover": False,
        "step45_js": True,
        "step45_js_max_hosts": 40,
        "step6_profile": "gentle",
        "step6_ip2host": True,
        "daxin": True,
        "daxin_max_hosts": 40,
        "step7_screenshot": False,
        "step7_ehole": True,
        "step7_favicon": True,
        "max_hosts": 200,
        "max_urls": 200,
    },
    "deep": {
        "types": "web,app,mapp,kapp",
        "step3_resolve": True,
        "step3_active": True,
        "step3b": True,
        "step3b_no_crawl": False,
        "step3b_depth": 3,
        "step3b_js": True,
        "step3b_jsluice": True,
        "step3b_max_js": 200,
        "step3b_max_html": 120,
        "plat": True,
        "plat_github": True,
        "plat_gitee": True,
        "plat_postman": True,
        "plat_swaggerhub": True,
        "plat_apifox": True,
        "plat_gitlab": True,
        "plat_sourcegraph": True,
        "plat_grepapp": True,
        "plat_gitcode": True,
        "plat_github_queries": 20,
        "plat_raw_files": 120,
        "plat_postman_collections": 40,
        "plat_gitee_pages": 3,
        "plat_swagger_specs": 12,
        "plat_apifox_docs": 12,
        "plat_gitlab_projects": 12,
        "plat_sourcegraph_queries": 8,
        "plat_grepapp_queries": 8,
        "plat_gitcode_repos": 10,
        "step45": True,
        "step45_uncover": True,
        "step45_engines": "auto",
        "step45_js": True,
        "step45_js_max_hosts": 80,
        "step6_profile": "standard",
        "step6_ip2host": True,
        "daxin": True,
        "daxin_max_hosts": 80,
        "step7_screenshot": False,
        "step7_ehole": True,
        "step7_favicon": True,
        "max_hosts": 3000,
        "max_urls": 3000,
    },
}


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class RunConfig:
    outdir: Path
    profile: str = "standard"
    entities: Path | None = None
    roots: Path | None = None
    force: bool = False
    keep_going: bool = False
    only: set[str] = field(default_factory=set)
    skip: set[str] = field(default_factory=set)
    from_step: str | None = None
    dry_run: bool = False
    max_hosts: int | None = None
    max_urls: int | None = None
    targets: Path | None = None  # 直接喂步骤7 的 URL/主机列表

    def profile_opts(self) -> dict[str, Any]:
        base = dict(PROFILES.get(self.profile) or PROFILES["standard"])
        if self.max_hosts is not None:
            base["max_hosts"] = self.max_hosts
        if self.max_urls is not None:
            base["max_urls"] = self.max_urls
        return base


LogFn = Callable[[str], None]


class Pipeline:
    def __init__(self, cfg: RunConfig, log: LogFn | None = None) -> None:
        self.cfg = cfg
        self.log = log or (lambda m: print(m, flush=True))
        self.outdir = cfg.outdir
        self.merged = self.outdir / "merged"
        self.state_path = self.outdir / "pipeline_state.json"
        self._lock = threading.Lock()
        self._cache_outputs: dict[str, dict[str, str]] = {}
        self.state: dict[str, Any] = {
            "run_id": self.outdir.name,
            "profile": cfg.profile,
            "started_at": utc_now(),
            "status": "running",
            "steps": {},
            "active": [],
            "artifacts": {},
        }

    # ----- state -----
    def _db_on(self) -> bool:
        try:
            return db.tracks_outdir(self.outdir)
        except Exception:  # noqa: BLE001
            return False

    def _save(self) -> None:
        with self._lock:
            self.state_path.parent.mkdir(parents=True, exist_ok=True)
            atomic_write_json(self.state_path, self.state)
            atomic_write_json(self.outdir / "progress.json", build_progress(self.state))
        if self._db_on():
            try:
                persist_run_meta(self.outdir, self.outdir.name)
                db.ensure_run(
                    self.outdir.name,
                    profile=str(self.state.get("profile") or self.cfg.profile),
                    status=str(self.state.get("status") or ""),
                    outdir=str(self.outdir),
                    started_at=str(self.state.get("started_at") or ""),
                    finished_at=str(self.state.get("finished_at") or ""),
                    error=str(self.state.get("error") or ""),
                    pipeline_state=self.state,
                )
            except Exception as exc:  # noqa: BLE001
                self.log(f"[db] save run failed: {exc}")

    def _step_dir(self, sid: str) -> Path:
        return stage_dir(self.outdir, sid)

    def _meta_path(self, sid: str) -> Path:
        if sid == "3bjs":
            return self._step_dir("3b") / "js_step_meta.json"
        return self._step_dir(sid) / "step_meta.json"

    def _wanted(self, sid: str) -> bool:
        if sid == "3bjs":
            if "3bjs" in self.cfg.skip or "3b" in self.cfg.skip:
                return False
            if self.cfg.only:
                return bool(self.cfg.only & {"3b", "3bjs", "3", "6", "7", "merge"})
            order = STAGE_SEQ
            if self.cfg.from_step and self.cfg.from_step in order:
                return order.index("3bjs") >= order.index(self.cfg.from_step)
            return True
        if sid == "45js":
            if "45js" in self.cfg.skip or "45" in self.cfg.skip:
                return False
            if self.cfg.only:
                return bool(self.cfg.only & {"45", "45js", "merge", "6", "7", "daxin"})
            order = STAGE_SEQ
            if self.cfg.from_step and self.cfg.from_step in order:
                return order.index("45js") >= order.index(self.cfg.from_step)
            return True
        if sid == "daxin":
            if "daxin" in self.cfg.skip:
                return False
            if self.cfg.only:
                return bool(self.cfg.only & {"daxin", "7"})
            order = STAGE_SEQ
            if self.cfg.from_step and self.cfg.from_step in order:
                return order.index("daxin") >= order.index(self.cfg.from_step)
            return True
        if self.cfg.only and sid not in self.cfg.only and sid != "merge":
            # merge 在 only 含 6/7 时仍需要
            if sid == "merge" and (self.cfg.only & {"6", "7", "daxin", "merge", "45js"}):
                return True
            if sid != "merge":
                return False
        if sid in self.cfg.skip:
            return False
        order = STAGE_SEQ
        if self.cfg.from_step:
            if self.cfg.from_step not in order:
                return True
            return order.index(sid) >= order.index(self.cfg.from_step)
        return True

    def _fingerprint(self, sid: str) -> str:
        parts = [
            PIPELINE_VERSION,
            sid,
            json.dumps(self.cfg.profile_opts(), sort_keys=True, ensure_ascii=False, default=str),
        ]
        files = [ROOT / "pipeline.py", ROOT / "dedupe.py"]
        files += sorted((WORKSPACE / "common").glob("*.py"))
        files += sorted((WORKSPACE / "collectors").glob("*.py"))
        files += sorted((WORKSPACE / "collectors" / "wordlists").glob("*.txt"))
        main_finger = WORKSPACE / "collectors" / "finger_builtin.json"
        if main_finger.exists():
            files.append(main_finger)
        for p in dict.fromkeys(files):
            if p.exists() and p.is_file():
                try:
                    rel = str(p.relative_to(WORKSPACE)).replace("\\", "/")
                except ValueError:
                    rel = p.name
                parts.append(f"{rel}:{file_sha256(p)}")
        return "|".join(parts)

    def _read_step_summary(self, sid: str) -> dict[str, Any]:
        names = ("js_summary.json",) if sid == "3bjs" else ("summary.json", "summary_step6.json")
        for name in names:
            p = self._step_dir(sid) / name
            if p.exists():
                try:
                    data = json.loads(p.read_text(encoding="utf-8"))
                    if isinstance(data, dict):
                        return data
                except Exception:  # noqa: BLE001
                    return {}
        return {}

    def _status_from_run(self, sid: str, code: int) -> str:
        if code != 0:
            return "failed"
        st = str(self._read_step_summary(sid).get("status") or "ok")
        if st in ("failed", "degraded", "skipped"):
            return st
        return "ok"

    def _prepare_outdir(self, sid: str) -> Path:
        out = self._step_dir(sid)
        if sid == "3bjs":
            out.mkdir(parents=True, exist_ok=True)
            return out
        if self.cfg.force and out.exists():
            shutil.rmtree(out, ignore_errors=True)
        out.mkdir(parents=True, exist_ok=True)
        return out

    def _should_skip_cached(self, sid: str, input_paths: list[Path], extra: str) -> bool:
        if self.cfg.force:
            return False
        meta_p = self._meta_path(sid)
        if not meta_p.exists():
            return False
        try:
            meta = json.loads(meta_p.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            return False
        if meta.get("status") != "ok":
            return False
        outputs = meta.get("outputs") or {}
        if isinstance(outputs, dict):
            for raw in outputs.values():
                if not raw:
                    continue
                p = Path(str(raw))
                if not p.is_absolute():
                    p = self.outdir / p
                if not p.exists():
                    return False
        ih = inputs_hash(input_paths, extra=extra + "|" + self._fingerprint(sid))
        hit = meta.get("input_hash") == ih
        if hit and self._db_on():
            try:
                row = db.get_stage(self.outdir.name, sid)
                if not row or str(row.get("status") or "") != "ok" or str(row.get("input_hash") or "") != ih:
                    hit = False
                elif not db.stage_has_results(self.outdir.name, sid) and sid not in {"45js", "daxin"}:
                    hit = False
            except Exception:  # noqa: BLE001
                hit = False
        if hit:
            self._cache_outputs[sid] = dict(outputs) if isinstance(outputs, dict) else {}
        return hit

    def _mark(
        self,
        sid: str,
        status: str,
        *,
        input_hash: str = "",
        cmd: list[str] | None = None,
        error: str = "",
        outputs: dict[str, str] | None = None,
        skipped: bool = False,
        elapsed: float = 0.0,
    ) -> None:
        if outputs is None:
            outputs = self._cache_outputs.pop(sid, {}) if skipped else {}
        info = {
            "status": status,
            "skipped": skipped,
            "input_hash": input_hash,
            "cmd": cmd or [],
            "error": error,
            "outputs": outputs or {},
            "elapsed_sec": round(elapsed, 2),
            "updated_at": utc_now(),
        }
        self.state["steps"][sid] = info
        active = [x for x in (self.state.get("active") or []) if x != sid]
        self.state["active"] = active
        sd = self._step_dir(sid)
        sd.mkdir(parents=True, exist_ok=True)
        meta_name = "js_step_meta.json" if sid == "3bjs" else "step_meta.json"
        (sd / meta_name).write_text(
            json.dumps(info, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        self._save()
        if self._db_on():
            try:
                persist_run_meta(self.outdir, self.outdir.name)
                stage_path = self.merged if sid == "merge" else sd
                if stage_path.exists():
                    persist_stage_dir(self.outdir.name, sid, stage_path)
                db.upsert_stage(
                    self.outdir.name,
                    sid,
                    status=status,
                    skipped=skipped,
                    input_hash=input_hash,
                    error=error,
                    summary=self._read_step_summary(sid) if sid != "merge" else (
                        json.loads((self.merged / "merge.json").read_text(encoding="utf-8"))
                        if (self.merged / "merge.json").exists()
                        else {}
                    ),
                )
            except Exception as exc:  # noqa: BLE001
                self.log(f"[db] persist stage {sid} failed: {exc}")

    def _begin(self, sid: str) -> None:
        active = list(self.state.get("active") or [])
        if sid not in active:
            active.append(sid)
        self.state["active"] = active
        self._save()
        from common.progress import stage_label

        self.log(f"[progress] 正在{stage_label(sid)}")

    # ----- exec -----
    def _abs_args(self, args: list[str]) -> list[str]:
        """把看起来像路径的参数转成绝对路径，避免子进程 cwd=脚本目录后相对路径失效。"""
        out: list[str] = []
        pathish = {"-f", "-o", "--entities", "--hosts", "--orgs", "--live", "--seeds", "--domains-file", "--targets-file", "--hosts-file", "--urls-file", "--file", "--roots-file", "--dnsx-jsonl", "--wordlist", "--bin-dir"}
        # 也处理位置：前一个 token 是 path flag
        prev = ""
        for a in args:
            if prev in pathish or prev in {"-f", "-o"}:
                try:
                    out.append(str(Path(a).resolve()))
                except Exception:  # noqa: BLE001
                    out.append(a)
            else:
                out.append(a)
            prev = a
        return out

    def _run_py(self, sid: str, script: Path, args: list[str], timeout: int = 7200) -> tuple[int, str]:
        run_args = list(args)
        if "--run-id" not in run_args:
            run_args += ["--run-id", self.outdir.name]
        abs_args = self._abs_args(run_args)
        cmd = [PY, str(script), *abs_args]
        self.log(f"[{sid}] $ {' '.join(cmd)}")
        if self.cfg.dry_run:
            return 0, "dry-run"
        env = os.environ.copy()
        env["PYTHONUTF8"] = "1"
        try:
            p = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                cwd=str(script.parent),
                env=env,
            )
        except subprocess.TimeoutExpired as exc:
            out = (exc.stdout or "") + (exc.stderr or "")
            return 124, out + "\ntimeout"
        blob = (p.stdout or "") + ("\n" + p.stderr if p.stderr else "")
        # 流式感：把末尾打到日志
        tail = "\n".join(blob.splitlines()[-30:])
        if tail.strip():
            self.log(f"[{sid}] --- output tail ---\n{tail}")
        log_path = self._step_dir(sid) / "run.log"
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log_path.write_text(blob, encoding="utf-8")
        return p.returncode, blob

    def _hydrate_from_db(self) -> None:
        if not self._db_on():
            return
        rid = self.outdir.name
        try:
            db.ensure_ready()
            roots = db.list_roots(rid)
            if roots:
                export_lines(self.outdir / "roots.txt", roots)
            pairs = [
                (self._step_dir("3") / "subdomains.txt", db.list_hosts(rid, source="subdomain")),
                (self._step_dir("3b") / "hosts_from_urljs.txt", db.list_hosts(rid, source="urljs")),
                (self._step_dir("3b") / "js_hosts.txt", db.list_hosts(rid, source="js")),
                (self._step_dir("3b") / "urls.txt", db.list_urls(rid, source="urljs")),
                (self._step_dir("3b") / "js_api_urls.txt", db.list_urls(rid, source="js_api")),
                (self._step_dir("plat") / "hosts.txt", db.list_hosts(rid, source="plat")),
                (self._step_dir("plat") / "urls.txt", db.list_urls(rid, source="plat")),
                (self._step_dir("45") / "hosts.txt", db.list_hosts(rid, source="step45") or db.list_cert_hosts(rid)),
                (self._step_dir("45") / "host_ports.txt", db.list_host_ports(rid)),
                (self._step_dir("45js") / "js_hosts.txt", db.list_hosts(rid, source="js")),
                (self.merged / "host_pool.txt", db.list_hosts(rid, in_pool=True)),
                (self.merged / "url_pool.txt", db.list_urls(rid, in_pool=True)),
            ]
            for path, items in pairs:
                if items:
                    export_lines(path, items)
        except Exception as exc:  # noqa: BLE001
            self.log(f"[db] hydrate failed: {exc}")

    def _ensure_roots(self) -> Path:
        """返回 roots.txt；可由 step12 产出或用户直接提供。"""
        roots_out = self.outdir / "roots.txt"
        if self._db_on():
            try:
                db_roots = db.list_roots(self.outdir.name)
                if db_roots:
                    write_lines(roots_out, dedupe_hosts(db_roots))
                    self.state["artifacts"]["roots"] = str(roots_out)
                    self._save()
                    return roots_out
            except Exception as exc:  # noqa: BLE001
                self.log(f"[db] roots lookup failed: {exc}")
        if self.cfg.roots and self.cfg.roots.exists():
            lines = dedupe_hosts(read_lines(self.cfg.roots))
            write_lines(roots_out, lines)
            if self._db_on():
                db.replace_roots(self.outdir.name, lines, kind="root")
            self.state["artifacts"]["roots"] = str(roots_out)
            self._save()
            return roots_out
        # 从 step_12 取
        cand = self._step_dir("12") / "roots.txt"
        if cand.exists():
            write_lines(roots_out, dedupe_hosts(read_lines(cand)))
            self.state["artifacts"]["roots"] = str(roots_out)
            self._save()
            return roots_out
        if roots_out.exists():
            return roots_out
        raise FileNotFoundError("缺少 roots：请提供 --roots 或先跑步骤 12（--entities）")

    # ----- steps -----
    def step_12(self) -> None:
        sid = "12"
        if not self._wanted(sid):
            self.log(f"[{sid}] skipped (not wanted)")
            return
        if self.cfg.roots and not self.cfg.entities:
            self.log(f"[{sid}] skipped (using --roots)")
            self._mark(sid, "ok", skipped=True, outputs={"roots": str(self.cfg.roots)})
            return
        if not self.cfg.entities or not self.cfg.entities.exists():
            raise FileNotFoundError("步骤12 需要 --entities")
        self._begin(sid)
        opts = self.cfg.profile_opts()
        out = self._step_dir(sid)
        inputs = [self.cfg.entities]
        extra = f"types={opts['types']}"
        extra_fp = extra + "|" + self._fingerprint(sid)
        if self._should_skip_cached(sid, inputs, extra):
            self.log(f"[{sid}] cache hit → skip")
            self._mark(sid, "ok", input_hash=inputs_hash(inputs, extra_fp), skipped=True)
            self._ensure_roots()
            return
        ih = inputs_hash(inputs, extra_fp)
        self._prepare_outdir(sid)
        t0 = time.time()
        code, _ = self._run_py(
            sid,
            STEP_SCRIPTS[sid],
            ["-f", str(self.cfg.entities), "-o", str(out), "--types", opts["types"]],
            timeout=3600,
        )
        if code != 0:
            self._mark(sid, "failed", input_hash=ih, error=f"exit={code}", elapsed=time.time() - t0)
            raise RuntimeError(f"step12 failed exit={code}")
        self._mark(
            sid,
            "ok",
            input_hash=ih,
            elapsed=time.time() - t0,
            outputs={"roots": str(out / "roots.txt"), "summary": str(out / "summary.json")},
        )
        self._ensure_roots()

    def step_3(self) -> None:
        sid = "3"
        if not self._wanted(sid):
            self.log(f"[{sid}] skipped (not wanted)")
            return
        self._begin(sid)
        roots = self._ensure_roots()
        opts = self.cfg.profile_opts()
        out = self._step_dir(sid)
        args = ["-f", str(roots), "-o", str(out)]
        if opts.get("step3_resolve"):
            args.append("--resolve")
        if opts.get("step3_active"):
            args.append("--active")
        extra = " ".join(args)
        extra_fp = extra + "|" + self._fingerprint(sid)
        if self._should_skip_cached(sid, [roots], extra):
            self.log(f"[{sid}] cache hit → skip")
            self._mark(sid, "ok", input_hash=inputs_hash([roots], extra_fp), skipped=True)
            return
        ih = inputs_hash([roots], extra_fp)
        self._prepare_outdir(sid)
        t0 = time.time()
        code, _ = self._run_py(sid, STEP_SCRIPTS[sid], args, timeout=7200)
        status = self._status_from_run(sid, code)
        if status == "failed":
            self._mark(sid, "failed", input_hash=ih, error=f"exit={code}", elapsed=time.time() - t0)
            if not self.cfg.keep_going:
                raise RuntimeError(f"step3 failed exit={code}")
            return
        self._mark(
            sid,
            status,
            input_hash=ih,
            elapsed=time.time() - t0,
            outputs={"subdomains": str(out / "subdomains.txt")},
        )

    def step_3b(self) -> None:
        sid = "3b"
        opts = self.cfg.profile_opts()
        if not opts.get("step3b", True):
            self.log(f"[{sid}] skipped (profile)")
            self._mark(sid, "ok", skipped=True)
            return
        if not self._wanted(sid):
            self.log(f"[{sid}] skipped (not wanted)")
            return
        self._begin(sid)
        roots = self._ensure_roots()
        out = self._step_dir(sid)
        args = ["-f", str(roots), "-o", str(out), "--crawl-depth", str(opts.get("step3b_depth", 2))]
        if opts.get("step3b_no_crawl"):
            args.append("--no-crawl")
        if opts.get("step3b_js", True):
            args += [
                "--max-js",
                str(opts.get("step3b_max_js", 80)),
                "--max-html",
                str(opts.get("step3b_max_html", 40)),
            ]
            if opts.get("step3b_jsluice"):
                args.append("--jsluice")
        else:
            args.append("--no-js-extract")
        # 多根域文件：step3b 吃 -f domains
        extra = " ".join(args)
        extra_fp = extra + "|" + self._fingerprint(sid)
        if self._should_skip_cached(sid, [roots], extra):
            self.log(f"[{sid}] cache hit → skip")
            self._mark(sid, "ok", input_hash=inputs_hash([roots], extra_fp), skipped=True)
            return
        ih = inputs_hash([roots], extra_fp)
        self._prepare_outdir(sid)
        t0 = time.time()
        code, _ = self._run_py(sid, STEP_SCRIPTS[sid], args, timeout=7200)
        status = self._status_from_run(sid, code)
        if status == "failed":
            self._mark(sid, "failed", input_hash=ih, error=f"exit={code}", elapsed=time.time() - t0)
            if not self.cfg.keep_going:
                raise RuntimeError(f"step3b failed exit={code}")
            return
        self._mark(
            sid,
            status,
            input_hash=ih,
            elapsed=time.time() - t0,
            outputs={
                "urls": str(out / "urls.txt"),
                "hosts": str(out / "hosts_from_urljs.txt"),
                "js_api_urls": str(out / "js_api_urls.txt"),
                "js_hosts": str(out / "js_hosts.txt"),
            },
        )

    def step_plat(self) -> None:
        sid = "plat"
        opts = self.cfg.profile_opts()
        if not opts.get("plat"):
            self.log(f"[{sid}] skipped (profile)")
            self._mark(sid, "ok", skipped=True)
            return
        if not self._wanted(sid):
            self.log(f"[{sid}] skipped (not wanted)")
            return
        self._begin(sid)
        roots = self._ensure_roots()
        out = self._step_dir(sid)
        args = ["-f", str(roots), "-o", str(out)]
        entities = self.outdir / "entities.txt"
        inputs = [roots]
        if entities.exists():
            args += ["--entities", str(entities)]
            inputs.append(entities)
        flag_map = {
            "plat_github": "--github",
            "plat_gitee": "--gitee",
            "plat_postman": "--postman",
            "plat_swaggerhub": "--swaggerhub",
            "plat_apifox": "--apifox",
            "plat_gitlab": "--gitlab",
            "plat_sourcegraph": "--sourcegraph",
            "plat_grepapp": "--grepapp",
            "plat_gitcode": "--gitcode",
        }
        for key, flag in flag_map.items():
            if opts.get(key):
                args.append(flag)
        args += [
            "--github-queries",
            str(opts.get("plat_github_queries", 8)),
            "--raw-files",
            str(opts.get("plat_raw_files", 40)),
            "--postman-collections",
            str(opts.get("plat_postman_collections", 15)),
            "--gitee-pages",
            str(opts.get("plat_gitee_pages", 2)),
            "--swagger-specs",
            str(opts.get("plat_swagger_specs", 0)),
            "--apifox-docs",
            str(opts.get("plat_apifox_docs", 0)),
            "--gitlab-projects",
            str(opts.get("plat_gitlab_projects", 8)),
            "--sourcegraph-queries",
            str(opts.get("plat_sourcegraph_queries", 6)),
            "--grepapp-queries",
            str(opts.get("plat_grepapp_queries", 6)),
            "--gitcode-repos",
            str(opts.get("plat_gitcode_repos", 8)),
        ]
        extra = " ".join(args)
        extra_fp = extra + "|" + self._fingerprint(sid)
        if self._should_skip_cached(sid, inputs, extra):
            self.log(f"[{sid}] cache hit → skip")
            self._mark(sid, "ok", input_hash=inputs_hash(inputs, extra_fp), skipped=True)
            return
        ih = inputs_hash(inputs, extra_fp)
        self._prepare_outdir(sid)
        t0 = time.time()
        code, _ = self._run_py(sid, STEP_SCRIPTS[sid], args, timeout=3600)
        status = self._status_from_run(sid, code)
        if status == "failed":
            self._mark(sid, "failed", input_hash=ih, error=f"exit={code}", elapsed=time.time() - t0)
            if not self.cfg.keep_going:
                raise RuntimeError(f"plat failed exit={code}")
            return
        self._mark(
            sid,
            status,
            input_hash=ih,
            elapsed=time.time() - t0,
            outputs={
                "hosts": str(out / "hosts.txt"),
                "urls": str(out / "urls.txt"),
                "summary": str(out / "summary.json"),
            },
        )

    def step_3b_js(self) -> None:
        """步骤 3 完成后，用新主机首页 + 3b URL 再抽一轮 JS 接口/隐藏域。"""
        sid = "3bjs"
        opts = self.cfg.profile_opts()
        if not opts.get("step3b", True) or not opts.get("step3b_js", True):
            self.log(f"[{sid}] skipped (profile)")
            self._mark(sid, "ok", skipped=True)
            return
        if not self._wanted(sid):
            self.log(f"[{sid}] skipped (not wanted)")
            return
        self._begin(sid)
        self._hydrate_from_db()
        roots = self._ensure_roots()
        out = self._step_dir("3b")
        urls_file = out / "urls.txt"
        hosts: list[str] = []
        for src in (
            self._step_dir("3") / "subdomains.txt",
            out / "hosts_from_urljs.txt",
            roots,
        ):
            hosts.extend(read_lines(src))
        hosts = dedupe_hosts(hosts)
        cap = int(opts.get("max_hosts", 200))
        hosts = rank_hosts(hosts)[: max(cap, int(opts.get("step3b_max_html", 40)))]
        host_file = self.merged / "_hosts_for_js.txt"
        self.merged.mkdir(parents=True, exist_ok=True)
        write_lines(host_file, hosts)
        args = [
            "-f",
            str(roots),
            "-o",
            str(out),
            "--js-only",
            "--urls-file",
            str(urls_file),
            "--hosts-file",
            str(host_file),
            "--max-js",
            str(opts.get("step3b_max_js", 80)),
            "--max-html",
            str(opts.get("step3b_max_html", 40)),
        ]
        if opts.get("step3b_jsluice"):
            args.append("--jsluice")
        extra = " ".join(args)
        extra_fp = extra + "|" + self._fingerprint(sid)
        inputs = [p for p in (roots, urls_file, host_file) if p.exists()]
        if self._should_skip_cached(sid, inputs, extra):
            self.log(f"[{sid}] cache hit → skip")
            self._mark(sid, "ok", input_hash=inputs_hash(inputs, extra_fp), skipped=True)
            return
        ih = inputs_hash(inputs, extra_fp)
        self._prepare_outdir(sid)
        t0 = time.time()
        code, _ = self._run_py(sid, STEP_SCRIPTS["3b"], args, timeout=3600)
        status = self._status_from_run(sid, code)
        if status == "failed":
            self._mark(sid, "failed", input_hash=ih, error=f"exit={code}", elapsed=time.time() - t0)
            if not self.cfg.keep_going:
                raise RuntimeError(f"step3bjs failed exit={code}")
            return
        self._mark(
            sid,
            status,
            input_hash=ih,
            elapsed=time.time() - t0,
            outputs={
                "urls": str(out / "urls.txt"),
                "hosts": str(out / "hosts_from_urljs.txt"),
                "js_api_urls": str(out / "js_api_urls.txt"),
                "js_hosts": str(out / "js_hosts.txt"),
            },
        )

    def step_45(self) -> None:
        sid = "45"
        opts = self.cfg.profile_opts()
        if not opts.get("step45", True):
            self.log(f"[{sid}] skipped (profile)")
            self._mark(sid, "ok", skipped=True)
            return
        if not self._wanted(sid):
            self.log(f"[{sid}] skipped (not wanted)")
            return
        self._begin(sid)
        self._hydrate_from_db()
        roots = self._ensure_roots()
        out = self._step_dir(sid)
        hosts = self._step_dir("3") / "subdomains.txt"
        args = ["-f", str(roots), "-o", str(out)]
        if hosts.exists():
            # 限制主机数避免 tlsx 过载
            capped = self.merged / "_hosts_for_45.txt"
            hs = dedupe_hosts(read_lines(hosts))[: int(opts.get("max_hosts", 200))]
            write_lines(capped, hs)
            args += ["--hosts", str(capped)]
        if opts.get("step45_uncover"):
            args.append("--uncover")
            engines = str(opts.get("step45_engines") or "auto")
            args += ["--engines", engines]
        extra = " ".join(args)
        extra_fp = extra + "|" + self._fingerprint(sid)
        inputs = [roots] + ([hosts] if hosts.exists() else [])
        if self._should_skip_cached(sid, inputs, extra):
            self.log(f"[{sid}] cache hit → skip")
            self._mark(sid, "ok", input_hash=inputs_hash(inputs, extra_fp), skipped=True)
            return
        ih = inputs_hash(inputs, extra_fp)
        self._prepare_outdir(sid)
        t0 = time.time()
        code, _ = self._run_py(sid, STEP_SCRIPTS[sid], args, timeout=5400)
        status = self._status_from_run(sid, code)
        if status == "failed":
            self._mark(sid, "failed", input_hash=ih, error=f"exit={code}", elapsed=time.time() - t0)
            if not self.cfg.keep_going:
                raise RuntimeError(f"step45 failed exit={code}")
            return
        self._mark(
            sid,
            status,
            input_hash=ih,
            elapsed=time.time() - t0,
            outputs={"hosts": str(out / "hosts.txt"), "orgs": str(out / "orgs.txt")},
        )

    def step_45_js(self) -> None:
        """证书/测绘新主机补 JS 与 sourcemap。3bjs 只覆盖步骤 3 子域。"""
        sid = "45js"
        opts = self.cfg.profile_opts()
        if not opts.get("step45", True) or not opts.get("step45_js", True):
            self.log(f"[{sid}] skipped (profile)")
            self._mark(sid, "ok", skipped=True)
            return
        if not self._wanted(sid):
            self.log(f"[{sid}] skipped (not wanted)")
            return
        self._begin(sid)
        self._hydrate_from_db()
        out = self._step_dir(sid)
        cert_hosts = read_lines(self._step_dir("45") / "hosts.txt")
        known = set(
            dedupe_hosts(
                read_lines(self._step_dir("3") / "subdomains.txt")
                + read_lines(self._step_dir("3b") / "hosts_from_urljs.txt")
                + read_lines(self._step_dir("3b") / "js_hosts.txt")
                + read_lines(self.outdir / "roots.txt")
            )
        )
        newcomers = [h for h in dedupe_hosts(cert_hosts) if h not in known]
        ranked_newcomers = rank_hosts(newcomers, new_hosts=set(newcomers))
        extra = f"45js|{len(newcomers)}|{len(cert_hosts)}"
        extra_fp = extra + "|" + self._fingerprint(sid)
        inputs = [p for p in (self._step_dir("45") / "hosts.txt",) if p.exists()]
        if self._should_skip_cached(sid, inputs, extra):
            self.log(f"[{sid}] cache hit → skip")
            self._mark(sid, "ok", input_hash=inputs_hash(inputs, extra_fp), skipped=True)
            return
        ih = inputs_hash(inputs, extra_fp)
        self._prepare_outdir(sid)
        t0 = time.time()
        cap = int(opts.get("step45_js_max_hosts", 40) or 40)
        roots = read_lines(self.outdir / "roots.txt") or self._ensure_roots()
        self.log(f"[{sid}] cert_hosts={len(cert_hosts)} newcomers={len(newcomers)} cap={cap}")
        if not newcomers:
            payload = {
                "status": "ok",
                "mode": "cert_js",
                "new_hosts": [],
                "note": "证书与测绘没有带来步骤3之外的新主机",
            }
            write_daxin_outputs(out, payload)
            self.state["artifacts"]["45js"] = str(out / "summary.json")
            self._mark(sid, "ok", input_hash=ih, elapsed=time.time() - t0, outputs={"summary": str(out / "summary.json")})
            return
        analysis = analyze_new_hosts(
            ranked_newcomers[:cap],
            roots,
            max_hosts=cap,
            max_js=max(20, min(120, cap * 2)),
            max_maps=max(10, min(60, cap)),
        )
        payload = {
            "mode": "cert_js",
            "new_hosts": ranked_newcomers,
            "new_hosts_capped": ranked_newcomers[:cap],
            "new_hosts_truncated": ranked_newcomers[cap:],
            **analysis,
        }
        write_daxin_outputs(out, payload)
        self.state["artifacts"]["45js"] = str(out / "summary.json")
        self._mark(
            sid,
            str(analysis.get("status") or "ok"),
            input_hash=ih,
            elapsed=time.time() - t0,
            outputs={
                "summary": str(out / "summary.json"),
                "js_hosts": str(out / "js_hosts.txt"),
                "js_api_urls": str(out / "js_api_urls.txt"),
            },
        )
        self.log(
            f"[{sid}] reachable={analysis.get('reachable')}/{analysis.get('hosts_checked')} "
            f"js={analysis.get('js_fetched')} maps={analysis.get('maps_parsed')}"
        )

    def step_merge(self) -> None:
        sid = "merge"
        if not self._wanted(sid) and not (self.cfg.only & {"6", "7"}):
            # from_step 在 6 之后才跳过 merge；only 含 6 时仍要
            if self.cfg.from_step and self.cfg.from_step in ("6", "7", "daxin"):
                pass
            elif self.cfg.only and not (self.cfg.only & {"6", "7", "merge", "45js", "daxin", "plat"}):
                return
        self._begin(sid)
        self.merged.mkdir(parents=True, exist_ok=True)
        self._hydrate_from_db()
        roots = self._ensure_roots()
        sources = [
            roots,
            self._step_dir("3") / "subdomains.txt",
            self._step_dir("3b") / "hosts_from_urljs.txt",
            self._step_dir("3b") / "js_hosts.txt",
            self._step_dir("plat") / "hosts.txt",
            self._step_dir("45") / "hosts.txt",
            self._step_dir("45js") / "js_hosts.txt",
        ]
        existing = [p for p in sources if p.exists()]
        host_pool = self.merged / "host_pool.txt"
        stats = merge_host_files(existing, host_pool)
        all_hosts = read_lines(host_pool)
        write_lines(self.merged / "host_pool_all.txt", all_hosts)
        opts = self.cfg.profile_opts()
        js_api = list(
            dict.fromkeys(
                read_lines(self._step_dir("3b") / "js_api_urls.txt")
                + read_lines(self._step_dir("45js") / "js_api_urls.txt")
            )
        )
        js_hosts = list(
            dict.fromkeys(
                read_lines(self._step_dir("3b") / "js_hosts.txt")
                + read_lines(self._step_dir("45js") / "js_hosts.txt")
            )
        )
        url_evidence = list(
            dict.fromkeys(
                read_lines(self._step_dir("3b") / "urls.txt")
                + read_lines(self._step_dir("plat") / "urls.txt")
                + read_lines(self._step_dir("45js") / "js_urls.txt")
                + read_lines(self._step_dir("45js") / "js_api_urls.txt")
            )
        )
        url_hosts = {h for h in (normalize_host(u) for u in url_evidence + js_api) if h}
        url_hosts.update(h for h in (normalize_host(x) for x in js_hosts) if h)
        ranked_hosts = rank_hosts(all_hosts, url_hosts=url_hosts)
        cap = int(opts.get("max_hosts", 200))
        hosts, dropped_hosts = cap_ranked(ranked_hosts, cap)
        write_lines(host_pool, hosts)
        write_lines(self.merged / "host_pool_truncated.txt", dropped_hosts)
        stats["unique_all"] = len(all_hosts)
        stats["unique_capped"] = len(hosts)
        stats["truncated"] = len(dropped_hosts)
        stats["truncate_reason"] = "max_hosts value-rank" if dropped_hosts else ""

        # URL 池：业务路径优先，首页保底，静态资源最后；全局配额只在这里截一次
        from common.rank import is_static_url

        homes = [f"https://{h}/" for h in hosts]
        interesting = [u for u in (js_api + url_evidence) if not is_static_url(u)]
        static_urls = [u for u in url_evidence if is_static_url(u)]
        ranked_paths = rank_urls(dedupe_urls(interesting))
        ranked_static = rank_urls(dedupe_urls(static_urls))
        url_cap = int(opts.get("max_urls", 200))
        # 给首页留出席位，避免路径占满后步骤7只探静态/深层 URL
        home_budget = min(len(homes), max(len(hosts), 0), url_cap)
        path_budget = max(0, url_cap - home_budget)
        ranked_urls = ranked_paths[:path_budget] + homes + ranked_paths[path_budget:] + ranked_static
        ranked_urls = list(dict.fromkeys(ranked_urls))
        capped_urls, dropped_urls = cap_ranked(ranked_urls, url_cap)
        url_pool = self.merged / "url_pool.txt"
        write_lines(url_pool, capped_urls)
        write_lines(self.merged / "url_pool_all.txt", ranked_urls)
        write_lines(self.merged / "url_pool_truncated.txt", dropped_urls)

        merge_meta = {
            "status": "ok",
            "hosts": stats,
            "urls": {
                "unique_all": len(ranked_urls),
                "unique_capped": len(capped_urls),
                "truncated": len(dropped_urls),
                "from_3b": len(url_evidence),
                "from_plat": len(read_lines(self._step_dir("plat") / "urls.txt")),
                "from_js_api": len(js_api),
                "from_js_hosts": len(js_hosts),
            },
            "updated_at": utc_now(),
        }
        (self.merged / "merge.json").write_text(
            json.dumps(merge_meta, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        self.state["artifacts"]["host_pool"] = str(host_pool)
        self.state["artifacts"]["url_pool"] = str(url_pool)
        self._mark(
            sid,
            "ok",
            outputs={"host_pool": str(host_pool), "url_pool": str(url_pool)},
        )
        self.log(f"[merge] hosts={len(hosts)} urls={len(capped_urls)} sources={list(stats['sources'])}")

    def step_6(self) -> None:
        sid = "6"
        if not self._wanted(sid):
            self.log(f"[{sid}] skipped (not wanted)")
            return
        self._begin(sid)
        opts = self.cfg.profile_opts()
        self._hydrate_from_db()
        host_pool = self.merged / "host_pool.txt"
        if not host_pool.exists():
            self.step_merge()
        out = self._step_dir(sid)
        roots = self.outdir / "roots.txt"
        args = [
            "-f",
            str(host_pool),
            "-o",
            str(out),
            "--profile",
            str(opts.get("step6_profile", "classify")),
            "--max-hosts",
            str(opts.get("max_hosts", 200)),
            "--httpx",
        ]
        input_paths = [host_pool]
        if roots.exists() and roots.stat().st_size > 0:
            args += ["--roots-file", str(roots)]
            input_paths.append(roots)
        if opts.get("step6_ip2host"):
            args.append("--ip2host")
        else:
            args.append("--no-ip2host")
        resolved = self._step_dir("3") / "resolved.jsonl"
        if resolved.exists() and resolved.stat().st_size > 0:
            args += ["--dnsx-jsonl", str(resolved)]
            input_paths.append(resolved)
        extra_ips = self._step_dir("45") / "ips.txt"
        extra_map = self._step_dir("45") / "ip_hosts.json"
        extra_ports = self._step_dir("45") / "ip_ports.txt"
        extra_host_ports = self._step_dir("45") / "host_ports.txt"
        if extra_ips.exists() and extra_ips.stat().st_size > 0:
            args += ["--extra-ips-file", str(extra_ips)]
            input_paths.append(extra_ips)
        if extra_map.exists() and extra_map.stat().st_size > 0:
            args += ["--extra-ip-hosts", str(extra_map)]
            input_paths.append(extra_map)
        if extra_ports.exists() and extra_ports.stat().st_size > 0:
            args += ["--extra-ports-file", str(extra_ports)]
            input_paths.append(extra_ports)
        if extra_host_ports.exists() and extra_host_ports.stat().st_size > 0:
            args += ["--extra-host-ports-file", str(extra_host_ports)]
            input_paths.append(extra_host_ports)
        if extra_ips.exists() and extra_ips.stat().st_size > 0 and opts.get("step6_ip2host"):
            args += ["--ip2host-max-ips", "80"]
        extra = " ".join(args)
        extra_fp = extra + "|" + self._fingerprint(sid)
        if self._should_skip_cached(sid, input_paths, extra):
            self.log(f"[{sid}] cache hit → skip")
            self._mark(sid, "ok", input_hash=inputs_hash(input_paths, extra_fp), skipped=True)
            return
        ih = inputs_hash(input_paths, extra_fp)
        self._prepare_outdir(sid)
        t0 = time.time()
        code, _ = self._run_py(sid, STEP_SCRIPTS[sid], args, timeout=7200)
        status = self._status_from_run(sid, code)
        if status == "failed":
            self._mark(sid, "failed", input_hash=ih, error=f"exit={code}", elapsed=time.time() - t0)
            if not self.cfg.keep_going:
                raise RuntimeError(f"step6 failed exit={code}")
            return
        # 反查新主机回灌 host_pool：只并 new，保留原池顺序，满了再截新名
        expanded_new = out / "hosts_from_ip_new.txt"
        if not expanded_new.exists():
            expanded_new = out / "hosts_from_ip.txt"
        if expanded_new.exists():
            before = read_lines(host_pool)
            before_set = set(before)
            newcomers = [h for h in read_lines(expanded_new) if h and h not in before_set]
            host_cap = int(opts.get("max_hosts", 200))
            room = max(0, host_cap - len(before))
            kept_new = newcomers[:room]
            dropped_hosts = newcomers[room:]
            kept_hosts = before + kept_new
            write_lines(host_pool, kept_hosts)
            all_path = self.merged / "host_pool_all.txt"
            write_lines(all_path, dedupe_hosts(read_lines(all_path) + newcomers))
            if dropped_hosts:
                prev = read_lines(self.merged / "host_pool_truncated.txt")
                write_lines(self.merged / "host_pool_truncated.txt", prev + dropped_hosts)
            self.log(
                f"[6] ip2host merge +{len(kept_new)} hosts "
                f"({len(before)} → {len(kept_hosts)}; drop={len(dropped_hosts)})"
            )
        live = out / "live_urls.txt"
        if live.exists():
            url_pool = self.merged / "url_pool.txt"
            host_pool = self.merged / "host_pool.txt"
            homes = [f"https://{h}/" for h in read_lines(host_pool)]
            ranked = rank_urls(dedupe_urls(read_lines(url_pool) + read_lines(live)))
            url_cap = int(opts.get("max_urls", 200))
            home_budget = min(len(homes), url_cap)
            path_budget = max(0, url_cap - home_budget)
            merged_ranked = ranked[:path_budget] + homes + ranked[path_budget:]
            merged_ranked = list(dict.fromkeys(merged_ranked))
            kept, dropped = cap_ranked(merged_ranked, url_cap)
            write_lines(url_pool, kept)
            if dropped:
                prev = read_lines(self.merged / "url_pool_truncated.txt")
                write_lines(self.merged / "url_pool_truncated.txt", prev + dropped)
        self._mark(
            sid,
            status,
            input_hash=ih,
            elapsed=time.time() - t0,
            outputs={
                "live_urls": str(out / "live_urls.txt"),
                "ip_classify": str(out / "ip_classify.json"),
                "hosts_from_ip": str(out / "hosts_from_ip.txt"),
                "ip2host": str(out / "ip2host.json"),
                "summary": str(out / "summary.json"),
            },
        )

    def step_daxin(self) -> None:
        sid = "daxin"
        opts = self.cfg.profile_opts()
        if not opts.get("daxin", True):
            self.log(f"[{sid}] skipped (profile)")
            self._mark(sid, "ok", skipped=True)
            return
        if not self._wanted(sid):
            self.log(f"[{sid}] skipped (not wanted)")
            return
        self._begin(sid)
        self._hydrate_from_db()
        out = self._step_dir(sid)
        host_pool = self.merged / "host_pool.txt"
        host_all = self.merged / "host_pool_all.txt"
        current = read_lines(host_all) or read_lines(host_pool)
        prev = find_prev_snapshot(self.outdir, self.outdir.parent)
        extra = f"daxin|{prev.get('run_id') if prev else 'baseline'}|{len(current)}"
        extra_fp = extra + "|" + self._fingerprint(sid)
        inputs = [p for p in (host_all, host_pool) if p.exists()]
        if self._should_skip_cached(sid, inputs, extra):
            self.log(f"[{sid}] cache hit → skip")
            self._mark(sid, "ok", input_hash=inputs_hash(inputs, extra_fp), skipped=True)
            return
        ih = inputs_hash(inputs, extra_fp)
        self._prepare_outdir(sid)
        t0 = time.time()
        if not prev:
            payload = {
                "status": "ok",
                "mode": "baseline",
                "prev_run": None,
                "new_hosts": [],
                "note": "首次收集只建立基线，不进入打新",
            }
            write_daxin_outputs(out, payload)
            self.state["artifacts"]["daxin"] = str(out / "summary.json")
            self._mark(sid, "ok", input_hash=ih, elapsed=time.time() - t0, outputs={"summary": str(out / "summary.json")})
            self.log("[daxin] baseline only")
            return
        roots = read_lines(self.outdir / "roots.txt") or self._ensure_roots()
        current_snap = build_snapshot(self.outdir)
        delta = diff_snapshots(prev, current_snap)
        newcomers = list((delta.get("hosts") or {}).get("added") or [])
        url_hosts = {
            h
            for h in (
                normalize_host(u)
                for u in (current_snap.get("urls") or []) + read_lines(self.merged / "url_pool_all.txt")
            )
            if h
        }
        ranked_newcomers = rank_hosts(newcomers, url_hosts=url_hosts, new_hosts=set(newcomers))
        cap = int(opts.get("daxin_max_hosts", 40) or 40)
        change_queue = {
            "new_hosts": ranked_newcomers,
            "new_hosts_to_analyze": ranked_newcomers[:cap],
            "new_hosts_truncated": ranked_newcomers[cap:],
            "new_urls": rank_urls(list((delta.get("urls") or {}).get("added") or [])),
            "new_host_ports": list((delta.get("host_ports") or {}).get("added") or []),
            "new_cert_hosts": list((delta.get("cert_hosts") or {}).get("added") or []),
        }
        self.log(
            f"[daxin] prev={prev.get('run_id')} new_hosts={len(ranked_newcomers)} "
            f"to_analyze={len(ranked_newcomers[:cap])} cap={cap}"
        )
        analysis = analyze_new_hosts(
            ranked_newcomers[:cap],
            roots,
            max_hosts=cap,
            max_js=max(20, min(120, cap * 2)),
            max_maps=max(10, min(60, cap)),
        )
        payload = {
            "mode": "increment",
            "prev_run": prev.get("run_id"),
            "new_hosts": ranked_newcomers,
            "new_hosts_capped": ranked_newcomers[:cap],
            "new_hosts_truncated": ranked_newcomers[cap:],
            "change_queue": change_queue,
            **analysis,
        }
        write_daxin_outputs(out, payload)
        # 新主机上的 JS/map 发现回灌合并池，供步骤 7 探活
        added_hosts = [h for h in (analysis.get("js_hosts") or []) if h]
        added_urls = list(analysis.get("js_api_urls") or []) + list(analysis.get("js_urls") or [])
        if added_hosts:
            before = read_lines(host_pool)
            merged_hosts = dedupe_hosts(before + added_hosts)
            host_cap = int(opts.get("max_hosts", 200))
            write_lines(host_pool, merged_hosts[:host_cap])
            write_lines(host_all, dedupe_hosts(read_lines(host_all) + added_hosts))
        if added_urls:
            url_pool = self.merged / "url_pool.txt"
            url_cap = int(opts.get("max_urls", 200))
            ranked = rank_urls(dedupe_urls(read_lines(url_pool) + added_urls))
            kept, dropped = cap_ranked(ranked, url_cap)
            write_lines(url_pool, kept)
            if dropped:
                prev_drop = read_lines(self.merged / "url_pool_truncated.txt")
                write_lines(self.merged / "url_pool_truncated.txt", prev_drop + dropped)
        status = str(analysis.get("status") or "ok")
        self.state["artifacts"]["daxin"] = str(out / "summary.json")
        self._mark(
            sid,
            status,
            input_hash=ih,
            elapsed=time.time() - t0,
            outputs={
                "summary": str(out / "summary.json"),
                "reachability": str(out / "reachability.txt"),
                "js_api_urls": str(out / "js_api_urls.txt"),
            },
        )
        self.log(
            f"[daxin] reachable={analysis.get('reachable')}/{analysis.get('hosts_checked')} "
            f"js={analysis.get('js_fetched')} maps={analysis.get('maps_parsed')} "
            f"status={analysis.get('status_counts')}"
        )

    def step_7(self) -> None:
        sid = "7"
        if not self._wanted(sid):
            self.log(f"[{sid}] skipped (not wanted)")
            return
        self._begin(sid)
        self._hydrate_from_db()
        opts = self.cfg.profile_opts()
        max_urls = int(opts.get("max_urls", 200))
        targets: Path | None = None
        if self.cfg.targets and self.cfg.targets.exists():
            raw = read_lines(self.cfg.targets)
            kept, dropped = cap_ranked(rank_urls(dedupe_urls(raw) or raw), max_urls)
            targets = self.merged / "_step7_targets.txt"
            write_lines(targets, kept)
            if dropped:
                write_lines(self.merged / "step7_truncated.txt", dropped)
        else:
            url_pool = self.merged / "url_pool.txt"
            host_pool = self.merged / "host_pool.txt"
            urls = read_lines(url_pool)
            # url_pool 为主，主机首页与 host:port 仅在配额未满时补充
            host_port_urls = urls_for_host_ports(
                read_lines(self._step_dir("6") / "host_ports.txt")
                or read_lines(self._step_dir("45") / "host_ports.txt")
            )
            urls = list(dict.fromkeys(urls + host_port_urls))
            if len(urls) < max_urls:
                have = {normalize_host(u) for u in urls}
                for h in read_lines(host_pool):
                    if h not in have:
                        urls.append(f"https://{h}/")
                        have.add(h)
                    if len(urls) >= max_urls:
                        break
            kept, dropped = cap_ranked(rank_urls(dedupe_urls(urls)), max_urls)
            targets = self.merged / "_step7_targets.txt"
            write_lines(targets, kept)
            if dropped:
                write_lines(self.merged / "step7_truncated.txt", dropped)
        if not targets or not targets.exists() or not read_lines(targets):
            raise FileNotFoundError("步骤7 无输入：请先跑 merge/6，或传 --targets")
        out = self._step_dir(sid)
        args = [
            "-f",
            str(targets),
            "-o",
            str(out),
            "--max-targets",
            str(max_urls),
            "--rate-limit",
            "40",
        ]
        if opts.get("step7_ehole"):
            args.append("--ehole-gap")
        if opts.get("step7_favicon"):
            args.append("--favicon-group")
        extra = " ".join(args)
        extra_fp = extra + "|" + self._fingerprint(sid)
        if self._should_skip_cached(sid, [targets], extra):
            self.log(f"[{sid}] cache hit → skip")
            self._mark(sid, "ok", input_hash=inputs_hash([targets], extra_fp), skipped=True)
            return
        ih = inputs_hash([targets], extra_fp)
        self._prepare_outdir(sid)
        sidecar = self.outdir / "probe_http"
        if sidecar.exists():
            shutil.rmtree(sidecar, ignore_errors=True)
        t0 = time.time()
        code, _ = self._run_py(sid, STEP_SCRIPTS[sid], args, timeout=7200)
        status = self._status_from_run(sid, code)
        summary = self._read_step_summary(sid)
        cons = summary.get("consistency") or {}
        if cons and not all(bool(v) for v in cons.values()):
            status = "failed"
        if status == "failed":
            self._mark(sid, "failed", input_hash=ih, error=f"exit={code}", elapsed=time.time() - t0)
            if not self.cfg.keep_going:
                raise RuntimeError(f"step7 failed exit={code}")
            return
        self._mark(
            sid,
            status,
            input_hash=ih,
            elapsed=time.time() - t0,
            outputs={
                "classify": str(out / "classify.json"),
                "summary": str(out / "summary.json"),
                "buckets": str(out / "buckets"),
            },
        )

    def run(self) -> dict[str, Any]:
        self.outdir.mkdir(parents=True, exist_ok=True)
        self.log(
            f"[pipeline] profile={self.cfg.profile} out={self.outdir} "
            f"force={self.cfg.force} dry_run={self.cfg.dry_run}"
        )
        self._save()
        try:
            # Wave 1
            if self._wanted("12") or (self.cfg.entities and not self.cfg.roots):
                self.step_12()
            else:
                self._ensure_roots()

            # Wave 2: 3 ∥ 3b ∥ plat
            jobs = []
            with ThreadPoolExecutor(max_workers=3) as pool:
                if self._wanted("3"):
                    jobs.append(pool.submit(self._safe, "3", self.step_3))
                if self._wanted("3b"):
                    jobs.append(pool.submit(self._safe, "3b", self.step_3b))
                if self._wanted("plat"):
                    jobs.append(pool.submit(self._safe, "plat", self.step_plat))
                errors: list[str] = []
                for fut in as_completed(jobs):
                    err = fut.result()
                    if err:
                        errors.append(err)
                if errors and not self.cfg.keep_going:
                    raise RuntimeError("; ".join(errors))

            # Wave 2.5: 步骤3 新主机上的 JS 接口/隐藏域
            if self._wanted("3bjs"):
                self.step_3b_js()

            # Wave 3
            if self._wanted("45"):
                self.step_45()
            if self._wanted("45js"):
                self.step_45_js()

            # Wave 4 merge
            self.step_merge()

            # Wave 5–6
            if self._wanted("6"):
                self.step_6()
            if self._wanted("daxin"):
                self.step_daxin()
            if self._wanted("7"):
                self.step_7()

            statuses = [str((v or {}).get("status") or "ok") for v in (self.state.get("steps") or {}).values()]
            if any(s == "failed" for s in statuses):
                self.state["status"] = "failed"
            elif any(s == "degraded" for s in statuses):
                self.state["status"] = "degraded"
            else:
                self.state["status"] = "ok"
            self.state["finished_at"] = utc_now()
            try:
                complete_scope = self.state["status"] in {"ok", "degraded"} and not bool(
                    self.cfg.only or self.cfg.skip or self.cfg.from_step or self.cfg.targets or self.cfg.dry_run
                )
                coverage = {
                    sid: {
                        "status": str((info or {}).get("status") or ""),
                        "skipped": bool((info or {}).get("skipped")),
                        "error": str((info or {}).get("error") or ""),
                    }
                    for sid, info in (self.state.get("steps") or {}).items()
                }
                diff = write_snapshot_and_diff(
                    self.outdir,
                    self.outdir.parent,
                    complete_scope=complete_scope,
                    pipeline_status=str(self.state["status"]),
                    coverage=coverage,
                )
                self.state["asset_diff"] = {
                    "score": diff.get("score"),
                    "hosts_added": (diff.get("hosts") or {}).get("added_count"),
                    "cert_hosts_added": (diff.get("cert_hosts") or {}).get("added_count"),
                    "live_added": (diff.get("display_urls") or {}).get("added_count")
                    or (diff.get("live_urls") or {}).get("added_count"),
                    "display_added": (diff.get("display_urls") or {}).get("added_count"),
                    "baseline_written": diff.get("baseline_written"),
                }
            except Exception as exc:  # noqa: BLE001
                self.log(f"[snapshot] skip: {exc}")
            self._write_summary()
            self._save()
            self.log(f"[pipeline] done status={self.state['status']}")
            return self.state
        except Exception as exc:  # noqa: BLE001
            self.state["status"] = "failed"
            self.state["error"] = str(exc)
            self.state["finished_at"] = utc_now()
            self._write_summary()
            self._save()
            self.log(f"[pipeline] FAILED: {exc}")
            raise

    def _safe(self, sid: str, fn: Callable[[], None]) -> str | None:
        try:
            fn()
            return None
        except Exception as exc:  # noqa: BLE001
            return f"{sid}: {exc}"

    def _write_summary(self) -> None:
        summary = {
            "step": "8",
            "profile": self.cfg.profile,
            "status": self.state.get("status"),
            "started_at": self.state.get("started_at"),
            "finished_at": self.state.get("finished_at"),
            "steps": self.state.get("steps"),
            "artifacts": self.state.get("artifacts"),
            "error": self.state.get("error"),
            "pipeline_version": PIPELINE_VERSION,
            "asset_diff": self.state.get("asset_diff"),
            "heuristics": [
                "step3 ∥ step3b ∥ plat after roots",
                "plat collects scoped hosts/URLs from code hosts, code search, API docs and Postman",
                "step3bjs extracts JS APIs/hosts after subdomains",
                "daxin: baseline first; later runs probe new hosts including 40x, then JS/sourcemap",
                "45js: cert/mapping hosts missed by 3bjs get JS and sourcemap",
                "host_ports attach to hostnames; IPs stay landing observations",
                "merge ranks then caps once; JS APIs preferred in url_pool",
                "url_pool (3b paths + JS APIs) feeds step7",
                "fake-IP filtered; DoH fallback",
                "degraded/failed source health bubbles up",
                "input_hash includes script/config fingerprint",
            ],
        }
        (self.outdir / "summary.json").write_text(
            json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8"
        )


def parse_args(argv: list[str] | None = None) -> RunConfig:
    ap = argparse.ArgumentParser(description="步骤8：编排 1–7")
    ap.add_argument("-o", "--outdir", type=Path, required=True)
    ap.add_argument("--entities", type=Path, help="主体全称文件 → 步骤12")
    ap.add_argument("--roots", type=Path, help="已有根域，跳过步骤12")
    ap.add_argument(
        "--profile",
        choices=tuple(PROFILES),
        default="standard",
        help="quick / standard / deep",
    )
    ap.add_argument("--force", action="store_true", help="忽略缓存强制重跑")
    ap.add_argument("--keep-going", action="store_true", help="单步失败继续")
    ap.add_argument("--only", default="", help="只跑这些步骤，逗号分隔：12,3,3b,plat,3bjs,45,45js,6,daxin,7")
    ap.add_argument("--skip", default="", help="跳过步骤，逗号分隔")
    ap.add_argument("--from-step", default=None, help="从某步开始（含）")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--max-hosts", type=int, default=None)
    ap.add_argument("--max-urls", type=int, default=None)
    ap.add_argument("--targets", type=Path, help="步骤7 直接输入 URL/主机列表")
    args = ap.parse_args(argv)
    only = {canonical_stage(x.strip()) for x in args.only.split(",") if x.strip()}
    skip = {canonical_stage(x.strip()) for x in args.skip.split(",") if x.strip()}
    from_step = canonical_stage(args.from_step) if args.from_step else None
    return RunConfig(
        outdir=args.outdir,
        profile=args.profile,
        entities=args.entities,
        roots=args.roots,
        force=args.force,
        keep_going=args.keep_going,
        only=only,
        skip=skip,
        from_step=from_step,
        dry_run=args.dry_run,
        max_hosts=args.max_hosts,
        max_urls=args.max_urls,
        targets=args.targets,
    )


def main(argv: list[str] | None = None) -> int:
    cfg = parse_args(argv)
    if not cfg.entities and not cfg.roots:
        print("需要 --entities 或 --roots", file=sys.stderr)
        return 2
    try:
        Pipeline(cfg).run()
        return 0
    except Exception as exc:  # noqa: BLE001
        print(str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
