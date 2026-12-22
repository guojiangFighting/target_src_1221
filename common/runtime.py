#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""运行时配置：测试机默认本机回环，VPS 用环境变量切换。"""
from __future__ import annotations

import json
import os
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

_FS_LOCK = threading.RLock()

WORKSPACE = Path(__file__).resolve().parents[1]
DEFAULT_DATA = WORKSPACE / "data"


def env_str(name: str, default: str = "") -> str:
    return (os.environ.get(name) or default).strip()


def load_dotenv(*paths: Path, override: bool = False) -> list[str]:
    """加载 KEY=VALUE；已存在的环境变量默认不覆盖。不打印密钥。"""
    loaded: list[str] = []
    candidates = list(paths) or [
        WORKSPACE / ".env",
        WORKSPACE / "data" / ".env",
        WORKSPACE / "desk" / ".env",
        WORKSPACE / "step8_auto" / ".env",
        WORKSPACE / "step45_auto" / ".env",
    ]
    seen: set[Path] = set()
    for raw in candidates:
        path = Path(raw)
        try:
            path = path.resolve()
        except OSError:
            continue
        if path in seen or not path.is_file():
            continue
        seen.add(path)
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            continue
        for line in text.splitlines():
            s = line.strip()
            if not s or s.startswith("#") or "=" not in s:
                continue
            key, _, val = s.partition("=")
            key = key.strip()
            val = val.strip().strip("'").strip('"')
            if not key:
                continue
            if override or key not in os.environ or not str(os.environ.get(key) or "").strip():
                os.environ[key] = val
        loaded.append(str(path))
    return loaded


def data_dir() -> Path:
    raw = env_str("STEP8_DATA")
    if raw:
        path = Path(raw).expanduser()
    else:
        legacy = WORKSPACE / "step8_auto"
        path = DEFAULT_DATA if DEFAULT_DATA.exists() or not legacy.exists() else legacy
    path.mkdir(parents=True, exist_ok=True)
    return path


def runs_dir() -> Path:
    raw = env_str("STEP8_RUNS")
    path = Path(raw).expanduser() if raw else data_dir() / "runs"
    path.mkdir(parents=True, exist_ok=True)
    return path


def bind_host() -> str:
    return env_str("STEP8_HOST", "127.0.0.1") or "127.0.0.1"


def bind_port() -> int:
    try:
        return int(env_str("STEP8_PORT", "8788") or "8788")
    except ValueError:
        return 8788


def api_token() -> str:
    return env_str("STEP8_TOKEN")


def is_loopback_host(host: str) -> bool:
    return host in {"127.0.0.1", "::1", "localhost"}


def require_safe_bind() -> None:
    """非本机监听必须带 token，避免测试配置原样拷到 VPS 后裸奔。"""
    host = bind_host()
    if not is_loopback_host(host) and not api_token():
        raise RuntimeError(
            "STEP8_HOST 不是本机回环时必须设置 STEP8_TOKEN；"
            "测试阶段请保持 127.0.0.1。"
        )


def tz_name() -> str:
    env = env_str("STEP8_TZ")
    if env:
        return env
    sched = data_dir() / "schedule.json"
    if sched.exists():
        try:
            data = json.loads(read_text(sched))
            name = str((data or {}).get("timezone") or "").strip()
            if name:
                return name
        except Exception:  # noqa: BLE001
            pass
    return "Asia/Shanghai"


def local_tz():
    name = tz_name()
    try:
        return ZoneInfo(name)
    except ZoneInfoNotFoundError:
        if name in {"Asia/Shanghai", "Asia/Chongqing", "PRC"}:
            return timezone(timedelta(hours=8))
        return timezone.utc


def now_local() -> datetime:
    return datetime.now(local_tz())


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _win_read_bytes_shared(path: Path) -> bytes:
    """Open with FILE_SHARE_DELETE so atomic replace can proceed while readers are active."""
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    generic_read = 0x80000000
    share_all = 0x00000001 | 0x00000002 | 0x00000004
    open_existing = 3
    file_attr_normal = 0x00000080
    invalid = ctypes.c_void_p(-1).value

    kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    kernel32.CreateFileW.restype = wintypes.HANDLE
    handle = kernel32.CreateFileW(
        str(path),
        generic_read,
        share_all,
        None,
        open_existing,
        file_attr_normal,
        None,
    )
    handle_value = ctypes.c_void_p(handle).value
    if handle_value in (None, invalid) or int(handle_value) == -1:
        err = ctypes.get_last_error()
        if err in {2, 3}:
            raise FileNotFoundError(err, os.strerror(err), str(path))
        raise OSError(err, ctypes.FormatError(err), str(path))

    try:
        size = ctypes.c_longlong(0)
        kernel32.GetFileSizeEx.argtypes = [wintypes.HANDLE, ctypes.POINTER(ctypes.c_longlong)]
        if not kernel32.GetFileSizeEx(handle, ctypes.byref(size)):
            err = ctypes.get_last_error()
            raise OSError(err, ctypes.FormatError(err), str(path))
        remaining = int(size.value)
        chunks: list[bytes] = []
        kernel32.ReadFile.argtypes = [
            wintypes.HANDLE,
            wintypes.LPVOID,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
            wintypes.LPVOID,
        ]
        while remaining > 0:
            to_read = min(remaining, 1024 * 1024)
            buf = ctypes.create_string_buffer(to_read)
            nread = wintypes.DWORD(0)
            if not kernel32.ReadFile(handle, buf, to_read, ctypes.byref(nread), None):
                err = ctypes.get_last_error()
                raise OSError(err, ctypes.FormatError(err), str(path))
            if nread.value == 0:
                break
            chunks.append(buf.raw[: nread.value])
            remaining -= nread.value
        return b"".join(chunks)
    finally:
        kernel32.CloseHandle(handle)


def read_text(path: Path, encoding: str = "utf-8", errors: str = "strict") -> str:
    path = Path(path)
    with _FS_LOCK:
        if os.name != "nt":
            return path.read_text(encoding=encoding, errors=errors)
        return _win_read_bytes_shared(path).decode(encoding, errors)


def read_json(path: Path) -> Any:
    return json.loads(read_text(path))


def atomic_write_text(path: Path, text: str) -> None:
    """Write via unique temp file so concurrent readers/writers on Windows do not collide."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp")
    last_err: OSError | None = None
    try:
        for attempt in range(12):
            try:
                with _FS_LOCK:
                    tmp.write_text(text, encoding="utf-8")
                    os.replace(tmp, path)
                return
            except PermissionError as exc:
                last_err = exc
                time.sleep(0.02 * (attempt + 1))
        if last_err is not None:
            raise last_err
    finally:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass


def atomic_write_json(path: Path, data: Any) -> None:
    atomic_write_text(path, json.dumps(data, ensure_ascii=False, indent=2))
