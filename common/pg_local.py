#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""本机便携 PostgreSQL：解压二进制、initdb、启动，并确保 DATABASE_URL 可用。"""
from __future__ import annotations

import os
import secrets
import socket
import subprocess
import tarfile
import time
import zipfile
from pathlib import Path
from urllib.parse import quote, urlparse

from common.runtime import data_dir, env_str, load_dotenv

WORKSPACE = Path(__file__).resolve().parents[1]
TOOLS = WORKSPACE / "tools"
PGSQL_DIR = TOOLS / "pgsql"
PGDATA = None  # set lazily
DEFAULT_PORT = 54329
DEFAULT_USER = "src_targets"
DEFAULT_DB = "src_targets"
ZONKY_JAR = TOOLS / "embedded-postgres-binaries-windows-amd64-17.12.0.jar"
EDB_ZIP = TOOLS / "postgresql-17.12-1-windows-x64-binaries.zip"


def pgdata_dir() -> Path:
    return data_dir() / "pgdata"


def _port() -> int:
    raw = env_str("PG_PORT")
    if raw.isdigit():
        return int(raw)
    url = env_str("DATABASE_URL")
    if url:
        parsed = urlparse(url)
        if parsed.port:
            return int(parsed.port)
    return DEFAULT_PORT


def postgres_exe() -> Path | None:
    candidates = [
        PGSQL_DIR / "bin" / "postgres.exe",
        PGSQL_DIR / "pgsql" / "bin" / "postgres.exe",
        Path(r"C:\Program Files\PostgreSQL\17\bin\postgres.exe"),
        Path(r"C:\Program Files\PostgreSQL\16\bin\postgres.exe"),
    ]
    which = os.environ.get("PATH") or ""
    for folder in which.split(os.pathsep):
        if folder:
            candidates.append(Path(folder) / "postgres.exe")
    for path in candidates:
        if path.is_file():
            return path
    return None


def _bin_dir() -> Path:
    exe = postgres_exe()
    if not exe:
        raise RuntimeError("未找到 postgres.exe，请先安装或解压本机 PostgreSQL")
    return exe.parent


def _extract_zonky(jar: Path) -> None:
    tmp = TOOLS / "_pg_extract"
    tmp.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(jar) as zf:
        txz_name = next((n for n in zf.namelist() if n.endswith(".txz") or n.endswith(".tar.xz")), "")
        if not txz_name:
            raise RuntimeError("zonky jar 内没有 postgres txz")
        zf.extract(txz_name, tmp)
        txz = tmp / txz_name
    dest = PGSQL_DIR
    dest.mkdir(parents=True, exist_ok=True)
    with tarfile.open(txz, "r:xz") as tf:
        tf.extractall(dest)
    nested = dest / "pgsql"
    if (nested / "bin" / "postgres.exe").is_file() and not (dest / "bin" / "postgres.exe").is_file():
        # 保持 tools/pgsql/bin 布局
        for child in nested.iterdir():
            target = dest / child.name
            if not target.exists():
                child.replace(target)


def _extract_edb(zip_path: Path) -> None:
    dest = TOOLS
    dest.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_path) as zf:
        zf.extractall(dest)
    nested = TOOLS / "pgsql"
    if not (nested / "bin" / "postgres.exe").is_file():
        raise RuntimeError("EDB zip 解压后未找到 pgsql/bin/postgres.exe")


def ensure_binaries() -> Path:
    exe = postgres_exe()
    if exe:
        return exe
    if ZONKY_JAR.is_file() and ZONKY_JAR.stat().st_size > 1_000_000:
        _extract_zonky(ZONKY_JAR)
    elif EDB_ZIP.is_file() and EDB_ZIP.stat().st_size > 300_000_000:
        _extract_edb(EDB_ZIP)
    exe = postgres_exe()
    if not exe:
        raise RuntimeError("PostgreSQL 二进制尚未就绪")
    return exe


def _port_open(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.4)
        return sock.connect_ex(("127.0.0.1", port)) == 0


def _run(args: list[str], *, env: dict[str, str] | None = None, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args,
        check=check,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
    )


def _write_env_url(url: str, port: int) -> None:
    env_path = data_dir() / ".env"
    lines: list[str] = []
    if env_path.exists():
        lines = env_path.read_text(encoding="utf-8").splitlines()
    keys = {"DATABASE_URL": url, "PG_PORT": str(port)}
    seen: set[str] = set()
    out: list[str] = []
    for line in lines:
        raw = line.strip()
        if raw and not raw.startswith("#") and "=" in raw:
            key = raw.split("=", 1)[0].strip()
            if key in keys:
                out.append(f"{key}={keys[key]}")
                seen.add(key)
                continue
        out.append(line)
    for key, val in keys.items():
        if key not in seen:
            if out and out[-1].strip():
                out.append("")
            out.append(f"{key}={val}")
    env_path.write_text("\n".join(out).rstrip() + "\n", encoding="utf-8")
    os.environ["DATABASE_URL"] = url
    os.environ["PG_PORT"] = str(port)


def _password_from_url(url: str) -> str:
    parsed = urlparse(url)
    return parsed.password or ""


def _ensure_password() -> str:
    load_dotenv()
    url = env_str("DATABASE_URL")
    if url:
        pwd = _password_from_url(url)
        if pwd:
            return pwd
    return secrets.token_urlsafe(18)


def init_cluster(password: str, port: int) -> None:
    data = pgdata_dir()
    bindir = _bin_dir()
    if (data / "PG_VERSION").exists():
        return
    data.parent.mkdir(parents=True, exist_ok=True)
    pwfile = data_dir() / ".pgpass_init"
    pwfile.write_text(password + "\n", encoding="utf-8")
    try:
        _run(
            [
                str(bindir / "initdb.exe"),
                "-D",
                str(data),
                "-U",
                DEFAULT_USER,
                "-A",
                "scram-sha-256",
                f"--pwfile={pwfile}",
                "-E",
                "UTF8",
                "--locale=C",
            ]
        )
    finally:
        try:
            pwfile.unlink()
        except OSError:
            pass
    conf = data / "postgresql.conf"
    extra = (
        "\nlisten_addresses = '127.0.0.1'\n"
        f"port = {port}\n"
        "max_connections = 50\n"
    )
    conf.write_text(conf.read_text(encoding="utf-8") + extra, encoding="utf-8")
    hba = data / "pg_hba.conf"
    hba.write_text(
        "\n".join(
            [
                "# local Asset Desk",
                "host all all 127.0.0.1/32 scram-sha-256",
                "host all all ::1/128 scram-sha-256",
                "local all all scram-sha-256",
                "",
            ]
        ),
        encoding="utf-8",
    )


def start_server(port: int) -> None:
    if _port_open(port):
        return
    bindir = _bin_dir()
    log_path = data_dir() / "pg.log"
    creation = 0
    if os.name == "nt":
        creation = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    proc = subprocess.Popen(
        [
            str(bindir / "pg_ctl.exe"),
            "-D",
            str(pgdata_dir()),
            "-l",
            str(log_path),
            "-o",
            f"-p {port} -h 127.0.0.1",
            "start",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=creation,
    )
    try:
        proc.wait(timeout=8)
    except subprocess.TimeoutExpired:
        pass
    for _ in range(40):
        if _port_open(port):
            return
        time.sleep(0.25)
    raise RuntimeError("PostgreSQL 启动超时")


def _admin_url(password: str, port: int, database: str = "postgres") -> str:
    return f"postgresql://{DEFAULT_USER}:{quote(password, safe='')}@127.0.0.1:{port}/{database}"


def ensure_database(password: str, port: int) -> str:
    import psycopg

    admin = _admin_url(password, port, "postgres")
    with psycopg.connect(admin, autocommit=True, connect_timeout=5) as conn:
        row = conn.execute("SELECT 1 FROM pg_database WHERE datname = %s", (DEFAULT_DB,)).fetchone()
        if not row:
            conn.execute(f"CREATE DATABASE {DEFAULT_DB}")
    return _admin_url(password, port, DEFAULT_DB)


def can_connect(url: str) -> bool:
    try:
        import psycopg

        with psycopg.connect(url, connect_timeout=3) as conn:
            conn.execute("SELECT 1")
        return True
    except Exception:  # noqa: BLE001
        return False


def ensure_local_postgres() -> str:
    """确保本机库可连。已有可用 DATABASE_URL 时直接返回。"""
    load_dotenv()
    url = env_str("DATABASE_URL")
    if url and can_connect(url):
        return url
    ensure_binaries()
    port = _port()
    password = _ensure_password()
    url = _admin_url(password, port, DEFAULT_DB)
    _write_env_url(url, port)
    init_cluster(password, port)
    start_server(port)
    url = ensure_database(password, port)
    _write_env_url(url, port)
    if not can_connect(url):
        raise RuntimeError("PostgreSQL 已启动但 DATABASE_URL 仍无法连接")
    return url


if __name__ == "__main__":
    ensure_local_postgres()
    print("postgresql ready", flush=True)
