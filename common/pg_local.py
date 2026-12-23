#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""本机 PostgreSQL：优先系统服务，必要时用发行版二进制拉起项目内实例。"""
from __future__ import annotations

import os
import secrets
import shutil
import socket
import subprocess
import time
from pathlib import Path
from urllib.parse import quote, urlparse

import sys

WORKSPACE = Path(__file__).resolve().parents[1]
if str(WORKSPACE) not in sys.path:
    sys.path.insert(0, str(WORKSPACE))

from common.runtime import data_dir, env_str, load_dotenv  # noqa: E402

DEFAULT_PORT = 5432
LOCAL_PORT = 54329
DEFAULT_USER = "src_targets"
DEFAULT_DB = "src_targets"


def pgdata_dir() -> Path:
    return data_dir() / "pgdata"


def _port_from_env() -> int | None:
    raw = env_str("PG_PORT")
    if raw.isdigit():
        return int(raw)
    url = env_str("DATABASE_URL")
    if url:
        parsed = urlparse(url)
        if parsed.port:
            return int(parsed.port)
    return None


def _port_open(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.4)
        return sock.connect_ex(("127.0.0.1", port)) == 0


def _run(
    args: list[str],
    *,
    env: dict[str, str] | None = None,
    check: bool = True,
    cwd: str | None = "/tmp",
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args,
        check=check,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        cwd=cwd,
    )


def find_pg_bin(name: str) -> Path | None:
    found = shutil.which(name)
    if found:
        return Path(found)
    root = Path("/usr/lib/postgresql")
    if root.is_dir():
        versions = sorted((p for p in root.iterdir() if p.is_dir()), reverse=True)
        for folder in versions:
            cand = folder / "bin" / name
            if cand.is_file():
                return cand
    return None


def _as_postgres(args: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    if os.geteuid() == 0:
        runner = shutil.which("runuser") or shutil.which("sudo")
        if runner and Path(runner).name == "runuser":
            cmd = [runner, "-u", "postgres", "--", *args]
        elif runner:
            cmd = [runner, "-u", "postgres", *args]
        else:
            cmd = ["su", "-s", "/bin/bash", "postgres", "-c", " ".join(args)]
        return _run(cmd, check=check)
    psql = find_pg_bin("psql")
    if psql:
        return _run([str(psql), "-d", "postgres", *args[1:]], check=check)
    raise RuntimeError("无法以 postgres 超级用户执行管理命令")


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


def _admin_url(password: str, port: int, database: str = "postgres") -> str:
    return f"postgresql://{DEFAULT_USER}:{quote(password, safe='')}@127.0.0.1:{port}/{database}"


def can_connect(url: str) -> bool:
    try:
        import psycopg

        with psycopg.connect(url, connect_timeout=3) as conn:
            conn.execute("SELECT 1")
        return True
    except Exception:  # noqa: BLE001
        return False


def _sql_literal(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def ensure_role_and_db(password: str) -> None:
    psql = find_pg_bin("psql")
    if not psql:
        raise RuntimeError("未找到 psql，请安装 postgresql 客户端")
    role_sql = (
        "DO $$ BEGIN "
        f"IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = {_sql_literal(DEFAULT_USER)}) THEN "
        f"CREATE ROLE {DEFAULT_USER} LOGIN PASSWORD {_sql_literal(password)}; "
        "ELSE "
        f"ALTER ROLE {DEFAULT_USER} WITH LOGIN PASSWORD {_sql_literal(password)}; "
        "END IF; END $$;"
    )
    _as_postgres([str(psql), "-v", "ON_ERROR_STOP=1", "-d", "postgres", "-c", role_sql])
    exists = _as_postgres(
        [
            str(psql),
            "-d",
            "postgres",
            "-tAc",
            f"SELECT 1 FROM pg_database WHERE datname = {_sql_literal(DEFAULT_DB)}",
        ]
    )
    if (exists.stdout or "").strip() != "1":
        _as_postgres(
            [
                str(psql),
                "-v",
                "ON_ERROR_STOP=1",
                "-d",
                "postgres",
                "-c",
                f"CREATE DATABASE {DEFAULT_DB} OWNER {DEFAULT_USER}",
            ]
        )
    _as_postgres(
        [
            str(psql),
            "-v",
            "ON_ERROR_STOP=1",
            "-d",
            "postgres",
            "-c",
            f"GRANT ALL PRIVILEGES ON DATABASE {DEFAULT_DB} TO {DEFAULT_USER}",
        ]
    )


def _system_pg_ready() -> bool:
    ready = shutil.which("pg_isready")
    if ready:
        proc = _run([ready, "-h", "127.0.0.1", "-p", "5432"], check=False)
        if proc.returncode == 0:
            return True
    return _port_open(5432)


def init_local_cluster(password: str, port: int) -> None:
    initdb = find_pg_bin("initdb")
    if not initdb:
        raise RuntimeError("未找到 initdb，请安装 postgresql")
    data = pgdata_dir()
    if (data / "PG_VERSION").exists():
        return
    data.parent.mkdir(parents=True, exist_ok=True)
    pwfile = data_dir() / ".pgpass_init"
    pwfile.write_text(password + "\n", encoding="utf-8")
    try:
        _run(
            [
                str(initdb),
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
            ],
            cwd=None,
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
        "unix_socket_directories = '/tmp'\n"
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


def start_local_server(port: int) -> None:
    if _port_open(port):
        return
    pg_ctl = find_pg_bin("pg_ctl")
    if not pg_ctl:
        raise RuntimeError("未找到 pg_ctl，请安装 postgresql")
    log_path = data_dir() / "pg.log"
    proc = subprocess.Popen(
        [
            str(pg_ctl),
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


def ensure_database(password: str, port: int) -> str:
    import psycopg

    admin = _admin_url(password, port, "postgres")
    with psycopg.connect(admin, autocommit=True, connect_timeout=5) as conn:
        row = conn.execute("SELECT 1 FROM pg_database WHERE datname = %s", (DEFAULT_DB,)).fetchone()
        if not row:
            conn.execute(f"CREATE DATABASE {DEFAULT_DB}")
    return _admin_url(password, port, DEFAULT_DB)


def ensure_local_postgres() -> str:
    """确保本机库可连。已有可用 DATABASE_URL 时直接返回。"""
    load_dotenv()
    url = env_str("DATABASE_URL")
    if url and can_connect(url):
        return url

    password = _ensure_password()
    env_port = _port_from_env()

    if _system_pg_ready() and (env_port in (None, 5432)):
        port = 5432
        ensure_role_and_db(password)
        url = _admin_url(password, port, DEFAULT_DB)
        _write_env_url(url, port)
        if can_connect(url):
            return url
        raise RuntimeError("系统 PostgreSQL 已启动但 DATABASE_URL 仍无法连接")

    port = env_port or LOCAL_PORT
    url = _admin_url(password, port, DEFAULT_DB)
    _write_env_url(url, port)
    init_local_cluster(password, port)
    start_local_server(port)
    url = ensure_database(password, port)
    _write_env_url(url, port)
    if not can_connect(url):
        raise RuntimeError("PostgreSQL 已启动但 DATABASE_URL 仍无法连接")
    return url


if __name__ == "__main__":
    ensure_local_postgres()
    print("postgresql ready", flush=True)
