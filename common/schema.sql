-- SRC Asset Desk 权威存储。可重复执行。

CREATE TABLE IF NOT EXISTS schema_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS targets (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    key TEXT NOT NULL UNIQUE,
    entities JSONB NOT NULL DEFAULT '[]'::jsonb,
    roots JSONB NOT NULL DEFAULT '[]'::jsonb,
    profile TEXT NOT NULL DEFAULT 'deep',
    daily BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TEXT,
    updated_at TEXT,
    last_run_id TEXT NOT NULL DEFAULT '',
    last_run_at TEXT NOT NULL DEFAULT '',
    last_scheduled_date TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS schedule (
    id SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    time TEXT NOT NULL DEFAULT '00:00',
    timezone TEXT NOT NULL DEFAULT 'Asia/Shanghai',
    profile TEXT NOT NULL DEFAULT 'deep',
    last_trigger_date TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS queue_jobs (
    run_id TEXT PRIMARY KEY,
    status TEXT NOT NULL,
    profile TEXT,
    target_id TEXT NOT NULL DEFAULT '',
    scheduled BOOLEAN NOT NULL DEFAULT FALSE,
    position INTEGER,
    payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_at TEXT
);

CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL DEFAULT '',
    target_key TEXT NOT NULL DEFAULT '',
    subject TEXT NOT NULL DEFAULT '',
    profile TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT '',
    outdir TEXT NOT NULL DEFAULT '',
    started_at TEXT,
    finished_at TEXT,
    error TEXT,
    pipeline_state JSONB NOT NULL DEFAULT '{}'::jsonb,
    summary JSONB NOT NULL DEFAULT '{}'::jsonb,
    target_meta JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE TABLE IF NOT EXISTS run_stages (
    run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    stage TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT '',
    skipped BOOLEAN NOT NULL DEFAULT FALSE,
    input_hash TEXT NOT NULL DEFAULT '',
    error TEXT NOT NULL DEFAULT '',
    summary JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_at TEXT,
    PRIMARY KEY (run_id, stage)
);

CREATE TABLE IF NOT EXISTS run_roots (
    run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    root TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'root',
    PRIMARY KEY (run_id, root, kind)
);

CREATE TABLE IF NOT EXISTS hosts (
    run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    host TEXT NOT NULL,
    in_pool BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY (run_id, host)
);

CREATE TABLE IF NOT EXISTS host_sources (
    run_id TEXT NOT NULL,
    host TEXT NOT NULL,
    source TEXT NOT NULL,
    stage TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (run_id, host, source),
    FOREIGN KEY (run_id, host) REFERENCES hosts(run_id, host) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS urls (
    run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    url TEXT NOT NULL,
    host TEXT NOT NULL DEFAULT '',
    in_pool BOOLEAN NOT NULL DEFAULT FALSE,
    live BOOLEAN NOT NULL DEFAULT FALSE,
    display_eligible BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY (run_id, url)
);

CREATE TABLE IF NOT EXISTS url_sources (
    run_id TEXT NOT NULL,
    url TEXT NOT NULL,
    source TEXT NOT NULL,
    stage TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (run_id, url, source),
    FOREIGN KEY (run_id, url) REFERENCES urls(run_id, url) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS cert_hosts (
    run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    host TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'crtsh',
    PRIMARY KEY (run_id, host, source)
);

CREATE TABLE IF NOT EXISTS cert_orgs (
    run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    org TEXT NOT NULL,
    PRIMARY KEY (run_id, org)
);

CREATE TABLE IF NOT EXISTS host_ports (
    run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    hostport TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (run_id, hostport)
);

CREATE TABLE IF NOT EXISTS ips (
    run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    ip TEXT NOT NULL,
    klass TEXT NOT NULL DEFAULT '',
    payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    PRIMARY KEY (run_id, ip)
);

CREATE TABLE IF NOT EXISTS classify_rows (
    run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    url TEXT NOT NULL,
    host TEXT NOT NULL DEFAULT '',
    payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    PRIMARY KEY (run_id, url)
);

CREATE TABLE IF NOT EXISTS evidence (
    id BIGSERIAL PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    kind TEXT NOT NULL DEFAULT '',
    value TEXT NOT NULL DEFAULT '',
    host TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT '',
    evidence_url TEXT NOT NULL DEFAULT '',
    payload JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE TABLE IF NOT EXISTS snapshots (
    run_id TEXT PRIMARY KEY REFERENCES runs(run_id) ON DELETE CASCADE,
    target_key TEXT NOT NULL DEFAULT '',
    profile TEXT NOT NULL DEFAULT '',
    scope_hash TEXT NOT NULL DEFAULT '',
    complete_scope BOOLEAN NOT NULL DEFAULT FALSE,
    pipeline_status TEXT NOT NULL DEFAULT '',
    captured_at TEXT,
    payload JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE TABLE IF NOT EXISTS diffs (
    run_id TEXT PRIMARY KEY REFERENCES runs(run_id) ON DELETE CASCADE,
    payload JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX IF NOT EXISTS idx_runs_target_key ON runs(target_key);
CREATE INDEX IF NOT EXISTS idx_runs_status ON runs(status);
CREATE INDEX IF NOT EXISTS idx_hosts_run_pool ON hosts(run_id, in_pool);
CREATE INDEX IF NOT EXISTS idx_urls_run_pool ON urls(run_id, in_pool);
CREATE INDEX IF NOT EXISTS idx_snapshots_scope ON snapshots(target_key, scope_hash, complete_scope, pipeline_status);
CREATE INDEX IF NOT EXISTS idx_evidence_run ON evidence(run_id);
