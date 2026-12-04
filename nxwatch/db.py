"""SQLite storage: schema, connections and small helpers."""

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime

from . import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS watches (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    tlds TEXT NOT NULL,              -- JSON list, e.g. ["at", "co.at"]
    lengths TEXT NOT NULL,           -- JSON list of ints
    charsets TEXT NOT NULL,          -- JSON list: letters, digits, hyphen
    include_pattern TEXT NOT NULL DEFAULT '',
    exclude_chars TEXT NOT NULL DEFAULT '',
    schedule TEXT NOT NULL DEFAULT '',   -- cron expression; empty = manual only
    enabled INTEGER NOT NULL DEFAULT 1,
    parallel INTEGER NOT NULL DEFAULT 10,
    timeout REAL NOT NULL DEFAULT 3,
    retries INTEGER NOT NULL DEFAULT 1,
    confirm_mode TEXT NOT NULL DEFAULT 'all',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS domain_state (
    watch_id INTEGER NOT NULL,
    domain TEXT NOT NULL,
    status TEXT NOT NULL,            -- NXDOMAIN, NOERROR or a failure code
    since TEXT NOT NULL,             -- when this status was first recorded
    PRIMARY KEY (watch_id, domain)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_state_status ON domain_state (watch_id, status);

CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    watch_id INTEGER NOT NULL,
    watch_name TEXT NOT NULL,
    trigger TEXT NOT NULL,           -- scheduled or manual
    status TEXT NOT NULL,            -- queued, running, completed, cancelled, failed
    queued_at TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT,
    total INTEGER NOT NULL DEFAULT 0,
    free INTEGER,
    registered_total INTEGER,
    became_free INTEGER,
    newly_registered INTEGER,
    failed INTEGER,                  -- broken_dns + no_answer
    broken_dns INTEGER,              -- SERVFAIL after retry: usually registered domains with broken DNS
    no_answer INTEGER,               -- timeouts and other errors after retry: resolver or network trouble
    unconfirmed INTEGER,
    baseline INTEGER NOT NULL DEFAULT 0,
    error TEXT,
    report TEXT
);
CREATE INDEX IF NOT EXISTS idx_runs_watch ON runs (watch_id, id);

CREATE TABLE IF NOT EXISTS changes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL,
    watch_id INTEGER NOT NULL,
    domain TEXT NOT NULL,
    change TEXT NOT NULL,            -- became_free or registered
    at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_changes_watch ON changes (watch_id, at);

CREATE TABLE IF NOT EXISTS resolvers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    address TEXT NOT NULL UNIQUE,
    provider TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    recursive INTEGER NOT NULL DEFAULT 1,
    last_test TEXT,
    last_result TEXT,
    last_ms REAL
);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,     -- argon2id
    role TEXT NOT NULL,              -- admin or readonly
    must_change INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    last_login TEXT
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,     -- SHA-256 of the cookie token
    user_id INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions (user_id);
"""

DEFAULT_RESOLVERS = [
    ("1.1.1.1", "Cloudflare"),
    ("1.0.0.1", "Cloudflare"),
    ("8.8.8.8", "Google"),
    ("8.8.4.4", "Google"),
    ("9.9.9.10", "Quad9 (unfiltered)"),
]

DEFAULT_SETTINGS = {
    "smtp_host": "",
    "smtp_port": "587",
    "smtp_security": "starttls",
    "smtp_user": "",
    "smtp_password": "",
    "mail_from": "",
    "mail_to": "",
    "notify_every_run": "1",
    "notify_only_changes": "0",
    "notify_include_registered": "1",
    "notify_failures": "1",
    "wanted": "",
}


def now() -> str:
    """Current time in the configured time zone, ISO format, second precision."""
    return datetime.now(config.TZ).replace(microsecond=0).isoformat()


def connect() -> sqlite3.Connection:
    config.DATA_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(config.DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


@contextmanager
def session():
    """A connection that commits on success and always closes."""
    conn = connect()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


# Columns added after the first release: (table, column, type). Added on start if missing.
MIGRATIONS = [
    ("runs", "broken_dns", "INTEGER"),
    ("runs", "no_answer", "INTEGER"),
]


def migrate(conn) -> None:
    for table, column, kind in MIGRATIONS:
        have = {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}
        if column not in have:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {kind}")


def init_schema() -> None:
    """Create missing tables without touching runs (safe while the server is running)."""
    with session() as conn:
        conn.executescript(SCHEMA)
        migrate(conn)


def init() -> None:
    with session() as conn:
        conn.executescript(SCHEMA)
        migrate(conn)
        if conn.execute("SELECT COUNT(*) FROM resolvers").fetchone()[0] == 0:
            conn.executemany(
                "INSERT INTO resolvers (address, provider) VALUES (?, ?)", DEFAULT_RESOLVERS
            )
        for key, value in DEFAULT_SETTINGS.items():
            conn.execute(
                "INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)", (key, value)
            )
        # Runs that were active when the container stopped can't be resumed.
        conn.execute(
            "UPDATE runs SET status='failed', error='Interrupted by a restart', finished_at=? "
            "WHERE status IN ('queued', 'running')",
            (now(),),
        )


def get_settings(conn) -> dict:
    return {row["key"]: row["value"] for row in conn.execute("SELECT key, value FROM settings")}


def set_settings(conn, values: dict) -> None:
    for key, value in values.items():
        conn.execute(
            "INSERT INTO settings (key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, str(value)),
        )


def watch_from_row(row) -> dict:
    w = dict(row)
    for key in ("tlds", "lengths", "charsets"):
        w[key] = json.loads(w[key])
    w["enabled"] = bool(w["enabled"])
    return w


def get_watch(conn, watch_id: int):
    row = conn.execute("SELECT * FROM watches WHERE id=?", (watch_id,)).fetchone()
    return watch_from_row(row) if row else None


def list_watches(conn) -> list:
    return [watch_from_row(r) for r in conn.execute("SELECT * FROM watches ORDER BY id")]


def enabled_resolvers(conn) -> list:
    return [
        dict(r)
        for r in conn.execute(
            "SELECT * FROM resolvers WHERE enabled=1 ORDER BY id"
        )
    ]
