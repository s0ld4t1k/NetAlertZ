"""SQLite storage layer for FingTUI.

Everything is local: one SQLite file holds inventory, networks, timelines,
alerts, schedules, speed tests, security audits, reports, outages and more.
Connections are shared between the TUI thread, the scheduler and the optional
local API, so every operation is guarded by a re-entrant lock.
"""

from __future__ import annotations

import shutil
import sqlite3
import threading
from pathlib import Path
from typing import Any, Iterable, Sequence

SCHEMA_VERSION = 4

SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS networks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    cidr TEXT NOT NULL DEFAULT '',
    gateway TEXT NOT NULL DEFAULT '',
    iface TEXT NOT NULL DEFAULT '',
    ssid TEXT NOT NULL DEFAULT '',
    icon TEXT NOT NULL DEFAULT '⌂',
    workspace TEXT NOT NULL DEFAULT 'Personal',
    role TEXT NOT NULL DEFAULT 'Owner',
    is_active INTEGER NOT NULL DEFAULT 0,
    is_monitored INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL DEFAULT '',
    last_scan_at TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    network_id INTEGER NOT NULL DEFAULT 1,
    mac TEXT NOT NULL,
    ip TEXT NOT NULL DEFAULT '',
    hostname TEXT NOT NULL DEFAULT '',
    name TEXT NOT NULL DEFAULT '',
    vendor TEXT NOT NULL DEFAULT '',
    brand TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL DEFAULT '',
    os_name TEXT NOT NULL DEFAULT '',
    device_type TEXT NOT NULL DEFAULT 'unknown',
    icon TEXT NOT NULL DEFAULT '▪',
    first_seen TEXT NOT NULL DEFAULT '',
    last_seen TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'offline',
    is_new INTEGER NOT NULL DEFAULT 0,
    is_favorite INTEGER NOT NULL DEFAULT 0,
    is_blocked INTEGER NOT NULL DEFAULT 0,
    block_source TEXT NOT NULL DEFAULT '',
    is_authorized INTEGER NOT NULL DEFAULT 1,
    is_archived INTEGER NOT NULL DEFAULT 0,
    owner TEXT NOT NULL DEFAULT 'Unassigned',
    group_name TEXT NOT NULL DEFAULT '',
    notes TEXT NOT NULL DEFAULT '',
    open_ports TEXT NOT NULL DEFAULT '[]',
    services TEXT NOT NULL DEFAULT '{}',
    risk_score INTEGER NOT NULL DEFAULT 0,
    risk_level TEXT NOT NULL DEFAULT 'low',
    last_scan_id INTEGER,
    custom_fields TEXT NOT NULL DEFAULT '',
    missed_scans INTEGER NOT NULL DEFAULT 0,
    UNIQUE(network_id, mac)
);

CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    network_id INTEGER NOT NULL DEFAULT 1,
    started_at TEXT NOT NULL DEFAULT '',
    finished_at TEXT NOT NULL DEFAULT '',
    trigger TEXT NOT NULL DEFAULT 'manual',
    method TEXT NOT NULL DEFAULT '',
    hosts_found INTEGER NOT NULL DEFAULT 0,
    new_devices INTEGER NOT NULL DEFAULT 0,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'running',
    message TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    network_id INTEGER NOT NULL DEFAULT 1,
    device_id INTEGER,
    kind TEXT NOT NULL DEFAULT 'info',
    severity TEXT NOT NULL DEFAULT 'info',
    title TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT '',
    read INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    network_id INTEGER NOT NULL DEFAULT 1,
    device_id INTEGER,
    kind TEXT NOT NULL DEFAULT 'system',
    severity TEXT NOT NULL DEFAULT 'info',
    title TEXT NOT NULL DEFAULT '',
    message TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT '',
    read INTEGER NOT NULL DEFAULT 0,
    acknowledged INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS presence_sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER NOT NULL,
    started_at TEXT NOT NULL DEFAULT '',
    ended_at TEXT NOT NULL DEFAULT '',
    minutes INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS people (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    role TEXT NOT NULL DEFAULT 'Resident',
    color TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS schedules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    network_id INTEGER NOT NULL DEFAULT 1,
    device_id INTEGER NOT NULL DEFAULT 0,
    name TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL DEFAULT 'pause',
    start_time TEXT NOT NULL DEFAULT '22:00',
    end_time TEXT NOT NULL DEFAULT '07:00',
    days TEXT NOT NULL DEFAULT 'mon,tue,wed,thu,fri,sat,sun',
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS speed_tests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    network_id INTEGER NOT NULL DEFAULT 1,
    started_at TEXT NOT NULL DEFAULT '',
    download_mbps REAL NOT NULL DEFAULT 0,
    upload_mbps REAL NOT NULL DEFAULT 0,
    ping_ms REAL NOT NULL DEFAULT 0,
    jitter_ms REAL NOT NULL DEFAULT 0,
    server TEXT NOT NULL DEFAULT '',
    isp TEXT NOT NULL DEFAULT '',
    rating TEXT NOT NULL DEFAULT '',
    grade TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'ok',
    error TEXT NOT NULL DEFAULT '',
    trigger TEXT NOT NULL DEFAULT 'manual'
);

CREATE TABLE IF NOT EXISTS security_audits (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    network_id INTEGER NOT NULL DEFAULT 1,
    started_at TEXT NOT NULL DEFAULT '',
    risk_score INTEGER NOT NULL DEFAULT 0,
    risk_level TEXT NOT NULL DEFAULT 'low',
    grade TEXT NOT NULL DEFAULT 'A',
    findings TEXT NOT NULL DEFAULT '[]',
    summary TEXT NOT NULL DEFAULT '',
    router TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS camera_scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    network_id INTEGER NOT NULL DEFAULT 1,
    started_at TEXT NOT NULL DEFAULT '',
    cameras_found INTEGER NOT NULL DEFAULT 0,
    suspected INTEGER NOT NULL DEFAULT 0,
    findings TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    network_id INTEGER NOT NULL DEFAULT 1,
    kind TEXT NOT NULL DEFAULT 'markdown',
    title TEXT NOT NULL DEFAULT '',
    path TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT '',
    meta TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS outages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    network_id INTEGER NOT NULL DEFAULT 1,
    kind TEXT NOT NULL DEFAULT 'internet',
    started_at TEXT NOT NULL DEFAULT '',
    ended_at TEXT NOT NULL DEFAULT '',
    duration_seconds INTEGER NOT NULL DEFAULT 0,
    detail TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS members (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    network_id INTEGER NOT NULL DEFAULT 1,
    name TEXT NOT NULL,
    email TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL DEFAULT 'Member',
    created_at TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS block_rules (
    mac TEXT PRIMARY KEY,
    ip TEXT NOT NULL DEFAULT '',
    backend TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT 'manual',
    created_at TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS api_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL DEFAULT '',
    method TEXT NOT NULL DEFAULT '',
    path TEXT NOT NULL DEFAULT '',
    status INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_devices_network ON devices(network_id);
CREATE INDEX IF NOT EXISTS idx_devices_status ON devices(status);
CREATE INDEX IF NOT EXISTS idx_events_created ON events(created_at);
CREATE INDEX IF NOT EXISTS idx_events_network ON events(network_id);
CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts(created_at);
CREATE INDEX IF NOT EXISTS idx_sessions_device ON presence_sessions(device_id);
CREATE INDEX IF NOT EXISTS idx_scans_network ON scans(network_id);
"""

# Tables that only existed in the NetAlertZ 1.x schema.
LEGACY_TABLES = {
    "settings",
    "networks",
    "devices",
    "scans",
    "events",
    "alerts",
    "presence_sessions",
    "people",
    "schedules",
    "speed_tests",
    "security_audits",
    "camera_scans",
    "reports",
    "outages",
    "members",
    "api_log",
    "block_rules",
    "notifications",
    "workflows",
    "device_history",
    "presence",
    "device_meta",
    "app_settings",
    "scan_runs",
    "automations",
}


class Database:
    """Thread-safe SQLite wrapper."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path).expanduser()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        # The file holds SMTP/Telegram/API secrets: owner access only.
        self.path.touch(mode=0o600, exist_ok=True)
        self.path.chmod(0o600)
        self._backup_legacy_file()
        self.conn = sqlite3.connect(str(self.path), check_same_thread=False, timeout=15)
        self.conn.row_factory = sqlite3.Row
        self._configure()
        self._ensure_schema()

    # ----------------------------------------------------------------- setup
    def _backup_legacy_file(self) -> None:
        """Copy a NetAlertZ 1.x database before resetting incompatible tables."""
        if not self.path.exists() or self.path.stat().st_size == 0:
            return
        try:
            probe = sqlite3.connect(str(self.path))
            try:
                tables = {
                    row[0]
                    for row in probe.execute(
                        "SELECT name FROM sqlite_master WHERE type='table'"
                    ).fetchall()
                }
                if "devices" not in tables:
                    return
                cols = {row[1] for row in probe.execute("PRAGMA table_info(devices)").fetchall()}
                if "network_id" in cols and "device_type" in cols:
                    return
            finally:
                probe.close()
            backup = self.path.with_suffix(self.path.suffix + ".v1.bak")
            if not backup.exists():
                shutil.copy2(self.path, backup)
            # Remove legacy tables so a clean schema can be installed.
            conn = sqlite3.connect(str(self.path))
            try:
                for table in tables:
                    if table.startswith("sqlite_"):
                        continue
                    conn.execute(f'DROP TABLE IF EXISTS "{table}"')
                conn.commit()
            finally:
                conn.close()
        except sqlite3.Error:
            # A corrupt or unreadable file is moved aside rather than crashing.
            try:
                self.path.replace(self.path.with_suffix(self.path.suffix + ".corrupt"))
            except OSError:
                pass

    def _configure(self) -> None:
        with self._lock:
            try:
                self.conn.execute("PRAGMA journal_mode=WAL")
                self.conn.execute("PRAGMA synchronous=NORMAL")
                self.conn.execute("PRAGMA busy_timeout=15000")
                self.conn.execute("PRAGMA foreign_keys=ON")
            except sqlite3.Error:
                pass

    def _ensure_schema(self) -> None:
        with self._lock:
            self.conn.executescript(SCHEMA)
            columns = self.table_columns("devices")
            for name, kind in (("custom_fields", "TEXT NOT NULL DEFAULT ''"), ("missed_scans", "INTEGER NOT NULL DEFAULT 0")):
                if name not in columns:
                    self.conn.execute(f"ALTER TABLE devices ADD COLUMN {name} {kind}")
            self.conn.commit()
            version = self.scalar("SELECT value FROM settings WHERE key='schema_version'")
            if str(version) != str(SCHEMA_VERSION):
                self.x(
                    "INSERT INTO settings(key, value) VALUES ('schema_version', ?) "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    (str(SCHEMA_VERSION),),
                )

    # --------------------------------------------------------------- queries
    def q(self, sql: str, params: Sequence[Any] | dict[str, Any] = ()) -> list[dict[str, Any]]:
        """Run a SELECT and return a list of dictionaries."""
        with self._lock:
            cursor = self.conn.execute(sql, params)
            return [dict(row) for row in cursor.fetchall()]

    def one(self, sql: str, params: Sequence[Any] | dict[str, Any] = ()) -> dict[str, Any] | None:
        """Run a SELECT and return the first row or ``None``."""
        with self._lock:
            cursor = self.conn.execute(sql, params)
            row = cursor.fetchone()
            return dict(row) if row is not None else None

    def scalar(self, sql: str, params: Sequence[Any] | dict[str, Any] = (), default: Any = None) -> Any:
        """Run a SELECT and return the first column of the first row."""
        with self._lock:
            cursor = self.conn.execute(sql, params)
            row = cursor.fetchone()
            if row is None:
                return default
            value = row[0] if not isinstance(row, sqlite3.Row) else row[0]
            return default if value is None else value

    def x(self, sql: str, params: Sequence[Any] | dict[str, Any] = ()) -> int:
        """Execute a write statement, commit, and return ``lastrowid``."""
        with self._lock:
            cursor = self.conn.execute(sql, params)
            self.conn.commit()
            return int(cursor.lastrowid or 0)

    def executemany(self, sql: str, rows: Iterable[Sequence[Any]]) -> int:
        """Execute a write statement for many rows and commit."""
        with self._lock:
            cursor = self.conn.executemany(sql, list(rows))
            self.conn.commit()
            return int(cursor.rowcount or 0)

    def table_columns(self, table: str) -> list[str]:
        """Return column names for a table."""
        with self._lock:
            return [row[1] for row in self.conn.execute(f'PRAGMA table_info("{table}")').fetchall()]

    def close(self) -> None:
        """Close the connection."""
        with self._lock:
            try:
                self.conn.commit()
                self.conn.close()
            except sqlite3.Error:
                pass
