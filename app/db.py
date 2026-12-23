"""SQLite storage for the whole app.

A single relational database at ``<data_dir>/app.db`` holds everything the app
generates — the CVE catalogue, NVD enrichment, the KEV catalogue, detection
packs, telemetry captures, validations, the log-file reference, and a log of
every LLM call. It replaces the earlier per-file JSON layout; existing JSON data
is imported once on first boot (see :func:`migrate_from_files`).

The public storage helpers live in :mod:`app.store`, :mod:`app.kev` and
:mod:`app.logmap`; this module only owns the connection, the schema and the
one-time migration. SQLite is embedded (no server), which suits a local/desktop
app; the schema is plain SQL so it could move to another engine later.
"""

from __future__ import annotations

import datetime as dt
import json
import logging
import pathlib
import sqlite3
import threading
from typing import Any

from .config import settings

log = logging.getLogger(__name__)

_lock = threading.Lock()
_conn: sqlite3.Connection | None = None


def _db_path() -> str:
    p = pathlib.Path(settings.data_dir)
    p.mkdir(parents=True, exist_ok=True)
    return str(p / "app.db")


_SCHEMA = """
CREATE TABLE IF NOT EXISTS cves (
    cve_id      TEXT PRIMARY KEY,
    title       TEXT,
    description TEXT,
    tags        TEXT,
    source      TEXT,
    added_at    TEXT,
    updated_at  TEXT,
    data        TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS packs (
    cve_id     TEXT NOT NULL,
    run_id     TEXT NOT NULL,
    created_at TEXT,
    updated_at TEXT,
    vuln_class TEXT,
    model      TEXT,
    engine     TEXT DEFAULT 'llm',
    data       TEXT NOT NULL,
    PRIMARY KEY (cve_id, run_id)
);
CREATE TABLE IF NOT EXISTS captures (
    cve_id     TEXT NOT NULL,
    capture_id TEXT NOT NULL,
    run_id     TEXT,
    created_at TEXT,
    data       TEXT NOT NULL,
    PRIMARY KEY (cve_id, capture_id)
);
CREATE TABLE IF NOT EXISTS validations (
    cve_id        TEXT NOT NULL,
    validation_id TEXT NOT NULL,
    run_id        TEXT,
    created_at    TEXT,
    data          TEXT NOT NULL,
    PRIMARY KEY (cve_id, validation_id)
);
CREATE TABLE IF NOT EXISTS logmap (
    product_key TEXT PRIMARY KEY,
    entry       TEXT NOT NULL,
    updated_at  TEXT
);
CREATE TABLE IF NOT EXISTS kv (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at TEXT
);
CREATE TABLE IF NOT EXISTS llm_calls (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    ts            TEXT,
    use_case      TEXT,
    cve_id        TEXT,
    provider      TEXT,
    model         TEXT,
    input_tokens  INTEGER DEFAULT 0,
    output_tokens INTEGER DEFAULT 0,
    duration_ms   INTEGER DEFAULT 0,
    ok            INTEGER DEFAULT 1,
    error         TEXT,
    request       TEXT,
    response      TEXT
);
CREATE INDEX IF NOT EXISTS idx_packs_cve       ON packs(cve_id);
CREATE INDEX IF NOT EXISTS idx_captures_cve    ON captures(cve_id);
CREATE INDEX IF NOT EXISTS idx_validations_cve ON validations(cve_id);
CREATE INDEX IF NOT EXISTS idx_llm_calls_uc    ON llm_calls(use_case);
CREATE INDEX IF NOT EXISTS idx_llm_calls_cve   ON llm_calls(cve_id);
"""


def connect() -> sqlite3.Connection:
    global _conn
    if _conn is None:
        conn = sqlite3.connect(_db_path(), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.executescript(_SCHEMA)
        conn.commit()
        _conn = conn
    return _conn


def execute(sql: str, params: tuple = ()) -> sqlite3.Cursor:
    with _lock:
        c = connect()
        cur = c.execute(sql, params)
        c.commit()
        return cur


def executemany(sql: str, seq: list[tuple]) -> None:
    with _lock:
        c = connect()
        c.executemany(sql, seq)
        c.commit()


def query(sql: str, params: tuple = ()) -> list[dict[str, Any]]:
    with _lock:
        c = connect()
        rows = c.execute(sql, params).fetchall()
    return [dict(r) for r in rows]


def query_one(sql: str, params: tuple = ()) -> dict[str, Any] | None:
    rows = query(sql, params)
    return rows[0] if rows else None


def loads(value: Any, default: Any = None) -> Any:
    if value is None:
        return default
    try:
        return json.loads(value)
    except Exception:
        return default


def dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False)


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


# ── key/value helpers (KEV blob, flags, misc) ────────────────────────────────


def kv_get(key: str, default: Any = None) -> Any:
    row = query_one("SELECT value FROM kv WHERE key=?", (key,))
    return loads(row["value"], default) if row else default


def kv_set(key: str, value: Any) -> None:
    execute(
        "INSERT INTO kv(key,value,updated_at) VALUES(?,?,?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
        (key, dumps(value), _now()),
    )


# ── one-time import of the legacy JSON file store ────────────────────────────


def _read_json(path: pathlib.Path) -> Any:
    try:
        return json.loads(path.read_text())
    except Exception:
        return None


def migrate_from_files() -> None:
    """Import the old ``data/*.json`` layout into the DB exactly once.

    Idempotent: guarded by a ``kv`` flag, and only touches empty tables. The old
    files are left in place (nothing is deleted), so this is safe to re-run."""
    if kv_get("migrated_from_files"):
        return
    root = pathlib.Path(settings.data_dir)
    imported: dict[str, int] = {}

    # CVEs ------------------------------------------------------------------
    cves = _read_json(root / "cves.json")
    if isinstance(cves, dict) and not query_one("SELECT 1 FROM cves LIMIT 1"):
        rows = []
        for cid, entry in cves.items():
            if not isinstance(entry, dict):
                continue
            entry = {**entry, "cve_id": entry.get("cve_id", cid)}
            rows.append((
                cid, entry.get("title", ""), entry.get("description", ""),
                dumps(entry.get("tags", [])), entry.get("source", ""),
                entry.get("added_at", ""), entry.get("added_at", ""), dumps(entry),
            ))
        if rows:
            executemany(
                "INSERT OR IGNORE INTO cves(cve_id,title,description,tags,source,added_at,updated_at,data) "
                "VALUES(?,?,?,?,?,?,?,?)", rows)
            imported["cves"] = len(rows)

    # Packs -----------------------------------------------------------------
    pdir = root / "packs"
    if pdir.is_dir() and not query_one("SELECT 1 FROM packs LIMIT 1"):
        rows = []
        for f in pdir.glob("*/*.json"):
            rec = _read_json(f)
            if not isinstance(rec, dict) or not rec.get("cve_id") or not rec.get("run_id"):
                continue
            pack = rec.get("pack") or {}
            rows.append((
                rec["cve_id"], rec["run_id"], rec.get("created_at", ""), rec.get("created_at", ""),
                pack.get("vuln_class", ""), pack.get("_model", ""), pack.get("_engine", "llm"), dumps(rec),
            ))
        if rows:
            executemany(
                "INSERT OR IGNORE INTO packs(cve_id,run_id,created_at,updated_at,vuln_class,model,engine,data) "
                "VALUES(?,?,?,?,?,?,?,?)", rows)
            imported["packs"] = len(rows)

    # Captures --------------------------------------------------------------
    cdir = root / "captures"
    if cdir.is_dir() and not query_one("SELECT 1 FROM captures LIMIT 1"):
        rows = []
        for f in cdir.glob("*/*.json"):
            rec = _read_json(f)
            if not isinstance(rec, dict) or not rec.get("cve_id") or not rec.get("capture_id"):
                continue
            rows.append((rec["cve_id"], rec["capture_id"], rec.get("run_id", ""),
                         rec.get("created_at", ""), dumps(rec)))
        if rows:
            executemany(
                "INSERT OR IGNORE INTO captures(cve_id,capture_id,run_id,created_at,data) "
                "VALUES(?,?,?,?,?)", rows)
            imported["captures"] = len(rows)

    # Validations -----------------------------------------------------------
    vdir = root / "validations"
    if vdir.is_dir() and not query_one("SELECT 1 FROM validations LIMIT 1"):
        rows = []
        for f in vdir.glob("*/*.json"):
            rec = _read_json(f)
            if not isinstance(rec, dict) or not rec.get("cve_id") or not rec.get("validation_id"):
                continue
            rows.append((rec["cve_id"], rec["validation_id"], rec.get("run_id", ""),
                         rec.get("created_at", ""), dumps(rec)))
        if rows:
            executemany(
                "INSERT OR IGNORE INTO validations(cve_id,validation_id,run_id,created_at,data) "
                "VALUES(?,?,?,?,?)", rows)
            imported["validations"] = len(rows)

    # KEV catalogue ---------------------------------------------------------
    kev = _read_json(root / "kev" / "kev.json")
    if isinstance(kev, dict) and kv_get("kev") is None:
        kv_set("kev", kev)
        imported["kev"] = 1

    # Log-file reference (generated) ---------------------------------------
    logmap_gen = _read_json(root / "logmap_gen.json")
    if isinstance(logmap_gen, dict) and not query_one("SELECT 1 FROM logmap LIMIT 1"):
        rows = [(k, dumps(v), _now()) for k, v in logmap_gen.items() if isinstance(v, dict)]
        if rows:
            executemany("INSERT OR IGNORE INTO logmap(product_key,entry,updated_at) VALUES(?,?,?)", rows)
            imported["logmap"] = len(rows)

    kv_set("migrated_from_files", True)
    if imported:
        log.info("Imported legacy file store into SQLite: %s", imported)


def init() -> None:
    """Open the DB, create the schema and run the one-time file import."""
    connect()
    try:
        migrate_from_files()
    except Exception:
        log.exception("Legacy file-store import failed (continuing with empty DB)")
