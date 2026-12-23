"""Persistence for the CVE catalogue, packs, captures and validations.

Backed by the SQLite database in :mod:`app.db` (one file, ``data/app.db``). The
public functions keep the same shapes they had under the earlier JSON file store,
so the rest of the app is unchanged; existing JSON data is imported once on first
boot by :func:`app.db.migrate_from_files`.

Two kinds of artefact still live on disk because Docker / the check runner read
them as files: a pack's ``check.py`` and the per-lab ``docker-compose.yml``. The
database remains the source of truth — the ``check.py`` is (re)written from the
stored pack whenever it is needed.
"""

from __future__ import annotations

import datetime as dt
import logging
import pathlib
import re
import secrets
import shutil
from typing import Any

from . import db
from .config import settings

log = logging.getLogger(__name__)

_SAFE = re.compile(r"[^A-Za-z0-9._-]")


def _root() -> pathlib.Path:
    p = pathlib.Path(settings.data_dir)
    p.mkdir(parents=True, exist_ok=True)
    return p


def _safe_id(value: str) -> str:
    cleaned = _SAFE.sub("_", (value or "").strip())
    return cleaned[:64] or "unknown"


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def new_run_id() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S") + "-" + secrets.token_hex(3)


# ── CVE catalogue ─────────────────────────────────────────────────────────────


def _save_cve_entry(entry: dict[str, Any]) -> dict[str, Any]:
    cid = entry["cve_id"]
    db.execute(
        "INSERT INTO cves(cve_id,title,description,tags,source,added_at,updated_at,data) "
        "VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(cve_id) DO UPDATE SET "
        "title=excluded.title, description=excluded.description, tags=excluded.tags, "
        "source=excluded.source, updated_at=excluded.updated_at, data=excluded.data",
        (cid, entry.get("title", ""), entry.get("description", ""), db.dumps(entry.get("tags", [])),
         entry.get("source", ""), entry.get("added_at", _now()), _now(), db.dumps(entry)),
    )
    return entry


def load_cves() -> dict[str, dict[str, Any]]:
    rows = db.query("SELECT data FROM cves")
    out: dict[str, dict[str, Any]] = {}
    for r in rows:
        entry = db.loads(r["data"], {})
        if isinstance(entry, dict) and entry.get("cve_id"):
            out[entry["cve_id"]] = entry
    return out


def save_cves(cves: dict[str, dict[str, Any]]) -> None:
    """Replace the whole catalogue (used rarely; targeted helpers are preferred)."""
    with db._lock:
        c = db.connect()
        c.execute("DELETE FROM cves")
        c.executemany(
            "INSERT INTO cves(cve_id,title,description,tags,source,added_at,updated_at,data) "
            "VALUES(?,?,?,?,?,?,?,?)",
            [(cid, e.get("title", ""), e.get("description", ""), db.dumps(e.get("tags", [])),
              e.get("source", ""), e.get("added_at", _now()), _now(), db.dumps({**e, "cve_id": cid}))
             for cid, e in cves.items() if isinstance(e, dict)],
        )
        c.commit()


def get_cve(cve_id: str) -> dict[str, Any] | None:
    row = db.query_one("SELECT data FROM cves WHERE cve_id=?", (cve_id,))
    return db.loads(row["data"], None) if row else None


def seed_cves(seed: dict[str, dict[str, Any]]) -> None:
    """Add seed CVEs that are not already present (never overwrites user edits)."""
    for cid, meta in seed.items():
        if db.query_one("SELECT 1 FROM cves WHERE cve_id=?", (cid,)):
            continue
        _save_cve_entry({**meta, "cve_id": cid, "added_at": _now(), "source": "seed"})


def delete_cve(cve_id: str) -> bool:
    """Remove a CVE and all of its data (packs, captures, validations) from the
    DB, plus best-effort delete its on-disk artefacts (check scripts, lab files,
    poc clones). Returns True if the catalogue entry existed. Leaves running
    Docker containers alone."""
    existed = bool(db.query_one("SELECT 1 FROM cves WHERE cve_id=?", (cve_id,)))
    for table in ("cves", "packs", "captures", "validations"):
        db.execute(f"DELETE FROM {table} WHERE cve_id=?", (cve_id,))
    for sub in ("packs", "captures", "validations", "poc", "labs"):
        d = _root() / sub / _safe_id(cve_id)
        if d.is_dir():
            shutil.rmtree(d, ignore_errors=True)
    return existed


def set_nvd(cve_id: str, nvd: dict[str, Any]) -> dict[str, Any]:
    entry = get_cve(cve_id) or {"cve_id": cve_id, "title": "", "description": "", "tags": [],
                                "added_at": _now(), "source": "nvd"}
    entry["nvd"] = nvd
    # Fill title / description / tags from NVD if the entry is bare, so a CVE
    # added from KEV or a deep-link is immediately usable for lab + generation.
    if not entry.get("title") and nvd.get("summary"):
        entry["title"] = nvd["summary"][:90]
    if not entry.get("description") and nvd.get("summary"):
        extra = f"\n\nLatest known vulnerable version: {nvd['latest_vulnerable_version']}" if nvd.get("latest_vulnerable_version") else ""
        entry["description"] = nvd["summary"] + extra
    sev = (nvd.get("cvss") or {}).get("severity", "").lower()
    if sev and sev not in entry.get("tags", []):
        entry.setdefault("tags", []).append(sev)
    return _save_cve_entry(entry)


def upsert_cve(cve_id: str, title: str, description: str, tags: list[str]) -> dict[str, Any]:
    existing = get_cve(cve_id) or {}
    entry = {
        "cve_id": cve_id,
        "title": title or existing.get("title", ""),
        "description": description or existing.get("description", ""),
        "tags": tags or existing.get("tags", []),
        "added_at": existing.get("added_at", _now()),
        "source": existing.get("source", "user"),
    }
    # Preserve any other fields already on the entry (e.g. nvd).
    for k, v in existing.items():
        entry.setdefault(k, v)
    return _save_cve_entry(entry)


# ── Packs ─────────────────────────────────────────────────────────────────────


def _packs_dir(cve_id: str) -> pathlib.Path:
    return _root() / "packs" / _safe_id(cve_id)


def save_pack(cve_id: str, run_id: str, pack: dict[str, Any]) -> dict[str, Any]:
    prior = db.query_one("SELECT created_at FROM packs WHERE cve_id=? AND run_id=?", (cve_id, run_id))
    created = (prior or {}).get("created_at") or _now()
    record = {"cve_id": cve_id, "run_id": run_id, "created_at": created, "pack": pack}
    db.execute(
        "INSERT INTO packs(cve_id,run_id,created_at,updated_at,vuln_class,model,engine,data) "
        "VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(cve_id,run_id) DO UPDATE SET "
        "updated_at=excluded.updated_at, vuln_class=excluded.vuln_class, "
        "model=excluded.model, engine=excluded.engine, data=excluded.data",
        (cve_id, run_id, created, _now(), pack.get("vuln_class", ""), pack.get("_model", ""),
         pack.get("_engine", "llm"), db.dumps(record)),
    )
    # Drop the check script as a standalone file so the runner can execute it.
    code = (pack.get("check") or {}).get("code") or ""
    if code:
        run_dir = _packs_dir(cve_id) / _safe_id(run_id)
        run_dir.mkdir(parents=True, exist_ok=True)
        (run_dir / "check.py").write_text(code)
    return record


def list_packs(cve_id: str) -> list[dict[str, Any]]:
    rows = db.query(
        "SELECT run_id,created_at,vuln_class,model FROM packs WHERE cve_id=? "
        "ORDER BY created_at DESC, run_id DESC", (cve_id,))
    return rows


def get_pack(cve_id: str, run_id: str) -> dict[str, Any] | None:
    row = db.query_one("SELECT data FROM packs WHERE cve_id=? AND run_id=?", (cve_id, run_id))
    return db.loads(row["data"], None) if row else None


def check_script_path(cve_id: str, run_id: str) -> pathlib.Path:
    """Path to the pack's discovery check. Written from the stored pack on demand
    so it exists even when only the DB has it."""
    p = _packs_dir(cve_id) / _safe_id(run_id) / "check.py"
    if not p.exists():
        rec = get_pack(cve_id, run_id)
        code = ((rec or {}).get("pack", {}).get("check") or {}).get("code") or ""
        if code:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(code)
    return p


def delete_pack(cve_id: str, run_id: str) -> bool:
    existed = bool(db.query_one("SELECT 1 FROM packs WHERE cve_id=? AND run_id=?", (cve_id, run_id)))
    db.execute("DELETE FROM packs WHERE cve_id=? AND run_id=?", (cve_id, run_id))
    run_dir = _packs_dir(cve_id) / _safe_id(run_id)
    if run_dir.is_dir():
        shutil.rmtree(run_dir, ignore_errors=True)
    return existed


# ── Captures ──────────────────────────────────────────────────────────────────


def save_capture(cve_id: str, run_id: str, capture: dict[str, Any]) -> dict[str, Any]:
    cap_id = new_run_id()
    record = {"cve_id": cve_id, "run_id": run_id, "capture_id": cap_id,
              "created_at": _now(), **capture}
    db.execute(
        "INSERT INTO captures(cve_id,capture_id,run_id,created_at,data) VALUES(?,?,?,?,?)",
        (cve_id, cap_id, run_id, record["created_at"], db.dumps(record)),
    )
    return record


def list_captures(cve_id: str) -> list[dict[str, Any]]:
    """Capture records for a CVE, newest first."""
    rows = db.query(
        "SELECT data FROM captures WHERE cve_id=? ORDER BY created_at DESC, capture_id DESC", (cve_id,))
    return [db.loads(r["data"], {}) for r in rows]


def get_capture(cve_id: str, capture_id: str) -> dict[str, Any] | None:
    row = db.query_one("SELECT data FROM captures WHERE cve_id=? AND capture_id=?", (cve_id, capture_id))
    return db.loads(row["data"], None) if row else None


def delete_capture(cve_id: str, capture_id: str) -> bool:
    existed = bool(db.query_one(
        "SELECT 1 FROM captures WHERE cve_id=? AND capture_id=?", (cve_id, capture_id)))
    db.execute("DELETE FROM captures WHERE cve_id=? AND capture_id=?", (cve_id, capture_id))
    return existed


# ── Labs (compose files stay on disk; Docker reads them) ──────────────────────


def list_labs(cve_id: str) -> list[dict[str, Any]]:
    d = _root() / "labs" / _safe_id(cve_id)
    if not d.exists():
        return []
    out = []
    for sub in sorted(d.iterdir(), reverse=True):
        compose = sub / "docker-compose.yml"
        if not compose.exists():
            continue
        # Host (loopback) ports the lab publishes, parsed from the compose so the
        # validation card can autofill the target even across restarts/reloads.
        ports = []
        try:
            for m in re.finditer(r"127\.0\.0\.1:(\d+):", compose.read_text()):
                p = int(m.group(1))
                if p not in ports:
                    ports.append(p)
        except Exception:
            pass
        out.append({"lab_id": sub.name, "ports": ports})
    return out


# ── Validations ───────────────────────────────────────────────────────────────


def save_validation(cve_id: str, run_id: str, result: dict[str, Any]) -> dict[str, Any]:
    val_id = new_run_id()
    record = {
        "cve_id": cve_id,
        "run_id": run_id,
        "validation_id": val_id,
        "created_at": _now(),
        "result": result,
    }
    db.execute(
        "INSERT INTO validations(cve_id,validation_id,run_id,created_at,data) VALUES(?,?,?,?,?)",
        (cve_id, val_id, run_id, record["created_at"], db.dumps(record)),
    )
    return record


def list_validations(cve_id: str, run_id: str | None = None) -> list[dict[str, Any]]:
    if run_id:
        rows = db.query(
            "SELECT data FROM validations WHERE cve_id=? AND run_id=? ORDER BY created_at DESC",
            (cve_id, run_id))
    else:
        rows = db.query(
            "SELECT data FROM validations WHERE cve_id=? ORDER BY created_at DESC", (cve_id,))
    return [db.loads(r["data"], {}) for r in rows]
