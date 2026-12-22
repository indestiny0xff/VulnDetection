"""File-backed persistence.

Layout under ``<data_dir>``:
    cves.json                         the CVE catalogue (seed + user additions)
    packs/<cve>/<run>.json            a generated detection pack
    packs/<cve>/<run>/check.py        the pack's discovery check script
    validations/<cve>/<run>.json      results of validating a check in a lab

Everything is plain JSON so a run can be inspected, diffed and version-controlled
outside the app.
"""

from __future__ import annotations

import datetime as dt
import json
import logging
import pathlib
import re
import secrets
import shutil
from typing import Any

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


def _cve_file() -> pathlib.Path:
    return _root() / "cves.json"


def load_cves() -> dict[str, dict[str, Any]]:
    path = _cve_file()
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text())
        return data if isinstance(data, dict) else {}
    except Exception as exc:
        log.error("Failed to read cves.json: %s", exc)
        return {}


def save_cves(cves: dict[str, dict[str, Any]]) -> None:
    _cve_file().write_text(json.dumps(cves, indent=2))


def seed_cves(seed: dict[str, dict[str, Any]]) -> None:
    """Add seed CVEs that are not already present (never overwrites user edits)."""
    cves = load_cves()
    changed = False
    for cid, meta in seed.items():
        if cid not in cves:
            cves[cid] = {**meta, "added_at": _now(), "source": "seed"}
            changed = True
    if changed:
        save_cves(cves)


def delete_cve(cve_id: str) -> bool:
    """Remove a CVE from the catalogue and best-effort delete all of its data
    (packs, captures, validations, poc clones, lab files). Returns True if the
    catalogue entry existed. Does not touch running Docker containers."""
    cves = load_cves()
    existed = cve_id in cves
    if existed:
        del cves[cve_id]
        save_cves(cves)
    for sub in ("packs", "captures", "validations", "poc", "labs"):
        d = _root() / sub / _safe_id(cve_id)
        if d.is_dir():
            shutil.rmtree(d, ignore_errors=True)
    return existed


def set_nvd(cve_id: str, nvd: dict[str, Any]) -> dict[str, Any]:
    cves = load_cves()
    entry = cves.get(cve_id) or {"cve_id": cve_id, "title": "", "description": "", "tags": [],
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
    cves[cve_id] = entry
    save_cves(cves)
    return entry


def save_capture(cve_id: str, run_id: str, capture: dict[str, Any]) -> dict[str, Any]:
    d = _root() / "captures" / _safe_id(cve_id)
    d.mkdir(parents=True, exist_ok=True)
    cap_id = new_run_id()
    record = {"cve_id": cve_id, "run_id": run_id, "capture_id": cap_id,
              "created_at": _now(), **capture}
    (d / f"{cap_id}.json").write_text(json.dumps(record, indent=2))
    return record


def list_captures(cve_id: str) -> list[dict[str, Any]]:
    """Capture records for a CVE, newest first."""
    d = _root() / "captures" / _safe_id(cve_id)
    if not d.exists():
        return []
    out = []
    for f in sorted(d.glob("*.json"), reverse=True):
        try:
            out.append(json.loads(f.read_text()))
        except Exception:
            pass
    return out


def get_capture(cve_id: str, capture_id: str) -> dict[str, Any] | None:
    f = _root() / "captures" / _safe_id(cve_id) / f"{_safe_id(capture_id)}.json"
    if not f.exists():
        return None
    try:
        return json.loads(f.read_text())
    except Exception:
        return None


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


def upsert_cve(cve_id: str, title: str, description: str, tags: list[str]) -> dict[str, Any]:
    cves = load_cves()
    existing = cves.get(cve_id, {})
    entry = {
        "cve_id": cve_id,
        "title": title or existing.get("title", ""),
        "description": description or existing.get("description", ""),
        "tags": tags or existing.get("tags", []),
        "added_at": existing.get("added_at", _now()),
        "source": existing.get("source", "user"),
    }
    cves[cve_id] = entry
    save_cves(cves)
    return entry


# ── Packs ─────────────────────────────────────────────────────────────────────


def _packs_dir(cve_id: str) -> pathlib.Path:
    return _root() / "packs" / _safe_id(cve_id)


def save_pack(cve_id: str, run_id: str, pack: dict[str, Any]) -> dict[str, Any]:
    d = _packs_dir(cve_id)
    d.mkdir(parents=True, exist_ok=True)
    record = {"cve_id": cve_id, "run_id": run_id, "created_at": _now(), "pack": pack}
    (d / f"{run_id}.json").write_text(json.dumps(record, indent=2))
    # Also drop the check script as a standalone file for easy reuse.
    code = (pack.get("check") or {}).get("code") or ""
    if code:
        run_dir = d / run_id
        run_dir.mkdir(parents=True, exist_ok=True)
        (run_dir / "check.py").write_text(code)
    return record


def list_packs(cve_id: str) -> list[dict[str, Any]]:
    d = _packs_dir(cve_id)
    if not d.exists():
        return []
    out = []
    for f in sorted(d.glob("*.json"), reverse=True):
        try:
            rec = json.loads(f.read_text())
            out.append({
                "run_id": rec.get("run_id"),
                "created_at": rec.get("created_at"),
                "vuln_class": (rec.get("pack") or {}).get("vuln_class", ""),
                "model": (rec.get("pack") or {}).get("_model", ""),
            })
        except Exception:
            continue
    return out


def get_pack(cve_id: str, run_id: str) -> dict[str, Any] | None:
    f = _packs_dir(cve_id) / f"{_safe_id(run_id)}.json"
    if not f.exists():
        return None
    try:
        return json.loads(f.read_text())
    except Exception:
        return None


def check_script_path(cve_id: str, run_id: str) -> pathlib.Path:
    return _packs_dir(cve_id) / _safe_id(run_id) / "check.py"


def delete_pack(cve_id: str, run_id: str) -> bool:
    """Delete one stored pack (its JSON and its run dir with the check script).
    Returns True if the pack existed."""
    d = _packs_dir(cve_id)
    f = d / f"{_safe_id(run_id)}.json"
    existed = f.exists()
    if existed:
        f.unlink()
    run_dir = d / _safe_id(run_id)
    if run_dir.is_dir():
        shutil.rmtree(run_dir, ignore_errors=True)
    return existed


# ── Validations ───────────────────────────────────────────────────────────────


def _val_dir(cve_id: str) -> pathlib.Path:
    return _root() / "validations" / _safe_id(cve_id)


def save_validation(cve_id: str, run_id: str, result: dict[str, Any]) -> dict[str, Any]:
    d = _val_dir(cve_id)
    d.mkdir(parents=True, exist_ok=True)
    val_id = new_run_id()
    record = {
        "cve_id": cve_id,
        "run_id": run_id,
        "validation_id": val_id,
        "created_at": _now(),
        "result": result,
    }
    (d / f"{val_id}.json").write_text(json.dumps(record, indent=2))
    return record


def list_validations(cve_id: str, run_id: str | None = None) -> list[dict[str, Any]]:
    d = _val_dir(cve_id)
    if not d.exists():
        return []
    out = []
    for f in sorted(d.glob("*.json"), reverse=True):
        try:
            rec = json.loads(f.read_text())
            if run_id and rec.get("run_id") != run_id:
                continue
            out.append(rec)
        except Exception:
            continue
    return out
