"""Append-only audit log.

Every meaningful action (CVE added, pack generated, discovery check run) is
written as one JSON line to ``<data_dir>/audit.log`` and also surfaced in the UI.
"""

from __future__ import annotations

import datetime as dt
import json
import logging
import pathlib
from typing import Any

from .config import settings

log = logging.getLogger(__name__)


def _file() -> pathlib.Path:
    return pathlib.Path(settings.data_dir) / "audit.log"


def record(action: str, **fields: Any) -> dict[str, Any]:
    entry = {
        "ts": dt.datetime.now(dt.timezone.utc).isoformat(),
        "action": action,
        **fields,
    }
    try:
        path = _file()
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")
    except Exception as exc:
        log.error("Failed to write audit entry: %s", exc)
    return entry


def tail(limit: int = 200) -> list[dict[str, Any]]:
    path = _file()
    if not path.exists():
        return []
    out: list[dict[str, Any]] = []
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
        for line in lines[-limit:]:
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    except Exception as exc:
        log.error("Failed to read audit log: %s", exc)
    out.reverse()
    return out
