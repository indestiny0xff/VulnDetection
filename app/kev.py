"""CISA Known Exploited Vulnerabilities (KEV) catalogue.

Fetches the official CISA KEV feed, caches it under ``data/kev/`` so the app
works offline between updates, and exposes it to the UI (a browsable KEV page
and the dashboard). The KEV list is the project's priority queue: these are the
internet-exposed, actively-exploited vulnerabilities detection should cover
first.
"""

from __future__ import annotations

import json
import logging
from typing import Any

import httpx

from .store import _root

log = logging.getLogger(__name__)

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def _kev_file():
    d = _root() / "kev"
    d.mkdir(parents=True, exist_ok=True)
    return d / "kev.json"


def load_cached() -> dict[str, Any] | None:
    f = _kev_file()
    if not f.exists():
        return None
    try:
        return json.loads(f.read_text())
    except Exception:
        return None


async def update() -> dict[str, Any]:
    """Fetch the live KEV catalogue from CISA and cache it."""
    async with httpx.AsyncClient(timeout=60.0, follow_redirects=True,
                                 headers={"User-Agent": "VulnDetection"}) as client:
        resp = await client.get(KEV_URL)
    resp.raise_for_status()
    data = resp.json()
    _kev_file().write_text(json.dumps(data))
    return data


async def get(force: bool = False) -> dict[str, Any]:
    """Return the KEV catalogue, fetching once if not yet cached."""
    if not force:
        cached = load_cached()
        if cached:
            return cached
    return await update()


def summary(data: dict[str, Any]) -> dict[str, Any]:
    return {
        "catalogVersion": data.get("catalogVersion"),
        "dateReleased": data.get("dateReleased"),
        "count": data.get("count", len(data.get("vulnerabilities", []))),
    }
