"""Runtime app configuration (branding + docker knobs) persisted under data/.

Lets the operator rename the app and tune the Docker image knobs from the
dashboard without editing env files. Values here override the env defaults in
``settings`` at read time. The LLM/API key is handled separately and encrypted
(see ``app/llm/config.py``).
"""

from __future__ import annotations

import json
from typing import Any

from .config import settings
from .store import _root

_FIELDS = ("app_name", "accent", "poc_runner_image", "docker_timeout", "poc_timeout")


def _file():
    d = _root()
    d.mkdir(parents=True, exist_ok=True)
    return d / "appconfig.json"


def load() -> dict[str, Any]:
    base = {
        "app_name": settings.app_name,
        "accent": "black",
        "poc_runner_image": settings.poc_runner_image,
        "docker_timeout": settings.docker_timeout,
        "poc_timeout": settings.poc_timeout,
    }
    f = _file()
    if f.exists():
        try:
            saved = json.loads(f.read_text())
            base.update({k: v for k, v in saved.items() if k in _FIELDS})
        except Exception:
            pass
    return base


def save(partial: dict[str, Any]) -> dict[str, Any]:
    cur = load()
    for k, v in (partial or {}).items():
        if k in _FIELDS and v not in (None, ""):
            cur[k] = v
    # Apply the live-tunable ones to the running settings object too.
    settings.app_name = cur.get("app_name", settings.app_name)
    settings.poc_runner_image = cur.get("poc_runner_image", settings.poc_runner_image)
    try:
        settings.docker_timeout = int(cur.get("docker_timeout", settings.docker_timeout))
        settings.poc_timeout = int(cur.get("poc_timeout", settings.poc_timeout))
    except (TypeError, ValueError):
        pass
    _file().write_text(json.dumps(cur, indent=2))
    return cur
