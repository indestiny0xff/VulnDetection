"""LLM settings: a single saved config, API key encrypted at rest.

The key is encrypted with Fernet (derived from ``DETECT_SECRET``) and never
returned by the API: only a short hint is. Settings are mirrored to
``llm_config.json`` in the data directory. An environment-provided key
(``DETECT_LLM_API_KEY``) is used as a fallback when nothing is saved.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import pathlib
from dataclasses import dataclass
from typing import Any

from cryptography.fernet import Fernet, InvalidToken

from ..config import settings
from .providers import PROVIDERS

log = logging.getLogger(__name__)

EFFORTS = ("low", "medium", "high", "xhigh", "max")
_config: dict[str, Any] = {}  # the single saved config


@dataclass
class Resolved:
    provider: str
    model: str
    base_url: str
    effort: str
    api_key: str
    source: str  # "saved" or "env"


# ── Encryption ────────────────────────────────────────────────────────────────


def _fernet() -> Fernet:
    digest = hashlib.sha256(b"detect-llm-config:" + settings.secret.encode()).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def _encrypt(secret: str) -> str:
    return _fernet().encrypt(secret.encode()).decode()


def _decrypt(token: str) -> str | None:
    if not token:
        return ""
    try:
        return _fernet().decrypt(token.encode()).decode()
    except (InvalidToken, ValueError):
        return None


# ── Persistence ───────────────────────────────────────────────────────────────


def _file() -> pathlib.Path:
    return pathlib.Path(settings.data_dir) / "llm_config.json"


def _save_file() -> None:
    try:
        path = _file()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(_config, indent=2))
        path.chmod(0o600)
    except Exception as exc:
        log.error("Failed to save LLM settings: %s", exc)


def load_file() -> None:
    try:
        path = _file()
        if path.exists():
            data = json.loads(path.read_text())
            if isinstance(data, dict):
                _config.update(data)
    except Exception as exc:
        log.error("Failed to load LLM settings: %s", exc)


# ── Read / write ──────────────────────────────────────────────────────────────


def _usable(cfg: dict[str, Any]) -> bool:
    meta = PROVIDERS.get(cfg.get("provider", ""))
    if not meta:
        return False
    key = _decrypt(cfg.get("api_key_enc", ""))
    if key is None:
        return False
    if meta["needs_key"] and not key:
        return False
    if meta["custom_url"] and not cfg.get("base_url"):
        return False
    return bool(cfg.get("model") or meta["default_model"])


def public_view() -> dict[str, Any]:
    """Saved config without the key, plus whether the environment supplies one."""
    cfg = _config
    env = _env_config()
    if not cfg:
        return {
            "configured": bool(env),
            "source": "env" if env else "none",
            "provider": env.provider if env else "anthropic",
            "model": env.model if env else "",
            "effort": env.effort if env else "high",
            "has_key": bool(env),
            "key_hint": "env" if env else "",
        }
    return {
        "configured": _usable(cfg) or bool(env),
        "source": "saved" if _usable(cfg) else ("env" if env else "none"),
        "provider": cfg.get("provider", ""),
        "model": cfg.get("model", ""),
        "base_url": cfg.get("base_url", ""),
        "effort": cfg.get("effort", "high"),
        "key_hint": cfg.get("key_hint", ""),
        "has_key": bool(cfg.get("api_key_enc")) or bool(env),
        "usable": _usable(cfg),
    }


def save(
    provider: str,
    model: str,
    base_url: str,
    effort: str,
    api_key: str | None,
) -> None:
    """Create or update the config. ``api_key=None`` keeps the stored key."""
    meta = PROVIDERS.get(provider)
    if not meta:
        raise ValueError("Unknown provider")
    if effort not in EFFORTS:
        effort = "high"
    previous = dict(_config)
    cfg: dict[str, Any] = {
        "provider": provider,
        "model": model.strip(),
        "base_url": base_url.strip().rstrip("/") if meta["custom_url"] else "",
        "effort": effort,
    }
    if api_key is None and previous.get("provider") == provider:
        cfg["api_key_enc"] = previous.get("api_key_enc", "")
        cfg["key_hint"] = previous.get("key_hint", "")
    else:
        key = (api_key or "").strip()
        cfg["api_key_enc"] = _encrypt(key) if key else ""
        cfg["key_hint"] = ("..." + key[-4:]) if len(key) >= 12 else ("set" if key else "")
    if meta["needs_key"] and not cfg["api_key_enc"]:
        raise ValueError("This provider needs an API key")
    if meta["custom_url"] and not cfg["base_url"]:
        raise ValueError("This provider needs a base URL")
    _config.clear()
    _config.update(cfg)
    _save_file()


def _env_config() -> Resolved | None:
    meta = PROVIDERS.get(settings.llm_provider)
    if not meta:
        return None
    if meta["needs_key"] and not settings.llm_api_key:
        return None
    if meta["custom_url"] and not settings.llm_base_url:
        return None
    model = settings.llm_model or meta["default_model"]
    if not model:
        return None
    return Resolved(
        provider=settings.llm_provider,
        model=model,
        base_url=settings.llm_base_url.rstrip("/"),
        effort=settings.llm_effort if settings.llm_effort in EFFORTS else "high",
        api_key=settings.llm_api_key,
        source="env",
    )


def resolve() -> Resolved | None:
    """The config a generation run would use: saved first, then environment."""
    if not settings.llm_enabled:
        return None
    if _config and _usable(_config):
        meta = PROVIDERS[_config["provider"]]
        return Resolved(
            provider=_config["provider"],
            model=_config.get("model") or meta["default_model"],
            base_url=_config.get("base_url", ""),
            effort=_config.get("effort", "high"),
            api_key=_decrypt(_config.get("api_key_enc", "")) or "",
            source="saved",
        )
    return _env_config()
