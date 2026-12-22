"""Application settings.

Every value can be set through an environment variable prefixed with ``DETECT_``
(for example ``DETECT_PORT``) or through a ``.env`` file in the working
directory. See ``.env.example`` for the documented list.
"""

from __future__ import annotations

import secrets

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="DETECT_", env_file=".env", extra="ignore")

    # ── Branding / runtime ───────────────────────────────────────────────────
    app_name: str = "VulnDetection"
    host: str = "127.0.0.1"
    port: int = 8700
    data_dir: str = "./data"
    log_level: str = "INFO"

    # Secret used to encrypt saved API keys at rest.
    secret: str = Field(default_factory=lambda: secrets.token_hex(32))

    # ── LLM ──────────────────────────────────────────────────────────────────
    llm_enabled: bool = True
    llm_provider: str = "anthropic"
    llm_api_key: str = ""
    llm_model: str = ""
    llm_base_url: str = ""
    llm_effort: str = "high"
    llm_max_tokens: int = 32000

    # ── NVD ──────────────────────────────────────────────────────────────────
    # Optional NVD API key (raises the rate limit for the yearly updater).
    nvd_api_key: str = ""

    # ── Docker lab automation ────────────────────────────────────────────────
    # Allow the app to launch intentionally-vulnerable lab containers from an
    # LLM-generated docker-compose. Off by default; containers always bind to
    # loopback only.
    docker_enabled: bool = True
    docker_timeout: int = 300

    # ── PoC runner ───────────────────────────────────────────────────────────
    # Run a real PoC (from nomi-sec or a given git URL) against the lab to
    # produce genuine exploitation telemetry. The PoC runs inside a disposable
    # Docker sandbox (repo mounted read-only, container removed after), never on
    # the host, and only against a launched lab. Off here disables it entirely.
    poc_enabled: bool = True
    # Image the untrusted PoC is executed inside.
    poc_runner_image: str = "python:3.11-slim"
    # Toolchain image for C/C++ PoCs that must be compiled first (has gcc/make).
    # Pulled once, only when a PoC's run command compiles.
    poc_runner_image_c: str = "gcc:13"
    # Image for legacy Python 2 PoCs (pulled once, only when the command uses it).
    poc_runner_image_py2: str = "python:2.7-slim"
    poc_timeout: int = 240
    # Capture the exploit's network traffic (pcap) so the Suricata rule can be
    # replayed against it. Uses a tiny tcpdump image in the lab netns; best-effort.
    poc_capture: bool = True
    poc_capture_image: str = "corfr/tcpdump"

    # Detection engines used to PROVE the generated rules. Sigma is pure Python
    # (pySigma, always available). Suricata and Falco are binaries: used directly
    # if present on the server (the app's own Docker image bundles suricata),
    # otherwise run on demand inside these containers — pulled once on first use —
    # so Validate/Test works on a native/desktop install too, with no host setup.
    suricata_image: str = "jasonish/suricata:latest"
    falco_image: str = "falcosecurity/falco-no-driver:latest"

    # ── Safe discovery runner ────────────────────────────────────────────────
    check_timeout: int = 30
    # Comma-separated extra hosts the runner may probe. Empty keeps probes to
    # loopback and private (RFC1918 / unique-local) addresses only.
    check_allowed_hosts: str = ""

    @property
    def allowed_hosts(self) -> list[str]:
        return [h.strip() for h in self.check_allowed_hosts.split(",") if h.strip()]


settings = Settings()
