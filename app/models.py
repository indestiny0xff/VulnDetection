"""Request/response models."""

from __future__ import annotations

from pydantic import BaseModel, Field


class CVEIn(BaseModel):
    cve_id: str = Field(min_length=3, max_length=64)
    title: str = ""
    description: str = ""
    tags: list[str] = []


class GenerateIn(BaseModel):
    cve_id: str
    # Free-text feedback from a prior validation run, so the model can correct
    # itself ("the check used the wrong header; the banner is X").
    feedback: str = ""


class GenerateFromCaptureIn(BaseModel):
    """Build a detection pack grounded in a real captured attack."""
    cve_id: str
    capture_id: str            # the capture whose telemetry grounds the pack
    base_run_id: str = ""      # existing pack to refine; empty = latest, if any
    feedback: str = ""


class PackFieldIn(BaseModel):
    """Operator edit of one field of a stored pack (e.g. the Sigma rule)."""
    cve_id: str
    run_id: str
    field: str                 # sigma|suricata|falco|eventlog_guidance|check_code|…
    value: str


class TroubleshootIn(BaseModel):
    """Ask the model to FIX one failing pack element from its error output."""
    cve_id: str
    run_id: str
    section: str               # sigma|suricata|falco|check|eventlog|hunting|overview
    error: str = ""            # the engine output / test verdict shown to the operator
    capture_id: str = ""       # telemetry to ground the fix; empty = latest


class ValidateIn(BaseModel):
    cve_id: str
    run_id: str
    host: str
    port: int = Field(ge=1, le=65535)


class NvdIn(BaseModel):
    cve_id: str


class ChatMsg(BaseModel):
    role: str
    content: str


class AssistantIn(BaseModel):
    cve_id: str = ""
    run_id: str = ""
    agent: str = "general"
    messages: list[ChatMsg]


class LabGenIn(BaseModel):
    cve_id: str
    product: str = ""
    version: str = ""


class LabLaunchIn(BaseModel):
    cve_id: str
    compose: str
    ports: list[int] = []


class LabActionIn(BaseModel):
    cve_id: str
    lab_id: str


class LogDiffIn(BaseModel):
    cve_id: str
    lab_id: str
    run_id: str          # the pack whose discovery check is the "action"
    host: str = "127.0.0.1"
    port: int = Field(ge=1, le=65535)


class InterpretIn(BaseModel):
    cve_id: str
    run_id: str
    capture_id: str


class PocSearchIn(BaseModel):
    cve_id: str


class PocPrepareIn(BaseModel):
    cve_id: str
    repo_url: str


class PocRunIn(BaseModel):
    cve_id: str
    lab_id: str
    poc_id: str
    run_id: str = ""     # pack to diff against (optional)
    command: str
    trace: bool = False  # capture syscalls (auditd) for host/kernel detection
    stdin: str = ""      # fed to the PoC's stdin (for interactive shell PoCs)


class PocHelpIn(BaseModel):
    cve_id: str
    poc_id: str


class PocReadmeIn(BaseModel):
    repo_url: str


class PocCleanupIn(BaseModel):
    cve_id: str
    poc_id: str = ""  # empty = remove every prepared PoC clone for the CVE


class GenerateSectionIn(BaseModel):
    cve_id: str
    section: str
    run_id: str = ""     # update this pack; empty = start a new one
    feedback: str = ""


class LogmapGenIn(BaseModel):
    vendor: str
    product: str
    cve: str = ""
    context: str = ""


class ConfigIn(BaseModel):
    app_name: str = ""
    poc_runner_image: str = ""
    docker_timeout: int | None = None
    poc_timeout: int | None = None


class RuleTestIn(BaseModel):
    cve_id: str
    run_id: str
    # Which capture's telemetry to test against; empty = most recent capture.
    capture_id: str = ""


class PocFileIn(BaseModel):
    cve_id: str
    poc_id: str
    path: str = ""


class PocSaveIn(BaseModel):
    cve_id: str
    poc_id: str
    path: str
    content: str = ""


class SettingsIn(BaseModel):
    provider: str = "anthropic"
    model: str = ""
    base_url: str = ""
    effort: str = "high"
    # None (field omitted) keeps the stored key; "" clears it.
    api_key: str | None = None
