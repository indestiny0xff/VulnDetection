"""Docker lab automation.

Given a product + affected version, an LLM proposes a docker-compose that stands
up a *vulnerable lab instance* for authorized detection testing. The compose is
shown to the operator, every published port is rewritten to bind to loopback
(127.0.0.1) only, and the operator explicitly launches it. The generated
discovery check can then be validated against the container.

These are intentionally-vulnerable containers for a controlled lab. They bind to
loopback, are launched only on an explicit action, and can be torn down from the
UI. Nothing here is exposed beyond the local machine.
"""

from __future__ import annotations

import asyncio
import logging
import pathlib
import re
from typing import Any

import yaml

from . import llm_log
from .config import settings
from .llm.base import LLMError
from .llm.config import Resolved
from .llm.providers import build_client
from .store import _root, _safe_id, new_run_id

log = logging.getLogger(__name__)

_MARKER = re.compile(r"^<<<\s*([a-z_]+)\s*>>>\s*$", re.MULTILINE)

SYSTEM = """\
You produce a docker-compose.yml that stands up a VULNERABLE LAB INSTANCE of a
product for a security team's own authorized detection-engineering lab. The
instance is used only to validate non-intrusive detection and discovery checks
on an isolated loopback host.

Rules:
- Pin the product to a version actually affected by the CVE. Prefer well-known,
  public images (official images, documented vulnerable-app images such as the
  vulhub project's). Choose an image tag that matches the affected version.
- Expose the main service on a host port. Bind published ports to 127.0.0.1
  only (format "127.0.0.1:<hostport>:<containerport>"). Never bind 0.0.0.0.
- Keep it minimal: the fewest services needed to bring the vulnerable surface
  up. No attacker tooling, no exploit steps — just the target service.
- The compose must be valid and self-contained (no external build context that
  isn't a public image, unless a tiny inline Dockerfile is strictly needed).

Answer with these blocks only, each marker on its own line:
<<<image>>>
the primary image:tag you chose
<<<port>>>
the host port the service is reachable on (a number)
<<<compose>>>
the full docker-compose.yml, verbatim, no fences
<<<notes>>>
what is stood up, why that version is vulnerable, and how to reach it
<<<end>>>
"""


def _parse(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    matches = list(_MARKER.finditer(text))
    for i, m in enumerate(matches):
        name = m.group(1)
        start = m.end()
        end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
        if name != "end":
            out[name] = text[start:end].strip("\n")
    return out


def enforce_loopback(compose_yaml: str) -> tuple[str, list[int]]:
    """Rewrite every published port to bind 127.0.0.1, return (yaml, host ports)."""
    doc = yaml.safe_load(compose_yaml)
    if not isinstance(doc, dict):
        raise LLMError("The generated compose is not valid YAML.")
    host_ports: list[int] = []

    def fix_port(entry: Any) -> Any:
        # Long form: {published, target, ...}
        if isinstance(entry, dict):
            entry.setdefault("host_ip", "127.0.0.1")
            entry["host_ip"] = "127.0.0.1"
            if entry.get("published") is not None:
                try:
                    host_ports.append(int(str(entry["published"])))
                except ValueError:
                    pass
            return entry
        # Short form string "8080:80", "127.0.0.1:8080:80", "0.0.0.0:8080:80"
        s = str(entry)
        parts = s.split(":")
        if len(parts) == 3:
            parts[0] = "127.0.0.1"
            host_ports.append(_port_int(parts[1]))
            return ":".join(parts)
        if len(parts) == 2:
            host_ports.append(_port_int(parts[0]))
            return "127.0.0.1:" + s
        return "127.0.0.1:" + s + ":" + s if s.isdigit() else s

    for svc in (doc.get("services") or {}).values():
        if isinstance(svc, dict):
            if svc.get("ports"):
                svc["ports"] = [fix_port(p) for p in svc["ports"]]
            # Drop pinned container_name: it is global and collides when the same
            # CVE is launched twice. Compose auto-names per project (unique).
            svc.pop("container_name", None)
    return yaml.safe_dump(doc, sort_keys=False), [p for p in host_ports if p]


def _port_int(s: str) -> int:
    m = re.search(r"\d+", s or "")
    return int(m.group()) if m else 0


async def generate_compose(
    cfg: Resolved, cve_id: str, product_hint: str, version_hint: str, description: str
) -> dict[str, Any]:
    client = build_client(cfg.provider, cfg.model, cfg.api_key, cfg.base_url, cfg.effort)
    prompt = (
        f"CVE: {cve_id}\nProduct: {product_hint or '(infer from description)'}\n"
        f"Target affected version: {version_hint or '(latest known vulnerable)'}\n"
        f"Description: {description[:1500]}\n\n"
        "Produce the docker-compose lab in the block format."
    )
    try:
        reply = await llm_log.run_turn(
            client, SYSTEM, [client.user_message(prompt)], [], 6000,
            use_case="lab", cve_id=cve_id, request=f"compose: {product_hint} {version_hint}")
    finally:
        await client.close()
    if reply.stop == "refusal":
        raise LLMError("The model declined to produce a lab compose.")
    blocks = _parse(reply.text)
    compose = blocks.get("compose", "").strip()
    if not compose:
        raise LLMError("The model did not return a compose file.")
    safe_yaml, ports = enforce_loopback(compose)
    return {
        "image": blocks.get("image", "").strip(),
        "declared_port": blocks.get("port", "").strip(),
        "ports": ports,
        "compose": safe_yaml,
        "notes": blocks.get("notes", "").strip(),
        "model": reply.model,
    }


def _lab_dir(cve_id: str, lab_id: str) -> pathlib.Path:
    return _root() / "labs" / _safe_id(cve_id) / _safe_id(lab_id)


def _project(cve_id: str, lab_id: str) -> str:
    return ("dc-" + _safe_id(cve_id) + "-" + _safe_id(lab_id)).lower()[:60]


async def _run(cmd: list[str], cwd: str, timeout: int) -> tuple[int, str, str]:
    proc = await asyncio.create_subprocess_exec(
        *cmd, cwd=cwd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
    )
    try:
        out, err = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        return 124, "", "timed out"
    return proc.returncode, out.decode("utf-8", "replace"), err.decode("utf-8", "replace")


async def launch(cve_id: str, compose_yaml: str, ports: list[int]) -> dict[str, Any]:
    if not settings.docker_enabled:
        raise LLMError("Docker lab automation is disabled (DETECT_DOCKER_ENABLED).")
    # Re-enforce loopback at launch time regardless of what is passed in.
    compose_yaml, parsed_ports = enforce_loopback(compose_yaml)
    ports = ports or parsed_ports
    lab_id = new_run_id()
    d = _lab_dir(cve_id, lab_id)
    d.mkdir(parents=True, exist_ok=True)
    (d / "docker-compose.yml").write_text(compose_yaml)
    proj = _project(cve_id, lab_id)
    up = ["docker", "compose", "-p", proj, "up", "-d", "--remove-orphans"]
    code, out, err = await _run(up, str(d), settings.docker_timeout)

    # Self-heal: a leftover container from an earlier launch of the same CVE can
    # hold the fixed name/port. If the conflict is named in stderr, force-remove
    # those containers and retry once.
    if code != 0 and re.search(r"already in use by container|Conflict. The container name", err or ""):
        stale = set(re.findall(r'container name "/?([^"]+)" is already in use', err or ""))
        stale |= set(re.findall(r"already in use by container \"([0-9a-f]{12,64})\"", err or ""))
        for name in stale:
            await _run(["docker", "rm", "-f", name], None, 30)
        if stale:
            code, out, err = await _run(up, str(d), settings.docker_timeout)

    return {
        "lab_id": lab_id,
        "project": proj,
        "cve_id": cve_id,
        "ports": ports,
        "host": "127.0.0.1",
        "ok": code == 0,
        "exit_code": code,
        "stdout": out[-4000:],
        "stderr": err[-4000:],
    }


async def capture_logs(cve_id: str, lab_id: str, tail: int = 4000) -> list[str]:
    """Current container logs for a lab (timestamped), newest `tail` lines."""
    d = _lab_dir(cve_id, lab_id)
    if not (d / "docker-compose.yml").exists():
        raise LLMError("Unknown lab.")
    proj = _project(cve_id, lab_id)
    code, out, _ = await _run(
        ["docker", "compose", "-p", proj, "logs", "--no-color", "--timestamps", "--tail", str(tail)],
        str(d),
        30,
    )
    return out.splitlines()


async def _containers(cve_id: str, lab_id: str) -> list[str]:
    """Container ids of a running lab (via its compose project)."""
    d = _lab_dir(cve_id, lab_id)
    if not (d / "docker-compose.yml").exists():
        return []
    proj = _project(cve_id, lab_id)
    code, out, _ = await _run(["docker", "compose", "-p", proj, "ps", "-q"], str(d), 15)
    return [c for c in out.split() if c] if code == 0 else []


async def capture_files(cve_id: str, lab_id: str, paths: list[str], tail: int = 2000) -> dict[str, list[str]]:
    """Read the given log-file paths from *inside* the lab's containers (for apps
    that log to a file rather than stdout). Returns {path: lines}; files that are
    absent are silently skipped. Paths are restricted to a safe charset by the
    caller (logmap._extract_paths), so they interpolate into the shell safely."""
    out: dict[str, list[str]] = {}
    if not paths:
        return out
    cids = await _containers(cve_id, lab_id)
    if not cids:
        return out
    d = _lab_dir(cve_id, lab_id)
    for p in paths:
        collected: list[str] = []
        for cid in cids:
            _, o, _ = await _run(
                ["docker", "exec", cid, "sh", "-c", f"tail -n {int(tail)} '{p}' 2>/dev/null || true"],
                str(d), 15)
            if o.strip():
                collected.extend(o.splitlines())
        if collected:
            out[p] = collected
    return out


def diff_logs(before: list[str], after: list[str]) -> list[str]:
    """Lines added in `after`, assuming append-only logs (common-prefix diff)."""
    n = min(len(before), len(after))
    i = 0
    while i < n and before[i] == after[i]:
        i += 1
    added = after[i:]
    # If the tail window scrolled (prefix didn't match), fall back to set-diff
    # preserving order so we still surface genuinely new lines.
    if i == 0 and before:
        seen = set(before)
        added = [ln for ln in after if ln not in seen]
    return added


async def teardown(cve_id: str, lab_id: str) -> dict[str, Any]:
    d = _lab_dir(cve_id, lab_id)
    if not (d / "docker-compose.yml").exists():
        raise LLMError("Unknown lab.")
    proj = _project(cve_id, lab_id)
    # Full cleanup: stop and remove the containers, their volumes and networks,
    # the images the lab built or pulled, and any orphans — so a teardown leaves
    # nothing of the lab behind on the host.
    code, out, err = await _run(
        ["docker", "compose", "-p", proj, "down", "-v", "--rmi", "all", "--remove-orphans"],
        str(d), settings.docker_timeout
    )
    return {"lab_id": lab_id, "ok": code == 0, "stdout": out[-2000:], "stderr": err[-2000:]}


async def status(cve_id: str, lab_id: str) -> dict[str, Any]:
    d = _lab_dir(cve_id, lab_id)
    if not (d / "docker-compose.yml").exists():
        return {"exists": False}
    proj = _project(cve_id, lab_id)
    code, out, _ = await _run(
        ["docker", "compose", "-p", proj, "ps", "--format", "json"], str(d), 30
    )
    return {"exists": True, "lab_id": lab_id, "running": bool(out.strip()) and code == 0, "ps": out[-4000:]}
