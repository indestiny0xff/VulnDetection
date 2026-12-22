"""Safe discovery-check runner.

Executes a generated *non-intrusive* check script against a lab target the
operator explicitly provides, then records the result.

Guardrails:
- The target host must resolve to a loopback / private address (lab networks),
  unless it is explicitly listed in ``DETECT_CHECK_ALLOWED_HOSTS``. This makes it
  impossible to accidentally point a check at an arbitrary internet host.
- The script runs as a short-lived subprocess with ``python3 -I`` (isolated:
  ignores PYTHONPATH and the user site dir), a wall-clock timeout, and no shell.
- The check is expected to print one JSON line describing what it found. Its raw
  stdout/stderr are captured and stored verbatim for review.

This runner never runs exploit code: it runs the fingerprint-only check the
generator was instructed to produce. Operators should still read a check before
running it (the UI shows the full script first).
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import socket
import sys
from typing import Any

from .config import settings

log = logging.getLogger(__name__)


class TargetRefused(Exception):
    """The target is not an allowed lab address."""


def _is_private(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    # is_private already covers RFC1918 and IPv6 ULA; is_unique_local exists
    # only on IPv6Address, so it is read defensively.
    return (
        addr.is_loopback
        or addr.is_private
        or addr.is_link_local
        or getattr(addr, "is_unique_local", False)
    )


def assert_lab_target(host: str) -> list[str]:
    """Raise TargetRefused unless `host` is a lab (private/loopback) address or
    explicitly allowlisted. Returns the resolved IPs on success."""
    host = (host or "").strip()
    if not host:
        raise TargetRefused("No target host given.")
    allow = settings.allowed_hosts
    if host in allow:
        return [host]
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        raise TargetRefused(f"Could not resolve '{host}': {exc}") from exc
    ips = sorted({i[4][0] for i in infos})
    if not ips:
        raise TargetRefused(f"Could not resolve '{host}'.")
    for ip in ips:
        if not _is_private(ip) and ip not in allow:
            raise TargetRefused(
                f"'{host}' resolves to the public address {ip}. VulnDetection "
                "only probes lab (loopback/private) targets. Add it to "
                "DETECT_CHECK_ALLOWED_HOSTS if this really is your own lab host."
            )
    return ips


async def run_check(script_path: str, host: str, port: int) -> dict[str, Any]:
    """Validate the target, run the check, and return a structured result."""
    resolved = assert_lab_target(host)

    proc = await asyncio.create_subprocess_exec(
        sys.executable,
        "-I",
        script_path,
        host,
        str(port),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    timed_out = False
    try:
        stdout_b, stderr_b = await asyncio.wait_for(
            proc.communicate(), timeout=settings.check_timeout
        )
    except asyncio.TimeoutError:
        timed_out = True
        try:
            proc.kill()
        except ProcessLookupError:
            pass
        stdout_b, stderr_b = b"", b""

    stdout = (stdout_b or b"").decode("utf-8", "replace").strip()
    stderr = (stderr_b or b"").decode("utf-8", "replace").strip()

    parsed: dict[str, Any] | None = None
    # The check is asked to print a single JSON line; take the last JSON object.
    for line in reversed(stdout.splitlines()):
        line = line.strip()
        if line.startswith("{") and line.endswith("}"):
            try:
                parsed = json.loads(line)
                break
            except json.JSONDecodeError:
                continue

    return {
        "target": {"host": host, "port": port, "resolved": resolved},
        "timed_out": timed_out,
        "exit_code": proc.returncode,
        "verdict": parsed,  # {"vulnerable":..., "confidence":..., "evidence":...} or None
        "stdout": stdout[:8000],
        "stderr": stderr[:4000],
    }
