"""Detection-pack generation.

One LLM call turns a CVE brief into a structured detection pack:
Sigma rule, Suricata rule, hunting queries, event-log guidance, mitigations,
and a *non-intrusive* discovery check script (fingerprint only, never an
exploit). A later, separate step may validate that check against a lab target.

The model answers in a delimited block format rather than JSON: code-heavy
output (a full Python script, YAML, Suricata rules) breaks JSON string escaping
far too often. Blocks are unambiguous and let the code be emitted verbatim.

The call is pure text-in / text-out. No tools, no network scan, no code
execution happen here.
"""

from __future__ import annotations

import logging
import re
from typing import Any

from .. import llm_log
from .base import LLMError
from .config import Resolved
from .providers import build_client

log = logging.getLogger(__name__)

SECTIONS = [
    "summary", "vuln_class", "affected", "attack_surface",
    "sigma", "suricata", "falco", "hunting", "eventlog",
    "check_code", "check_notes", "mitigations", "references",
]

SYSTEM = """\
You are a senior detection engineer and incident responder producing defensive
artifacts for a security team's own authorized lab. For the given CVE you write
detection content and a SAFE, NON-INTRUSIVE discovery check.

Hard rules for the discovery check:
- It determines WHETHER a target is likely affected using only benign signals:
  service banners, version strings, advertised headers, a harmless well-formed
  request, or a safe behavioral indicator. It MUST NOT exploit the vulnerability,
  send a payload that executes code, write files, crash the service, or perform
  the harmful action. No reverse shells, no command execution, no destructive
  input. If no safe distinguishing signal exists, say so in the check notes and
  have the check only fingerprint the product/version.
- For a LOCAL / kernel / container vulnerability the check instead fingerprints
  the kernel/module version and relevant mitigations (it may read /proc, uname,
  /sys/module, /boot/config-*) and compares against the affected range; it still
  reads argv and prints the same one-line JSON. host/port may be ignored.

FIRST decide the exploitation surface from the CVE, then tailor the detection:
- NETWORK / service-exposed (remote, AV:N — web app, RPC, proxy, etc.): Sigma
  keys on the SERVICE/web/proxy logs; write a real Suricata rule for the network
  telemetry; set the Falco block to exactly "N/A (network vulnerability — runtime
  syscall detection not applicable)".
- LOCAL / kernel / container-escape / privilege-escalation (AV:L, no network
  vector — e.g. a kernel UAF, an ioctl/syscall bug, DirtyPipe-style): the exploit
  shows up as SYSCALLS, not packets. Then:
  * Sigma uses `logsource: {product: linux, service: auditd}` and keys on the
    exploit's distinctive syscalls / arguments / behaviour (e.g. setsockopt
    TCP_ULP "tls", userfaultfd, keyctl, io_uring, unusual capability/UID gain).
    Detection must fire on the ATTEMPT, regardless of whether it succeeds.
  * Write a Falco rule (the runtime/eBPF engine that sees container syscalls).
  * Set the Suricata block to exactly "N/A (local vulnerability — no network
    telemetry)".
- It is a self-contained Python 3 script using only the standard library
  (socket, ssl, http.client, urllib, json, sys, re). It reads the target from
  argv: `python3 check.py <host> <port>`. It sets short socket timeouts and never
  hangs. It prints EXACTLY ONE JSON line to stdout:
  {"vulnerable": true|false|null, "confidence": "high|medium|low",
   "evidence": "short string", "safe": true}
  where null means "could not determine".
- Detection rules must be syntactically valid and immediately usable.

OUTPUT FORMAT — answer with these blocks, in this order, each introduced by its
own marker line on a line of its own, and nothing else (no markdown fences, no
commentary outside the blocks):

<<<summary>>>
2-4 sentences: the vuln and how it is detected.
<<<vuln_class>>>
e.g. Deserialization RCE, Template Injection, Auth Bypass
<<<affected>>>
products / versions affected
<<<attack_surface>>>
how it is typically exposed on the internet
<<<sigma>>>
a complete, valid Sigma rule in YAML
<<<suricata>>>
one or more valid Suricata rules (plain rule text), OR the N/A line for a local
vulnerability
<<<falco>>>
a valid Falco rule in YAML (a `- rule:` item with condition/output/priority/tags)
detecting the exploit's syscall behaviour inside a container, OR the N/A line for
a network vulnerability
<<<hunting>>>
one or more hunting queries. Start each with a line `@@ <platform name>` then
the query on the following lines. Cover at least Microsoft Sentinel (KQL),
Splunk (SPL) and Elastic.
<<<eventlog>>>
what to look for in OS / application event logs
<<<check_code>>>
the full non-intrusive Python 3 discovery check script (verbatim, no fences)
<<<check_notes>>>
what signal the check uses and why it is non-intrusive
<<<mitigations>>>
one remediation step per line, each starting with "- "
<<<references>>>
one URL or source per line, each starting with "- "
<<<end>>>
"""


def _user_prompt(cve_id: str, title: str, description: str, extra: str,
                 telemetry: str = "") -> str:
    parts = [f"CVE: {cve_id}"]
    if title:
        parts.append(f"Title: {title}")
    if description:
        parts.append(f"Description: {description}")
    if extra:
        parts.append(f"Operator notes / prior validation feedback:\n{extra}")
    if telemetry:
        parts.append(
            "\n=== REAL CAPTURED TELEMETRY (ground truth from an authorized lab) ===\n"
            + telemetry.strip()
            + "\n=== END TELEMETRY ===\n"
            "\nThe block above is GROUND TRUTH: the exact events the target emitted "
            "while this attack was actually run against it. Base the detection on it:\n"
            "- Your Sigma rule and Suricata rule(s) MUST fire on these exact events. "
            "Key them on fields/markers that genuinely appear above (use the real "
            "tokens you see), not on guessed strings.\n"
            "- Still GENERALISE: the rule must survive trivial mutation of the "
            "payload (different encoding, whitespace, field/chunk reordering, "
            "multipart boundary name, header case). Prefer the attack's invariant "
            "indicators over incidental literals.\n"
            "- If the telemetry reveals the rule would miss the attack, correct it so "
            "it does not.\n"
            "- The non-intrusive discovery check rules are unchanged (fingerprint "
            "only, never an exploit)."
        )
    parts.append(
        "\nProduce the detection pack in the specified block format. The "
        "discovery check must be non-intrusive (fingerprint / version / banner "
        "only), never an exploit."
    )
    return "\n".join(parts)


_MARKER = re.compile(r"^<<<\s*([a-z_]+)\s*>>>\s*$", re.MULTILINE)


def _parse_blocks(text: str) -> dict[str, str]:
    """Split the delimited answer into {section: body}."""
    out: dict[str, str] = {}
    matches = list(_MARKER.finditer(text))
    if not matches:
        raise LLMError("The model did not return the expected block format.")
    for i, m in enumerate(matches):
        name = m.group(1)
        start = m.end()
        end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
        if name == "end":
            continue
        out[name] = text[start:end].strip("\n")
    return out


def _parse_hunting(block: str) -> list[dict[str, str]]:
    queries: list[dict[str, str]] = []
    current: dict[str, Any] | None = None
    lines: list[str] = []
    for line in (block or "").splitlines():
        m = re.match(r"^\s*@@\s*(.+?)\s*$", line)
        if m:
            if current is not None:
                current["query"] = "\n".join(lines).strip()
                queries.append(current)
            current = {"platform": m.group(1)}
            lines = []
        elif current is not None:
            lines.append(line)
    if current is not None:
        current["query"] = "\n".join(lines).strip()
        queries.append(current)
    return [q for q in queries if q.get("query")]


def _parse_list(block: str) -> list[str]:
    items = []
    for line in (block or "").splitlines():
        s = line.strip()
        if not s:
            continue
        s = re.sub(r"^[-*\u2022]\s*", "", s)
        if s:
            items.append(s)
    return items


def _to_pack(blocks: dict[str, str]) -> dict[str, Any]:
    return {
        "summary": blocks.get("summary", ""),
        "vuln_class": blocks.get("vuln_class", ""),
        "affected": blocks.get("affected", ""),
        "attack_surface": blocks.get("attack_surface", ""),
        "sigma": blocks.get("sigma", ""),
        "suricata": blocks.get("suricata", ""),
        "falco": blocks.get("falco", ""),
        "hunting_queries": _parse_hunting(blocks.get("hunting", "")),
        "eventlog_guidance": blocks.get("eventlog", ""),
        "check": {
            "language": "python",
            "code": blocks.get("check_code", ""),
            "usage": "python3 check.py <host> <port>",
            "safe": True,
            "notes": blocks.get("check_notes", ""),
        },
        "mitigations": _parse_list(blocks.get("mitigations", "")),
        "references": _parse_list(blocks.get("references", "")),
    }


INTERPRET_SYSTEM = """\
You are a detection engineer analysing REAL log lines captured from a target in
an authorized lab. You are given: the CVE, the detection pack's Sigma and
Suricata rules, what action was performed against the target, and the exact new
log lines the target emitted (a concrete before/after diff).

Be concrete and evidence-based. Do NOT invent log content: refer only to the
lines provided, quoting the relevant parts. Produce:

1. What happened — which of the new lines were produced by the action, and what
   each shows (method, path, status, source, etc.).
2. Detection match — for each Sigma/Suricata rule, state plainly whether these
   exact lines WOULD or WOULD NOT trigger it, and why (name the field/pattern).
3. Gap — since the lab action here is a non-intrusive probe, note what a real
   exploitation attempt would additionally emit that these lines lack, so the
   analyst knows what the rule really keys on.
Keep it tight. Use the real line content as evidence."""


async def interpret_logdiff(
    cfg: Resolved,
    cve_id: str,
    pack: dict[str, Any],
    action: str,
    added_lines: list[str],
    max_tokens: int = 4000,
) -> str:
    """Have the model interpret a concrete log diff against the pack's rules."""
    lines = "\n".join(added_lines[:400]) or "(no new log lines were produced)"
    body = (
        f"CVE: {cve_id}\n"
        f"Action performed against the target: {action}\n\n"
        f"Sigma rule:\n{pack.get('sigma','(none)')[:3000]}\n\n"
        f"Suricata rules:\n{pack.get('suricata','(none)')[:2000]}\n\n"
        f"Falco rule:\n{pack.get('falco','(none)')[:1500]}\n\n"
        f"New log lines emitted by the target (before/after diff):\n{lines[:12000]}"
    )
    client = build_client(cfg.provider, cfg.model, cfg.api_key, cfg.base_url, cfg.effort)
    try:
        reply = await llm_log.run_turn(
            client, INTERPRET_SYSTEM, [client.user_message(body)], [], max_tokens,
            use_case="interpret", cve_id=cve_id, request=f"interpret log diff: {action}")
    finally:
        await client.close()
    return (reply.text or "").strip() or "(no interpretation returned)"


SECTION_MARKERS: dict[str, list[str]] = {
    "overview": ["summary", "vuln_class", "affected", "attack_surface"],
    "sigma": ["sigma"],
    "suricata": ["suricata"],
    "falco": ["falco"],
    "hunting": ["hunting"],
    "eventlog": ["eventlog"],
    "check": ["check_code", "check_notes"],
    "mitigations": ["mitigations"],
    "references": ["references"],
}


def _section_fields(blocks: dict[str, str], section: str) -> dict[str, Any]:
    """Pull just the pack fields that belong to one section from parsed blocks."""
    f: dict[str, Any] = {}
    if section == "overview":
        for k in ("summary", "vuln_class", "affected", "attack_surface"):
            if k in blocks:
                f[k] = blocks[k]
    elif section == "sigma":
        f["sigma"] = blocks.get("sigma", "")
    elif section == "suricata":
        f["suricata"] = blocks.get("suricata", "")
    elif section == "falco":
        f["falco"] = blocks.get("falco", "")
    elif section == "hunting":
        f["hunting_queries"] = _parse_hunting(blocks.get("hunting", ""))
    elif section == "eventlog":
        f["eventlog_guidance"] = blocks.get("eventlog", "")
    elif section == "check":
        f["check"] = {
            "language": "python",
            "code": blocks.get("check_code", ""),
            "usage": "python3 check.py <host> <port>",
            "safe": True,
            "notes": blocks.get("check_notes", ""),
        }
    elif section == "mitigations":
        f["mitigations"] = _parse_list(blocks.get("mitigations", ""))
    elif section == "references":
        f["references"] = _parse_list(blocks.get("references", ""))
    return f


async def generate_section(
    cfg: Resolved,
    cve_id: str,
    section: str,
    title: str = "",
    description: str = "",
    extra: str = "",
    max_tokens: int = 10000,
) -> dict[str, Any]:
    """Generate ONE element of the pack (e.g. only the Sigma rule)."""
    markers = SECTION_MARKERS.get(section)
    if not markers:
        raise LLMError(f"Unknown pack section: {section}")
    only = " ".join(f"<<<{m}>>>" for m in markers)
    instr = (
        "Produce ONLY the following block(s), in this exact order, followed by "
        f"<<<end>>>, and nothing else (no other blocks, no commentary): {only} <<<end>>>."
    )
    user = _user_prompt(cve_id, title, description, extra) + "\n\n" + instr
    client = build_client(cfg.provider, cfg.model, cfg.api_key, cfg.base_url, cfg.effort)
    try:
        reply = await llm_log.run_turn(
            client, SYSTEM, [client.user_message(user)], [], max_tokens,
            use_case="generate-section", cve_id=cve_id, request=f"section: {section}")
    finally:
        await client.close()
    if reply.stop == "refusal":
        raise LLMError("The model declined. " + (reply.text or "").strip()[:400])
    if not (reply.text or "").strip():
        raise LLMError("The model returned an empty response.")
    fields = _section_fields(_parse_blocks(reply.text), section)
    fields["_model"] = reply.model
    fields["_section"] = section
    return fields


async def generate_pack(
    cfg: Resolved,
    cve_id: str,
    title: str = "",
    description: str = "",
    extra: str = "",
    telemetry: str = "",
    max_tokens: int = 16000,
) -> dict[str, Any]:
    """Call the LLM and return a normalised detection pack dict.

    When ``telemetry`` is given (real log lines / pcap summary captured from a
    PoC run against the lab), the model grounds the Sigma/Suricata rules in that
    observed attack behaviour instead of generating them blind from the CVE text.
    """
    client = build_client(cfg.provider, cfg.model, cfg.api_key, cfg.base_url, cfg.effort)
    try:
        messages = [client.user_message(_user_prompt(cve_id, title, description, extra, telemetry))]
        reply = await llm_log.run_turn(
            client, SYSTEM, messages, [], max_tokens,
            use_case="generate-pack", cve_id=cve_id,
            request=("grounded on telemetry" if telemetry else "from CVE text"))
    finally:
        await client.close()

    if reply.stop == "refusal":
        raise LLMError(
            "The model declined to produce this content. " + (reply.text or "").strip()[:400]
        )
    if not (reply.text or "").strip():
        raise LLMError("The model returned an empty response.")

    pack = _to_pack(_parse_blocks(reply.text))
    pack["_model"] = reply.model
    pack["_tokens"] = {"input": reply.input_tokens, "output": reply.output_tokens}
    pack["_truncated"] = reply.stop == "max_tokens"
    return pack
