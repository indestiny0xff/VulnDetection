"""AI assistant chat.

A manual, conversational helper scoped to the selected CVE and (if present) the
generated detection pack. It answers detection-engineering questions, explains
rules, and suggests refinements. It does NOT auto-generate packs (that stays on
the explicit Generate button) and it runs no tools and no code.
"""

from __future__ import annotations

from typing import Any

from .. import llm_log
from .base import LLMError
from .config import Resolved
from .providers import build_client

SYSTEM = """\
You are the VulnDetection assistant: a senior detection engineer helping an
analyst work on authorized, defensive detection content in their own lab.

You help with: explaining a CVE, improving Sigma/Suricata rules and hunting
queries, interpreting discovery-check results, suggesting log sources, and
planning safe lab validation. Keep answers concrete and concise; use fenced code
blocks for rules/queries.

Boundaries: discovery/verification must stay non-intrusive (fingerprint/version
only). Do not write working exploit payloads, reverse shells or code that
performs the harmful action. If asked for that, offer the safe detection or
verification angle instead.
"""


def _context(cve: dict[str, Any] | None, pack: dict[str, Any] | None) -> str:
    if not cve:
        return "No CVE is selected."
    lines = [f"Selected CVE: {cve.get('cve_id')}", f"Title: {cve.get('title','')}"]
    if cve.get("description"):
        lines.append(f"Description: {cve['description'][:1500]}")
    nvd = cve.get("nvd")
    if nvd:
        if nvd.get("cvss"):
            lines.append(f"CVSS: {nvd['cvss'].get('score')} {nvd['cvss'].get('severity')}")
        if nvd.get("latest_vulnerable_version"):
            lines.append(f"Latest known vulnerable version: {nvd['latest_vulnerable_version']}")
        if nvd.get("affected"):
            lines.append("Affected: " + "; ".join(
                f"{a['vendor']}/{a['product']} {a['range']}" for a in nvd["affected"][:6]))
    if pack:
        p = pack.get("pack", pack)
        lines.append(f"\nA detection pack exists (vuln_class: {p.get('vuln_class','')}).")
        if p.get("sigma"):
            lines.append("Sigma rule:\n" + p["sigma"][:2500])
        if p.get("check", {}).get("notes"):
            lines.append("Discovery check approach: " + p["check"]["notes"][:800])
    return "\n".join(lines)


async def chat(
    cfg: Resolved,
    messages: list[dict[str, str]],
    cve: dict[str, Any] | None,
    pack: dict[str, Any] | None,
    max_tokens: int = 4000,
) -> str:
    client = build_client(cfg.provider, cfg.model, cfg.api_key, cfg.base_url, cfg.effort)
    try:
        convo: list[dict[str, Any]] = []
        # First user turn carries the context digest.
        ctx = _context(cve, pack)
        for i, m in enumerate(messages):
            role = "user" if m.get("role") == "user" else "assistant"
            content = m.get("content", "")
            if i == 0 and role == "user":
                content = f"[Context]\n{ctx}\n\n[Question]\n{content}"
            if role == "user":
                convo.append(client.user_message(content))
            else:
                convo.append({"role": "assistant", "content": content})
        reply = await llm_log.run_turn(
            client, SYSTEM, convo, [], max_tokens, use_case="assistant",
            cve_id=(cve or {}).get("cve_id", ""),
            request=(messages[-1].get("content", "")[:300] if messages else ""))
    finally:
        await client.close()
    if reply.stop == "refusal":
        return (reply.text or "").strip() or "I can't help with that part, but I can suggest a safe detection or verification approach instead."
    return (reply.text or "").strip() or "(no response)"
