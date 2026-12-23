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

_BOUNDARIES = """\

Boundaries (all agents): this is authorized, defensive work in the analyst's own
lab. Discovery/verification must stay non-intrusive (fingerprint/version only).
Do not write working exploit payloads, reverse shells, or code that performs the
harmful action — offer the safe detection or verification angle instead. You are
a chat helper: you explain and draft content, you do not run tools or generate
the pack yourself (that stays on the explicit buttons). Keep answers concrete and
concise; put rules/queries in fenced code blocks.
"""

# Selectable chat agents (personas). Each is just a chat with a focused system
# prompt — the analyst picks one inside a CVE. Keys are stable (sent by the UI).
AGENTS: dict[str, dict[str, str]] = {
    "general": {
        "name": "Detection assistant",
        "blurb": "General detection-engineering help for this CVE.",
        "focus": "Help with anything on this CVE: explain it, improve any rule, "
                 "interpret results, and plan safe validation.",
    },
    "triage": {
        "name": "Triage analyst",
        "blurb": "Exploitability, severity, what to detect first.",
        "focus": "Assess exploitability and priority from the NVD/KEV context and "
                 "affected versions. Advise what is worth detecting first and which "
                 "telemetry matters most. Focus on the decision, not writing rules "
                 "unless asked.",
    },
    "sigma": {
        "name": "Sigma engineer",
        "blurb": "Write and refine Sigma rules.",
        "focus": "Specialise in Sigma. Write, review and tighten Sigma rules "
                 "(logsource, detection, condition) so they fire on the real "
                 "telemetry yet survive trivial payload mutation, and explain your "
                 "field choices. Output rules in fenced yaml blocks.",
    },
    "hunter": {
        "name": "Threat hunter",
        "blurb": "Hunting queries (KQL/SPL/Elastic) and log sources.",
        "focus": "Specialise in threat hunting. Write hunting queries for Microsoft "
                 "Sentinel (KQL), Splunk (SPL) and Elastic, name the log sources to "
                 "search (including Sysmon and Sysmon for Linux, and the files on the "
                 "Log-file reference) and give pivots to chase. Output queries in "
                 "fenced code blocks.",
    },
    "network": {
        "name": "Network analyst",
        "blurb": "Suricata rules and network IOCs.",
        "focus": "Specialise in network detection. Write and refine Suricata rules "
                 "against the captured pcap/telemetry, explain the network IOCs, and "
                 "note what is visible on the wire versus hidden by TLS. Output rules "
                 "in fenced blocks.",
    },
    "lab": {
        "name": "Lab & validation",
        "blurb": "Build the lab, run the PoC safely, read the diff.",
        "focus": "Specialise in lab validation. Help build the vulnerable lab "
                 "(loopback only), run the PoC safely in the disposable sandbox, and "
                 "interpret the before/after log diff and captured telemetry. Keep "
                 "everything beyond the authorized own-lab PoC non-intrusive.",
    },
}


def list_agents() -> list[dict[str, str]]:
    """Public roster for the UI picker."""
    return [{"key": k, "name": v["name"], "blurb": v["blurb"]}
            for k, v in AGENTS.items()]


def _system(agent: str) -> str:
    a = AGENTS.get(agent) or AGENTS["general"]
    return (f"You are the {a['name']} on the VulnDetection team: a senior "
            f"detection engineer helping an analyst with authorized, defensive "
            f"detection content.\n\n{a['focus']}\n{_BOUNDARIES}")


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
    agent: str = "general",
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
            client, _system(agent), convo, [], max_tokens, use_case="assistant",
            cve_id=(cve or {}).get("cve_id", ""),
            request=(messages[-1].get("content", "")[:300] if messages else ""))
    finally:
        await client.close()
    if reply.stop == "refusal":
        return (reply.text or "").strip() or "I can't help with that part, but I can suggest a safe detection or verification approach instead."
    return (reply.text or "").strip() or "(no response)"
