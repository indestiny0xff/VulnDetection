"""JSON API: catalogue, generation, validation, settings, audit."""

from __future__ import annotations

import asyncio
import logging

from fastapi import APIRouter, HTTPException

import shutil

from .. import appconfig, audit, kev, lab, llm_log, logmap, nvd, poc, store
from ..config import settings
from ..llm import config as llm_config
from ..llm.assistant import chat as assistant_chat, list_agents
from ..llm.base import LLMError
from ..llm.generate import generate_pack, generate_section
from ..llm.providers import catalogue
from ..models import (
    AssistantIn,
    CVEIn,
    GenerateIn,
    GenerateFromCaptureIn,
    PackFieldIn,
    TroubleshootIn,
    LabActionIn,
    ConfigIn,
    GenerateSectionIn,
    InterpretIn,
    LogmapGenIn,
    LabGenIn,
    LabLaunchIn,
    LogDiffIn,
    NvdIn,
    PocCleanupIn,
    PocFileIn,
    PocHelpIn,
    PocPrepareIn,
    PocReadmeIn,
    PocRunIn,
    PocSaveIn,
    PocSearchIn,
    SettingsIn,
    ValidateIn,
    RuleTestIn,
)
from .. import detect_test
from ..discovery import TargetRefused, run_check

log = logging.getLogger(__name__)
router = APIRouter(prefix="/api")


# ── Catalogue ─────────────────────────────────────────────────────────────────


@router.get("/cves")
def list_cves():
    cves = store.load_cves()
    rows = sorted(cves.values(), key=lambda c: c.get("cve_id", ""))
    for row in rows:
        row["pack_count"] = len(store.list_packs(row["cve_id"]))
    return {"cves": rows}


@router.post("/cves")
def add_cve(body: CVEIn):
    entry = store.upsert_cve(body.cve_id, body.title, body.description, body.tags)
    audit.record("cve.upsert", cve_id=body.cve_id)
    return entry


@router.get("/cves/{cve_id}")
def get_cve(cve_id: str):
    cves = store.load_cves()
    entry = cves.get(cve_id)
    if not entry:
        raise HTTPException(404, "Unknown CVE")
    entry = dict(entry)
    entry["packs"] = store.list_packs(cve_id)
    entry["labs"] = store.list_labs(cve_id)
    entry["captures"] = [_capture_summary(c) for c in store.list_captures(cve_id)]
    return entry


def _capture_summary(cap: dict) -> dict:
    """A light capture record for lists (drops the bulky log lines)."""
    poc = cap.get("poc") or {}
    return {
        "capture_id": cap.get("capture_id"),
        "run_id": cap.get("run_id", ""),
        "created_at": cap.get("created_at", ""),
        "action": cap.get("action", ""),
        "added_count": len(cap.get("added_lines") or []),
        "log_sources": cap.get("log_sources") or {},
        "log_paths": cap.get("log_paths") or [],
        "log_paths_source": cap.get("log_paths_source", ""),
        "check_verdict": cap.get("check_verdict"),
        "is_poc": bool(cap.get("poc")),
        "poc_exit": poc.get("exit_code"),
        "has_pcap": bool(cap.get("pcap") or poc.get("pcap_captured")),
    }


@router.get("/cves/{cve_id}/captures/{capture_id}")
def get_capture_full(cve_id: str, capture_id: str):
    """One full capture record (with its log lines) — for viewing its diff."""
    cap = store.get_capture(cve_id, capture_id)
    if not cap:
        raise HTTPException(404, "Unknown capture")
    return cap


@router.delete("/cves/{cve_id}/captures/{capture_id}")
def delete_capture(cve_id: str, capture_id: str):
    """Delete one saved capture (telemetry / log diff)."""
    existed = store.delete_capture(cve_id, capture_id)
    if existed:
        audit.record("capture.delete", cve_id=cve_id, capture_id=capture_id)
    return {"deleted": existed}


# ── LLM activity log ─────────────────────────────────────────────────────────


@router.get("/llm/calls")
def llm_calls(use_case: str = "", cve_id: str = "", limit: int = 200):
    """The log of LLM calls, newest first; optionally filtered by use-case/CVE."""
    return {
        "use_cases": llm_log.use_cases(),
        "calls": llm_log.list_calls(use_case or None, cve_id or None, limit),
    }


@router.delete("/llm/calls")
def clear_llm_calls(use_case: str = ""):
    """Clear the LLM activity log (optionally just one use-case)."""
    n = llm_log.clear(use_case or None)
    audit.record("llm.calls.clear", use_case=use_case or "all", deleted=n)
    return {"deleted": n}


@router.delete("/logmap/{product_key}")
def delete_logmap_entry(product_key: str):
    """Delete one generated Log-file reference entry so it can be re-guessed."""
    existed = logmap.delete_gen(product_key)
    if existed:
        audit.record("logmap.delete", product_key=product_key)
    return {"deleted": existed}


@router.delete("/cves/{cve_id}")
def remove_cve(cve_id: str):
    """Remove a CVE from the catalogue and all of its stored data."""
    if not store.delete_cve(cve_id):
        raise HTTPException(404, "Unknown CVE")
    audit.record("cve.delete", cve_id=cve_id)
    return {"ok": True, "cve_id": cve_id}


# ── NVD enrichment ────────────────────────────────────────────────────────


@router.post("/nvd/lookup")
async def nvd_lookup(body: NvdIn):
    """Fetch an NVD record without saving (used by the Add dialog to prefill)."""
    if not nvd.looks_like_cve(body.cve_id):
        raise HTTPException(400, "Not a CVE id (expected CVE-YYYY-NNNN).")
    try:
        rec = await nvd.fetch_cve(body.cve_id)
    except Exception as exc:
        raise HTTPException(502, f"NVD lookup failed: {exc}")
    if not rec:
        raise HTTPException(404, "NVD has no record for that CVE id.")
    return rec


@router.post("/cves/{cve_id}/nvd")
async def enrich_cve(cve_id: str):
    """Fetch NVD data for a catalogue CVE and store it on the entry."""
    if not nvd.looks_like_cve(cve_id):
        raise HTTPException(400, "This entry is not a real CVE id, so NVD has no record.")
    try:
        rec = await nvd.fetch_cve(cve_id)
    except Exception as exc:
        raise HTTPException(502, f"NVD lookup failed: {exc}")
    if not rec:
        raise HTTPException(404, "NVD has no record for that CVE id.")
    entry = store.set_nvd(cve_id, rec)
    audit.record("nvd.enrich", cve_id=cve_id, cvss=(rec.get("cvss") or {}).get("score"))
    return entry


@router.post("/nvd/refresh_all")
async def refresh_all_nvd():
    """Re-fetch NVD enrichment for every real CVE id in the catalogue.

    Placeholders and non-CVE ids are skipped. Calls are spaced out to respect
    the NVD rate limit (higher with DETECT_NVD_API_KEY set)."""
    cves = store.load_cves()
    ids = [cid for cid in cves if nvd.looks_like_cve(cid)]
    delay = 0.6 if settings.nvd_api_key else 6.5  # NVD: 50/30s with a key, 5/30s without
    refreshed, failed, errors = 0, 0, []
    for i, cid in enumerate(ids):
        try:
            rec = await nvd.fetch_cve(cid)
            if rec:
                store.set_nvd(cid, rec)
                refreshed += 1
            else:
                failed += 1
                errors.append(f"{cid}: no NVD record")
        except Exception as exc:
            failed += 1
            errors.append(f"{cid}: {exc}")
        if i + 1 < len(ids):
            await asyncio.sleep(delay)
    audit.record("nvd.refresh_all", refreshed=refreshed, failed=failed, total=len(ids))
    return {"refreshed": refreshed, "failed": failed,
            "skipped": len(cves) - len(ids), "total": len(ids), "errors": errors[:10]}


# ── AI assistant (manual chat) ──────────────────────────────────────────────


@router.get("/assistant/agents")
def assistant_agents():
    """Roster of selectable chat agents for the in-CVE picker."""
    return {"agents": list_agents()}


@router.post("/assistant")
async def assistant(body: AssistantIn):
    cfg = llm_config.resolve()
    if not cfg:
        raise HTTPException(400, "No LLM is configured. Set a provider and API key in Settings.")
    if not body.messages:
        raise HTTPException(400, "No message.")
    cves = store.load_cves()
    cve = cves.get(body.cve_id) if body.cve_id else None
    pack = store.get_pack(body.cve_id, body.run_id) if (body.cve_id and body.run_id) else None
    try:
        reply = await assistant_chat(
            cfg, [m.model_dump() for m in body.messages], cve, pack, agent=body.agent
        )
    except LLMError as exc:
        raise HTTPException(502, str(exc))
    audit.record("assistant.chat", cve_id=body.cve_id or None, agent=body.agent)
    return {"reply": reply}


# ── Docker lab automation ────────────────────────────────────────────────────


@router.post("/lab/compose")
async def lab_compose(body: LabGenIn):
    cfg = llm_config.resolve()
    if not cfg:
        raise HTTPException(400, "No LLM is configured.")
    cves = store.load_cves()
    cve = cves.get(body.cve_id)
    if not cve:
        raise HTTPException(404, "Unknown CVE")
    product = body.product
    version = body.version or (cve.get("nvd") or {}).get("latest_vulnerable_version", "")
    if not product and cve.get("nvd", {}).get("affected"):
        aff = cve["nvd"]["affected"][0]
        product = f"{aff.get('vendor','')} {aff.get('product','')}".strip()
    try:
        result = await lab.generate_compose(
            cfg, body.cve_id, product, version, cve.get("description", "")
        )
    except LLMError as exc:
        raise HTTPException(502, str(exc))
    audit.record("lab.compose", cve_id=body.cve_id, image=result.get("image"))
    return result


@router.post("/lab/launch")
async def lab_launch(body: LabLaunchIn):
    if not settings.docker_enabled:
        raise HTTPException(400, "Docker lab automation is disabled.")
    audit.record("lab.launch.start", cve_id=body.cve_id, ports=body.ports)
    try:
        result = await lab.launch(body.cve_id, body.compose, body.ports)
    except LLMError as exc:
        raise HTTPException(400, str(exc))
    except FileNotFoundError:
        raise HTTPException(500, "Docker is not installed or not on PATH.")
    except Exception as exc:
        log.exception("lab launch failed")
        raise HTTPException(500, f"Lab launch failed: {exc}")
    audit.record("lab.launch.ok" if result.get("ok") else "lab.launch.error",
                 cve_id=body.cve_id, lab_id=result.get("lab_id"), ports=result.get("ports"))
    return result


@router.post("/lab/teardown")
async def lab_teardown(body: LabActionIn):
    try:
        result = await lab.teardown(body.cve_id, body.lab_id)
    except LLMError as exc:
        raise HTTPException(404, str(exc))
    audit.record("lab.teardown", cve_id=body.cve_id, lab_id=body.lab_id)
    return result


@router.post("/lab/status")
async def lab_status(body: LabActionIn):
    return await lab.status(body.cve_id, body.lab_id)


async def _resolve_logpaths(cve_id: str):
    """Figure out which in-container log files to also diff for this CVE's
    product. Never raises — returns ([], 'none') on any problem."""
    try:
        cve_entry = store.load_cves().get(cve_id, {}) or {}
        return await logmap.ensure_log_paths(cve_entry)
    except Exception:
        log.warning("log-path resolution failed for %s", cve_id, exc_info=True)
        return [], "none"


def _merge_file_diffs(added_stdout, before_files, after_files, paths):
    """Merge the stdout diff with per-file diffs. Returns (merged_lines, sources)
    where sources maps each log source to how many new lines it produced."""
    sources = {"container stdout/stderr": len(added_stdout)}
    merged = list(added_stdout)
    for p in paths:
        fa = lab.diff_logs(before_files.get(p, []), after_files.get(p, []))
        if fa:
            sources[p] = len(fa)
            merged += fa
    return merged, sources


@router.post("/lab/logdiff")
async def lab_logdiff(body: LogDiffIn):
    """Concrete evidence: snapshot the lab's logs, run the non-intrusive check
    against it, snapshot again, and return the exact new log lines (diff)."""
    script = store.check_script_path(body.cve_id, body.run_id)
    if not script.exists():
        raise HTTPException(400, "That pack has no discovery check to run.")
    logpaths, psource = await _resolve_logpaths(body.cve_id)
    try:
        before = await lab.capture_logs(body.cve_id, body.lab_id)
    except LLMError as exc:
        raise HTTPException(404, str(exc))
    before_files = await lab.capture_files(body.cve_id, body.lab_id, logpaths)
    # Perform the action (the non-intrusive discovery probe) against the lab.
    try:
        check = await run_check(str(script), body.host, body.port)
    except TargetRefused as exc:
        raise HTTPException(400, str(exc))
    after = await lab.capture_logs(body.cve_id, body.lab_id)
    after_files = await lab.capture_files(body.cve_id, body.lab_id, logpaths)
    added, sources = _merge_file_diffs(lab.diff_logs(before, after), before_files, after_files, logpaths)
    record = store.save_capture(body.cve_id, body.run_id, {
        "lab_id": body.lab_id,
        "action": f"non-intrusive discovery check against {body.host}:{body.port}",
        "check_verdict": check.get("verdict"),
        "before_lines": len(before),
        "after_lines": len(after),
        "added_lines": added,
        "log_sources": sources,
        "log_paths": logpaths,
        "log_paths_source": psource,
    })
    audit.record("lab.logdiff", cve_id=body.cve_id, lab_id=body.lab_id,
                 added=len(added), vulnerable=(check.get("verdict") or {}).get("vulnerable"))
    return record


@router.post("/lab/interpret")
async def lab_interpret(body: InterpretIn):
    cfg = llm_config.resolve()
    if not cfg:
        raise HTTPException(400, "No LLM is configured.")
    cap = store.get_capture(body.cve_id, body.capture_id)
    if not cap:
        raise HTTPException(404, "Unknown capture.")
    rec = store.get_pack(body.cve_id, body.run_id)
    pack = (rec or {}).get("pack", {})
    from ..llm.generate import interpret_logdiff
    try:
        text = await interpret_logdiff(
            cfg, body.cve_id, pack, cap.get("action", ""), cap.get("added_lines", [])
        )
    except LLMError as exc:
        raise HTTPException(502, str(exc))
    audit.record("lab.interpret", cve_id=body.cve_id, capture_id=body.capture_id)
    return {"interpretation": text, "capture_id": body.capture_id}


# ── PoC runner (nomi-sec / custom link, run against the lab) ──────────────────


@router.post("/poc/search")
async def poc_search(body: PocSearchIn):
    try:
        rows = await poc.search(body.cve_id)
    except Exception as exc:
        raise HTTPException(502, f"PoC search failed: {exc}")
    return {"cve_id": body.cve_id, "pocs": rows}


@router.post("/poc/prepare")
async def poc_prepare(body: PocPrepareIn):
    try:
        info = await poc.prepare(body.cve_id, body.repo_url)
    except LLMError as exc:
        raise HTTPException(400, str(exc))
    audit.record("poc.prepare", cve_id=body.cve_id, repo=body.repo_url)
    return info


@router.post("/poc/run")
async def poc_run(body: PocRunIn):
    if not settings.poc_enabled:
        raise HTTPException(400, "PoC runner is disabled.")
    # Capture lab logs before/after so the diff shows the real exploit telemetry.
    logpaths, psource = await _resolve_logpaths(body.cve_id)
    before: list[str] = []
    try:
        before = await lab.capture_logs(body.cve_id, body.lab_id)
    except LLMError as exc:
        raise HTTPException(404, str(exc))
    before_files = await lab.capture_files(body.cve_id, body.lab_id, logpaths)
    audit.record("poc.run.start", cve_id=body.cve_id, lab_id=body.lab_id, poc_id=body.poc_id)
    try:
        result = await poc.run(body.cve_id, body.lab_id, body.poc_id, body.command,
                                trace=body.trace, stdin=body.stdin)
    except LLMError as exc:
        raise HTTPException(400, str(exc))
    except FileNotFoundError:
        raise HTTPException(500, "Docker or git is not installed.")
    except Exception as exc:
        log.exception("poc run failed")
        raise HTTPException(500, f"PoC run failed: {exc}")
    after = await lab.capture_logs(body.cve_id, body.lab_id)
    after_files = await lab.capture_files(body.cve_id, body.lab_id, logpaths)
    added, sources = _merge_file_diffs(lab.diff_logs(before, after), before_files, after_files, logpaths)
    # For host/kernel PoCs the real telemetry is the syscall trace (auditd-style),
    # not a service log line — put it first so the Sigma (auditd) rule is testable.
    if result.get("trace_lines"):
        added = result["trace_lines"] + added
    cap = store.save_capture(body.cve_id, body.run_id or "", {
        "lab_id": body.lab_id,
        "action": f"PoC exploit: {result.get('command','')}",
        "poc": result,
        "pcap": result.get("pcap", ""),
        "before_lines": len(before),
        "after_lines": len(after),
        "added_lines": added,
        "log_sources": sources,
        "log_paths": logpaths,
        "log_paths_source": psource,
    })
    audit.record("poc.run.ok", cve_id=body.cve_id, lab_id=body.lab_id,
                 exit=result.get("exit_code"), added=len(added))
    return {**cap, "poc_result": result}


def _pack_and_capture(body: RuleTestIn):
    pack = store.get_pack(body.cve_id, body.run_id)
    if not pack:
        raise HTTPException(404, "Detection pack not found — generate it first.")
    caps = store.list_captures(body.cve_id)
    cap = None
    if body.capture_id:
        cap = store.get_capture(body.cve_id, body.capture_id)
    elif caps:
        cap = caps[0]
    return pack, cap, caps


@router.post("/test/sigma")
async def test_sigma(body: RuleTestIn):
    """Prove the generated Sigma rule fires on the REAL captured log lines."""
    pack, cap, caps = _pack_and_capture(body)
    rule = (pack.get("pack", pack).get("sigma") if isinstance(pack.get("pack"), dict) else pack.get("sigma")) or ""
    if not rule.strip():
        raise HTTPException(400, "This pack has no Sigma rule to test.")
    if not cap:
        raise HTTPException(400, "No captured telemetry yet — run a PoC against the lab first.")
    lines = cap.get("added_lines") or []
    res = detect_test.sigma_match(rule, lines)
    audit.record("test.sigma", cve_id=body.cve_id, matched=res.get("matched"),
                 count=res.get("match_count"))
    return {"capture_id": cap.get("capture_id"), "captures": len(caps),
            "action": cap.get("action", ""), "result": res}


@router.post("/test/suricata")
async def test_suricata(body: RuleTestIn):
    """Validate the generated Suricata rule loads, and replay it on the attack pcap."""
    pack, cap, caps = _pack_and_capture(body)
    rule = (pack.get("pack", pack).get("suricata") if isinstance(pack.get("pack"), dict) else pack.get("suricata")) or ""
    if not rule.strip():
        raise HTTPException(400, "This pack has no Suricata rule to test.")
    validate = detect_test.suricata_validate(rule)
    pcap = (cap or {}).get("pcap", "")
    scan = detect_test.suricata_scan(rule, pcap) if pcap else {
        "available": validate.get("available"), "ran": False,
        "note": "No attack pcap captured — run a PoC (with capture enabled) first."}
    audit.record("test.suricata", cve_id=body.cve_id, valid=validate.get("valid"),
                 fired=scan.get("fired"))
    return {"capture_id": (cap or {}).get("capture_id"), "captures": len(caps),
            "validate": validate, "scan": scan}


@router.post("/test/falco")
async def test_falco(body: RuleTestIn):
    """Validate the generated Falco rule (runtime/syscall engine for local/kernel
    exploits in containers). Behavioural proof against a captured syscall trace is
    done via the Sigma (auditd) rule and /test/sigma."""
    pack, cap, caps = _pack_and_capture(body)
    pk = pack.get("pack", pack) if isinstance(pack.get("pack"), dict) else pack
    rule = (pk.get("falco") or "").strip()
    if not rule or rule.upper().startswith("N/A"):
        raise HTTPException(400, "This pack has no Falco rule (it is a network vulnerability, or none was generated).")
    validate = detect_test.falco_validate(rule)
    audit.record("test.falco", cve_id=body.cve_id, valid=validate.get("valid"))
    return {"validate": validate}


@router.post("/poc/file")
async def poc_file(body: PocFileIn):
    try:
        return poc.read_file(body.cve_id, body.poc_id, body.path)
    except LLMError as exc:
        raise HTTPException(400, str(exc))


@router.post("/poc/cleanup")
async def poc_cleanup(body: PocCleanupIn):
    """Delete a prepared PoC's cloned repo (or all clones for the CVE)."""
    res = poc.cleanup(body.cve_id, body.poc_id)
    audit.record("poc.cleanup", cve_id=body.cve_id, poc_id=body.poc_id or "all",
                 removed=res.get("removed", 0))
    return res


@router.post("/poc/save")
async def poc_save(body: PocSaveIn):
    try:
        res = poc.write_file(body.cve_id, body.poc_id, body.path, body.content)
    except LLMError as exc:
        raise HTTPException(400, str(exc))
    audit.record("poc.edit", cve_id=body.cve_id, poc_id=body.poc_id,
                 path=body.path, bytes=res.get("bytes"))
    return res


@router.post("/poc/readme")
async def poc_readme(body: PocReadmeIn):
    try:
        return await poc.fetch_readme(body.repo_url)
    except Exception as exc:
        raise HTTPException(502, f"README fetch failed: {exc}")


@router.post("/poc/help")
async def poc_help(body: PocHelpIn):
    try:
        info = await poc.help_probe(body.cve_id, body.poc_id)
    except LLMError as exc:
        raise HTTPException(400, str(exc))
    except FileNotFoundError:
        raise HTTPException(500, "Docker is not installed.")
    except Exception as exc:
        log.exception("poc help probe failed")
        raise HTTPException(500, f"Help probe failed: {exc}")
    audit.record("poc.help", cve_id=body.cve_id, poc_id=body.poc_id)
    return info


# ── Per-element pack generation ──────────────────────────────────────────────


@router.post("/generate/section")
async def generate_one(body: GenerateSectionIn):
    cfg = llm_config.resolve()
    if not cfg:
        raise HTTPException(400, "No LLM is configured.")
    cves = store.load_cves()
    cve = cves.get(body.cve_id)
    if not cve:
        raise HTTPException(404, "Unknown CVE")
    audit.record("generate.section.start", cve_id=body.cve_id, section=body.section, run_id=body.run_id)
    try:
        fields = await generate_section(
            cfg, body.cve_id, body.section,
            title=cve.get("title", ""), description=cve.get("description", ""),
            extra=body.feedback,
        )
    except LLMError as exc:
        raise HTTPException(502, str(exc))
    except Exception as exc:
        log.exception("section generation failed")
        raise HTTPException(500, "Section generation failed unexpectedly.")

    # Merge into the named pack, or start a fresh one holding just this element.
    existing = store.get_pack(body.cve_id, body.run_id) if body.run_id else None
    if existing:
        pack = existing["pack"]
        run_id = body.run_id
    else:
        pack = {
            "summary": "", "vuln_class": "", "affected": "", "attack_surface": "",
            "sigma": "", "suricata": "", "hunting_queries": [], "eventlog_guidance": "",
            "check": {"language": "python", "code": "", "usage": "python3 check.py <host> <port>", "safe": True, "notes": ""},
            "mitigations": [], "references": [],
        }
        run_id = store.new_run_id()
    model = fields.pop("_model", pack.get("_model"))
    fields.pop("_section", None)
    pack.update(fields)
    pack["_model"] = model
    record = store.save_pack(body.cve_id, run_id, pack)
    audit.record("generate.section.ok", cve_id=body.cve_id, section=body.section, run_id=run_id)
    return {**record, "section": body.section}


# ── Dashboard / ops (control center) ─────────────────────────────────────────


@router.get("/dashboard")
def dashboard():
    cves = store.load_cves()
    packs = sum(len(store.list_packs(c)) for c in cves)
    cfg = llm_config.resolve()
    kev_data = kev.load_cached()
    app_cfg = appconfig.load()
    return {
        "app_name": app_cfg.get("app_name"),
        "server": {"host": settings.host, "port": settings.port},
        "llm": {"configured": bool(cfg), "model": cfg.model if cfg else None,
                "provider": cfg.provider if cfg else settings.llm_provider},
        "docker": {"available": bool(shutil.which("docker")), "enabled": settings.docker_enabled,
                   "poc_runner_image": app_cfg.get("poc_runner_image"), "poc_enabled": settings.poc_enabled},
        "counts": {"cves": len(cves), "packs": packs},
        "kev": (kev.summary(kev_data) if kev_data else {"catalogVersion": None, "count": 0}),
        "config": app_cfg,
    }


@router.get("/config")
def get_config():
    return appconfig.load()


@router.post("/config")
def set_config(body: ConfigIn):
    cur = appconfig.save({
        "app_name": body.app_name,
        "poc_runner_image": body.poc_runner_image,
        "docker_timeout": body.docker_timeout,
        "poc_timeout": body.poc_timeout,
    })
    audit.record("config.update", app_name=cur.get("app_name"))
    return cur


# ── CISA KEV catalogue ───────────────────────────────────────────────────────


@router.get("/kev")
async def kev_list(q: str = "", limit: int = 200, offset: int = 0, ransomware: bool = False):
    try:
        data = await kev.get()
    except Exception as exc:
        raise HTTPException(502, f"KEV fetch failed: {exc}")
    rows = data.get("vulnerabilities", [])
    if ransomware:
        rows = [r for r in rows if r.get("knownRansomwareCampaignUse", "").lower() == "known"]
    if q:
        ql = q.lower()
        rows = [r for r in rows if ql in (
            r.get("cveID", "") + " " + r.get("vendorProject", "") + " " +
            r.get("product", "") + " " + r.get("vulnerabilityName", "")).lower()]
    rows = sorted(rows, key=lambda r: r.get("dateAdded", ""), reverse=True)
    total = len(rows)
    return {**kev.summary(data), "total": total,
            "vulnerabilities": rows[offset:offset + max(1, min(limit, 5000))]}


@router.post("/kev/update")
async def kev_update():
    try:
        data = await kev.update()
    except Exception as exc:
        raise HTTPException(502, f"KEV update failed: {exc}")
    audit.record("kev.update", version=data.get("catalogVersion"), count=data.get("count"))
    return kev.summary(data)


@router.get("/kev/{cve_id}")
async def kev_one(cve_id: str):
    data = await kev.get()
    for r in data.get("vulnerabilities", []):
        if r.get("cveID", "").upper() == cve_id.upper():
            return r
    raise HTTPException(404, "Not in the KEV catalogue.")


# ── Per-product log-file reference ───────────────────────────────────────────


@router.get("/logmap")
def logmap_all(cve_id: str = ""):
    if cve_id:
        return {"entries": logmap.by_cve(cve_id)}
    return {"entries": logmap.all_entries()}


@router.get("/logmap/kev")
async def logmap_kev(q: str = "", limit: int = 400):
    """Every distinct product in the KEV catalogue, with log-reference coverage."""
    try:
        data = await kev.get()
    except Exception as exc:
        raise HTTPException(502, f"KEV fetch failed: {exc}")
    rows = logmap.kev_products(data)
    if q:
        ql = q.lower()
        rows = [r for r in rows if ql in (r["vendor"] + " " + r["product"]).lower()]
    return {"total": len(rows), "products": rows[: max(1, min(limit, 1000))]}


@router.post("/logmap/generate")
async def logmap_generate(body: LogmapGenIn):
    try:
        entry = await logmap.generate_entry(body.vendor, body.product, body.cve, body.context)
    except LLMError as exc:
        raise HTTPException(502, str(exc))
    except Exception as exc:
        log.exception("logmap generate failed")
        raise HTTPException(500, f"Could not generate: {exc}")
    audit.record("logmap.generate", product=f"{body.vendor} {body.product}")
    return entry


# ── Generation ──────────────────────────────────────────────────────────────


@router.post("/generate")
async def generate(body: GenerateIn):
    cfg = llm_config.resolve()
    if not cfg:
        raise HTTPException(400, "No LLM is configured. Set a provider and API key in Settings.")
    cves = store.load_cves()
    cve = cves.get(body.cve_id)
    if not cve:
        raise HTTPException(404, "Unknown CVE")

    run_id = store.new_run_id()
    audit.record("generate.start", cve_id=body.cve_id, run_id=run_id, model=cfg.model)
    try:
        pack = await generate_pack(
            cfg,
            cve_id=body.cve_id,
            title=cve.get("title", ""),
            description=cve.get("description", ""),
            extra=body.feedback,
            max_tokens=settings.llm_max_tokens,
        )
    except LLMError as exc:
        audit.record("generate.error", cve_id=body.cve_id, run_id=run_id, error=str(exc))
        raise HTTPException(502, str(exc))
    except Exception as exc:  # pragma: no cover
        log.exception("generation failed")
        audit.record("generate.error", cve_id=body.cve_id, run_id=run_id, error=str(exc))
        raise HTTPException(500, "Generation failed unexpectedly.")

    record = store.save_pack(body.cve_id, run_id, pack)
    audit.record(
        "generate.ok",
        cve_id=body.cve_id,
        run_id=run_id,
        model=pack.get("_model", cfg.model),
        tokens=pack.get("_tokens"),
    )
    return record


def _capture_telemetry(cap: dict, base_pack: dict | None) -> str:
    """Format a captured attack into grounding text for the generator."""
    lines = cap.get("added_lines") or []
    poc = cap.get("poc") or {}
    parts = [f"Action performed against the target: {cap.get('action') or '(unknown)'}"]
    if poc.get("stdout"):
        parts.append("PoC stdout (excerpt):\n" + str(poc["stdout"])[-1500:])
    if cap.get("pcap"):
        parts.append("A network pcap of the attack traffic was also captured.")
    joined = "\n".join(lines[:400])[:12000] or "(no new log lines were emitted)"
    parts.append("Exact new log lines the target emitted during the attack:\n" + joined)
    if base_pack:
        parts.append(
            "Your CURRENT detection rules — refine them so they DO fire on the "
            "telemetry above, fixing any gap:\n"
            f"--- current Sigma ---\n{(base_pack.get('sigma') or '(none)')[:3000]}\n"
            f"--- current Suricata ---\n{(base_pack.get('suricata') or '(none)')[:1500]}"
        )
    return "\n\n".join(parts)


@router.post("/generate/from_capture")
async def generate_from_capture(body: GenerateFromCaptureIn):
    """Generate a detection pack grounded in a REAL captured attack: the lab's
    log lines (and pcap) from a PoC run are fed to the model so the Sigma/Suricata
    rules key on observed behaviour instead of being guessed from the CVE text."""
    cfg = llm_config.resolve()
    if not cfg:
        raise HTTPException(400, "No LLM is configured. Set a provider and API key in Settings.")
    cves = store.load_cves()
    cve = cves.get(body.cve_id)
    if not cve:
        raise HTTPException(404, "Unknown CVE")
    cap = store.get_capture(body.cve_id, body.capture_id)
    if not cap:
        raise HTTPException(404, "Unknown capture.")
    if not (cap.get("added_lines") or cap.get("pcap")):
        raise HTTPException(400, "This capture has no telemetry (no log lines or pcap) to ground a pack on.")
    # Base pack to refine: the named one, else the newest existing pack (if any).
    base_rec = None
    if body.base_run_id:
        base_rec = store.get_pack(body.cve_id, body.base_run_id)
    else:
        packs = store.list_packs(body.cve_id)
        if packs:
            base_rec = store.get_pack(body.cve_id, packs[0]["run_id"])
    base_pack = (base_rec or {}).get("pack")
    telemetry = _capture_telemetry(cap, base_pack)

    run_id = store.new_run_id()
    audit.record("generate.grounded.start", cve_id=body.cve_id, run_id=run_id,
                 capture_id=body.capture_id, model=cfg.model)
    try:
        pack = await generate_pack(
            cfg,
            cve_id=body.cve_id,
            title=cve.get("title", ""),
            description=cve.get("description", ""),
            extra=body.feedback,
            telemetry=telemetry,
            max_tokens=settings.llm_max_tokens,
        )
    except LLMError as exc:
        audit.record("generate.grounded.error", cve_id=body.cve_id, run_id=run_id, error=str(exc))
        raise HTTPException(502, str(exc))
    except Exception as exc:  # pragma: no cover
        log.exception("telemetry-grounded generation failed")
        audit.record("generate.grounded.error", cve_id=body.cve_id, run_id=run_id, error=str(exc))
        raise HTTPException(500, "Generation failed unexpectedly.")

    pack["_grounded_on"] = body.capture_id
    if base_rec:
        pack["_refined_from"] = base_rec.get("run_id")
    record = store.save_pack(body.cve_id, run_id, pack)
    audit.record("generate.grounded.ok", cve_id=body.cve_id, run_id=run_id,
                 grounded_on=body.capture_id, model=pack.get("_model", cfg.model))
    return record


@router.get("/packs/{cve_id}/{run_id}")
def get_pack(cve_id: str, run_id: str):
    rec = store.get_pack(cve_id, run_id)
    if not rec:
        raise HTTPException(404, "Unknown pack")
    rec["validations"] = store.list_validations(cve_id, run_id)
    return rec


@router.delete("/packs/{cve_id}/{run_id}")
def delete_pack(cve_id: str, run_id: str):
    """Delete a previously generated pack."""
    if not store.delete_pack(cve_id, run_id):
        raise HTTPException(404, "Unknown pack")
    audit.record("pack.delete", cve_id=cve_id, run_id=run_id)
    return {"ok": True, "cve_id": cve_id, "run_id": run_id}


# Fields of a stored pack the operator may edit in place (then re-test).
_EDITABLE_PACK_FIELDS = {
    "sigma", "suricata", "falco", "eventlog_guidance",
    "summary", "vuln_class", "affected", "attack_surface", "check_code",
}


@router.post("/pack/field")
def edit_pack_field(body: PackFieldIn):
    """Edit one field of a stored pack (e.g. tweak the Sigma rule), so the
    operator can refine a rule by hand and prove the edited version."""
    if body.field not in _EDITABLE_PACK_FIELDS:
        raise HTTPException(400, f"Field '{body.field}' is not editable.")
    rec = store.get_pack(body.cve_id, body.run_id)
    if not rec:
        raise HTTPException(404, "Unknown pack")
    pack = rec.get("pack") or {}
    if body.field == "check_code":
        check = dict(pack.get("check") or {})
        check["code"] = body.value
        pack["check"] = check
    else:
        pack[body.field] = body.value
    pack["_edited"] = True
    record = store.save_pack(body.cve_id, body.run_id, pack)
    audit.record("pack.edit", cve_id=body.cve_id, run_id=body.run_id, field=body.field)
    return record


def _section_current(pk: dict, section: str) -> str:
    if section == "check":
        return (pk.get("check") or {}).get("code", "")
    if section == "eventlog":
        return pk.get("eventlog_guidance", "")
    if section == "hunting":
        return "\n\n".join(f"@@ {q.get('platform','')}\n{q.get('query','')}"
                           for q in (pk.get("hunting_queries") or []))
    if section == "overview":
        return "\n".join(x for x in (pk.get("summary"), pk.get("vuln_class"),
                                     pk.get("affected"), pk.get("attack_surface")) if x)
    return pk.get(section, "")


@router.post("/pack/troubleshoot")
async def troubleshoot(body: TroubleshootIn):
    """Fix ONE failing element of a pack. The model is handed the element that did
    not work, the engine's error / test output, and the real captured telemetry,
    and must return a corrected element that loads and fires."""
    from ..llm.generate import SECTION_MARKERS
    if body.section not in SECTION_MARKERS:
        raise HTTPException(400, f"Cannot troubleshoot section '{body.section}'.")
    cfg = llm_config.resolve()
    if not cfg:
        raise HTTPException(400, "No LLM is configured.")
    cves = store.load_cves()
    cve = cves.get(body.cve_id)
    if not cve:
        raise HTTPException(404, "Unknown CVE")
    rec = store.get_pack(body.cve_id, body.run_id)
    if not rec:
        raise HTTPException(404, "Unknown pack")
    pk = rec.get("pack") or {}
    current = _section_current(pk, body.section)

    # Ground the fix in the real telemetry when there is a capture.
    cap = store.get_capture(body.cve_id, body.capture_id) if body.capture_id else None
    if not cap:
        caps = store.list_captures(body.cve_id)
        cap = caps[0] if caps else None
    tele = ""
    if cap and cap.get("added_lines"):
        tele = "\n".join(cap["added_lines"][:200])[:8000]

    fb_parts = [
        f"TROUBLESHOOT: the {body.section} element below did not work when tested "
        "against the real lab. Diagnose it from the error output and return a "
        "CORRECTED version that loads/validates cleanly and fires on the telemetry.",
        f"\nCurrent {body.section} (the one that failed):\n{current or '(empty)'}",
    ]
    if body.error.strip():
        fb_parts.append(f"\nEngine output / test result (why it is considered failing):\n{body.error.strip()[:4000]}")
    if tele:
        fb_parts.append(f"\nReal captured telemetry the detection must work against:\n{tele}")
    fb_parts.append("\nReturn only the corrected element in the required block format.")
    feedback = "\n".join(fb_parts)

    audit.record("pack.troubleshoot.start", cve_id=body.cve_id, run_id=body.run_id, section=body.section)
    try:
        fields = await generate_section(
            cfg, body.cve_id, body.section,
            title=cve.get("title", ""), description=cve.get("description", ""),
            extra=feedback,
        )
    except LLMError as exc:
        raise HTTPException(502, str(exc))
    except Exception:
        log.exception("troubleshoot failed")
        raise HTTPException(500, "Troubleshoot failed unexpectedly.")

    fields.pop("_model", None)
    fields.pop("_section", None)
    pk.update(fields)
    pk["_troubleshot"] = body.section
    record = store.save_pack(body.cve_id, body.run_id, pk)
    audit.record("pack.troubleshoot.ok", cve_id=body.cve_id, run_id=body.run_id, section=body.section)
    return {**record, "section": body.section}


# ── Validation (safe discovery check against a lab target) ───────────────────


@router.post("/validate")
async def validate(body: ValidateIn):
    rec = store.get_pack(body.cve_id, body.run_id)
    if not rec:
        raise HTTPException(404, "Unknown pack")
    script = store.check_script_path(body.cve_id, body.run_id)
    if not script.exists():
        raise HTTPException(400, "This pack has no discovery check script to run.")

    audit.record(
        "validate.start", cve_id=body.cve_id, run_id=body.run_id,
        host=body.host, port=body.port,
    )
    try:
        result = await run_check(str(script), body.host, body.port)
    except TargetRefused as exc:
        audit.record("validate.refused", cve_id=body.cve_id, host=body.host, reason=str(exc))
        raise HTTPException(400, str(exc))
    except Exception as exc:  # pragma: no cover
        log.exception("validation failed")
        audit.record("validate.error", cve_id=body.cve_id, error=str(exc))
        raise HTTPException(500, "The check could not be run.")

    saved = store.save_validation(body.cve_id, body.run_id, result)
    verdict = (result.get("verdict") or {})
    audit.record(
        "validate.ok", cve_id=body.cve_id, run_id=body.run_id,
        host=body.host, port=body.port,
        vulnerable=verdict.get("vulnerable"), timed_out=result.get("timed_out"),
    )
    return saved


# ── Settings ──────────────────────────────────────────────────────────────────


@router.get("/providers")
def providers():
    return {"providers": catalogue()}


@router.get("/settings/llm")
def get_llm_settings():
    return llm_config.public_view()


@router.post("/settings/llm")
def set_llm_settings(body: SettingsIn):
    try:
        llm_config.save(body.provider, body.model, body.base_url, body.effort, body.api_key)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    audit.record("settings.llm", provider=body.provider, model=body.model)
    return llm_config.public_view()


# ── Audit ─────────────────────────────────────────────────────────────────────


@router.get("/audit")
def get_audit(limit: int = 200):
    return {"entries": audit.tail(limit)}


@router.get("/health")
def health():
    cfg = llm_config.resolve()
    return {
        "ok": True,
        "app": settings.app_name,
        "llm_configured": bool(cfg),
        "llm_model": cfg.model if cfg else None,
    }
