"""VulnDetection command-line interface.

Same engine as the web UI, without the server: every command calls the API
handlers in ``app/routes/api.py`` directly, so behaviour, storage under
``data/`` and the audit log are identical.

Run it through the launchers in the project root (they create the virtualenv on
first use):

    ./vulndetection.sh kev list --search fortinet        # Linux / macOS
    .\\vulndetection.ps1 kev list --search fortinet       # Windows PowerShell

or directly: ``python -m app.cli --help``.

The lab launcher and the PoC runner stay in the web UI, where the operator
reviews the compose file and the third-party code before anything runs.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import io
import json
import logging
import os
import pathlib
import sys
from dataclasses import dataclass
from typing import Any

PROG = "vulndetection"
ROOT = pathlib.Path(__file__).resolve().parent.parent

EXIT_OK, EXIT_ERROR, EXIT_NEGATIVE = 0, 1, 3

PACK_SECTIONS = ["overview", "sigma", "suricata", "falco", "hunting", "eventlog",
                 "check", "mitigations", "references"]


# ── Environment bootstrap (must run before app.config is imported) ────────────


def _bootstrap_env() -> None:
    """Make the CLI work from any directory: read the project's .env and keep
    data under the project unless DETECT_DATA_DIR says otherwise."""
    env_file = ROOT / ".env"
    if env_file.exists():
        for raw in env_file.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key, value = key.strip(), value.strip().strip('"').strip("'")
            if key and value:
                os.environ.setdefault(key, value)
    os.environ.setdefault("DETECT_DATA_DIR", str(ROOT / "data"))
    # Accept the providers' own variable names when DETECT_LLM_API_KEY is unset.
    if not os.environ.get("DETECT_LLM_API_KEY"):
        provider = os.environ.get("DETECT_LLM_PROVIDER", "anthropic").lower()
        fallback = {"anthropic": "ANTHROPIC_API_KEY", "openai": "OPENAI_API_KEY",
                    "openrouter": "OPENROUTER_API_KEY", "deepseek": "DEEPSEEK_API_KEY",
                    "moonshot": "MOONSHOT_API_KEY"}.get(provider)
        if fallback and os.environ.get(fallback):
            os.environ["DETECT_LLM_API_KEY"] = os.environ[fallback]


class CliError(Exception):
    """A user-facing error: printed without a traceback, exit code 1."""


@dataclass
class Out:
    """What a command returns. `data` is the JSON view, `rows`/`columns` the CSV
    (and table) view, `text` an optional hand-written text view."""

    data: Any
    rows: list[dict[str, Any]] | None = None
    columns: list[str] | None = None
    text: str | None = None
    exit_code: int = EXIT_OK


# ── Rendering ─────────────────────────────────────────────────────────────────


def _cell(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, (list, tuple)) and all(not isinstance(v, (dict, list)) for v in value):
        return ", ".join(str(v) for v in value)
    if isinstance(value, (dict, list, tuple)):
        return json.dumps(value, ensure_ascii=False)
    return str(value)


def _table(rows: list[dict[str, Any]], columns: list[str], width: int = 60) -> str:
    if not rows:
        return "(no results)"
    cells = [[_cell(r.get(c)).replace("\n", " ") for c in columns] for r in rows]
    cells = [[v if len(v) <= width else v[: width - 1] + "…" for v in row] for row in cells]
    sizes = [max(len(c), *(len(row[i]) for row in cells)) for i, c in enumerate(columns)]
    lines = ["  ".join(c.upper().ljust(sizes[i]) for i, c in enumerate(columns)).rstrip(),
             "  ".join("-" * s for s in sizes)]
    lines += ["  ".join(v.ljust(sizes[i]) for i, v in enumerate(row)).rstrip() for row in cells]
    return "\n".join(lines)


def _kv(data: dict[str, Any]) -> str:
    out = []
    for key, value in data.items():
        text = _cell(value)
        if "\n" in text:
            out.append(f"{key}:\n" + "\n".join("  " + ln for ln in text.splitlines()))
        else:
            out.append(f"{key}: {text}")
    return "\n".join(out)


def render(out: Out, fmt: str) -> str:
    if fmt == "json":
        return json.dumps(out.data, indent=2, ensure_ascii=False)
    if fmt == "csv":
        buf = io.StringIO()
        if out.rows is not None:
            columns = out.columns or sorted({k for r in out.rows for k in r})
            writer = csv.writer(buf, lineterminator="\n")
            writer.writerow(columns)
            for r in out.rows:
                writer.writerow([_cell(r.get(c)) for c in columns])
        else:
            writer = csv.writer(buf, lineterminator="\n")
            writer.writerow(["field", "value"])
            data = out.data if isinstance(out.data, dict) else {"value": out.data}
            for key, value in data.items():
                writer.writerow([key, _cell(value)])
        return buf.getvalue().rstrip("\n")
    if out.text is not None:
        return out.text
    if out.rows is not None:
        return _table(out.rows, out.columns or sorted({k for r in out.rows for k in r}))
    if isinstance(out.data, dict):
        return _kv(out.data)
    return _cell(out.data)


def emit(out: Out, args: argparse.Namespace) -> None:
    text = render(out, args.format)
    if args.output:
        path = pathlib.Path(args.output).expanduser()
        if path.parent and not path.parent.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text + "\n", encoding="utf-8", newline="\n")
        if not args.quiet:
            print(f"Wrote {args.format} output to {path}", file=sys.stderr)
    else:
        print(text)


def note(args: argparse.Namespace, message: str) -> None:
    """Progress line on stderr, so stdout stays clean for parsing."""
    if not args.quiet:
        print(message, file=sys.stderr)


# ── Shared helpers ────────────────────────────────────────────────────────────


def _api():
    from .routes import api
    return api


def _require_llm() -> None:
    from .llm import config as llm_config
    if not llm_config.resolve():
        raise CliError(
            "No LLM API key is configured. Set it in your environment, for example:\n"
            "  export DETECT_LLM_API_KEY=sk-ant-...        (Linux / macOS)\n"
            "  $env:DETECT_LLM_API_KEY = \"sk-ant-...\"      (PowerShell)\n"
            "ANTHROPIC_API_KEY is also accepted. Run 'vulndetection status' to check.")


async def _ensure_cve(cve_id: str, args: argparse.Namespace) -> dict[str, Any]:
    """Return the catalogue entry, importing it from NVD the first time."""
    from . import nvd, store
    cve_id = cve_id.strip()
    cves = store.load_cves()
    for key in (cve_id, cve_id.upper()):
        if key in cves:
            return cves[key]
    if not nvd.looks_like_cve(cve_id):
        raise CliError(f"'{cve_id}' is not in the catalogue and is not a CVE id. "
                       f"Add it first: {PROG} cve add --cve {cve_id} --title ... --description ...")
    note(args, f"{cve_id.upper()} is not in the catalogue yet, importing it from NVD...")
    return await _api().enrich_cve(cve_id.upper())


def _cve_key(entry: dict[str, Any], fallback: str) -> str:
    return entry.get("cve_id") or fallback


def _latest_run(cve_id: str, run_id: str) -> str:
    from . import store
    if run_id:
        return run_id
    packs = store.list_packs(cve_id)
    if not packs:
        raise CliError(f"No detection pack for {cve_id} yet. Generate one: {PROG} generate --cve {cve_id}")
    return packs[0]["run_id"]


def _read_text_arg(value: str, file: str) -> str:
    if file:
        try:
            return pathlib.Path(file).expanduser().read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            raise CliError(f"Could not read {file}: {exc}") from exc
    return value or ""


# ── status / providers / serve ────────────────────────────────────────────────


async def cmd_status(args: argparse.Namespace) -> Out:
    from . import detect_test
    from .config import settings
    from .llm import config as llm_config
    dash = _api().dashboard()
    view = llm_config.public_view()
    data = {
        "app": dash["app_name"],
        "data_dir": str(pathlib.Path(settings.data_dir).resolve()),
        "llm_configured": dash["llm"]["configured"],
        "llm_provider": dash["llm"]["provider"],
        "llm_model": dash["llm"]["model"],
        "llm_key_source": view.get("source"),
        "docker_available": dash["docker"]["available"],
        "suricata_available": bool(detect_test.suricata_bin()),
        "falco_available": bool(detect_test.falco_bin()),
        "cves": dash["counts"]["cves"],
        "packs": dash["counts"]["packs"],
        "kev_version": dash["kev"].get("catalogVersion"),
        "kev_count": dash["kev"].get("count"),
    }
    return Out(data)


async def cmd_providers(args: argparse.Namespace) -> Out:
    rows = [{"id": p["id"], "label": p["label"], "default_model": p["default_model"],
             "needs_key": p["needs_key"], "needs_base_url": p["custom_url"]}
            for p in _api().providers()["providers"]]
    return Out(rows, rows, ["id", "label", "default_model", "needs_key", "needs_base_url"])


async def cmd_audit(args: argparse.Namespace) -> Out:
    entries = _api().get_audit(args.limit)["entries"]
    rows = [{"ts": e.get("ts", "")[:19], "action": e.get("action", ""),
             "cve_id": e.get("cve_id", ""),
             "details": {k: v for k, v in e.items() if k not in ("ts", "action", "cve_id")}}
            for e in entries]
    return Out(entries, rows, ["ts", "action", "cve_id", "details"])


def cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn
    from .config import settings
    os.chdir(ROOT)
    uvicorn.run("app.main:app", host=args.host or settings.host, port=args.port or settings.port)
    return EXIT_OK


# ── CISA KEV ──────────────────────────────────────────────────────────────────

KEV_COLUMNS = ["cveID", "vendorProject", "product", "vulnerabilityName", "dateAdded",
               "dueDate", "knownRansomwareCampaignUse"]


async def _kev_data(args: argparse.Namespace) -> dict[str, Any]:
    from . import kev
    if not kev.load_cached():
        note(args, "No local KEV catalogue yet, downloading it from CISA...")
    try:
        return await kev.get()
    except Exception as exc:
        raise CliError(f"Could not fetch the KEV catalogue: {exc}") from exc


async def cmd_kev_list(args: argparse.Namespace) -> Out:
    data = await _kev_data(args)
    rows = data.get("vulnerabilities", [])
    if args.cve:
        wanted = {c.strip().upper() for part in args.cve for c in part.split(",") if c.strip()}
        rows = [r for r in rows if r.get("cveID", "").upper() in wanted]
    if args.vendor:
        rows = [r for r in rows if args.vendor.lower() in r.get("vendorProject", "").lower()]
    if args.product:
        rows = [r for r in rows if args.product.lower() in r.get("product", "").lower()]
    if args.ransomware:
        rows = [r for r in rows if r.get("knownRansomwareCampaignUse", "").lower() == "known"]
    if args.since:
        rows = [r for r in rows if r.get("dateAdded", "") >= args.since]
    if args.until:
        rows = [r for r in rows if r.get("dateAdded", "") <= args.until]
    if args.search:
        q = args.search.lower()
        rows = [r for r in rows if q in " ".join(
            str(r.get(k, "")) for k in ("cveID", "vendorProject", "product",
                                         "vulnerabilityName", "shortDescription")).lower()]
    rows = sorted(rows, key=lambda r: r.get("dateAdded", ""), reverse=True)
    total = len(rows)
    if args.limit > 0:
        rows = rows[: args.limit]
    note(args, f"KEV catalogue {data.get('catalogVersion', '?')}: {total} match(es), showing {len(rows)}.")
    columns = KEV_COLUMNS + (["shortDescription", "requiredAction", "cwes", "notes"]
                             if args.format == "csv" else [])
    return Out({"catalogVersion": data.get("catalogVersion"), "total": total,
                "vulnerabilities": rows}, rows, columns)


async def cmd_kev_show(args: argparse.Namespace) -> Out:
    data = await _kev_data(args)
    for r in data.get("vulnerabilities", []):
        if r.get("cveID", "").upper() == args.cve.upper():
            return Out(r)
    return Out({"cveID": args.cve.upper(), "in_kev": False},
               text=f"{args.cve.upper()} is not in the CISA KEV catalogue.", exit_code=EXIT_NEGATIVE)


async def cmd_kev_update(args: argparse.Namespace) -> Out:
    return Out(await _api().kev_update())


# ── CVE catalogue ─────────────────────────────────────────────────────────────


async def cmd_cve_list(args: argparse.Namespace) -> Out:
    rows = _api().list_cves()["cves"]
    if args.search:
        q = args.search.lower()
        rows = [r for r in rows if q in (r.get("cve_id", "") + " " + r.get("title", "") + " "
                                         + " ".join(r.get("tags", []))).lower()]
    table = [{"cve_id": r.get("cve_id"), "title": r.get("title"), "tags": r.get("tags", []),
              "cvss": ((r.get("nvd") or {}).get("cvss") or {}).get("score"),
              "packs": r.get("pack_count", 0), "source": r.get("source", "")} for r in rows]
    return Out(rows, table, ["cve_id", "title", "tags", "cvss", "packs", "source"])


async def cmd_cve_show(args: argparse.Namespace) -> Out:
    entry = await _ensure_cve(args.cve, args)
    full = _api().get_cve(_cve_key(entry, args.cve))
    nvd_rec = full.get("nvd") or {}
    flat = {
        "cve_id": full.get("cve_id"), "title": full.get("title"),
        "description": full.get("description"), "tags": full.get("tags", []),
        "cvss": (nvd_rec.get("cvss") or {}).get("score"),
        "severity": (nvd_rec.get("cvss") or {}).get("severity"),
        "cwe": nvd_rec.get("cwe", []),
        "latest_vulnerable_version": nvd_rec.get("latest_vulnerable_version"),
        "affected": [f"{a.get('vendor')}/{a.get('product')} {a.get('range')}"
                     for a in nvd_rec.get("affected", [])[:10]],
        "references": nvd_rec.get("references", []),
        "packs": [p["run_id"] for p in full.get("packs", [])],
    }
    return Out(full, text=_kv(flat))


async def cmd_cve_add(args: argparse.Namespace) -> Out:
    from . import nvd
    from .models import CVEIn
    api = _api()
    tags = [t.strip() for t in (args.tags or "").split(",") if t.strip()]
    entry: dict[str, Any] = {}
    if args.title or args.description or tags or not nvd.looks_like_cve(args.cve):
        entry = api.add_cve(CVEIn(cve_id=args.cve, title=args.title, description=args.description, tags=tags))
    if nvd.looks_like_cve(args.cve) and not args.no_nvd:
        note(args, "Fetching the NVD record...")
        entry = await api.enrich_cve(args.cve.upper())
    return Out(entry, text=f"Saved {entry.get('cve_id')}: {entry.get('title', '')}")


# ── Log-file reference ────────────────────────────────────────────────────────

LOG_COLUMNS = ["vendor", "product", "category", "versions", "cves", "log_path", "log_format",
               "signal", "source"]


def _log_rows(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for e in entries:
        base = {"vendor": e.get("vendor"), "product": e.get("product"),
                "category": e.get("category"), "versions": e.get("versions"),
                "cves": e.get("cves", []), "signal": e.get("signal"),
                "source": "generated" if e.get("generated") else "curated"}
        for log in e.get("logs") or [{}]:
            rows.append({**base, "log_path": log.get("path", ""), "log_format": log.get("format", "")})
    return rows


def _log_text(entries: list[dict[str, Any]]) -> str:
    blocks = []
    for e in entries:
        lines = [f"{e.get('vendor')} {e.get('product')}"
                 + ("  [AI-generated, verify]" if e.get("generated") else ""),
                 f"  Category : {e.get('category', '')}",
                 f"  Versions : {e.get('versions', '')}",
                 f"  CVEs     : {', '.join(e.get('cves', []))}",
                 "  Log files:"]
        for log in e.get("logs", []):
            lines.append(f"    - {log.get('path', '')}")
            lines.append(f"      format: {log.get('format', '')}")
        lines.append(f"  Signal   : {e.get('signal', '')}")
        blocks.append("\n".join(lines))
    return "\n\n".join(blocks) if blocks else "(no results)"


def _log_filter(args: argparse.Namespace) -> list[dict[str, Any]]:
    from . import logmap
    entries = logmap.all_entries()
    if getattr(args, "cve", ""):
        cve = args.cve.upper()
        entries = [e for e in entries if cve in [c.upper() for c in e.get("cves", [])]]
    if getattr(args, "vendor", ""):
        entries = [e for e in entries if args.vendor.lower() in e.get("vendor", "").lower()]
    if getattr(args, "product", ""):
        q = args.product.lower()
        entries = [e for e in entries if q in (e.get("vendor", "") + " " + e.get("product", "")).lower()]
    if getattr(args, "search", ""):
        q = args.search.lower()
        entries = [e for e in entries if q in json.dumps(e).lower()]
    return entries


async def cmd_logs_list(args: argparse.Namespace) -> Out:
    entries = _log_filter(args)
    table = [{"vendor": e.get("vendor"), "product": e.get("product"),
              "category": e.get("category"), "cves": e.get("cves", []),
              "source": "generated" if e.get("generated") else "curated"} for e in entries]
    if args.format == "csv":
        return Out(entries, _log_rows(entries), LOG_COLUMNS)
    return Out(entries, table, ["vendor", "product", "category", "cves", "source"])


async def cmd_logs_show(args: argparse.Namespace) -> Out:
    if not (args.product or args.cve):
        raise CliError("Give --product (for example --product tomcat) or --cve.")
    entries = _log_filter(args)
    if not entries and args.generate:
        if not (args.vendor and args.product):
            raise CliError("--generate needs both --vendor and --product.")
        entries = [await _logs_generate(args)]
    if not entries:
        target = args.product or args.cve
        return Out([], [], LOG_COLUMNS, exit_code=EXIT_NEGATIVE,
                   text=f"No log reference for '{target}'.\n"
                        f"List what exists:    {PROG} logs list\n"
                        f"Generate one (LLM):  {PROG} logs generate --vendor <vendor> --product <product>")
    return Out(entries, _log_rows(entries), LOG_COLUMNS, text=_log_text(entries))


async def _logs_generate(args: argparse.Namespace) -> dict[str, Any]:
    from .models import LogmapGenIn
    _require_llm()
    note(args, f"Generating a log reference for {args.vendor} {args.product}...")
    return await _api().logmap_generate(LogmapGenIn(
        vendor=args.vendor, product=args.product, cve=getattr(args, "cve", "") or "",
        context=getattr(args, "context", "") or ""))


async def cmd_logs_generate(args: argparse.Namespace) -> Out:
    entry = await _logs_generate(args)
    return Out(entry, _log_rows([entry]), LOG_COLUMNS, text=_log_text([entry]))


async def cmd_logs_coverage(args: argparse.Namespace) -> Out:
    from . import logmap
    rows = logmap.kev_products(await _kev_data(args))
    if args.search:
        q = args.search.lower()
        rows = [r for r in rows if q in (r["vendor"] + " " + r["product"]).lower()]
    if args.missing:
        rows = [r for r in rows if r["coverage"] == "none"]
    if args.limit > 0:
        rows = rows[: args.limit]
    table = [{"vendor": r["vendor"], "product": r["product"], "kev_cves": r["count"],
              "coverage": r["coverage"], "sample_cve": r["sample_cve"]} for r in rows]
    return Out(rows, table, ["vendor", "product", "kev_cves", "coverage", "sample_cve"])


# ── Detection packs ───────────────────────────────────────────────────────────


def _pack_section(pack: dict[str, Any], section: str) -> tuple[Any, str]:
    """(JSON value, text view) of one section of a pack."""
    check = pack.get("check") or {}
    if section == "overview":
        value = {k: pack.get(k, "") for k in ("summary", "vuln_class", "affected", "attack_surface")}
        return value, _kv(value)
    if section in ("sigma", "suricata", "falco"):
        return pack.get(section, ""), pack.get(section, "")
    if section == "hunting":
        queries = pack.get("hunting_queries", [])
        return queries, "\n\n".join(f"## {q.get('platform')}\n{q.get('query')}" for q in queries)
    if section == "eventlog":
        return pack.get("eventlog_guidance", ""), pack.get("eventlog_guidance", "")
    if section == "check":
        return check, check.get("code", "")
    items = pack.get(section, [])
    return items, "\n".join(f"- {i}" for i in items)


def _pack_text(record: dict[str, Any]) -> str:
    pack = record.get("pack", {})
    head = [f"CVE     : {record.get('cve_id')}", f"Run     : {record.get('run_id')}",
            f"Created : {record.get('created_at')}", f"Model   : {pack.get('_model', '')}"]
    if pack.get("_truncated"):
        head.append("WARNING : the model hit its output limit, the pack may be incomplete.")
    parts = ["\n".join(head)]
    for section in PACK_SECTIONS:
        _, text = _pack_section(pack, section)
        if section == "check" and (pack.get("check") or {}).get("notes"):
            text = f"# Notes: {pack['check']['notes']}\n\n{text}"
        parts.append(f"===== {section.upper()} =====\n{text or '(empty)'}")
    return "\n\n".join(parts)


def _pack_rows(record: dict[str, Any]) -> list[dict[str, Any]]:
    pack = record.get("pack", {})
    return [{"cve_id": record.get("cve_id"), "run_id": record.get("run_id"),
             "section": s, "content": _pack_section(pack, s)[1]} for s in PACK_SECTIONS]


async def cmd_generate(args: argparse.Namespace) -> Out:
    from .models import GenerateIn, GenerateSectionIn
    _require_llm()
    entry = await _ensure_cve(args.cve, args)
    cve_id = _cve_key(entry, args.cve)
    feedback = _read_text_arg(args.feedback, args.feedback_file)
    api = _api()
    if args.section:
        note(args, f"Generating the '{args.section}' section for {cve_id}...")
        record = await api.generate_one(GenerateSectionIn(
            cve_id=cve_id, section=args.section, run_id=args.run or "", feedback=feedback))
    else:
        note(args, f"Generating the full detection pack for {cve_id} (this can take a few minutes)...")
        record = await api.generate(GenerateIn(cve_id=cve_id, feedback=feedback))
    note(args, f"Saved pack {record['run_id']}. Show it again: {PROG} pack show --cve {cve_id}")
    if args.section:
        value, text = _pack_section(record["pack"], args.section)
        return Out(record, [{"cve_id": cve_id, "run_id": record["run_id"],
                             "section": args.section, "content": text}],
                   ["cve_id", "run_id", "section", "content"], text=text)
    return Out(record, _pack_rows(record), ["cve_id", "run_id", "section", "content"],
               text=_pack_text(record))


async def cmd_pack_list(args: argparse.Namespace) -> Out:
    from . import store
    if args.cve:
        ids = [args.cve]
    else:
        ids = sorted(store.load_cves())
    rows = []
    for cve_id in ids:
        for p in store.list_packs(cve_id):
            rows.append({"cve_id": cve_id, **p})
    return Out(rows, rows, ["cve_id", "run_id", "created_at", "vuln_class", "model"])


async def cmd_pack_show(args: argparse.Namespace) -> Out:
    run_id = _latest_run(args.cve, args.run)
    record = _api().get_pack(args.cve, run_id)
    if args.section:
        value, text = _pack_section(record["pack"], args.section)
        return Out(value, [{"cve_id": args.cve, "run_id": run_id, "section": args.section,
                            "content": text}], ["cve_id", "run_id", "section", "content"], text=text)
    return Out(record, _pack_rows(record), ["cve_id", "run_id", "section", "content"],
               text=_pack_text(record))


# ── Proving: discovery check and rule tests ───────────────────────────────────


async def cmd_check(args: argparse.Namespace) -> Out:
    from .models import ValidateIn
    run_id = _latest_run(args.cve, args.run)
    note(args, f"Running the discovery check of pack {run_id} against {args.host}:{args.port} "
               "(lab targets only)...")
    saved = await _api().validate(ValidateIn(cve_id=args.cve, run_id=run_id, host=args.host, port=args.port))
    result = saved["result"]
    verdict = result.get("verdict") or {}
    flat = {"cve_id": args.cve, "run_id": run_id, "target": f"{args.host}:{args.port}",
            "vulnerable": verdict.get("vulnerable"), "confidence": verdict.get("confidence"),
            "evidence": verdict.get("evidence"), "timed_out": result.get("timed_out"),
            "exit_code": result.get("exit_code"), "validation_id": saved.get("validation_id")}
    text = _kv(flat)
    if not verdict:
        text += "\n\nThe check printed no JSON verdict.\nstdout: " + (result.get("stdout") or "(empty)") \
                + "\nstderr: " + (result.get("stderr") or "(empty)")
    code = EXIT_OK if verdict.get("vulnerable") is True else EXIT_NEGATIVE
    return Out(saved, [flat], list(flat), text=text, exit_code=code)


async def cmd_test(args: argparse.Namespace) -> Out:
    from .models import RuleTestIn
    api = _api()
    run_id = _latest_run(args.cve, args.run)
    body = RuleTestIn(cve_id=args.cve, run_id=run_id, capture_id=args.capture or "")
    if args.engine == "sigma":
        res = await api.test_sigma(body)
        r = res["result"]
        if not r.get("ok"):
            raise CliError(r.get("error", "The Sigma rule could not be evaluated."))
        flat = {"engine": "sigma", "cve_id": args.cve, "run_id": run_id,
                "capture_id": res.get("capture_id"), "rule": r.get("title"),
                "fired": r.get("matched"), "match_count": r.get("match_count"),
                "lines_tested": r.get("lines_tested"), "condition": r.get("condition")}
        text = _kv(flat)
        if r.get("matched_lines"):
            text += "\n\nMatched lines:\n" + "\n".join("  " + ln for ln in r["matched_lines"])
        return Out(res, [flat], list(flat), text=text,
                   exit_code=EXIT_OK if r.get("matched") else EXIT_NEGATIVE)
    if args.engine == "suricata":
        res = await api.test_suricata(body)
        val, scan = res["validate"], res["scan"]
        flat = {"engine": "suricata", "cve_id": args.cve, "run_id": run_id,
                "capture_id": res.get("capture_id"), "engine_available": val.get("available"),
                "rule_valid": val.get("valid"), "replayed": scan.get("ran"),
                "fired": scan.get("fired"), "alert_count": scan.get("alert_count"),
                "note": val.get("note") or scan.get("note") or ""}
        text = _kv(flat)
        if val.get("valid") is False:
            text += "\n\nSuricata output:\n" + (val.get("output") or "")
        for a in scan.get("alerts", []):
            text += f"\n  alert sid={a.get('sid')} {a.get('signature')}"
        ok = bool(val.get("valid")) and (scan.get("fired") or not scan.get("ran"))
        return Out(res, [flat], list(flat), text=text, exit_code=EXIT_OK if ok else EXIT_NEGATIVE)
    res = await api.test_falco(body)
    val = res["validate"]
    flat = {"engine": "falco", "cve_id": args.cve, "run_id": run_id,
            "engine_available": val.get("available"), "rule_valid": val.get("valid"),
            "note": val.get("note", "")}
    text = _kv(flat) + (("\n\nFalco output:\n" + val["output"]) if val.get("output") else "")
    return Out(res, [flat], list(flat), text=text,
               exit_code=EXIT_OK if val.get("valid") else EXIT_NEGATIVE)


async def cmd_captures(args: argparse.Namespace) -> Out:
    from . import store
    caps = store.list_captures(args.cve)
    rows = [{"capture_id": c.get("capture_id"), "created_at": (c.get("created_at") or "")[:19],
             "run_id": c.get("run_id"), "lab_id": c.get("lab_id"), "action": c.get("action"),
             "new_log_lines": len(c.get("added_lines") or []), "pcap": bool(c.get("pcap"))}
            for c in caps]
    if args.capture:
        cap = store.get_capture(args.cve, args.capture)
        if not cap:
            raise CliError("Unknown capture id.")
        lines = cap.get("added_lines") or []
        return Out(cap, [{"line": ln} for ln in lines], ["line"], text="\n".join(lines) or "(no new log lines)")
    return Out(caps, rows, ["capture_id", "created_at", "run_id", "lab_id", "action",
                            "new_log_lines", "pcap"])


async def cmd_ask(args: argparse.Namespace) -> Out:
    from . import store
    from .models import AssistantIn, ChatMsg
    _require_llm()
    question = " ".join(args.question).strip() or _read_text_arg("", args.question_file).strip()
    if not question:
        raise CliError("Give a question, for example: vulndetection ask --cve CVE-2021-44228 "
                       "\"Which log source does the Sigma rule need?\"")
    cve_id, run_id = args.cve or "", ""
    if cve_id:
        entry = await _ensure_cve(cve_id, args)
        cve_id = _cve_key(entry, cve_id)
        packs = store.list_packs(cve_id)
        run_id = args.run or (packs[0]["run_id"] if packs else "")
    res = await _api().assistant(AssistantIn(cve_id=cve_id, run_id=run_id,
                                             messages=[ChatMsg(role="user", content=question)]))
    return Out({"cve_id": cve_id, "run_id": run_id, "question": question, "reply": res["reply"]},
               text=res["reply"])


# ── Argument parser ───────────────────────────────────────────────────────────

EPILOG = f"""\
examples:
  {PROG} status
  {PROG} kev list --search ivanti --since 2026-01-01
  {PROG} kev show --cve CVE-2021-44228 --format json
  {PROG} logs show --product tomcat
  {PROG} generate --cve CVE-2021-44228
  {PROG} pack show --cve CVE-2021-44228 --section sigma -o log4shell.yml
  {PROG} check --cve CVE-2021-44228 --host 127.0.0.1 --port 8983
  {PROG} test sigma --cve CVE-2021-44228
  {PROG} kev list --ransomware --format csv --output kev-ransomware.csv

API key (never passed as an argument, so it stays out of your shell history):
  Linux / macOS :  export DETECT_LLM_API_KEY=sk-ant-...
  PowerShell    :  $env:DETECT_LLM_API_KEY = "sk-ant-..."
  ANTHROPIC_API_KEY is also read when DETECT_LLM_API_KEY is not set.

exit codes: 0 success, 1 error, 2 bad arguments,
            3 negative result (rule did not fire, target not detected, no match)

Run '{PROG} <command> --help' for the options of one command.
"""


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    g = common.add_argument_group("output")
    g.add_argument("-f", "--format", choices=["text", "json", "csv"], default="text",
                   help="output format (default: text)")
    g.add_argument("-o", "--output", metavar="FILE", default="",
                   help="write the result to FILE instead of the terminal")
    g.add_argument("-q", "--quiet", action="store_true", help="no progress messages on stderr")
    g = common.add_argument_group("LLM (override the environment for this run)")
    g.add_argument("--provider", default="", help="LLM provider id (see 'providers')")
    g.add_argument("--model", default="", help="model id")
    g.add_argument("--effort", default="", choices=["", "low", "medium", "high", "xhigh", "max"],
                   help="reasoning effort")

    parser = argparse.ArgumentParser(
        prog=PROG, description="VulnDetection: generate detection content for a CVE with an LLM, "
                               "then prove it against real lab telemetry.",
        epilog=EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", metavar="<command>")

    def add(parent, name, func, help_text, **kw):
        p = parent.add_parser(name, parents=[common], help=help_text, description=help_text,
                              formatter_class=argparse.RawDescriptionHelpFormatter, **kw)
        p.set_defaults(func=func)
        return p

    def group(name, help_text):
        p = sub.add_parser(name, help=help_text, description=help_text)
        s = p.add_subparsers(dest="subcommand", metavar="<action>")
        p.set_defaults(_group=p)
        return s

    add(sub, "status", cmd_status, "show configuration: API key, Docker, engines, data folder")
    add(sub, "providers", cmd_providers, "list the supported LLM providers")

    # kev
    kev = group("kev", "browse the CISA Known Exploited Vulnerabilities catalogue")
    p = add(kev, "list", cmd_kev_list, "list / filter KEV entries (newest first)")
    p.add_argument("-s", "--search", default="", help="text to find in id, vendor, product, name, description")
    p.add_argument("--cve", action="append", default=[], metavar="CVE",
                   help="only these CVE ids (repeat the option or separate with commas)")
    p.add_argument("--vendor", default="", help="vendor contains this text")
    p.add_argument("--product", default="", help="product contains this text")
    p.add_argument("--ransomware", action="store_true", help="only entries with known ransomware use")
    p.add_argument("--since", default="", metavar="YYYY-MM-DD", help="added to KEV on or after this date")
    p.add_argument("--until", default="", metavar="YYYY-MM-DD", help="added to KEV on or before this date")
    p.add_argument("-n", "--limit", type=int, default=50, help="max rows, 0 for all (default: 50)")
    p = add(kev, "show", cmd_kev_show, "show the KEV entry of one CVE")
    p.add_argument("--cve", required=True, help="CVE id, for example CVE-2021-44228")
    add(kev, "update", cmd_kev_update, "download the latest KEV catalogue from CISA")

    # cve
    cve = group("cve", "manage the local CVE catalogue (enriched from NVD)")
    p = add(cve, "list", cmd_cve_list, "list the CVEs in the local catalogue")
    p.add_argument("-s", "--search", default="", help="text to find in id, title or tags")
    p = add(cve, "show", cmd_cve_show, "show one CVE (imported from NVD if it is new)")
    p.add_argument("--cve", required=True, help="CVE id")
    p = add(cve, "add", cmd_cve_add, "add or update a CVE; real CVE ids are filled in from NVD")
    p.add_argument("--cve", required=True, help="CVE id, or your own identifier")
    p.add_argument("--title", default="", help="short title")
    p.add_argument("--description", default="", help="what the vulnerability is")
    p.add_argument("--tags", default="", help="comma-separated tags")
    p.add_argument("--no-nvd", action="store_true", help="do not query NVD")

    # logs
    logs = group("logs", "per-product log-file reference: where a product logs and what to hunt for")
    p = add(logs, "show", cmd_logs_show, "show the log files and hunting signal of a product")
    p.add_argument("--product", default="", help="product name (or part of it), for example tomcat")
    p.add_argument("--vendor", default="", help="vendor name (or part of it)")
    p.add_argument("--cve", default="", help="show the products documented for this CVE")
    p.add_argument("--generate", action="store_true",
                   help="if nothing is documented, generate it with the LLM (needs --vendor and --product)")
    p = add(logs, "list", cmd_logs_list, "list every documented product")
    p.add_argument("-s", "--search", default="", help="text to find anywhere in an entry")
    p.add_argument("--vendor", default="", help="vendor contains this text")
    p.add_argument("--product", default="", help="product contains this text")
    p.add_argument("--cve", default="", help="only products documented for this CVE")
    p = add(logs, "generate", cmd_logs_generate, "generate and cache a log reference with the LLM")
    p.add_argument("--vendor", required=True, help="vendor name")
    p.add_argument("--product", required=True, help="product name")
    p.add_argument("--cve", default="", help="an example CVE for this product")
    p.add_argument("--context", default="", help="extra context for the model")
    p = add(logs, "coverage", cmd_logs_coverage, "KEV products and whether a log reference exists for each")
    p.add_argument("-s", "--search", default="", help="vendor or product contains this text")
    p.add_argument("--missing", action="store_true", help="only products without a log reference")
    p.add_argument("-n", "--limit", type=int, default=50, help="max rows, 0 for all (default: 50)")

    # generate
    p = add(sub, "generate", cmd_generate,
            "generate a detection pack for a CVE (Sigma, Suricata, Falco, hunting queries, "
            "event-log guidance, discovery check, mitigations)")
    p.add_argument("--cve", required=True, help="CVE id (imported from NVD if it is new)")
    p.add_argument("--section", choices=PACK_SECTIONS, default="",
                   help="generate only this part instead of the whole pack")
    p.add_argument("--run", default="", help="with --section: update this pack instead of creating one")
    p.add_argument("--feedback", default="", help="notes for the model, for example what a test showed")
    p.add_argument("--feedback-file", default="", metavar="FILE", help="read the feedback from FILE")

    # pack
    pack = group("pack", "read the detection packs already generated")
    p = add(pack, "list", cmd_pack_list, "list saved packs")
    p.add_argument("--cve", default="", help="only this CVE (default: all)")
    p = add(pack, "show", cmd_pack_show, "print a pack, or one section of it")
    p.add_argument("--cve", required=True, help="CVE id")
    p.add_argument("--run", default="", help="pack run id (default: the most recent)")
    p.add_argument("--section", choices=PACK_SECTIONS, default="",
                   help="print only this part, raw (ready to save with -o)")

    # check
    p = add(sub, "check", cmd_check,
            "run the pack's non-intrusive discovery check against a lab target "
            "(loopback / private addresses only)")
    p.add_argument("--cve", required=True, help="CVE id")
    p.add_argument("--run", default="", help="pack run id (default: the most recent)")
    p.add_argument("--host", default="127.0.0.1", help="lab host (default: 127.0.0.1)")
    p.add_argument("--port", type=int, required=True, help="lab port")

    # test
    p = add(sub, "test", cmd_test,
            "prove a generated rule against the telemetry captured from the lab in the web UI")
    p.add_argument("engine", choices=["sigma", "suricata", "falco"], help="which rule to test")
    p.add_argument("--cve", required=True, help="CVE id")
    p.add_argument("--run", default="", help="pack run id (default: the most recent)")
    p.add_argument("--capture", default="", help="capture id (default: the most recent)")

    p = add(sub, "captures", cmd_captures, "list the lab captures of a CVE, or print one capture's log lines")
    p.add_argument("--cve", required=True, help="CVE id")
    p.add_argument("--capture", default="", help="print the new log lines of this capture")

    # ask
    p = add(sub, "ask", cmd_ask, "ask the detection-engineering assistant a question")
    p.add_argument("question", nargs="*", help="the question (quote it)")
    p.add_argument("--cve", default="", help="give the assistant this CVE (and its latest pack) as context")
    p.add_argument("--run", default="", help="pack run id to use as context")
    p.add_argument("--question-file", default="", metavar="FILE", help="read the question from FILE")

    p = add(sub, "audit", cmd_audit, "show the audit log (most recent first)")
    p.add_argument("-n", "--limit", type=int, default=50, help="max entries (default: 50)")

    p = sub.add_parser("serve", help="start the web UI (http://127.0.0.1:8700)",
                       description="start the web UI")
    p.add_argument("--host", default="", help="bind address (default: 127.0.0.1)")
    p.add_argument("--port", type=int, default=0, help="port (default: 8700)")
    p.set_defaults(func=cmd_serve, sync=True)
    return parser


# ── Entry point ───────────────────────────────────────────────────────────────


def _startup(args: argparse.Namespace) -> None:
    from . import store
    from .config import settings
    from .cve import SEED
    from .llm import config as llm_config

    if getattr(args, "provider", ""):
        settings.llm_provider = args.provider
    if getattr(args, "model", ""):
        settings.llm_model = args.model
    if getattr(args, "effort", ""):
        settings.llm_effort = args.effort
    pathlib.Path(settings.data_dir).mkdir(parents=True, exist_ok=True)
    # An API key in the environment wins; otherwise use the one saved from the UI.
    explicit = bool(settings.llm_api_key) or bool(getattr(args, "provider", ""))
    if not explicit:
        llm_config.load_file()
    store.seed_cves(SEED)


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        (getattr(args, "_group", None) or parser).print_help()
        return 2

    _bootstrap_env()
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(name)s %(message)s")

    from fastapi import HTTPException
    try:
        if getattr(args, "sync", False):
            return args.func(args)
        _startup(args)
        out = asyncio.run(args.func(args))
        emit(out, args)
        return out.exit_code
    except CliError as exc:
        print(f"error: {exc}", file=sys.stderr)
    except HTTPException as exc:
        print(f"error: {exc.detail}", file=sys.stderr)
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
    return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
