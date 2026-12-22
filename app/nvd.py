"""NVD (National Vulnerability Database) integration.

Fetches CVE records from the NVD API 2.0 and distils them into a compact record
the UI can show: summary, CVSS, CWE, references, and the affected version ranges
parsed from the CPE configurations — including the *latest known vulnerable
version* (the highest version the data marks as affected).

The legacy per-year JSON data feeds were retired; the API 2.0 is the supported
source. ``scripts/update_nvd.py`` uses the same parser to snapshot a whole year
to ``data/nvd/<year>.json.gz``.

A single lookup needs no key. Set ``DETECT_NVD_API_KEY`` (env) to raise the rate
limit for the yearly updater.
"""

from __future__ import annotations

import logging
import re
from typing import Any

import httpx

from .config import settings

log = logging.getLogger(__name__)

API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


def looks_like_cve(value: str) -> bool:
    return bool(_CVE_RE.match((value or "").strip()))


def _collect_cpe(configurations: list[dict]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for cfg in configurations or []:
        for node in cfg.get("nodes", []):
            for cm in node.get("cpeMatch", []):
                if not cm.get("vulnerable", False):
                    continue
                crit = cm.get("criteria", "")
                parts = crit.split(":")
                vendor = parts[3] if len(parts) > 4 else ""
                product = parts[4] if len(parts) > 4 else ""
                base_ver = parts[5] if len(parts) > 5 else "*"
                out.append({
                    "cpe": crit,
                    "vendor": vendor,
                    "product": product,
                    "version": None if base_ver in ("*", "-") else base_ver,
                    "start_incl": cm.get("versionStartIncluding"),
                    "start_excl": cm.get("versionStartExcluding"),
                    "end_incl": cm.get("versionEndIncluding"),
                    "end_excl": cm.get("versionEndExcluding"),
                })
    return out


_DATE_RE = re.compile(r"^\d{4}[-/.]\d{1,2}[-/.]\d{1,2}$")


def _looks_like_version(v: str) -> bool:
    """A software version, not a date or a bare year."""
    v = str(v or "").strip()
    if not v or _DATE_RE.match(v):
        return False
    first = re.match(r"\d+", v)
    # Major components are small; 1990+ is almost always a year/date, not a version.
    return bool(first) and int(first.group()) < 1000


def _ver_tuple(v: str) -> tuple:
    return tuple(int(p) for p in re.findall(r"\d+", v)) or (0,)


def _latest_for(entries: list[dict[str, Any]]) -> str | None:
    """Highest affected version among some cpe matches, ignoring date-like values."""
    candidates: list[str] = []
    for c in entries:
        for key in ("end_incl", "end_excl", "version"):
            v = c.get(key)
            if v and _looks_like_version(str(v)):
                candidates.append(str(v))
    if not candidates:
        return None
    return max(candidates, key=_ver_tuple)


def _summarise_products(cpe: list[dict[str, Any]]) -> list[dict[str, str]]:
    """One human-readable affected-range line per vendor/product."""
    by: dict[tuple, dict] = {}
    for c in cpe:
        k = (c["vendor"], c["product"])
        rng = ""
        if c.get("start_incl"):
            rng += f">= {c['start_incl']} "
        elif c.get("start_excl"):
            rng += f"> {c['start_excl']} "
        if c.get("end_incl"):
            rng += f"<= {c['end_incl']}"
        elif c.get("end_excl"):
            rng += f"< {c['end_excl']}"
        elif c.get("version"):
            rng = f"= {c['version']}"
        entry = by.setdefault(k, {"vendor": c["vendor"], "product": c["product"], "ranges": set()})
        if rng.strip():
            entry["ranges"].add(rng.strip())
    rows = []
    for (vendor, product), e in by.items():
        entries = [c for c in cpe if (c["vendor"], c["product"]) == (vendor, product)]
        rows.append({
            "vendor": e["vendor"],
            "product": e["product"],
            "range": "; ".join(sorted(e["ranges"])) or "all versions",
            "latest": _latest_for(entries),
            "_count": len(entries),
        })
    return sorted(rows, key=lambda r: (-r["_count"], r["vendor"], r["product"]))


def _primary_latest(rows: list[dict[str, Any]], summary: str) -> str | None:
    """Latest vulnerable version of the primary product.

    The vulnerable component is normally the product named in the CVE summary;
    across many bundling products that is a far better signal than match count.
    """
    text = (summary or "").lower()
    # Prefer a product whose name actually appears in the summary.
    for r in rows:
        name = (r.get("product") or "").replace("_", " ").strip().lower()
        if name and len(name) >= 3 and name in text and r.get("latest"):
            return r["latest"]
    # Fall back to the product with the most version matches (rows are sorted so).
    for r in rows:
        if r.get("latest"):
            return r["latest"]
    return None


def distil(cve: dict[str, Any]) -> dict[str, Any]:
    """Turn a raw NVD `cve` object into the compact record the app stores."""
    descs = cve.get("descriptions", [])
    summary = next((d["value"] for d in descs if d.get("lang") == "en"), "")

    cvss = None
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if metrics.get(key):
            m = metrics[key][0]
            data = m.get("cvssData", {})
            cvss = {
                "score": data.get("baseScore"),
                "severity": (data.get("baseSeverity") or m.get("baseSeverity") or "").upper(),
                "vector": data.get("vectorString", ""),
                "version": data.get("version", ""),
            }
            break

    cwes = []
    for w in cve.get("weaknesses", []):
        for d in w.get("description", []):
            if d.get("value") and d["value"] not in cwes:
                cwes.append(d["value"])

    refs = [r.get("url") for r in cve.get("references", []) if r.get("url")][:12]
    cpe = _collect_cpe(cve.get("configurations", []))
    affected = _summarise_products(cpe)

    return {
        "cve_id": cve.get("id", ""),
        "published": cve.get("published", ""),
        "last_modified": cve.get("lastModified", ""),
        "status": cve.get("vulnStatus", ""),
        "summary": summary,
        "cvss": cvss,
        "cwe": cwes,
        "references": refs,
        "affected": affected,
        "latest_vulnerable_version": _primary_latest(affected, summary),
        "source": "nvd-api-2.0",
    }


async def fetch_cve(cve_id: str) -> dict[str, Any] | None:
    """Fetch and distil a single CVE. Returns None if NVD has no such id."""
    headers = {"User-Agent": "VulnDetection/0.1 (detection engineering lab)"}
    api_key = getattr(settings, "nvd_api_key", "") or ""
    if api_key:
        headers["apiKey"] = api_key
    async with httpx.AsyncClient(timeout=30.0, follow_redirects=False) as client:
        resp = await client.get(API, params={"cveId": cve_id.upper()}, headers=headers)
    if resp.status_code == 404:
        return None
    resp.raise_for_status()
    data = resp.json()
    vulns = data.get("vulnerabilities", [])
    if not vulns:
        return None
    return distil(vulns[0]["cve"])
