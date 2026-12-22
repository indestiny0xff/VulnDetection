#!/usr/bin/env python3
"""Update VulnDetection's local NVD snapshot.

The legacy per-year NVD data feeds were retired, so this pulls from the NVD
API 2.0 and writes one compact, distilled file per year:

    data/nvd/nvdcve-<year>.json.gz

Each entry is the same distilled record the app shows (summary, CVSS, CWE,
references, affected version ranges, latest known vulnerable version).

Usage:
    python3 scripts/update_nvd.py --year 2021
    python3 scripts/update_nvd.py --year 2024 --keyword-search log4j
    python3 scripts/update_nvd.py --cve CVE-2021-44228

Set an NVD API key (recommended for whole-year pulls) via DETECT_NVD_API_KEY to
raise the rate limit. Run from the project root.

Note: a full year is tens of thousands of CVEs and many minutes under the public
rate limit. Use --keyword-search or --cve to scope it, or run yearly pulls with
an API key. Re-running updates the file (merges new/changed entries).
"""

from __future__ import annotations

import argparse
import datetime as dt
import gzip
import json
import os
import pathlib
import sys
import time
import urllib.parse
import urllib.request

API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE = 2000  # NVD max resultsPerPage

# Make the project importable so we reuse the exact same distiller as the app.
ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / ".vendor"))
from app.nvd import distil  # noqa: E402


def _headers() -> dict[str, str]:
    h = {"User-Agent": "VulnDetection-updater/0.1"}
    key = os.environ.get("DETECT_NVD_API_KEY", "").strip()
    if key:
        h["apiKey"] = key
    return h


def _get(params: dict) -> dict:
    url = API + "?" + urllib.parse.urlencode(params)
    req = urllib.request.Request(url, headers=_headers())
    for attempt in range(5):
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:  # noqa: S310 (trusted host)
                return json.loads(resp.read().decode("utf-8"))
        except Exception as exc:  # rate limit / transient
            wait = 6 * (attempt + 1)
            print(f"  request failed ({exc}); retrying in {wait}s", file=sys.stderr)
            time.sleep(wait)
    raise SystemExit("NVD request failed repeatedly; try again later or set DETECT_NVD_API_KEY.")


def _rate_sleep() -> None:
    # Public limit: 5 req / 30s. With a key: 50 / 30s.
    time.sleep(0.8 if os.environ.get("DETECT_NVD_API_KEY") else 6.5)


def _out_file(year: int) -> pathlib.Path:
    d = ROOT / "data" / "nvd"
    d.mkdir(parents=True, exist_ok=True)
    return d / f"nvdcve-{year}.json.gz"


def _load(year: int) -> dict:
    f = _out_file(year)
    if f.exists():
        with gzip.open(f, "rt", encoding="utf-8") as fh:
            return json.load(fh)
    return {}


def _save(year: int, data: dict) -> None:
    f = _out_file(year)
    with gzip.open(f, "wt", encoding="utf-8") as fh:
        json.dump(data, fh)
    print(f"  wrote {len(data)} CVEs -> {f.relative_to(ROOT)}")


def pull(params: dict, year: int) -> None:
    store = _load(year)
    start = 0
    total = None
    added = 0
    while True:
        p = dict(params, startIndex=start, resultsPerPage=PAGE)
        data = _get(p)
        total = data.get("totalResults", 0)
        vulns = data.get("vulnerabilities", [])
        for v in vulns:
            rec = distil(v["cve"])
            store[rec["cve_id"]] = rec
            added += 1
        got = len(vulns)
        print(f"  {start + got}/{total}")
        start += got
        if got == 0 or start >= total:
            break
        _rate_sleep()
    _save(year, store)
    print(f"done: {added} entries processed for {year}")


def main() -> None:
    ap = argparse.ArgumentParser(description="Update the local NVD snapshot.")
    ap.add_argument("--year", type=int, help="Pull all CVEs published in this year.")
    ap.add_argument("--keyword-search", help="Restrict a year pull to a keyword (e.g. log4j).")
    ap.add_argument("--cve", help="Fetch a single CVE id instead of a year.")
    args = ap.parse_args()

    if args.cve:
        year = int(args.cve.split("-")[1])
        print(f"fetching {args.cve} …")
        data = _get({"cveId": args.cve.upper()})
        vulns = data.get("vulnerabilities", [])
        if not vulns:
            raise SystemExit("No such CVE in NVD.")
        store = _load(year)
        store[args.cve.upper()] = distil(vulns[0]["cve"])
        _save(year, store)
        return

    if not args.year:
        ap.error("give --year or --cve")
    y = args.year
    start = dt.datetime(y, 1, 1)
    end = dt.datetime(y, 12, 31, 23, 59, 59)
    params = {
        "pubStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000"),
        "pubEndDate": end.strftime("%Y-%m-%dT%H:%M:%S.000"),
    }
    if args.keyword_search:
        params["keywordSearch"] = args.keyword_search
    print(f"pulling NVD {y}" + (f" (keyword: {args.keyword_search})" if args.keyword_search else ""))
    pull(params, y)


if __name__ == "__main__":
    main()
