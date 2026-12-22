"""Seed CVE catalogue.

The catalogue ships empty: a fresh install starts with no CVEs, and the
operator adds the vulnerabilities they want detection content for from the UI
(``Add CVE``) or the CLI. ``store.seed_cves`` only ever *adds* missing entries,
so leaving this empty also means a CVE the operator deletes never reappears on
restart.

To ship example CVEs by default, add entries here keyed by CVE id, each a dict
with ``cve_id``, ``title``, ``description`` and ``tags``.
"""

from __future__ import annotations

SEED: dict[str, dict] = {}
