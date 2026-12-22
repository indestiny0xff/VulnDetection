"""Seed CVE catalogue.

A small set of well-known, internet-exposed RCE vulnerabilities to start with,
plus two editable placeholders for the targets the operator asked to focus on.
Everything here is public, non-weaponized reference data; the operator can add,
edit or remove entries from the UI. Descriptions are deliberately high level —
the LLM fills in detection detail at generation time.
"""

from __future__ import annotations

SEED: dict[str, dict] = {
    "CVE-2021-44228": {
        "cve_id": "CVE-2021-44228",
        "title": "Log4Shell - Apache Log4j2 JNDI RCE",
        "description": (
            "Unauthenticated remote code execution via JNDI lookups in Apache "
            "Log4j 2 (<2.15.0). A crafted string logged by the application "
            "triggers an outbound LDAP/RMI lookup that loads a remote class. "
            "Extremely widely exposed on internet-facing Java services."
        ),
        "tags": ["rce", "java", "log4j", "internet-exposed"],
    },
    "CVE-2022-22965": {
        "cve_id": "CVE-2022-22965",
        "title": "Spring4Shell - Spring Framework RCE",
        "description": (
            "RCE in Spring MVC/WebFlux apps running on Tomcat via data binding to "
            "class loader properties (JDK 9+). Lets an attacker write a JSP web "
            "shell. Affects spring-beans and common Spring Boot deployments."
        ),
        "tags": ["rce", "java", "spring", "internet-exposed"],
    },
    "CVE-2017-5638": {
        "cve_id": "CVE-2017-5638",
        "title": "Apache Struts 2 - Jakarta Multipart OGNL RCE",
        "description": (
            "RCE via a crafted Content-Type header evaluated as an OGNL "
            "expression in the Jakarta Multipart parser. One of the most abused "
            "internet-exposed RCEs historically."
        ),
        "tags": ["rce", "java", "struts", "internet-exposed"],
    },
    "CVE-2023-34362": {
        "cve_id": "CVE-2023-34362",
        "title": "MOVEit Transfer - SQL injection to RCE",
        "description": (
            "SQL injection in Progress MOVEit Transfer leading to remote code "
            "execution and web shell deployment (human2.aspx). Exploited at scale "
            "against internet-exposed file transfer portals."
        ),
        "tags": ["rce", "sqli", "file-transfer", "internet-exposed"],
    },
    # ── Operator focus targets (fill in the details, then generate) ──────────
    "NEMESIS": {
        "cve_id": "NEMESIS",
        "title": "Nemesis (operator target - fill in details)",
        "description": (
            "PLACEHOLDER. Edit this entry with the real product name, version "
            "range, CVE id and a short description of the RCE on the "
            "internet-exposed 'Nemesis' service you want detection content for. "
            "The generator produces a non-intrusive discovery check, not an "
            "exploit."
        ),
        "tags": ["rce", "operator-target", "needs-details"],
    },
    "REACT-TO-SHELL": {
        "cve_id": "REACT-TO-SHELL",
        "title": "React-to-Shell (operator target - fill in details)",
        "description": (
            "PLACEHOLDER. Edit this entry with the real product/CVE and a short "
            "description of the 'react to shell' RCE chain you want detection "
            "content for. The generator will fingerprint the exposed service "
            "non-intrusively; it will not deliver a shell."
        ),
        "tags": ["rce", "operator-target", "needs-details"],
    },
}
