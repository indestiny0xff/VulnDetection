"""Prove the generated rules — don't trust them.

Two light engines run the LLM-generated detection against the REAL telemetry a
PoC/probe produced in the lab:

- Sigma: parse the generated rule with pySigma (pure Python) and evaluate its
  detection logic against the captured log lines — does it actually fire, and on
  which lines?
- Suricata: use the `suricata` binary to (a) validate the generated rule loads,
  and (b) if a pcap of the attack was captured, replay it and report the alerts.

No ELK, no heavy stack: the lab's own logs are the event source; the engines run
offline against captured data.
"""

from __future__ import annotations

import json
import logging
import re
import shutil
import subprocess
import tempfile
import uuid
from pathlib import Path
from typing import Any

from .config import settings
from .store import _root

log = logging.getLogger(__name__)


def _docker_bin() -> str | None:
    return shutil.which("docker")


def _engine_workdir(prefix: str) -> Path:
    """A work dir under the app data root — a location already shared with Docker
    Desktop (the lab/PoC mounts live here too), so `docker run -v` sees it on a
    native/desktop install, unlike a random system temp dir. Always ABSOLUTE:
    a relative path is rejected by `docker -v` as a named-volume reference."""
    d = (_root() / "enginework" / f"{prefix}-{uuid.uuid4().hex[:10]}").resolve()
    d.mkdir(parents=True, exist_ok=True)
    return d


def _mnt(p: Path) -> str:
    """Host path formatted for `docker run -v`: absolute, forward slashes
    (Docker Desktop rejects the backslashes in a Windows path here)."""
    return str(p).replace("\\", "/")


# ── Sigma ─────────────────────────────────────────────────────────────────────

def _event_from_line(line: str) -> dict[str, str]:
    """Best-effort structured view of a log line: key=value pairs + the raw text."""
    ev: dict[str, str] = {}
    for m in re.finditer(r'([A-Za-z0-9_.]+)=("[^"]*"|\{[^}]*\}|\S+)', line):
        ev[m.group(1).lower()] = m.group(2).strip('"')
    return ev


def _item_matches(field, modifiers, values, line: str, event: dict[str, str]) -> bool:
    # NOTE: pySigma folds |contains / |startswith / |endswith into the value as
    # Sigma wildcards (* and ?) and clears the modifier, so wildcard matching
    # covers those cases. Only |re arrives as an explicit modifier.
    mods = {m.__name__ for m in (modifiers or [])}
    is_re = "SigmaRegularExpressionModifier" in mods or "SigmaReModifier" in mods
    low = line.lower()
    targets = []
    if field:
        fv = event.get(str(field).lower())
        if fv is not None:
            targets.append(fv.lower())   # the parsed field value
        targets.append(low)              # unstructured fallback (noisy app logs)
    else:
        targets.append(low)              # keyword — full text
    for raw in values:
        v = str(raw)
        vl = v.lower()
        for t in targets:
            if is_re:
                try:
                    if re.search(v, t, re.I):
                        return True
                except re.error:
                    pass
                continue
            if "*" in v or "?" in v:     # Sigma wildcard pattern → regex
                pat = re.escape(v).replace(r"\*", ".*").replace(r"\?", ".")
                try:
                    if re.search(pat, t, re.I):
                        return True
                except re.error:
                    pass
                continue
            if field is None:            # keyword: full-text contains
                if vl in t:
                    return True
            else:                        # equals, with contains fallback
                if t == vl or vl in t:
                    return True
    return False


def _detection_matches(det, line: str, event: dict[str, str]) -> bool:
    # All detection items are AND; each item's values are OR.
    for it in det.detection_items:
        vals = [v.to_plain() if hasattr(v, "to_plain") else v for v in (getattr(it, "value", []) or [])]
        vals = [x for x in vals if x is not None]
        if not vals:
            continue
        if not _item_matches(getattr(it, "field", None), getattr(it, "modifiers", []), vals, line, event):
            return False
    return True


def _eval_condition(cond: str, results: dict[str, bool]) -> bool:
    names = list(results.keys())
    expr = " " + cond.strip() + " "

    def agg(count_needed_all: bool, pattern: str) -> str:
        if pattern == "them":
            sel = names
        else:
            rx = re.compile("^" + re.escape(pattern).replace(r"\*", ".*") + "$")
            sel = [n for n in names if rx.match(n)]
        hits = sum(1 for n in sel if results.get(n))
        ok = (hits == len(sel) and sel) if count_needed_all else (hits >= 1)
        return " True " if ok else " False "

    expr = re.sub(r"\ball\s+of\s+([^\s()]+)", lambda m: agg(True, m.group(1)), expr)
    expr = re.sub(r"\b(?:1|any)\s+of\s+([^\s()]+)", lambda m: agg(False, m.group(1)), expr)

    def nof(m):
        n = int(m.group(1)); pat = m.group(2)
        rx = re.compile("^" + re.escape(pat).replace(r"\*", ".*") + "$") if pat != "them" else None
        sel = names if pat == "them" else [x for x in names if rx.match(x)]
        return " True " if sum(1 for x in sel if results.get(x)) >= n else " False "
    expr = re.sub(r"\b(\d+)\s+of\s+([^\s()]+)", nof, expr)

    # Remaining bare identifiers → their boolean.
    def ident(m):
        w = m.group(0)
        if w in ("and", "or", "not", "True", "False"):
            return w
        return str(bool(results.get(w, False)))
    expr = re.sub(r"[A-Za-z_][A-Za-z0-9_*]*", ident, expr)
    expr = re.sub(r"[^TrueFalsandot()\s]", "", expr)  # keep only safe tokens
    try:
        return bool(eval(expr, {"__builtins__": {}}, {}))  # only True/False/and/or/not/()
    except Exception:
        return False


def sigma_match(rule_yaml: str, lines: list[str]) -> dict[str, Any]:
    """Evaluate a Sigma rule's detection against raw captured log lines."""
    try:
        from sigma.collection import SigmaCollection
    except Exception as exc:  # pragma: no cover
        return {"ok": False, "error": f"pySigma not available: {exc}"}
    try:
        coll = SigmaCollection.from_yaml(rule_yaml)
        rule = coll.rules[0]
    except Exception as exc:
        return {"ok": False, "error": f"Could not parse the Sigma rule: {str(exc)[:300]}"}

    conds = rule.detection.condition
    dets = rule.detection.detections
    matched: list[str] = []
    for line in lines:
        if not line.strip():
            continue
        ev = _event_from_line(line)
        per = {name: _detection_matches(det, line, ev) for name, det in dets.items()}
        if any(_eval_condition(c, per) for c in conds):
            matched.append(line)
    return {
        "ok": True,
        "title": rule.title,
        "condition": "; ".join(str(c) for c in conds),
        "selections": list(dets.keys()),
        "lines_tested": sum(1 for l in lines if l.strip()),
        "matched": bool(matched),
        "match_count": len(matched),
        "matched_lines": matched[:50],
    }


# ── Suricata ──────────────────────────────────────────────────────────────────

# Symbolic socket levels / option names → their numeric values, so a real strace
# line can be expressed the way auditd logs it (args in hex).
_SYSCALL_SYMBOLS = {
    "SOL_SOCKET": 1, "SOL_IP": 0, "IPPROTO_IP": 0, "SOL_TCP": 6, "IPPROTO_TCP": 6,
    "SOL_UDP": 17, "IPPROTO_UDP": 17, "SOL_IPV6": 41, "IPPROTO_IPV6": 41,
    "SOL_TLS": 282, "SOL_NETLINK": 270,
    "TCP_ULP": 31, "TCP_NODELAY": 1, "TLS_TX": 1, "TLS_RX": 2,
    "SO_REUSEADDR": 2, "SO_REUSEPORT": 15, "SO_KEEPALIVE": 9,
}


def _arg_to_hex(tok: str) -> str:
    """One strace argument → the hex value auditd would record (best effort)."""
    t = (tok or "").strip()
    if not t:
        return "0"
    if t in _SYSCALL_SYMBOLS:
        return format(_SYSCALL_SYMBOLS[t], "x")
    m = re.fullmatch(r"-?\d+", t)
    if m:
        return format(int(t) & 0xFFFFFFFFFFFFFFFF, "x")
    m = re.fullmatch(r"0x([0-9a-fA-F]+)", t)
    if m:
        return m.group(1).lower()
    # String / flag / pointer argument: auditd logs a pointer address — opaque.
    return "7f0000000000"


def _split_args(s: str) -> list[str]:
    """Split a syscall arg string on top-level commas (ignore quotes/brackets)."""
    out, buf, depth, q = [], [], 0, None
    for c in s:
        if q:
            buf.append(c)
            if c == q:
                q = None
        elif c in "\"'":
            q = c; buf.append(c)
        elif c in "([{":
            depth += 1; buf.append(c)
        elif c in ")]}":
            depth -= 1; buf.append(c)
        elif c == "," and depth == 0:
            out.append("".join(buf)); buf = []
        else:
            buf.append(c)
    if buf:
        out.append("".join(buf))
    return [x.strip() for x in out]


def strace_to_auditd(lines: list[str], comm: str = "poc", exe: str = "/poc/exploit") -> list[str]:
    """Convert a REAL strace capture into auditd-style SYSCALL lines, so the
    generated auditd Sigma rule can be tested against the syscalls the exploit
    actually made. The syscall and its args are real; only the record format is
    synthesised (args rendered in hex, arch=x86_64) the way auditd logs them."""
    out: list[str] = []
    ts = 1766000000
    i = 0
    rx = re.compile(r'^\s*(?:\[pid\s+(\d+)\]|(\d+))?\s*([a-zA-Z_][a-zA-Z0-9_]*)\((.*)\)\s*=\s*(-?\w+)')
    for ln in lines:
        m = rx.match(ln)
        if not m:
            continue
        pid = m.group(1) or m.group(2) or "0"
        call, args, ret = m.group(3), m.group(4), m.group(5)
        hexargs = [_arg_to_hex(a) for a in _split_args(args)[:6]]
        success = "no" if ret.startswith("-") else "yes"
        i += 1
        rec = (f"type=SYSCALL msg=audit({ts}.000:{i}): arch=c000003e syscall={call} "
               f"success={success} exit={ret} "
               + " ".join(f"a{j}={h}" for j, h in enumerate(hexargs))
               + f' ppid=1 pid={pid} auid=1000 uid=1000 gid=1000 comm="{comm}" exe="{exe}"')
        out.append(rec)
    return out


def falco_bin() -> str | None:
    return shutil.which("falco")


def falco_validate(rule_text: str) -> dict[str, Any]:
    """Validate a generated Falco rule loads. Falco is the runtime (eBPF/syscall)
    engine that detects local/kernel exploits inside containers — the host-side
    counterpart to Suricata. Uses the host `falco` if present, else runs it on
    demand in a container (`settings.falco_image`), so this works with no host
    install. Only graceful failure is when neither Falco nor Docker is available."""
    binp = falco_bin()
    if binp:
        with tempfile.TemporaryDirectory() as d:
            rules = Path(d) / "gen.yaml"
            rules.write_text(rule_text)
            try:
                p = subprocess.run([binp, "--validate", str(rules)], capture_output=True, text=True, timeout=60)
            except Exception as exc:
                return {"available": True, "valid": False, "engine": "host", "output": str(exc)}
            out = (p.stdout + p.stderr)[-4000:]
            return {"available": True, "valid": p.returncode == 0, "engine": "host", "output": out.strip()}
    if not _docker_bin():
        return {"available": False,
                "note": "Falco is not installed and Docker is not available to run it. "
                        "Install Falco, or start the app with Docker so the rule can be engine-validated."}
    d = _engine_workdir("falco")
    try:
        (d / "gen.yaml").write_text(rule_text)
        cmd = ["docker", "run", "--rm", "--entrypoint", "falco",
               "-v", f"{_mnt(d)}:/work", settings.falco_image, "--validate", "/work/gen.yaml"]
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        except Exception as exc:
            return {"available": True, "valid": False, "engine": "docker", "output": str(exc)}
        out = (p.stdout + p.stderr)[-4000:]
        return {"available": True, "valid": p.returncode == 0, "engine": "docker", "output": out.strip()}
    finally:
        shutil.rmtree(d, ignore_errors=True)


def suricata_bin() -> str | None:
    return shutil.which("suricata")


_MIN_YAML = """%YAML 1.1
---
default-rule-path: {d}
classification-file: {d}/classification.config
reference-config-file: {d}/reference.config
default-log-dir: {d}
vars:
  address-groups:
    HOME_NET: "any"
    EXTERNAL_NET: "any"
    HTTP_SERVERS: "$HOME_NET"
    SMTP_SERVERS: "$HOME_NET"
    SQL_SERVERS: "$HOME_NET"
    DNS_SERVERS: "$HOME_NET"
    TELNET_SERVERS: "$HOME_NET"
    DNP3_SERVER: "$HOME_NET"
    DNP3_CLIENT: "$HOME_NET"
    MODBUS_CLIENT: "$HOME_NET"
    MODBUS_SERVER: "$HOME_NET"
    ENIP_CLIENT: "$HOME_NET"
    ENIP_SERVER: "$HOME_NET"
    AIM_SERVERS: "$EXTERNAL_NET"
  port-groups:
    HTTP_PORTS: "80"
    SHELLCODE_PORTS: "!80"
    ORACLE_PORTS: "1521"
    SSH_PORTS: "22"
    DNP3_PORTS: "20000"
    MODBUS_PORTS: "502"
    FILE_DATA_PORTS: "[$HTTP_PORTS,110,143]"
    FTP_PORTS: "21"
    GENEVE_PORTS: "6081"
    VXLAN_PORTS: "4789"
    TEREDO_PORTS: "3544"
outputs:
  - fast: {{enabled: yes, filename: fast.log}}
  - eve-log: {{enabled: yes, filetype: regular, filename: eve.json, types: [{{alert: {{payload: no}}}}]}}
app-layer:
  protocols:
    http: {{enabled: yes}}
    tls: {{enabled: yes}}
    dns: {{enabled: yes}}
"""


def _suricata_prep(dd: Path, rule_text: str, cfg_dir: str) -> None:
    """Write a self-contained suricata config + rules into host dir ``dd``.
    ``cfg_dir`` is the path the engine will SEE for that dir: ``dd`` itself when
    suricata runs on the host, or the container mount (``/work``) under Docker."""
    for name in ("classification.config", "reference.config"):
        src = Path("/etc/suricata") / name
        try:
            (dd / name).write_text(src.read_text())
        except Exception:
            (dd / name).write_text("")
    (dd / "suricata.yaml").write_text(_MIN_YAML.format(d=cfg_dir))
    (dd / "gen.rules").write_text(rule_text)


def _parse_suricata_out(d: Path, p: subprocess.CompletedProcess, engine: str) -> dict[str, Any]:
    alerts = []
    eve = d / "eve.json"
    if eve.exists():
        for ln in eve.read_text().splitlines():
            try:
                o = json.loads(ln)
            except Exception:
                continue
            if o.get("event_type") == "alert":
                a = o.get("alert", {})
                alerts.append({"signature": a.get("signature", ""), "sid": a.get("signature_id"),
                               "src": o.get("src_ip"), "dest": o.get("dest_ip"),
                               "proto": o.get("proto"), "dport": o.get("dest_port")})
    fast = d / "fast.log"
    fast_txt = fast.read_text()[-3000:] if fast.exists() else ""
    return {"available": True, "ran": True, "engine": engine, "alert_count": len(alerts),
            "fired": bool(alerts), "alerts": alerts[:50], "fast_log": fast_txt.strip(),
            "setup_output": (p.stdout + p.stderr)[-1500:]}


def suricata_validate(rule_text: str) -> dict[str, Any]:
    """Load the generated Suricata rule in the real engine. Uses the host
    `suricata` if present, else runs it on demand in `settings.suricata_image`."""
    binp = suricata_bin()
    if binp:
        with tempfile.TemporaryDirectory() as d:
            _suricata_prep(Path(d), rule_text, d)
            cmd = [binp, "-T", "-c", str(Path(d) / "suricata.yaml"),
                   "-S", str(Path(d) / "gen.rules"), "-l", d]
            try:
                p = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            except Exception as exc:
                return {"available": True, "valid": False, "engine": "host", "output": str(exc)}
            return {"available": True, "valid": p.returncode == 0, "engine": "host",
                    "output": (p.stdout + p.stderr)[-4000:].strip()}
    if not _docker_bin():
        return {"available": False,
                "note": "Suricata is not installed and Docker is not available to run it."}
    d = _engine_workdir("suri")
    try:
        _suricata_prep(d, rule_text, "/work")
        cmd = ["docker", "run", "--rm", "-v", f"{_mnt(d)}:/work", settings.suricata_image,
               "suricata", "-T", "-c", "/work/suricata.yaml", "-S", "/work/gen.rules", "-l", "/work"]
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        except Exception as exc:
            return {"available": True, "valid": False, "engine": "docker", "output": str(exc)}
        return {"available": True, "valid": p.returncode == 0, "engine": "docker",
                "output": (p.stdout + p.stderr)[-4000:].strip()}
    finally:
        shutil.rmtree(d, ignore_errors=True)


def suricata_scan(rule_text: str, pcap_path: str) -> dict[str, Any]:
    """Replay the captured attack pcap through the Suricata rule and report the
    alerts. Host binary if present, else the engine runs in a Docker container."""
    have = bool(suricata_bin() or _docker_bin())
    if not pcap_path or not Path(pcap_path).exists():
        if not have:
            return {"available": False, "note": "Suricata is not installed and Docker is not available to run it."}
        return {"available": True, "ran": False, "note": "No attack pcap captured — run a PoC to capture traffic."}
    binp = suricata_bin()
    if binp:
        with tempfile.TemporaryDirectory() as d:
            _suricata_prep(Path(d), rule_text, d)
            cmd = [binp, "-r", pcap_path, "-c", str(Path(d) / "suricata.yaml"),
                   "-S", str(Path(d) / "gen.rules"), "-l", d, "-k", "none"]
            try:
                p = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            except Exception as exc:
                return {"available": True, "ran": False, "engine": "host", "note": str(exc)}
            return _parse_suricata_out(Path(d), p, "host")
    if not _docker_bin():
        return {"available": False, "note": "Suricata is not installed and Docker is not available to run it."}
    d = _engine_workdir("suri")
    try:
        _suricata_prep(d, rule_text, "/work")
        shutil.copyfile(pcap_path, str(d / "attack.pcap"))
        cmd = ["docker", "run", "--rm", "-v", f"{_mnt(d)}:/work", settings.suricata_image,
               "suricata", "-r", "/work/attack.pcap", "-c", "/work/suricata.yaml",
               "-S", "/work/gen.rules", "-l", "/work", "-k", "none"]
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        except Exception as exc:
            return {"available": True, "ran": False, "engine": "docker", "note": str(exc)}
        return _parse_suricata_out(d, p, "docker")
    finally:
        shutil.rmtree(d, ignore_errors=True)
