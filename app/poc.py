"""Proof-of-concept runner for lab validation.

Lets the operator pick a PoC from the nomi-sec "PoC-in-GitHub" index (or paste
any git URL) and run it **against their own launched lab container** to produce
genuine exploitation telemetry, so the detection rules can be checked against
real events.

Containment:
- The PoC repo is shallow-cloned into its own isolated directory under
  ``data/poc/`` and is never executed on the host.
- It runs inside a disposable Docker container (``--rm``) with the repo mounted
  READ-ONLY at /poc. The sandbox shares ONLY the lab container's network
  namespace (``--network container:<lab>``), so the PoC can reach the vulnerable
  service on 127.0.0.1 and the service can call back to a listener the PoC
  starts — exactly as a local exploit would — without being able to reach the
  host's own services or filesystem.
- It is only ever pointed at a lab the operator launched here.

This is for authorized detection-engineering validation against your own lab.
The PoC is third-party, untrusted code: review it before running.
"""

from __future__ import annotations

import ast
import asyncio
import logging
import os
import re
import shutil
from pathlib import Path
from typing import Any

import httpx
import yaml

from .config import settings
from .llm.base import LLMError
from .store import _root, _safe_id, new_run_id

log = logging.getLogger(__name__)

# Common third-party libraries a PoC may import without shipping a
# requirements.txt. Mapping is import-name -> pip package. We install only
# names on this curated allowlist (never arbitrary names derived from the
# untrusted PoC), so a PoC cannot make us fetch a typosquatted package.
_COMMON_PY_LIBS = {
    "requests": "requests", "aiohttp": "aiohttp", "httpx": "httpx",
    "urllib3": "urllib3", "bs4": "beautifulsoup4", "lxml": "lxml",
    "yaml": "pyyaml", "Crypto": "pycryptodome", "Cryptodome": "pycryptodome",
    "paramiko": "paramiko", "pwn": "pwntools", "colorama": "colorama",
    "rich": "rich", "websocket": "websocket-client", "websockets": "websockets",
    "jwt": "pyjwt", "requests_toolbelt": "requests-toolbelt",
    "socketio": "python-socketio", "socks": "pysocks", "dns": "dnspython",
    "nmap": "python-nmap", "scapy": "scapy", "tqdm": "tqdm",
    "termcolor": "termcolor", "dotenv": "python-dotenv", "jsonschema": "jsonschema",
    "nacl": "pynacl", "ecdsa": "ecdsa", "chardet": "chardet",
}


def _py_deps(repo: Path) -> list[str]:
    """Curated pip packages a PoC's python files import but may not declare.
    Only names on the allowlist are returned, so we never pip-install an
    arbitrary (possibly typosquatted) name chosen by the untrusted PoC."""
    pkgs: set[str] = set()
    for p in list(repo.rglob("*.py"))[:80]:
        if ".git" in p.parts:
            continue
        try:
            tree = ast.parse(p.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    top = a.name.split(".")[0]
                    if top in _COMMON_PY_LIBS:
                        pkgs.add(_COMMON_PY_LIBS[top])
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                top = node.module.split(".")[0]
                if top in _COMMON_PY_LIBS:
                    pkgs.add(_COMMON_PY_LIBS[top])
    return sorted(pkgs)


def _pip_prelude(repo: Path) -> str:
    """A best-effort shell prelude that installs the PoC's dependencies:
    its requirements.txt (if any) plus any common libs it imports. Each step
    is best-effort (`|| true`) so a missing file or offline index never aborts
    the probe/run."""
    steps = ["pip install -r requirements.txt -q >/dev/null 2>&1 || true"]
    deps = _py_deps(repo)
    if deps:
        steps.append("pip install -q " + " ".join(deps) + " >/dev/null 2>&1 || true")
    return "; ".join(steps) + "; "

NOMI_API = "https://poc-in-github.motikan2010.net/api/v1/"
_GIT_URL = re.compile(r"^(https://|git@)[\w.@:/\-~]+?(\.git)?$")


async def search(cve_id: str, limit: int = 40) -> list[dict[str, Any]]:
    """Query nomi-sec PoC-in-GitHub for a CVE, best (most-starred) first."""
    async with httpx.AsyncClient(timeout=20.0) as client:
        resp = await client.get(NOMI_API, params={"cve_id": cve_id.upper()})
    resp.raise_for_status()
    pocs = resp.json().get("pocs", [])
    rows = [
        {
            "name": p.get("full_name") or p.get("name", ""),
            "html_url": p.get("html_url", ""),
            "description": (p.get("description") or "")[:200],
            "stars": p.get("stargazers_count", 0),
            "updated_at": p.get("updated_at", ""),
        }
        for p in pocs
        if p.get("html_url")
    ]
    rows.sort(key=lambda r: r["stars"], reverse=True)
    return rows[:limit]


def _poc_dir(cve_id: str, poc_id: str):
    return _root() / "poc" / _safe_id(cve_id) / _safe_id(poc_id)


def _detect_main(repo) -> str:
    """Pick the most likely runnable Python entry file (relative path)."""
    pys = [p for p in sorted(repo.rglob("*.py")) if ".git" not in p.parts]
    if not pys:
        return ""
    top = [p for p in pys if len(p.relative_to(repo).parts) == 1] or pys
    main = next((p for p in top if re.search(r"poc|exploit|cve|main", p.name, re.I)), top[0])
    return str(main.relative_to(repo))


# Markers of Python 2-only source (py3 would SyntaxError / NameError on these).
_PY2_MARKERS = re.compile(
    r"(?m)^\s*print\s+(?!\()[^\n]|print\s*>>|\bexcept\s+\w[\w.]*\s*,\s*\w+\s*:"
    r"|\braw_input\s*\(|\bxrange\s*\(|\bunichr\s*\(|\biteritems\s*\(|\bhas_key\s*\("
    r"|\bimport\s+urllib2\b|\bimport\s+urlparse\b|\bimport\s+cStringIO\b"
    r"|\bimport\s+Queue\b|\bimport\s+commands\b")


def _detect_py2(repo, main: str) -> bool:
    """True if the PoC's entry (or its shebang) looks like Python 2."""
    if not main:
        return False
    f = repo / main
    try:
        text = f.read_text("utf-8", "replace")
    except Exception:
        return False
    first = text.split("\n", 1)[0]
    if re.search(r"#!.*python2", first):
        return True
    return bool(_PY2_MARKERS.search(text))


async def fetch_readme(repo_url: str) -> dict[str, Any]:
    """Fetch a GitHub repo's README (raw) without cloning, for a quick preview."""
    m = re.search(r"github\.com/([^/]+)/([^/#?]+)", repo_url or "")
    if not m:
        return {"readme": "", "source": "", "note": "Not a GitHub URL — use Prepare to read its files."}
    owner, name = m.group(1), m.group(2).removesuffix(".git")
    headers = {"Accept": "application/vnd.github.raw+json", "User-Agent": "VulnDetection"}
    async with httpx.AsyncClient(timeout=20.0, headers=headers, follow_redirects=True) as client:
        resp = await client.get(f"https://api.github.com/repos/{owner}/{name}/readme")
    if resp.status_code != 200:
        return {"readme": "", "source": f"{owner}/{name}",
                "note": f"GitHub returned {resp.status_code} (README may be missing or rate-limited)."}
    return {"readme": resp.text[:9000], "source": f"{owner}/{name}"}


async def help_probe(cve_id: str, poc_id: str) -> dict[str, Any]:
    """Run the prepared PoC with --help / -h / no args in the sandbox to reveal
    how it expects to be invoked, so the operator knows what command to provide."""
    if not settings.poc_enabled:
        raise LLMError("PoC runner is disabled.")
    repo = (_poc_dir(cve_id, poc_id) / "repo").resolve()
    if not repo.exists():
        raise LLMError("PoC not prepared (clone missing).")
    main = _detect_main(repo)
    if not main:
        has_c = any(p.suffix.lower() in (".c", ".cc", ".cpp", ".cxx")
                    for p in repo.rglob("*") if ".git" not in p.parts)
        if has_c:
            return {"main": "", "help_output": "This looks like a C/C++ PoC — no Python entry to probe. "
                    "The run command compiles it first, then runs it; see the README for the exact arguments."}
        return {"main": "", "help_output": "No Python entry file was found in this repo to probe."}
    inner = (
        _pip_prelude(repo)
        + f'for a in "--help" "-h" ""; do echo "### python3 {main} $a"; '
        f'timeout 20 python3 {main} $a 2>&1 | head -40; echo; done'
    )
    docker_cmd = [
        "docker", "run", "--rm",
        "-v", f"{repo}:/poc:ro", "-w", "/poc",
        settings.poc_runner_image, "sh", "-c", inner,
    ]
    rc, out, err = await _run(docker_cmd, None, settings.poc_timeout)
    text = (out or "") + (("\n" + err) if err else "")
    return {"main": main, "help_output": text.strip()[-6000:] or "(no output)", "exit_code": rc}


async def _run(cmd: list[str], cwd: str | None, timeout: int,
               stdin: bytes | None = None) -> tuple[int, str, str]:
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        cwd=cwd,
        stdin=asyncio.subprocess.PIPE if stdin is not None else None,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        out, err = await asyncio.wait_for(proc.communicate(input=stdin), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        return 124, "", "timed out"
    return proc.returncode, out.decode("utf-8", "replace"), err.decode("utf-8", "replace")


async def prepare(cve_id: str, repo_url: str) -> dict[str, Any]:
    """Shallow-clone a PoC repo into an isolated dir; return a safe summary."""
    if not settings.poc_enabled:
        raise LLMError("PoC runner is disabled (DETECT_POC_ENABLED).")
    repo_url = (repo_url or "").strip()
    if not _GIT_URL.match(repo_url):
        raise LLMError("That does not look like a git/https repository URL.")
    poc_id = new_run_id()
    d = _poc_dir(cve_id, poc_id)
    repo = d / "repo"
    repo.parent.mkdir(parents=True, exist_ok=True)
    code, out, err = await _run(
        ["git", "clone", "--depth", "1", repo_url, str(repo)], None, 120
    )
    if code != 0:
        shutil.rmtree(d, ignore_errors=True)
        raise LLMError(f"git clone failed: {err.strip()[:300]}")

    # List files (top couple levels) and read a README snippet — read-only.
    files = []
    for p in sorted(repo.rglob("*")):
        if ".git" in p.parts:
            continue
        rel = p.relative_to(repo)
        if len(rel.parts) <= 2 and p.is_file():
            files.append(str(rel))
        if len(files) >= 120:
            break
    readme = ""
    for name in ("README.md", "README.rst", "README.txt", "readme.md"):
        f = repo / name
        if f.exists():
            try:
                readme = f.read_text("utf-8", "replace")[:4000]
            except Exception:
                pass
            break
    pyfiles = [f for f in files if f.endswith(".py")]
    cfiles = [f for f in files if re.search(r"\.(c|cc|cpp|cxx)$", f, re.I)]
    has_make = any(f.rsplit("/", 1)[-1].lower() in ("makefile", "gnumakefile") for f in files)
    # Install the PoC's requirements.txt plus any common libs it imports but may
    # not declare (e.g. `requests`), so the pre-filled command runs out of the box.
    pip_part = "pip install -r requirements.txt 2>/dev/null"
    _deps = _py_deps(repo)
    if _deps:
        pip_part += "; pip install " + " ".join(_deps) + " 2>/dev/null"
    language, main, suggested = "other", "", ""
    if pyfiles:
        main = next((f for f in pyfiles if re.search(r"poc|exploit|cve|main", f, re.I)), pyfiles[0])
        if _detect_py2(repo, main):
            language = "python2"
            suggested = f"{pip_part}; python2 {main} {{host}} {{port}}"
        else:
            language = "python"
            suggested = f"{pip_part}; python3 {main} {{host}} {{port}}"
    elif cfiles or has_make:
        # C/C++ PoC — compile first. The clone is mounted read-only, so build
        # artifacts go to a writable path (/tmp) rather than into /poc.
        language = "c"
        cmain = next((f for f in cfiles if re.search(r"poc|exploit|cve|main", f, re.I)),
                     cfiles[0] if cfiles else "")
        if has_make:
            main = cmain or next((f for f in files if f.rsplit("/", 1)[-1].lower().startswith("makefile")), "")
            binname = (cmain.rsplit("/", 1)[-1][:-2] if cmain.endswith(".c") else "poc") or "poc"
            # make can't write into the read-only mount; build in a copy.
            suggested = ("cp -r /poc /tmp/build && cd /tmp/build && make 2>&1 && "
                         f"./{binname} {{host}} {{port}}")
        else:
            main = cmain
            compiler = "g++" if re.search(r"\.(cc|cpp|cxx)$", cmain, re.I) else "cc"
            suggested = f"{compiler} -O2 -o /tmp/poc {cmain} 2>&1 && /tmp/poc {{host}} {{port}}"
    # Text/source files worth editing live before running.
    editables = [f for f in files if re.search(
        r"\.(py|sh|c|cc|cpp|cxx|h|hpp|hh|go|rs|java|txt|cfg|conf|ini|json|ya?ml|rb|pl|js|sql|env|mk)$", f, re.I)
        or f.rsplit("/", 1)[-1].lower() in ("requirements.txt", "dockerfile", "makefile", "gnumakefile")]
    return {
        "poc_id": poc_id,
        "repo_url": repo_url,
        "files": files,
        "python_files": pyfiles,
        "c_files": cfiles,
        "language": language,
        "editables": editables or pyfiles,
        "main": main,
        "readme": readme,
        "suggested_command": suggested,
    }


def cleanup(cve_id: str, poc_id: str = "") -> dict[str, Any]:
    """Delete a prepared PoC's cloned repo (and its isolated dir) to free disk.
    With no poc_id, removes every prepared PoC for the CVE. Returns how many
    clones were removed. Running Docker sandboxes are disposable and already
    torn down after each run, so this only touches the on-disk clone."""
    base = _root() / "poc" / _safe_id(cve_id)
    removed = 0
    if poc_id:
        d = _poc_dir(cve_id, poc_id)
        if d.is_dir():
            shutil.rmtree(d, ignore_errors=True)
            removed = 1
    elif base.is_dir():
        for d in base.iterdir():
            if d.is_dir():
                shutil.rmtree(d, ignore_errors=True)
                removed += 1
    return {"removed": removed}


def _repo_file(cve_id: str, poc_id: str, path: str):
    """Resolve a path inside the PoC clone, refusing anything that escapes it."""
    repo = (_poc_dir(cve_id, poc_id) / "repo").resolve()
    if not repo.exists():
        raise LLMError("PoC not prepared (clone missing).")
    target = (repo / (path or "")).resolve()
    if repo != target and repo not in target.parents:
        raise LLMError("Path is outside the PoC repository.")
    return repo, target


def read_file(cve_id: str, poc_id: str, path: str) -> dict[str, Any]:
    _, target = _repo_file(cve_id, poc_id, path)
    if not target.exists() or not target.is_file():
        raise LLMError("No such file in the PoC repository.")
    if target.stat().st_size > 512 * 1024:
        raise LLMError("That file is too large to edit here (>512 KB).")
    try:
        content = target.read_text("utf-8", "replace")
    except Exception as exc:
        raise LLMError(f"Could not read the file: {exc}")
    return {"path": path, "content": content}


def write_file(cve_id: str, poc_id: str, path: str, content: str) -> dict[str, Any]:
    """Overwrite a file in the clone so the operator's live edits are what run."""
    if not path:
        raise LLMError("No file path given.")
    if len(content or "") > 1024 * 1024:
        raise LLMError("Edited content is too large (>1 MB).")
    repo, target = _repo_file(cve_id, poc_id, path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content or "", "utf-8")
    return {"path": path, "bytes": len(content or ""), "saved": True}


def _lab_container_and_port(cve_id: str, lab_id: str) -> tuple[str, int]:
    """First container id of the lab project and its service container port."""
    from .lab import _lab_dir, _project

    d = _lab_dir(cve_id, lab_id)
    compose = d / "docker-compose.yml"
    if not compose.exists():
        raise LLMError("Unknown lab — launch a lab first.")
    proj = _project(cve_id, lab_id)
    return proj, _container_port(compose.read_text())


def _container_port(compose_yaml: str) -> int:
    doc = yaml.safe_load(compose_yaml) or {}
    for svc in (doc.get("services") or {}).values():
        for p in (svc.get("ports") or []):
            if isinstance(p, dict) and p.get("target"):
                return int(p["target"])
            s = str(p)
            parts = s.split(":")
            if parts:
                m = re.search(r"\d+", parts[-1])
                if m:
                    return int(m.group())
    return 0


_TRACE_SYSCALLS = ("setsockopt,socket,ioctl,keyctl,ptrace,userfaultfd,"
                   "io_uring_setup,bpf,unshare,mount,setns,clone,clone3,"
                   "execve,execveat,openat,pidfd_open,memfd_create,add_key")


async def run(
    cve_id: str, lab_id: str, poc_id: str, command: str, trace: bool = False,
    stdin: str = "",
) -> dict[str, Any]:
    """Run the prepared PoC inside a sandbox sharing the lab's network namespace.
    With trace=True the PoC runs under strace and its syscalls are captured and
    converted to auditd-style lines, so a host/kernel Sigma rule can be proven."""
    if not settings.poc_enabled:
        raise LLMError("PoC runner is disabled.")
    repo = (_poc_dir(cve_id, poc_id) / "repo").resolve()
    if not repo.exists():
        raise LLMError("PoC not prepared (clone missing).")

    from .lab import _project, _run as _drun

    proj = _project(cve_id, lab_id)
    _, cport = _lab_container_and_port(cve_id, lab_id)
    # First running container of the lab project = the netns we attach to.
    code, ids, _ = await _drun(["docker", "compose", "-p", proj, "ps", "-q"],
                               str(_poc_dir(cve_id, poc_id)), 20)
    lab_cid = (ids or "").split("\n")[0].strip()
    if code != 0 or not lab_cid:
        raise LLMError("The lab is not running — launch it before running a PoC.")

    cmd = (command or "").replace("{host}", "127.0.0.1").replace("{port}", str(cport))

    # Optional stdin for interactive-shell PoCs: each line is fed as if typed at
    # the PoC's prompt. We attach the container's stdin (docker run -i) and close
    # it after writing, so the PoC's input loop reads the lines then hits EOF.
    stdin_bytes: bytes | None = None
    if (stdin or "").strip():
        stdin_bytes = (stdin.replace("\r\n", "\n").rstrip("\n") + "\n").encode("utf-8")

    # Pick the sandbox image from what the command needs: python2 for legacy
    # PoCs, the C toolchain when it compiles, else the default Python 3 runner.
    runner_image = settings.poc_runner_image
    if re.search(r"(?:^|[\s;&|(])python2(?:\.\d+)?(?:\s|$)", cmd):
        runner_image = settings.poc_runner_image_py2 or settings.poc_runner_image
    elif re.search(r"(?:^|[\s;&|(])(gcc|g\+\+|clang|cc|make|cmake)(?:\s|$)", cmd):
        runner_image = settings.poc_runner_image_c or settings.poc_runner_image

    # Optional: sniff the exploit traffic inside the lab netns so the Suricata
    # rule can later be replayed against a real pcap. Best-effort & light.
    cap_cid = ""
    pcap_path = ""
    capdir = (_root() / "captures" / _safe_id(cve_id) / "pcaps").resolve()
    if settings.poc_capture and settings.poc_capture_image:
        capdir.mkdir(parents=True, exist_ok=True)
        pcap_name = f"{new_run_id()}.pcap"
        start = [
            "docker", "run", "-d", "--rm",
            "--network", f"container:{lab_cid}",
            "--cap-add", "NET_RAW", "--cap-add", "NET_ADMIN",
            "-v", f"{capdir}:/cap",
            settings.poc_capture_image,
            "-i", "any", "-U", "-w", f"/cap/{pcap_name}",
        ]
        rc0, o0, _ = await _run(start, None, 60)
        if rc0 == 0 and o0.strip():
            cap_cid = o0.strip().split("\n")[-1].strip()
            pcap_path = str(capdir / pcap_name)
            await asyncio.sleep(1)  # let tcpdump come up before the exploit

    # Optional: run the PoC under strace to capture the syscalls it makes, for
    # host/kernel detection. strace is installed on demand if the image lacks it.
    extra = []
    inner = cmd
    trace_file = ""
    if trace:
        tdir = (_root() / "captures" / _safe_id(cve_id) / "traces").resolve()
        tdir.mkdir(parents=True, exist_ok=True)
        tid = new_run_id()
        (tdir / f"{tid}.sh").write_text(cmd)
        trace_file = str(tdir / f"{tid}.txt")
        extra = ["--cap-add", "SYS_PTRACE", "-v", f"{tdir}:/trace"]
        inner = ("(command -v strace >/dev/null 2>&1 || "
                 "{ apt-get update -qq && apt-get install -y -qq strace; } >/dev/null 2>&1); "
                 f"strace -f -qq -e trace={_TRACE_SYSCALLS} -o /trace/{tid}.txt sh /trace/{tid}.sh; "
                 "echo '[syscall capture complete]'")

    try:
        docker_cmd = [
            "docker", "run", "--rm",
            *(["-i"] if stdin_bytes is not None else []),
            "--network", f"container:{lab_cid}",
            *extra,
            "-v", f"{repo}:/poc:ro",
            "-w", "/poc",
            "-e", "TARGET_HOST=127.0.0.1",
            "-e", f"TARGET_PORT={cport}",
            runner_image,
            "sh", "-c", inner,
        ]
        rc, out, err = await _run(docker_cmd, None, settings.poc_timeout, stdin=stdin_bytes)
    finally:
        if cap_cid:
            await asyncio.sleep(1)  # flush trailing packets
            await _run(["docker", "stop", "-t", "2", cap_cid], None, 20)

    # Convert any syscall trace into auditd-style lines (real syscalls, auditd format).
    trace_lines: list[str] = []
    if trace_file and os.path.exists(trace_file):
        from .detect_test import strace_to_auditd
        raw = open(trace_file, "r", errors="replace").read().splitlines()
        trace_lines = strace_to_auditd(raw, comm="poc", exe=f"/poc/{poc_id}")

    pcap_ok = bool(pcap_path) and os.path.exists(pcap_path) and os.path.getsize(pcap_path) > 24
    return {
        "poc_id": poc_id,
        "command": cmd,
        "image": runner_image,
        "target": f"127.0.0.1:{cport} (inside lab netns)",
        "exit_code": rc,
        "timed_out": rc == 124,
        "stdin_sent": stdin_bytes is not None,
        "stdout": out[-8000:],
        "stderr": err[-4000:],
        "pcap": pcap_path if pcap_ok else "",
        "pcap_captured": pcap_ok,
        "trace_lines": trace_lines,
        "traced": bool(trace_lines),
    }
