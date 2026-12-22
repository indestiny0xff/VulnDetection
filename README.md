# VulnDetection

**Detection engineering with an LLM, where the output is tested instead of trusted.**

Give VulnDetection a CVE and it writes a *detection pack*:

- a **Sigma** rule, **Suricata** rules and, for local or kernel bugs, a **Falco** rule
- **hunting queries** for Microsoft Sentinel (KQL), Splunk (SPL) and Elastic
- **event-log guidance** and **mitigations**
- a **discovery check**: a Python script that reports whether a target looks
  affected, from its version, banner or behaviour, without exploiting it

Then it checks its own work. It starts the vulnerable product in a local Docker
lab, records the logs and traffic the lab really produces, and tells you whether
the generated rules fire on them and whether the check detects the target.

You can use it three ways. All three share the same engine and the same `data/` folder.

| | Use it when you want |
|---|---|
| [Desktop app](#desktop-app) | an installer to download, a window with a start / stop launcher, no terminal |
| [Web app](#web-app) | the same interface in your browser, run [from the source](#install-from-the-source) |
| [Command line](#command-line) | scripts, quick lookups, JSON or CSV exports |

> **Authorized use only.** The discovery check only fingerprints, and only
> loopback or private addresses. Labs listen on `127.0.0.1`. VulnDetection is a
> detection tool for your own lab, not an exploitation framework.

> 📖 **New here? Read the [full illustrated walkthrough](docs/WALKTHROUGH.md).**
> It takes one real CVE — CVE‑2025‑55182 "React2Shell" — through every feature
> with screenshots and the real engine results: generate → launch a lab → run a
> real PoC → prove the rules fire → rebuild from the captured telemetry → edit
> and AI‑troubleshoot a failing rule.

## Requirements

| You need | For |
|---|---|
| **Python 3.12 or newer** | everything |
| An LLM API key (Anthropic Claude by default) | generating content |
| Docker with Docker Compose | the labs, the PoC sandbox, **and running the Suricata/Falco engines** |
| `suricata` / `falco` on the PATH | *optional* — testing those rules runs them directly instead of in a container |

> **How each rule is tested.** All three generated rules are proven against the
> real captured telemetry, each by its own engine:
> - **Sigma** — evaluated by **pySigma, pure Python, in-process**. Always
>   available: no Docker, no engine install, works offline.
> - **Suricata** — loaded into the real `suricata` engine and replayed on the
>   attack pcap.
> - **Falco** — validated/loaded by the real `falco` engine.
>
> For Suricata and Falco the app uses the host binary if it is on the PATH, else
> it runs the official engine **image on demand in Docker** — so you can validate
> and replay those rules with Docker alone, no engine install required. Docker
> also runs untrusted PoCs in a disposable sandbox (pulling a Python 3, Python 2
> or `gcc` toolchain image to match the PoC).

## Desktop app

The easiest way to install: download the installer for your system from the
[latest release](https://github.com/indestiny0xff/VulnDetection/releases/latest).
There is nothing to build and no code to clone.

| System | File |
|---|---|
| Windows | `VulnDetection-<version>-win-x64.exe` |
| Linux (Debian, Ubuntu) | `VulnDetection-<version>-linux-amd64.deb` |
| macOS | `VulnDetection-<version>-mac-arm64.dmg` (Apple silicon) or `-mac-x64.dmg` (Intel) |

Installing:

- **Windows.** Run the installer. It asks where to install, then adds a desktop
  shortcut and a Start menu entry.
- **Linux.** `sudo apt install ./VulnDetection-<version>-linux-amd64.deb` adds
  the app to the applications menu and installs the `vulndetection` command.
- **macOS.** Open the `.dmg` and drag the app to Applications.

Then open the app and click **Start**. The launcher starts the local server and
opens the interface in its own window. It also updates the KEV catalogue and
holds the LLM settings. From there it works like the web app below.

Good to know:

- **Python 3.12 or newer must be installed** ([python.org](https://www.python.org/downloads/)).
  The first start creates a private Python environment for the app and installs
  its dependencies, which takes a few minutes and needs internet. Later starts are immediate.
- **Labs need Docker**: [Docker Desktop](https://docs.docker.com/desktop/) on
  Windows and macOS, [Docker Engine](https://docs.docker.com/engine/install/) on Linux.
- **The installers are not code-signed.** Windows shows a SmartScreen notice:
  choose **More info**, then **Run anyway**. On macOS, right-click the app and
  choose **Open** the first time.
- Your packs, captures and settings live in the app's data folder, not in the
  install folder, so they survive an update.

Uninstalling: **Settings > Apps** on Windows, `sudo apt remove vuln-detection-desktop`
on Linux, drag the app to the Trash on macOS.

<details>
<summary>Run or build the desktop app from the source</summary>

```bash
cd desktop
npm install
npm start          # run it
npm run dist       # build the installer for the system you are on, into desktop/dist/
```

Maintainers: pushing a tag such as `v0.1.0` runs `.github/workflows/release.yml`,
which builds the three installers and attaches them to the GitHub release. The
tag, `pyproject.toml` and `desktop/package.json` must carry the same version.

</details>

## Install from the source

The web app and the command line run from the source code. Get it, then run the
launcher once: it creates a virtualenv in `.venv` and installs the Python dependencies.

**Linux and macOS**

```bash
git clone https://github.com/indestiny0xff/VulnDetection.git && cd VulnDetection
chmod +x vulndetection.sh
./vulndetection.sh status
```

On macOS, if `python3 --version` shows less than 3.12, run `brew install python@3.12` first.

**Windows**

```powershell
git clone https://github.com/indestiny0xff/VulnDetection.git; cd VulnDetection
.\vulndetection.ps1 status
```

If PowerShell blocks scripts, run `.\vulndetection.cmd status` instead. It takes
the same arguments and also works from `cmd.exe`.

`status` prints what was found: API key, Docker, rule engines and the data folder.

## Web app

Start the server and open **http://127.0.0.1:8700**:

```bash
./vulndetection.sh serve               # Linux / macOS
.\vulndetection.ps1 serve              # Windows
```

Add `--port 9000` to use another port.

**The workflow**

1. **Settings**: pick the provider and paste your API key. It is stored encrypted
   under `data/`. Skip this step if the key is already in your environment.
2. **Choose a CVE** from the catalogue or the **CISA KEV** page, or click **+ Add**.
   Title, description, CVSS and affected versions come from NVD.
3. **Generate detection pack** and read the tabs. Read the discovery check before running it.
4. **Lab instance**: build the `docker-compose.yml` for an affected version, review it, launch it.
5. **Capture** what the lab logs, then test the Sigma and Suricata rules and the
   discovery check against it.
6. **Regenerate with feedback** to fix what the test showed, and test again.

Also in the interface: the **CISA KEV** catalogue, a **log-file reference** per
product, an **AI assistant**, and the **Activity** log with a filter box.

To keep saved API keys after a restart, set `DETECT_SECRET` to a long random
value in a `.env` file (copy `.env.example`).

**Run it in Docker instead** (the image includes Suricata):

```bash
docker build -t vulndetection .
docker run --rm -p 8700:8700 \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v "$PWD/data:/app/data" --env-file .env vulndetection
```

## Command line

The command line covers lookups, generation and rule tests. Labs are launched
from the desktop or web app.

The examples use `vulndetection`. Either type `./vulndetection.sh` or
`.\vulndetection.ps1` in its place, or create an alias:

```bash
alias vulndetection="$PWD/vulndetection.sh"            # bash / zsh
```
```powershell
Set-Alias vulndetection "$PWD\vulndetection.ps1"       # PowerShell
```

### API key

The key comes from an environment variable. It is never a command argument, so
it stays out of your shell history.

```bash
export DETECT_LLM_API_KEY="sk-ant-..."                 # Linux / macOS
```
```powershell
$env:DETECT_LLM_API_KEY = "sk-ant-..."                 # Windows
```

- `ANTHROPIC_API_KEY` works too when `DETECT_LLM_API_KEY` is not set.
- To keep the key between sessions, add `DETECT_LLM_API_KEY=sk-ant-...` to `.env`.
- For another provider, also set `DETECT_LLM_PROVIDER` and `DETECT_LLM_MODEL`.
  `vulndetection providers` lists the provider ids.
- Commands that only read data need no key.

### Commands

| Command | What it does | Needs a key |
|---|---|---|
| `status` | show the configuration | no |
| `kev list`, `kev show`, `kev update` | search the CISA KEV catalogue | no |
| `cve list`, `cve show`, `cve add` | manage the local CVE catalogue | no |
| `logs show`, `logs list`, `logs coverage` | where a product logs, and what to hunt for | no |
| `logs generate` | write the log reference of a product that has none | yes |
| `generate` | generate a pack, or one section of it | yes |
| `pack list`, `pack show` | read saved packs, extract a rule | no |
| `check` | run the discovery check against a lab target | no |
| `test sigma`, `test suricata`, `test falco` | test a rule against what the lab captured | no |
| `captures` | list captures, print the captured log lines | no |
| `ask` | ask the assistant a question | yes |
| `audit` | show the activity log | no |
| `providers` | list the LLM providers | no |
| `serve` | start the web app | no |

Add `--help` to any command to see its options, for example `vulndetection kev list --help`.

### Options on every command

| Option | Meaning |
|---|---|
| `-f`, `--format` | `text` (default), `json` or `csv` |
| `-o`, `--output FILE` | write the result to a file |
| `-q`, `--quiet` | hide progress messages |
| `--provider`, `--model`, `--effort` | change the LLM settings for this run only |

Results are printed on stdout and progress messages on stderr, so output can be
piped: `vulndetection kev list -f json | jq '.vulnerabilities[].cveID'`.

### Examples

**CISA KEV catalogue**: name the CVE, or filter.

```bash
vulndetection kev show --cve CVE-2021-44228
vulndetection kev list --search ivanti --since 2026-01-01
vulndetection kev list --vendor fortinet --ransomware --limit 0
vulndetection kev list --cve CVE-2021-44228,CVE-2017-5638 --format json
vulndetection kev list --ransomware --limit 0 --format csv --output kev-ransomware.csv
vulndetection kev update
```

Filters: `--search`, `--cve`, `--vendor`, `--product`, `--ransomware`, `--since`,
`--until`, `--limit` (`0` for everything).

**Log-file reference**: name the product.

```bash
vulndetection logs show --product tomcat
vulndetection logs show --product "http server" --vendor apache
vulndetection logs show --cve CVE-2017-5638 --format json
vulndetection logs list --format csv --output log-reference.csv
vulndetection logs coverage --missing
vulndetection logs generate --vendor Ivanti --product "Connect Secure"
```

**Detection packs**

```bash
vulndetection generate --cve CVE-2021-44228
vulndetection generate --cve CVE-2021-44228 --section sigma --feedback "also key on the User-Agent"
vulndetection pack list
vulndetection pack show --cve CVE-2021-44228
vulndetection pack show --cve CVE-2021-44228 --section sigma    --output log4shell.yml
vulndetection pack show --cve CVE-2021-44228 --section suricata --output log4shell.rules
vulndetection pack show --cve CVE-2021-44228 --section check    --output check.py
vulndetection pack show --cve CVE-2021-44228 --format json      --output pack.json
```

A CVE that is new to the local catalogue is imported from NVD on the fly.
Sections: `overview`, `sigma`, `suricata`, `falco`, `hunting`, `eventlog`,
`check`, `mitigations`, `references`.

**Testing against the lab**

```bash
vulndetection check --cve CVE-2021-44228 --host 127.0.0.1 --port 8983
vulndetection captures --cve CVE-2021-44228
vulndetection test sigma --cve CVE-2021-44228
vulndetection test suricata --cve CVE-2021-44228 --format json
```

`check` refuses public addresses. `test` uses the captures made in the desktop or web app.

**Assistant and activity log**

```bash
vulndetection ask --cve CVE-2021-44228 "Which log source does the Sigma rule need?"
vulndetection audit --limit 20 --format csv
```

### Output formats

- **text**: tables and readable blocks. `pack show --section` prints the raw rule or script, ready to save.
- **json**: the full record, as the web API returns it.
- **csv**: a header line, then one row per item, UTF-8. A list is written as `a, b, c` in one cell.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | success. For `check` and `test`: the target was detected, the rule fired |
| `1` | error, such as a missing key, a network failure or a refused target |
| `2` | invalid arguments |
| `3` | negative result: the rule did not fire, the target was not detected, nothing matched |

A script can therefore gate on a rule:
`vulndetection test sigma --cve CVE-2021-44228 -q || echo "rule needs work"`.

## Configuration

Settings are environment variables starting with `DETECT_`. Set them in your
shell or in `.env`; `.env.example` lists them all.

| Variable | Meaning |
|---|---|
| `DETECT_LLM_API_KEY` | LLM API key |
| `DETECT_LLM_PROVIDER`, `DETECT_LLM_MODEL` | provider and model (default: Anthropic) |
| `DETECT_LLM_EFFORT` | reasoning effort: `low`, `medium`, `high`, `xhigh`, `max` |
| `DETECT_HOST`, `DETECT_PORT` | where the web app listens (default `127.0.0.1:8700`) |
| `DETECT_DATA_DIR` | where packs, captures and logs are stored (default `./data`) |
| `DETECT_SECRET` | encrypts the API keys saved from the interface |
| `DETECT_NVD_API_KEY` | optional NVD key, for a higher rate limit |
| `DETECT_CHECK_TIMEOUT` | seconds a discovery check may run |
| `DETECT_CHECK_ALLOWED_HOSTS` | extra hosts the check may probe; otherwise lab addresses only |

The command line uses a key from the environment first. The desktop and web apps
use the key saved in **Settings** first.

## Project layout

```
app/                 backend: API, storage, LLM clients, check runner, command line (cli.py)
static/              web interface
desktop/             Electron desktop app
scripts/             NVD snapshot updater
vulndetection.sh     launcher for Linux and macOS
vulndetection.ps1    launcher for Windows PowerShell
vulndetection.cmd    launcher for Windows cmd, or when PowerShell blocks scripts
data/                your data: catalogue, packs, captures, activity log (git-ignored)
```

## Hall of fame — the tools we stand on

VulnDetection is glue around excellent open projects and public data sources.
Full credit to the people behind them:

**Detection engines (prove the rules)**
- [Sigma](https://github.com/SigmaHQ/sigma) & [pySigma](https://github.com/SigmaHQ/pySigma) — the generic signature format and the pure-Python engine that evaluates the generated Sigma rule against real captured logs.
- [Suricata](https://suricata.io/) — loads the generated network rule and replays it on the captured attack pcap.
- [Falco](https://falco.org/) — runtime (eBPF/syscall) engine for local / kernel / container-escape detections.
- [tcpdump](https://www.tcpdump.org/) — captures the exploit traffic inside the lab network namespace.

**Labs, PoCs & sandboxing**
- [Docker](https://www.docker.com/) & [Docker Compose](https://docs.docker.com/compose/) — launch the loopback-bound vulnerable lab, run untrusted PoCs in a disposable sandbox, and run the Suricata/Falco engines on demand when they are not installed on the host.
- [nomi-sec PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub) — the index used to discover public proof-of-concept exploits.
- [strace](https://strace.io/) — syscall capture, converted to auditd-style lines for host/kernel rule testing.

**Vulnerability intelligence**
- [NVD](https://nvd.nist.gov/developers/vulnerabilities) (NIST) — CVE enrichment via the 2.0 API.
- [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) — the Known Exploited Vulnerabilities catalogue.
- [MITRE ATT&CK](https://attack.mitre.org/) — technique tags on the generated rules.

**Platform**
- [FastAPI](https://fastapi.tiangolo.com/), [Starlette](https://www.starlette.io/), [Uvicorn](https://www.uvicorn.org/) and [Pydantic](https://docs.pydantic.dev/) — the backend.
- [Electron](https://www.electronjs.org/) & [electron-builder](https://www.electron.build/) — the desktop app.

## Changelog

### 1.0.2

- **In-container log-file capture** — the before/after log diff no longer reads
  only container stdout. It now also reads the log-file paths for the CVE's
  product from the Log-file reference and diffs them **inside the lab container**
  (`docker exec`), so apps that log to a file (Apache `access_log`, Tomcat
  `catalina.out`, …) are captured. When a product isn't covered, the LLM guesses
  the paths and the guess is cached into the Log-file reference, so it shows up
  on the Logs page. The diff view lists which source produced each new line and
  flags AI-guessed paths.
- **Docs** — clarify how each rule is tested (Sigma by pySigma in pure Python;
  Suricata/Falco by their real engines, host binary or Docker image on demand)
  and that the PoC sandbox is not Python-only.

### 1.0.1

- **Empty catalogue by default** — a fresh install starts with no CVEs; add your
  own from the UI or CLI. (Previously it seeded four reference CVEs and two
  placeholders.)
- **Delete a CVE** — a per-card delete button (and `DELETE /api/cves/{id}`)
  removes a CVE and all of its data; with the empty seed, deleted CVEs stay
  deleted across restarts.
- **Refresh NVD for all CVEs** — a dashboard button in the desktop launcher
  (next to *Update KEV*) re-enriches every real CVE id in the catalogue from NVD
  in one click (`POST /api/nvd/refresh_all`), rate-limit aware.
- **Docs** — clarify that Docker runs the Suricata/Falco engines and the PoC
  sandbox on demand, and that the sandbox image matches the PoC: Python 3 by
  default, Python 2 for legacy PoCs, or the `gcc` toolchain for C/C++ PoCs.

### 1.0.0 — first public release

First complete, end-to-end release: generate a detection pack for a CVE, then
**prove** it against a live vulnerable lab.

- **CVE catalogue** with NVD 2.0 enrichment and CISA KEV cross-referencing; add
  any CVE by id, or by name + version hint when it is not yet in NVD.
- **Detection-pack generation** — Sigma, Suricata and Falco rules, hunting
  queries (KQL/SPL/Elastic), event-log guidance, mitigations and a
  non-intrusive (fingerprint-only) discovery check. Generate the whole pack or
  one element at a time.
- **Loopback Docker labs** — build and launch a version-pinned vulnerable
  instance, bound to `127.0.0.1` only, with the compose reviewed before launch.
- **Proof-of-concept runner** — search nomi-sec or paste a git URL; the PoC runs
  in a disposable Docker sandbox that shares only the lab's network, never the
  host. Usage auto-probe, editable command, and a stdin box for shell PoCs.
- **Prove-it testing** — replay the real captured telemetry: Sigma via pySigma
  (pure Python), Suricata and Falco via the real engines, run on-demand in a
  container when no host binary is present. Validate the discovery check against
  the live lab.
- **Telemetry-grounded packs** — rebuild a pack from the real captured attack
  logs and pcap so the rules are written against what the exploit actually
  produced, not a guess.
- **Inline rule editing** and **🛠 AI troubleshoot** — hand a failing rule, its
  engine error and the real telemetry back to the model and apply the fix.
- **Append-only activity log**, per-product **log-file reference**, and an
  illustrated in-app **walkthrough**.
- **Three front-ends** sharing one engine and `data/` folder: desktop app
  (Windows/macOS/Linux installers), web app, and a JSON/CSV/text CLI.
- API keys are **encrypted at rest** and never returned by the API; the
  discovery check and validation runner refuse any non-loopback/non-private
  target.

## License

MIT.
