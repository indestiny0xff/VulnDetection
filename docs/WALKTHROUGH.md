# VulnDetection — the full walkthrough

> **Generate detection, then *prove* it against a live vulnerable lab.**

This guide walks the whole platform end to end, feature by feature, using one
real CVE as the worked example: **CVE‑2025‑55182 — "React2Shell"**, a
pre‑authentication RCE in React Server Components (the Flight reply decoder).
Every screenshot below is the real app, and every engine result shown is a real
run captured against a live lab — nothing here is mocked.

The core idea: an LLM is good at *drafting* detections, but you should never
trust a rule you have not seen fire. So the platform treats generation as a
**hypothesis**, then proves it against a vulnerable instance you launch, a real
PoC you run, and the actual telemetry that attack produced.

---

## The 30‑second mental model

```
  pick a CVE  ──►  enrich (NVD/KEV)  ──►  GENERATE detection pack   (hypothesis)
                                             │  Sigma · Suricata · Falco
                                             │  hunting queries · discovery check
                                             ▼
  launch a loopback Docker lab  ──►  run a real PoC in a sandbox
                                             │  capture the before/after log diff + pcap
                                             ▼
  PROVE it:  does the Sigma rule fire on the captured logs?            (ground truth)
             does Suricata alert on the attack pcap?
             does the discovery check actually flag the live target?
                                             │
                                             ▼
  rebuild the pack FROM the real telemetry  ·  edit any rule  ·  🛠 AI‑troubleshoot a failing rule
```

---

## 1. The CVE catalogue

The landing page is the catalogue: public reference CVEs (Log4Shell,
Spring4Shell, MOVEit, Struts…) plus anything you add. Each card shows severity,
tags, CVSS and how many detection packs you have generated for it. The filter
box at the top does a live substring match across CVE id, product and tags.

![CVE catalogue](img/01-catalogue.jpg)

Click a card to open it. We pick **CVE‑2025‑55182**.

> **Add your own:** `+ Add CVE` in the left menu. You do **not** need the CVE to
> be in NVD — give it a name plus a product/version hint and load a PoC by URL,
> and the whole pipeline still works. That matters when a PoC drops before the
> CVE is formally issued.

---

## 2. Enrichment — NVD + CISA KEV

Opening the CVE pulls the authoritative record from **NVD 2.0** (and flags it if
it is on the **CISA KEV** list). You get the CVSS vector, the exact affected
version ranges, the CWE, and the reference links — the ground facts the
generator is told to respect.

![CVE detail with NVD enrichment and generation controls](img/02-cve-nvd.jpg)

For React2Shell that's **CVSS 10 / CWE‑502 (unsafe deserialization)**, affected
`react` 19.0.0–19.2.0 and the Next.js App‑Router ranges that embed the
vulnerable `react-server-dom-*` packages.

---

## 3. Generate the detection pack (the hypothesis)

`Generate detection pack` asks the model for a full pack in one shot, or use the
per‑element chips (**Overview, Sigma, Suricata, Falco, Hunting, Event logs,
Discovery check, Mitigations, References**) to generate just one.

A pack contains:

| Element | What it is |
|---|---|
| **Sigma rule** | Vendor‑neutral log detection (evaluated with pySigma, pure Python) |
| **Suricata rule** | Network IDS signatures (loaded into the real Suricata engine) |
| **Falco rule** | Runtime syscall detection — for local/kernel/container exploits |
| **Hunting queries** | KQL / SPL / Elastic one‑liners |
| **Event‑log guidance** | What to turn on and where the signal lands |
| **Discovery check** | A **non‑intrusive** Python fingerprint script (never an exploit) |
| **Mitigations / References** | Fix guidance and sources |

> **Safety:** the discovery check is fingerprint‑only by construction. The
> generation prompt forbids exploit payloads, command execution, destructive
> input and reverse shells. The check is shown to you before it can ever run.

The generated pack view (below) is the telemetry‑grounded one we build in step 8
— note the **⚡ telemetry‑grounded** badge and the summary, which calls out
exactly what the grounding changed.

![Detection pack — summary tab, grounded badge, discovery-check validator](img/05-pack-summary.jpg)

---

## 4. Launch a vulnerable lab (loopback only)

The **Lab instance** card builds an intentionally‑vulnerable container of the
affected version. You review the generated `docker-compose` before launch, and
the lab is **bound to loopback only** — it is for your own authorized lab, it
cannot be reached from the network.

![Lab instance, Proof-of-concept and Previous packs cards](img/03-lab-poc-packs.jpg)

For React2Shell this is a Next.js 19.2.0 app on `127.0.0.1:3000`.

---

## 5. Find a real PoC

`Find PoCs` searches **nomi‑sec** for public exploit code for this CVE (or paste
a git URL into *Prepare*). Results are ranked by stars; the live filter box
narrows a long list by name/description.

![Find PoCs — nomi-sec results with the filter bar](img/04-find-pocs.jpg)

Each result has **View** (browse the clone), **README**, and **Use** (prepare
it). For React2Shell we use a React2Shell exploit toolkit.

> **Safety:** PoC code is third‑party and untrusted. It runs in a **disposable
> Docker sandbox** that shares **only the lab container's network namespace** —
> never your host. The clone is mounted **read‑only**. You can read and edit any
> file in the clone before running.

**Prepare** clones the repo and runs a *usage probe* (it installs the PoC's
requirements first, then runs it with `--help` so you can see how to drive it).
It also suggests a ready‑to‑run command, e.g.:

```
pip install -r requirements.txt 2>/dev/null; pip install requests urllib3 2>/dev/null; python3 exploit.py {host} {port}
```

`{host}`/`{port}` are filled from your launched lab.

**Not just Python.** The sandbox image is chosen to match the PoC: a **Python 3**
image by default, **Python 2** for legacy PoCs, or the **gcc** toolchain
(`gcc:13`) when the command compiles. For a C/C++ PoC, Prepare generates a
compile‑then‑run command instead — e.g. `cc -O2 -o /tmp/poc main.c && /tmp/poc
{host} {port}` (or a `make` build into `/tmp`, since the clone is mounted
read‑only). Edit the command freely; the image follows whatever interpreter or
compiler it uses.

---

## 6. Run the PoC → capture real telemetry

With the lab up, **Run** executes the (edited) command in the sandbox. Many PoCs
want an interactive shell — the **stdin / commands to send** box lets you queue
the commands to pipe in (e.g. `id`\n`whoami`), so a shell PoC runs
non‑interactively.

The run captures:

- the PoC's **stdout/stderr** (the real exploit verdict),
- the **before/after log diff** of the lab container,
- a **pcap** of the attack traffic (a tiny tcpdump sidecar in the lab netns).

Real captured exploit output against the live lab:

```
[+] Target is VULNERABLE
```

That diff and pcap are the **ground truth** the rest of the pipeline proves
against.

---

## 7. Prove each detection — don't trust it

Every rule tab has a **Prove it — don't trust it** panel. This is the heart of
the platform.

### Sigma

The Sigma tab shows the rule (with ATT&CK tags), a **✎ Edit** button, and the
Prove panel. **Test against telemetry** runs the rule — via **pySigma, pure
Python, always available** — against the *real captured log lines*.

![Sigma tab — rule, Edit, and the Prove / AI-troubleshoot panel](img/06-sigma.jpg)

Real result against the captured React2Shell telemetry:

```
Sigma: matched = true
```

### Suricata

The Suricata tab holds the network signatures. **Validate / test** loads them
into the **real Suricata engine** and replays them on the captured attack pcap.
If no Suricata binary is on the host, the app runs it **on‑demand in a
container** — so Validate/Test works at a click either way.

![Suricata tab — multiple alert rules + the Prove panel](img/07-suricata.jpg)

Real result replaying the attack pcap:

```
Suricata: validate valid = true   (engine: docker)
          scan ran = true, fired = true, alerts = 10
          sids: 9551821, 9551822, 9551823, 9551826, 9551827
```

### Falco

Falco is the runtime (eBPF/syscall) engine — it applies when the exploit runs on
the host kernel rather than over the network. **Validate** confirms the rule
loads; behavioural proof comes from running the PoC under a syscall trace.

### Discovery check

The **Validate the discovery check** card (host/port pre‑filled from your lab)
runs the fingerprint script against the live target. The validation runner
**refuses any target that is not loopback / RFC1918 / ULA / link‑local**, so it
can never scan the internet.

Real verdict against the live lab:

```
discovery check: verdict = vulnerable, confidence = high
```

---

## 8. Rebuild the pack *from* the real attack (telemetry‑grounded)

This is the feature that makes the tool fast for 0‑days. Once you have a capture,
the **⚡ Build detection pack from this attack** button feeds the *real captured
log lines + pcap summary + PoC output* back to the model and regenerates the
pack **grounded in what the attack actually produced** — not in what the model
imagined.

The resulting pack carries the **⚡ telemetry‑grounded** badge (step 3
screenshot), and its summary states exactly what grounding fixed. For
React2Shell it closed two real gaps:

> *"The Sigma rule now also matches raw log lines, because the captured container
> log has no `cs-method` or `cs-body` fields. The Suricata rules no longer depend
> on `$HOME_NET`, which by default excludes the 127.0.0.1 target in the capture."*

Those are exactly the kind of gaps that make a hand‑written rule silently fail in
production — caught here because the rule was tested on real telemetry.

---

## 9. Edit any rule inline

Every rule (Sigma / Suricata / Falco / discovery check / event‑log guidance) has
a **✎ Edit** button: tweak the rule in place, **Save**, and immediately re‑run
**Prove it** to confirm your edit still fires. The edit persists to the pack and
is re‑testable.

---

## 10. 🛠 AI troubleshoot — fix a failing rule automatically

When a rule *doesn't* work — Suricata rejects it, Sigma doesn't match, the
discovery check errors — the **🛠 AI troubleshoot** button (next to *Test* in
every Prove panel) hands the model three things:

1. the **failing rule** itself,
2. the **engine's error / test output**,
3. the **real captured telemetry** it has to work against,

and applies the corrected element back into the pack. Then you just re‑run
**Prove it** to confirm.

This loop is real and verified. Here is an actual run where we deliberately broke
the Suricata rule, then let AI troubleshoot fix it:

```
BEFORE troubleshoot:  valid = false   (engine rejected the rule)
🛠 AI troubleshoot  →  section: suricata regenerated from the error + telemetry
AFTER troubleshoot:   valid = true,  fired = true,  alerts = 8
```

The whole cycle is audited (see step 12):

```
pack.edit              field=suricata
test.suricata          valid=false  fired=false
pack.troubleshoot.start section=suricata
pack.troubleshoot.ok    section=suricata
test.suricata          valid=true   fired=true
```

---

## 11. Manage packs — open, delete, regenerate

The **Previous packs** card lists every pack for the CVE with **Open** and
**Delete** (step 4 screenshot). Open restores a pack with all its tabs and
re‑testable rules; Delete removes it and its run directory. The pack's
**Regenerate with feedback** box lets you steer a fresh generation in words.

---

## 12. Everything is logged — the Activity trail

**Activity** opens an append‑only audit log of every action — enrichment,
generation, each test, edits, troubleshoots — with a multi‑word filter. This is
what makes a run reproducible rather than asserted; the screenshot below shows
the real troubleshoot cycle from step 10 recorded in order.

![Activity log with multi-word filter](img/08-activity.jpg)

---

## 13. Per‑product log‑file reference

**Log‑file reference** is a curated map of where each big internet‑exposed
product writes its logs, the format, and the on‑disk signal to hunt for — with
an **All KEV products** tab and AI generation (cached) for anything not curated.

![Per-product log-file reference](img/10-logref.jpg)

---

## 14. Settings — bring your own model

**Settings** configures the LLM provider (Anthropic Claude / OpenAI), the model,
and the reasoning effort. The API key is **encrypted at rest** with
`DETECT_SECRET` and **never returned by the API** — the field shows only whether
a key is set (here, supplied via environment).

![LLM settings](img/09-settings.jpg)

---

## 15. Same pipeline from the command line

Everything above is scriptable. The CLI (`vulndetection.sh` / `.ps1` / `.cmd`,
or `python -m app.cli`) exposes the same handlers — enrich, generate, compose,
status, validate, interpret — and every command returns JSON **and** CSV **and**
a text view, so it drops into pipelines. (Lab launch and PoC runs are web‑UI
only, by design — they execute third‑party code.)

---

## The through‑line

Generation is the easy half and the untrustworthy half. VulnDetection makes you
*earn* the detection: launch the real vulnerable app, run the real exploit,
capture what it actually did, and only believe a rule once you have watched it
fire on that evidence — with the model on hand to ground the pack in the real
telemetry and to repair any rule that doesn't fire.
