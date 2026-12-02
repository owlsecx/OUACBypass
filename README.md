<h1 align="center">🦉 OUACBypass</h1>

<p align="center"><b>UAC Bypass Technique Catalog</b><br/>
Catalog · Config Scan · Lookup · Hardening · Grade · Export</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OAttack-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Go-1.22%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0.1-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OUACBypass/releases/tag/v1.0.1"><b>⬇️ Download v1.0.1</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Analyse only exports and systems you own or have
> explicit written permission to review. Unauthorised use is illegal. This tool
> is a read-only reference catalog and offline configuration auditor; it does
> not execute UAC bypasses against live hosts.

---

## 📌 Overview

> 🔓 **OUACBypass is fully open source.** The complete source code is published in
> this repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OUACBypass is an offline Windows UAC (User Account Control) technique catalog
and configuration auditor written in Go. It documents auto-elevate binaries,
registry hijacks, COM interface abuses, mock-directory and environment-variable
tricks with detection and mitigation notes, and scans exported registry /
policy / autostart text for exposure indicators. Findings are graded from A+ to
F with MITRE ATT&CK tags (primary T1548.002) and export as txt, Markdown, JSON,
CSV or SARIF. Everything runs from an interactive menu, or straight from the
command line for scripts and engagement reports. Analysis only — it never talks
to a live Windows host.

---

## 💭 Why I built this

UAC bypass write-ups are scattered across blog posts, GitHub gists and old lab
notes. When I pull a registry export from an engagement I want one place that
both *names the technique* and *flags the config that makes it possible* —
fodhelper hijacks, SilentCleanup / windir overrides, ConsentPromptBehaviorAdmin
left at 0 — without spinning up a Windows VM just to look something up. That is
OUACBypass.

— Khaled.s.Haddad

---

## ✨ Features

- **Offline catalog** of 20+ Windows UAC bypass techniques (registry, COM,
  mock-dir, environment, DLL hijack and related families)
- **Technique lookup** by id, name or auto-elevate binary
- **Config scanner** for registry / policy exports — EnableLUA, consent prompts,
  FilterAdministratorToken, ms-settings / mscfile hijack keys, windir overrides,
  SilentCleanup and autoElevate markers
- **Auto-elevate binary inventory** drawn from the catalog
- **Hardening checklist** for defenders
- **Posture grading** from A+ to F with MITRE ATT&CK tagging (T1548.002 and friends)
- **Reports** as `txt`, `md`, `json`, `csv` or `sarif`
- **Interactive menu** with catalog, lookup, analyze, export and in-app help
- **Built-in self-test** (`--selftest`) and synthetic `--demo`
- Standard library only — no third-party modules, a single static binary

---

## ⚙️ Requirements

- **Linux**
- From source: Go 1.22 or newer (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OUACBypass` from the
[v1.0.1 release](https://github.com/owlsecx/OUACBypass/releases/tag/v1.0.1):

```bash
chmod +x OUACBypass
./OUACBypass
```

**From source:**

```bash
git clone https://github.com/owlsecx/OUACBypass.git
cd OUACBypass
go build -o OUACBypass .
./OUACBypass
# or install it into your Go bin directory:
go install github.com/owlsecx/OUACBypass@latest
```

---

## 🚀 Usage

Launch `OUACBypass` with no arguments for the interactive menu, or drive it from
the command line:

```bash
# synthetic walkthrough
OUACBypass --demo

# print the built-in technique catalog
OUACBypass --catalog
OUACBypass --list

# analyze a registry / policy export
OUACBypass --input export.reg --format sarif --output out.sarif

# label the engagement target in the report
OUACBypass --input export.reg --target LabBox --format json

# how-to-use screen (includes the legal warning)
OUACBypass --howto

# built-in self-test
OUACBypass --selftest
```

Run `OUACBypass --help` for every flag.

---

## 🗂️ Project layout

```
main.go          command-line entry point & flag handling
ui.go            terminal colours, banner, prompts and tables
types.go         Finding / Section / MenuItem / AnalysisResult types
severity.go      severity ranks, weights, colours and A+..F grading
help.go          usage, HOW TO USE and catalog printing
report.go        result renderer and txt/md/json/csv/sarif exporters
tui.go           interactive menu and analyze / export / about actions
mitre.go         MITRE ATT&CK reference table
util.go          entropy, encoders, text and binary helpers
graph.go         small weighted graph helpers
sid.go           SID parsing and well-known RID labels
hash.go          hash-line detection helpers
ldif.go          LDIF / CSV text helpers
gradeutil.go     risk buckets and grade combining
uac.go           UAC technique catalog, config scanner and domain hooks
selftest.go      in-app help content and built-in self-test
```

---

## 🔍 Transparency

OUACBypass is fully open source: the complete code is in this repository, so you
can read exactly what it does. **No telemetry, no analytics, no licence
check-in.** It never contacts the network and uses only the Go standard library;
it reads the exports you give it, and writes a report only when you ask for one.
Verify it yourself — read `uac.go` and `report.go`.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback

Found a bug or have an idea? Open an
[issue](https://github.com/owlsecx/OUACBypass/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

OUACBypass is part of the **OwlSec Toolkit**: 275+ original security and privacy
tools, shipped in [Owl OS](https://github.com/owlsecx/owl-os).

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0](LICENSE).
