<h1 align="center">🦉 OCVSS</h1>

<p align="center"><b>CVSS 3.1 / 4.0 Calculator</b><br/>
base · temporal · environmental · MacroVector · batch · grade · explain</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OCore-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Go-1.22%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OCVSS/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Score only vectors and findings you are authorised to assess. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OCVSS is fully open source.** The complete source code is published in
> this repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OCVSS is an offline cvss 3.1 / 4.0 calculator written in Go. Scoring the same CVE three different ways — a web calculator, a spreadsheet, a half-remembered script — was wasting time on every engagement. I wanted one offline binary that speaks both CVSS 3.1 and 4.0, runs the real MacroVector table (not a shortcut), and then does the next thing a scorer actually needs: explain the metrics, sensitivity, compare, batch a file, grade and export. Reports export as txt, Markdown, JSON, CSV or SARIF where applicable, and everything runs as one static binary with no third-party modules.

---

## 💭 Why I built this

Scoring the same CVE three different ways — a web calculator, a spreadsheet, a half-remembered script — was wasting time on every engagement. I wanted one offline binary that speaks both CVSS 3.1 and 4.0, runs the real MacroVector table (not a shortcut), and then does the next thing a scorer actually needs: explain the metrics, sensitivity, compare, batch a file, grade and export. That is OCVSS.

— Khaled.s.Haddad

---

## ✨ Features

- **CVSS 3.1 and 4.0** — full MacroVector algorithm for v4.0, base / temporal / environmental for v3.1
- **Explain** — per-metric breakdown of a vector
- **Sensitivity** — what-if analysis of how each metric moves the score
- **Compare / normalize / validate** — side-by-side vectors, canonical order, script-friendly checks
- **Batch scoring** with txt / md / json / csv / SARIF export and A+…F grading
- **Reference material** — examples, templates, dictionary, SLA table
- Interactive menu, demo and built-in self-test
- Standard library only — one static binary, fully offline
- **HTML report** — one self-contained page, the ending of `--output` decides the format
- **Honest exit codes** — a batch line that is no valid vector is named and ends with `1`

---

## ⚙️ Requirements

- **Linux**
- From source: Go 1.22 or newer (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OCVSS` from the
[v2.0.0 release](https://github.com/owlsecx/OCVSS/releases/tag/v2.0.0):

```bash
chmod +x OCVSS
./OCVSS
```

**From source:**

```bash
git clone https://github.com/owlsecx/OCVSS.git
cd OCVSS
go build -o OCVSS .
./OCVSS
# or install it into your Go bin directory:
go install github.com/owlsecx/OCVSS@latest
```

---

## 🚀 Usage

```bash
# a v4.0 vector
OCVSS --vector "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"

# a v3.1 vector with the full metric breakdown
OCVSS --vector "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" --explain

# score a file of vectors and export SARIF
OCVSS --input vectors.txt --format sarif --output cvss.sarif

# what-if sensitivity
OCVSS --sensitivity "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"

OCVSS --input vectors.txt --output cvss.html        # page with all scores
```

Run `OCVSS` with no flags for the interactive menu. `--help` lists every flag.

---

## 🗂️ Project layout

```
main.go        flags, entry point and the demo
ui.go          colours, banner, prompts and tables
report.go      finding model, grading and txt/md/json/csv/sarif export
cvss4.go       CVSS 4.0: metrics, parsing, MacroVector and the scoring table
cvss3.go       CVSS 3.1: metrics, parsing and the base/temporal/environmental formula
score.go       the scoring front-end, interpretation and batch scoring
sensitivity.go  what-if sensitivity, vector normalisation and validation
reference.go   CVE examples, templates, dictionary, SLA table and guidance
tui.go         interactive menu and screens
help.go        in-app help pages
selftest.go    engine regression tests against known-good scores
html.go, htmlreport.go   HTML report
```

---

## 🔍 Transparency

OCVSS is fully open source: the complete code is in this repository, so you can
read exactly what it does. **No telemetry, no analytics, no licence check-in.**
It uses only the Go standard library. Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OCVSS/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
