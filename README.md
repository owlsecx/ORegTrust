<h1 align="center">🦉 ORegTrust</h1>

<p align="center"><b>Container Image Trust & Registry Auditor</b><br/>
policy.json · registries.conf · sigstore · containers.conf · storage.conf · containerd · CRI-O · daemon.json · auth</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OScan-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OScan"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.11%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.11+"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center"><a href="https://owlsec.org"><b>owlsec.org</b></a></p>

---

> ⚠️ **AUTHORISED USE ONLY.** Audit only hosts and configurations you own or are
> explicitly permitted to assess. ORegTrust is strictly **read-only**.

## 📌 Overview

ORegTrust audits **container image-trust and registry configuration** across the
whole stack. It reviews Podman/Buildah/skopeo **`policy.json`** (signature
enforcement), **`registries.conf`** and **sigstore lookaside** config,
**`containers.conf`** and **`storage.conf`**, **containerd** (`config.toml`,
`hosts.toml`), **CRI-O**, and **Docker** (`daemon.json`) — plus **auth files**
that may expose pull credentials. A **120-rule engine** flags missing signature
enforcement, `insecureAcceptAnything`, insecure/HTTP/IP registries, dangerous
default **capabilities**, **sensitive mounts**, weak passwords and exposed
secrets. Findings are severity-graded with **CWE** and **MITRE ATT&CK** context,
rolled into a letter grade, and exported to **TXT / MD / JSON / CSV / SARIF**,
with hardening templates.

## 💭 Why I built this

"Pull from anywhere, verify nothing" is the default on too many container hosts:
a `policy.json` that accepts anything, an HTTP registry marked insecure, a
containerd mirror without TLS, a world-readable `auth.json` full of pull
secrets. These live across half a dozen files in three config languages (JSON,
TOML, YAML). I wanted one read-only auditor that parses them all, knows what
signature enforcement and a safe registry config look like for Podman,
containerd, CRI-O and Docker, and emits a graded SARIF report.

## ✨ Features

- **Image trust** — `policy.json` signature requirements, sigstore lookaside, scope coverage cross-check
- **Registries** — `registries.conf` insecure/blocked/HTTP/IP endpoints, short-name aliases
- **Engines** — containerd (`config.toml`, `hosts.toml`), CRI-O, Docker `daemon.json`
- **Host** — `containers.conf` capabilities & mounts, `storage.conf`
- **Credentials** — auth file discovery, exposure and basic-auth redaction
- **Output** — 120 rules, letter grade, hardening templates, rule explainer, TXT/MD/JSON/CSV/SARIF, `--fail-on`
- Interactive console TUI and a full non-interactive CLI — read-only

## 📥 Install

```bash
git clone https://github.com/owlsecx/ORegTrust.git
cd ORegTrust
pip install .           # installs the `ORegTrust` command
# or: python3 -m oregtrust
```

Pure standard library (uses `tomllib`) — needs **Python 3.11+**, no third-party
dependencies.

## 🚀 Usage

```bash
ORegTrust --audit                              # full audit of this host (/)
ORegTrust --audit --root ./collected           # audit an offline collected tree
ORegTrust --file policy.json                   # audit a single config file
ORegTrust --audit --format sarif -o out.sarif
ORegTrust --template podman-policy             # hardened baseline
ORegTrust --list-rules
ORegTrust --explain TRUST-001
ORegTrust --demo                               # built-in self-test
ORegTrust                                       # interactive console
```

## 🗂️ Project layout

A Python package (`oregtrust/`): `identity`, `colours`, `ui`, `config`,
`severity`, `rules_catalog`, `data_const`, `helpers`, `context`, `yaml_parse`,
`checks_policy`, `checks_registries`, `checks_containers`, `checks_containerd`,
`checks_crio_docker`, `checks_auth`, `audit`, `render`, `exporters`,
`save_export`, `rules_view`, `templates`, `demo`, `interactive`, `menu`, `cli`
and `entry_point`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/ORegTrust/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
