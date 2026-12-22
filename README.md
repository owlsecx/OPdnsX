<h1 align="center">🦉 OPdnsX</h1>

<p align="center"><b>PowerDNS Configuration Hardening Auditor</b><br/>
Authoritative · Recursor · dnsdist · Lua · API · AXFR · DNS UPDATE · DNSSEC · ACL · secrets</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OScan-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OScan"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OPdnsX/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Audit only name servers you own or are explicitly permitted to assess. Unauthorised use is illegal.

## 📌 Overview

> 🔓 Fully open source (GNU GPL-3.0) · pure Python standard library · no runtime dependencies.

OPdnsX audits a PowerDNS deployment from its configuration on disk, strictly
read-only, across all three daemons: the Authoritative server (`pdns.conf`), the
Recursor (`recursor.conf` / `recursor.yml`) and dnsdist (`dnsdist.conf` + Lua). A
YAML-lite parser and static Lua analysis build a per-daemon document model
(following `include-dir`), which is then checked for API exposure and key
strength, AXFR and DNS UPDATE policy, DNSSEC, ACLs / `allow-from`, backend
credentials, the webserver and control sockets, secrets and file ownership &
permissions. Findings map to a CWE and a MITRE ATT&CK technique, are scored into
an A–F grade, and export as TXT / Markdown / JSON / CSV / SARIF.

## 💭 Why I built this

PowerDNS is three very different daemons with three config dialects, and the
dangerous settings are easy to miss: an open `webserver-allow-from`, `disable-
axfr=no` with `allow-axfr-ips=0.0.0.0/0`, `dnsupdate=yes` without ACLs, a weak
`api-key`, DNSSEC off on a recursor. I wanted one offline tool that understands
all three (including the Lua side of dnsdist), follows includes, and grades the
whole deployment with the hardened config to fix it.

## ✨ Features

- **Authoritative** (`pdns.conf`) — API, AXFR, DNS UPDATE, backends, webserver
- **Recursor** (`recursor.conf` / `recursor.yml`) — `allow-from`, DNSSEC, API
- **dnsdist** (`dnsdist.conf`, Lua) — static analysis of ACLs, consoles, keys
- **YAML-lite parser** (recursor.yml) and **Lua helpers** (static)
- Per-daemon **document model** following `include-dir`
- **Shared checks** — API exposure & key strength, control sockets, secrets
- **File ownership / permissions** checks
- **Framework mapping** — CWE + MITRE ATT&CK, A–F grade
- `--root`-aware discovery
- **Exports** — TXT / Markdown / JSON / CSV / SARIF, `--fail-on` CI gate
- **Hardened templates** (`--template`), rule catalogue, **self-test** (`--demo`)
- Interactive menu-driven TUI and a full non-interactive CLI

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: nothing else needed
- From source: Python 3.8+, standard library only

## 📥 Install

```bash
git clone https://github.com/owlsecx/OPdnsX.git
cd OPdnsX
pip install .          # installs the `OPdnsX` command
# or: python3 -m opdnsx
```

## 🚀 Usage

```bash
OPdnsX                                           # interactive menu
OPdnsX --demo                                    # insecure sample configs
OPdnsX --auth /etc/powerdns/pdns.conf            # audit the Authoritative server
OPdnsX --recursor /etc/powerdns/recursor.conf    # audit the Recursor
OPdnsX --dnsdist /etc/dnsdist/dnsdist.conf       # audit dnsdist
OPdnsX --root ./rootfs --scan --format sarif -o out.sarif --fail-on high
OPdnsX --template | --explain OPX-001 | --list-rules | --version
```

## 🗂️ Project layout

A Python package (`opdnsx/`): `identity_constants`, `colour_design_system`,
`banner`, `ui_primitives`, `config`, `finding_model`, `rule_catalogue`,
`fs_context`, `knowledge_base`, `generic_helpers`, `yaml_lite`, `lua_helpers`,
`document_model`, the check modules (`checks_shared`, `checks_authoritative`,
`checks_recursor`, `checks_dnsdist`, `checks_perms`), `discovery`,
`audit_helpers`, `scoring`, `rendering`, `exports`, `save_clipboard`,
`hardened_templates`, `demo_selftest`, `interactive_modules`, `main_menu`,
`cli_non_interactive_mode` and `entry_point`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OPdnsX/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
