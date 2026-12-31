<div align="center">

<img src="../shared/images/logo.png" width="112" height="112" alt="DataSim logo">

# DataSim

**Network security data simulation toolkit: Syslog · SNMP · Kafka · Certificates**

<!-- languages:start -->
<p align="center">
  <a href="../README.md"><picture><source media="(prefers-color-scheme: dark)" srcset="../shared/images/languages/zh-CN-inactive-dark.svg"><img src="../shared/images/languages/zh-CN-inactive-light.svg" alt="简体中文" height="32"></picture></a>
  <a href="README.zh-TW.md"><picture><source media="(prefers-color-scheme: dark)" srcset="../shared/images/languages/zh-TW-inactive-dark.svg"><img src="../shared/images/languages/zh-TW-inactive-light.svg" alt="繁體中文" height="32"></picture></a>
  <a href="#datasim"><picture><source media="(prefers-color-scheme: dark)" srcset="../shared/images/languages/en-active-dark.svg"><img src="../shared/images/languages/en-active-light.svg" alt="English" height="32"></picture></a>
</p>
<!-- languages:end -->

[![Latest release](https://img.shields.io/github/v/release/ztsoft/DataSim?sort=semver&label=latest&color=2f80ed)](https://github.com/ztsoft/DataSim/releases)
[![Downloads](https://img.shields.io/github/downloads/ztsoft/DataSim/total?label=downloads&color=2ea44f)](https://github.com/ztsoft/DataSim/releases)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%20%2F%2011%20x64%20%C2%B7%20Linux%20x86__64-0078D4)](#-system-requirements)
[![License](https://img.shields.io/badge/License-AGPL--3.0--or--later-A42E2B?logo=gnu&logoColor=white)](../LICENSE)
[![CI](https://github.com/ztsoft/DataSim/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/ztsoft/DataSim/actions/workflows/ci.yml)

[Features](#-features) · [Download](#-download) · [Documentation](#-documentation) · [Building from Source](#-building-from-source) · [Acknowledgements](#-acknowledgements) · [License](#-license)

</div>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../shared/images/syslog.png">
  <img src="../shared/images/syslog-light.png" alt="DataSim Syslog sending page: transport UDP / TCP / TLS / TLCP, send control, message template and live metrics">
</picture>

<br>

DataSim is written in Rust for security operations and device-integration testing. On a single machine it simulates Syslog, SNMP Agent responses, SNMP Traps and Kafka messages, issues SM (Chinese national standard) and post-quantum certificates, and probes the cipher suites and certificate setup of remote services — so you can verify whether collectors, SIEM, NMS and Kafka consumers parse, store and comply correctly. The Windows edition is a native desktop app built with GPUI Kit; the Linux edition is a single executable `datasim` that provides a resident HTTPS service, a CLI and AI assistant (MCP) access, with built-in continuous monitoring. Both editions share the same business code and configuration format.

## ⚡ Two Editions

| | Windows Desktop | Linux Headless |
| --- | --- | --- |
| Form | `datasim-gpui.exe`, double-click to run, native GPUI window (12 feature pages) | Single file `datasim`: `datasim daemon` + CLI + `datasim mcp` |
| Host process | The UI process itself | `datasim daemon` managed by systemd; CLI and MCP call it over HTTPS by default (`--local` runs in-process) |
| AI access (MCP) | Built-in stdio MCP server, 37 tools | `datasim mcp`, 39 tools (2 more read-only monitoring tools) |
| External API | — | HTTPS REST (default `https://127.0.0.1:18765`), self-signed certificate + Bearer token; mTLS and TLCP supported |
| Continuous monitoring | — | CPU / memory / disk / network / own footprint; sampled every second, CSV history kept 7 days, threshold alerts |
| Config sections | 8 module configs + `settings` | plus `monitor` and `api` (10 sections in total) |
| Data root | `data\`, `logs\` next to the exe | `$DATASIM_HOME/{data,logs,run,pki}` (root defaults to `/var/lib/datasim`) |

## ✨ Features

<table>
<tr>
<td width="50%" valign="top"><img src="../shared/images/syslog.png" width="440" alt="Syslog page: transport UDP / TCP / TLS / TLCP, send control and message template, live metrics on top"><br><b>Syslog Sending</b>: UDP / TCP / TLS / TLCP transports, 28 template presets (RFC 5424, RFC 3164, CEF, Huawei, …), custom fields, live preview and file data sources (re-read before every start); rate-based sending with optional total count, duration and payload padding; UDP now uses the same framing as TCP, and a message exceeding 65,507 bytes is not sent and raises a warning.</td>
<td width="50%" valign="top"><img src="../shared/images/certs.png" width="440" alt="Certificates page: RSA / EC / Ed25519 / SM2 / ML-DSA / SLH-DSA algorithms, dual SM certificates, PKCS#12 and ML-KEM key generation"><br><b>Certificates</b>: self-signed RSA / EC / Ed25519 / SM2 / post-quantum ML-DSA and SLH-DSA certificates, SM dual certificates, PKCS#12 and symmetric key export, ML-KEM key generation and self-test; auto-detects local OpenSSL / Tongsuo and bundles Tongsuo 8.5.0 (one engine for SM2 and PQC).</td>
</tr>
<tr>
<td width="50%" valign="top"><img src="../shared/images/probe.png" width="440" alt="Cipher probe page: inspects cipher suites, certificate chains and post-quantum support of HTTPS / TLS / TLCP / SSH targets"><br><b>Cipher Probe</b>: probes cipher suites, certificate chains and post-quantum support (ML-KEM / ML-DSA, …) of HTTPS / TLS / TLCP / SSH targets, and reports verdicts against Chinese cryptography-assessment and Classified Protection 2.0 (DJCP) baselines; choose full or standard mode and cap concurrency, plus a separate advisory for retired algorithms (DSA, deprecated DH groups, P-256 / Ed25519, …) that leaves the existing verdicts unchanged.</td>
<td width="50%" valign="top"><img src="../shared/images/kafka.png" width="440" alt="Kafka producer page: cluster connection, message template, data source and send control"><br><b>Kafka Producer</b>: produces text or Avro (Confluent wire format) messages at a set rate, with SASL authentication, compression and batching; live metrics for produced count, rate, failures, traffic and uptime.</td>
</tr>
<tr>
<td width="50%" valign="top"><img src="../shared/images/agent.png" width="440" alt="SNMP Agent page: listen address and versions, OID table and batch random OID generation"><br><b>SNMP Agent</b>: answers GET / GETNEXT / WALK for v1 / v2c / v3 (USM); OID table with 8 value types, random value generation and standard MIB presets, batch random OID generation by prefix, JSON import / export.</td>
<td width="50%" valign="top"><img src="../shared/images/snmpget.png" width="440" alt="SNMP query page: target address, GET / GETNEXT / WALK operations, OID list and result table"><br><b>SNMP Query</b>: sends GET / GETNEXT / WALK to devices with v1 / v2c / v3 (with engine discovery), timeout retries and a WALK row limit; the result table can be copied or exported to CSV, with 6 common-OID shortcut buttons.</td>
</tr>
<tr>
<td width="50%" valign="top"><img src="../shared/images/trap.png" width="440" alt="SNMP Trap page: target, Trap presets and interval, extra Varbind table"><br><b>SNMP Trap</b>: periodically sends Trap / Inform (configurable interval and count; Inform waits for a response), with 6 standard Trap presets and extra Varbinds; v2c automatically attaches sysUpTime and snmpTrapOID.</td>
<td width="50%" valign="top"><img src="../shared/images/consume.png" width="440" alt="Kafka consumer page: start offset, row limit, Avro schema and message list"><br><b>Kafka Consumer</b>: pulls from earliest / latest / a given offset, with keyword filtering, encoding auto-detection and Avro (Confluent header) decoding; read-only — never commits offsets.</td>
</tr>
<tr>
<td colspan="2" valign="top"><img src="../shared/images/ai.png" width="806" alt="AI Access page: lets AI clients query state and operate DataSim via MCP, listing 37 available tools"><br><b>AI Access (MCP)</b>: local AI clients (WorkBuddy, Codex, …) query state, change configuration, start / stop tasks, generate certificates and export results over MCP; every call is logged with secrets masked; enabled by default and can be switched off in the UI at any time.</td>
</tr>
<tr>
<td width="50%" valign="top"><img src="../shared/images/help.png" width="440" alt="Help page: overview, template variables and quick-reference cards for each feature"><br><b>Help</b>: an in-app quick reference — the full template-variable list and key points for Syslog, SNMP, cipher probe, Kafka, certificates and engine cards.</td>
<td width="50%" valign="top"><img src="../shared/images/changelog.png" width="440" alt="Changelog page: release highlights listed in reverse version order"><br><b>Changelog</b>: release notes in reverse version order (current version marked), sourced from the same <code>source/datasim-gpui/src/changelog.rs</code> as the repository.</td>
</tr>
</table>

<table>
<tr>
<td width="50%" valign="top"><b>Run log and AI access log</b><br>The run log is written to disk in real time with level filtering, search and CSV export; AI access records live in their own pane (time / client / caller IP / tool / result / duration) with secret arguments masked.</td>
<td width="50%" valign="top"><b>Credential protection</b><br>Passwords, SNMP community strings and authentication passphrases are stored encrypted (Windows: only the current user can decrypt; Linux: key file + AES-256-GCM; refusal to encrypt blocks saving rather than falling back to plaintext) and are no longer shown in plain text in lists, logs or AI results.</td>
</tr>
<tr>
<td width="50%" valign="top"><b>Task management</b><br>Syslog, SNMP Agent, Trap, Kafka producer and Kafka consumer are independent and can run simultaneously; tasks reset automatically with a log entry when they finish, time out or fail.</td>
<td width="50%" valign="top"><b>Configuration persistence</b><br>One JSON file per module — saving takes effect immediately and settings are restored on start-up; MCP can read and modify them (secrets masked) and rejects unknown fields.</td>
</tr>
</table>

## 📦 Download

This edition is `v3.10.0`; see [GitHub Releases](https://github.com/ztsoft/DataSim/releases/latest) for the latest published release. Each edition ships as one complete package — extract and go.

| Asset | Contents | Size | MD5 |
| --- | --- | --- | --- |
| `DataSim-3.10.0-Windows-x64.zip` | Windows complete package: `datasim-gpui.exe`, `使用说明.html`, `变更说明-v3.10.0.html`, `LICENSE`, `tools\tongsuo\` (Tongsuo 8.5.0), `MD5SUMS.txt` | 11,346,000 B | `db0e64ca7b853fe9c5614e4a60192843` |
| `datasim-3.10.0-linux-x86_64.tar.gz` | Linux complete package: `datasim`, `install.sh`, `systemd/`, `使用说明.html`, `README.md`, `变更说明-v3.10.0.html`, `LICENSE`, `MD5SUMS.txt` | 2,394,261 B | `e1a23af54f77f63dd75c9ead6cba4e1a` |
| `DataSim-3.10.0-ReleaseNotes.html` | Release notes, web version (same file as inside both packages) | 8,109 B | `8f75f5a1512f5386295a2bd41dce2def` |
| `MD5SUMS.txt` | Checksums for the assets above | — | — |

- **Windows**: unzip `DataSim-3.10.0-Windows-x64.zip` and double-click `datasim-gpui.exe` (portable — no registry writes, no service). On first run it creates `data\` and `logs\` next to the exe. The bundled Tongsuo 8.5.0 (`tools\tongsuo\`) is used automatically when kept next to the exe, for SM2 and post-quantum ML-DSA / SLH-DSA certificate generation; you can also point to another OpenSSL 3.x / Tongsuo engine on the Certificates page.
- **Linux**: untar, then `sudo bash install.sh` (installs `datasim`, creates the `datasim` user and the systemd unit), or run `./datasim --home /tmp/ds daemon --detach` for a quick try.
- **Verify**: each complete package carries its own `MD5SUMS.txt`; after extracting, run `md5sum -c MD5SUMS.txt`, or compare with `certutil -hashfile <file> MD5` on Windows cmd. The repository-root `MD5SUMS.txt` lists the same values.

## 🔒 Data and Privacy

DataSim processes and sends data locally: configuration, certificate store, keys and logs all live in the local data directory (Windows: `data\` and `logs\` next to the exe; Linux: `data/ logs/ run/ pki/` under `$DATASIM_HOME`). There is no usage telemetry, ad tracking or automatic crash reporting.

Passwords, SNMP community strings and authentication passphrases are stored encrypted (Windows DPAPI, decryptable only by the current user; Linux key file + AES-256-GCM). AI access (MCP) is local-only: enabled by default and switchable off in the UI; write operations are restricted to DataSim's own data directory and trusted certificate-engine directories, exports never overwrite existing files, and every call is recorded in an audit log. The Linux daemon listens on loopback only by default and enforces HTTPS + Bearer token, with mTLS or TLCP available for hardening.

## 💻 System Requirements

- **Windows**: Windows 10 / 11 x64; no runtime needs to be installed; the UI scales with system DPI (verified at 200%). Certificate generation needs OpenSSL 3.x or Tongsuo 8.5+ locally (post-quantum algorithms need OpenSSL 3.5+ or Tongsuo 8.5+).
- **Linux**: x86_64 (built and fully verified on openEuler 24.03 LTS-SP3; comparable distributions work); requires the OpenSSL 3 runtime (`libssl.so.3`, `libcrypto.so.3`) and `libz.so.1`; the certificate engine uses `/usr/bin/openssl` (3.0.12 is enough); systemd optional.

## 📚 Documentation

| Document | Overview |
| --- | --- |
| [Release notes v3.10.0](../shared/变更说明-v3.10.0.html) | Business summary of this release: two probe profiles and deprecated-algorithm warnings, security hardening, CI consistency, dependency slimming, Linux headless edition, package verification (Chinese) |
| [Linux illustrated manual](../linux/docs/使用说明-linux.html) · [Deployment guide](../linux/docs/README-linux.md) | Install, daemon with HTTPS / mTLS / TLCP, CLI, MCP access, continuous monitoring, REST API, troubleshooting (Chinese) |
| [Linux headless design](../linux/docs/datasim-linux-headless-design-2026-12-26.md) | Architecture trade-offs and decisions (v4 final, Chinese) |
| [Functional spec](../windows/spec/01-功能规格.md) · [UI spec](../windows/spec/02-界面规格.md) | Page-by-page features, input constraints and UI rules (Chinese) |
| [Configuration file format](../windows/spec/03-配置文件格式.md) | Field reference for `data\config\*.json` (Chinese) |
| [Development and maintenance manual](../shared/维护手册.md) | Repository layout, local build environment, packaging, acceptance and regression, known limits, checksums (Chinese) |
| [UI design language](../shared/UI设计风格.md) | Colour, typography, components, motion and anti-patterns (Chinese) |
| [Code audit report](../shared/rust-code-audit-2026-12-25.md) | Full audit on 2026-12-25 ([2026-12-21 edition](../shared/rust-code-audit-2026-12-21.md)) (Chinese) |
| [Changelog](../source/datasim-gpui/src/changelog.rs) | Release history (same source as the in-app Changelog page) |

## 💬 Feedback

Questions, bugs and suggestions are welcome on [GitHub Issues](https://github.com/ztsoft/DataSim/issues). Including the version (bottom-left of the window, or `datasim --version`) and the relevant log lines (Windows `logs\runtime.log`, Linux `$DATASIM_HOME/logs/runtime.log`) helps us locate issues faster.

## 🔧 Building from Source

The source lives in `source/datasim-gpui/` and builds with the Rust stable toolchain (verified with 1.101.0).

**Windows desktop** (from `source\datasim-gpui\`):

```powershell
cargo build --release -j 16     # output: target\x86_64-pc-windows-gnu\release\datasim-gpui.exe
```

**Linux headless** (from `source/datasim-gpui/`; needs `gcc`, `pkg-config`, `openssl-devel`, `perl`, `make`):

```bash
bash scripts/build-linux.sh     # output: target/x86_64-unknown-linux-gnu/release/datasim
bash scripts/package-linux.sh   # package tar.gz + manuals + MD5SUMS.txt (DATASIM_OUT_DIR overrides the output dir)
```

Local toolchain setup (MinGW paths, `rust-lld`, crates mirror), `--config` mirror options, the vendor patch and packaging details are covered in the [Development and Maintenance Manual](../shared/维护手册.md).

## 🤝 Contributing

Issues, suggestions and pull requests are welcome. Before contributing, please read the engineering rules in `CLAUDE.md`: every feature change must update the in-app Help page, the changelog, the version number and the archive; and must pass the build self-check and end-to-end regressions (Windows UI; Linux `selftest` / REST / MCP / mTLS / TLCP).

## 🙏 Acknowledgements

DataSim is built on the following open-source projects — our sincere thanks:

| Project | Use |
| --- | --- |
| [GPUI Kit](https://gpui-kit.com/) · [GPUI](https://gpui.dev/) | Native Windows desktop UI (gpui-kit 1.0, GPUI 0.3.0 backend) |
| [Tokio](https://tokio.rs/) | Async runtime (sending tasks, HTTPS service, certificates and probing) |
| [OpenSSL](https://www.openssl.org/) · [native-tls](https://github.com/sfackler/rust-native-tls) | TLS transport, certificate engine probing and the Linux mTLS server |
| [gm-tlcp](https://crates.io/crates/gm-tlcp) · [gm-crypto](https://crates.io/crates/gm-crypto) | TLCP protocol and SM-family algorithms |
| [Tongsuo](https://www.tongsuo.net/) | Bundled SM / post-quantum crypto engine (8.5.0) |
| [rskafka](https://github.com/deviceinsight/rskafka) | Kafka producer and consumer |
| [x509-parser](https://github.com/rusticata/x509-parser) · [rustls-pki-types](https://github.com/rustls/pki-types) | X.509 parsing and key types |
| [serde](https://serde.rs/) · [rand](https://github.com/rust-random/rand) · [RustCrypto](https://github.com/RustCrypto) | Serialization, randomness, digests and symmetric crypto crates |

## 📄 License

DataSim is free software, licensed under the [GNU Affero General Public License](../LICENSE) version 3 or any later version (`AGPL-3.0-or-later`). If you modify it and make it available to others over a network, you must release the corresponding source under the same license.

<div align="center">
<br>
<sub>DataSim · Network security data simulation toolkit · © 2026 ztsoft</sub>
</div>
