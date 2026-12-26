<div align="center">

<img src="shared/images/logo.png" width="112" height="112" alt="DataSim 标志">

# DataSim

**网络安全数据模拟发送工具：Syslog · SNMP · Kafka · 证书管理**

[![最新版本](https://img.shields.io/github/v/release/ztsoft/DataSim?sort=semver&label=%E6%9C%80%E6%96%B0%E7%89%88%E6%9C%AC&color=2f80ed)](https://github.com/ztsoft/DataSim/releases)
[![下载量](https://img.shields.io/github/downloads/ztsoft/DataSim/total?label=%E4%B8%8B%E8%BD%BD%E9%87%8F&color=2ea44f)](https://github.com/ztsoft/DataSim/releases)
[![平台](https://img.shields.io/badge/%E5%B9%B3%E5%8F%B0-Windows%2010%20%2F%2011%20x64%20%C2%B7%20Linux%20x86__64-0078D4)](#-系统要求)
[![许可证](https://img.shields.io/badge/%E8%AE%B8%E5%8F%AF%E8%AF%81-The%20Unlicense-007ec6)](LICENSE)

[特性](#-特性) · [下载](#-下载) · [文档](#-文档) · [从源码构建](#-从源码构建) · [致谢](#-致谢) · [许可证](#-许可证)

</div>

<img src="shared/images/syslog.png" alt="DataSim 的 Syslog 发送页：传输协议 UDP / TCP / TLS / TLCP、发送控制、报文模板与顶部实时指标">

<br>

DataSim 用 Rust 编写，面向安全运营与设备对接测试：在一台机器上模拟产生 Syslog、SNMP Agent 应答、SNMP Trap 与 Kafka 消息，生成国密 / 后量子证书，并探测对端服务的加密算法与证书配置，用来验证采集器、SIEM、NMS 与 Kafka 消费端的解析、入库与合规配置是否正确。Windows 版基于 GPUI Kit 构建原生界面；Linux 版是单个可执行文件 `datasim`，提供常驻 HTTPS 服务、命令行与 AI 助手（MCP）接入，并内置持续监控。两种形态共用同一套业务代码与配置格式。

## ⚡ 两种形态

| | Windows 桌面版 | Linux 无界面版 |
| --- | --- | --- |
| 程序形态 | `datasim-gpui.exe`，双击即用，GPUI 原生窗口（12 个功能页面） | 单文件 `datasim`：常驻服务 `datasim daemon` + 命令行 + `datasim mcp` |
| 运行宿主 | 界面进程自身 | systemd 托管的 `datasim daemon`；命令行与 MCP 默认经 HTTPS 调用它（`--local` 进程内兜底） |
| AI 接入（MCP） | 内置 stdio MCP 服务，37 个工具 | `datasim mcp`，39 个工具（多 2 个只读监控工具） |
| 对外接口 | — | HTTPS REST（默认 `https://127.0.0.1:18765`），自动自签证书 + Bearer 令牌；支持 mTLS 与国密 TLCP |
| 持续监控 | — | CPU / 内存 / 磁盘 / 网络 / 自身占用；每秒采样，历史 CSV 存 7 天，超阈值告警 |
| 配置段 | 8 个模块配置 + `settings` | 另加 `monitor`、`api`（共 10 段） |
| 数据根 | exe 同级 `data\`、`logs\` | `$DATASIM_HOME/{data,logs,run,pki}`（root 默认 `/var/lib/datasim`） |

## ✨ 特性

<table>
<tr>
<td width="50%" valign="top"><img src="shared/images/syslog.png" width="440" alt="Syslog 发送页：传输协议 UDP / TCP / TLS / TLCP，发送控制与报文模板，顶部为实时指标"><br><b>Syslog 发送</b>：UDP / TCP / TLS / TLCP（国密）四种传输，RFC 5424 / RFC 3164 / CEF / 华为等 28 个模板预设，自定义字段、实时预览与文件数据源（每次开始前重新读取）；按速率发送，可设总条数、持续时长与报文填充。</td>
<td width="50%" valign="top"><img src="shared/images/certs.png" width="440" alt="证书管理页：RSA / EC / Ed25519 / SM2 / ML-DSA / SLH-DSA 算法，国密双证书、PKCS#12 与 ML-KEM 密钥生成"><br><b>证书管理</b>：RSA / EC / Ed25519 / 国密 SM2 / 后量子 ML-DSA、SLH-DSA 自签证书，国密双证书、PKCS#12 与对称密钥导出，ML-KEM 密钥生成与自检；自动探测本机 OpenSSL / Tongsuo，随包提供铜锁 8.5.0（SM2 / PQC 同引擎）。</td>
</tr>
<tr>
<td width="50%" valign="top"><img src="shared/images/probe.png" width="440" alt="算法探测页：对 HTTPS / TLS / TLCP / SSH 目标探测加密套件、证书链与后量子能力"><br><b>算法探测</b>：对 HTTPS / TLS / TLCP / SSH 目标逐项探测加密套件、证书链与后量子能力（ML-KEM / ML-DSA 等），按密评与等保 2.0 口径给出判定。</td>
<td width="50%" valign="top"><img src="shared/images/kafka.png" width="440" alt="Kafka 生产页：集群连接、消息模板、数据来源与发送控制"><br><b>Kafka 生产与订阅</b>：按速率生产文本或 Avro（Confluent 线格式）消息，支持 SASL 认证、压缩与批量；订阅页从最早 / 最新 / 指定位点拉取消息并解码展示。</td>
</tr>
<tr>
<td colspan="2" valign="top"><img src="shared/images/ai.png" width="806" alt="AI 访问页：允许 AI 客户端通过 MCP 查询状态并操作 DataSim，列出 37 个可用工具"><br><b>AI 访问（MCP）</b>：本机 AI 客户端（WorkBuddy、Codex 等）通过 MCP 查询状态、修改配置、启停任务、生成证书、导出结果等，调用逐条记录并脱敏；默认开启，可在界面随时关闭。</td>
</tr>
</table>

<table>
<tr>
<td width="50%" valign="top"><b>SNMP Agent</b><br>v1 / v2c / v3（USM）应答 GET / GETNEXT / WALK；OID 数据表支持 8 种值类型、随机值生成、标准 MIB 预设与随机 OID 生成器。</td>
<td width="50%" valign="top"><b>SNMP 查询与 Trap</b><br>查询支持 GET / GETNEXT / WALK、超时重试与导出 CSV；Trap 周期发送 Trap / Inform（可附加 Varbind），提供 6 种标准 Trap 预设。</td>
</tr>
<tr>
<td width="50%" valign="top"><b>运行日志与 AI 访问日志</b><br>运行日志实时落盘，支持级别过滤、搜索与导出 CSV；AI 访问记录单独成区（时间 / 客户端 / 调用端 IP / 工具 / 结果 / 耗时），口令类参数已打码。</td>
<td width="50%" valign="top"><b>凭据保护</b><br>口令、SNMP 团体名与认证口令加密保存（Windows 仅当前用户可解；Linux 为密钥文件 + AES-256-GCM），界面列表、运行日志与 AI 结果均不再原样显示。</td>
</tr>
<tr>
<td width="50%" valign="top"><b>任务管理</b><br>Syslog / SNMP Agent / Trap / Kafka 生产 / Kafka 订阅各自独立，可同时运行；发满条数、到时或异常自动复位并写日志。</td>
<td width="50%" valign="top"><b>配置持久化</b><br>每个模块一份 JSON 配置，保存即生效、启动自动恢复；MCP 可读取与修改（口令打码），未知字段直接报错。</td>
</tr>
</table>

## 📦 下载

最新版本见 [GitHub Releases](https://github.com/ztsoft/DataSim/releases/latest)（当前 `v3.9.1`）。

| 附件 | 平台 / 用途 | 大小 | MD5 |
| --- | --- | --- | --- |
| `datasim-gpui.exe` | Windows 桌面版 | 17,084,928 B | `e0c19e7db632f52cd12d479170c37178` |
| `datasim-3.9.1-linux-x86_64.tar.gz` | Linux 无界面版（内含 `datasim`、`install.sh`、`systemd/`、使用说明、README） | 2,422,651 B | `6fe1ad79231c8ef606f5746402b8bf08` |
| ↳ 包内 `datasim` | Linux 可执行文件 | 5,103,448 B | `c1a448739deb814d0cbd684cc35857d9` |
| `DataSim-3.9.1-Windows-Manual.html` | Windows 用户说明书 | 17,776 B | `d2c6204520e266719c77f777aba7a2bb` |
| `DataSim-3.9.1-Linux-Manual.html` | Linux 图文说明书 | 18,780 B | `9d7b0d4df4be5e18580d30ec0f98c3a7` |
| `DataSim-3.9.1-Linux-README.md` | Linux 使用与部署手册 | 18,506 B | `63fc3d274b1dc83d4346d55d6eb2af9c` |
| `DataSim-3.9.1-ReleaseNotes.html` | 变更说明网页版 | 6,889 B | `7371a6de347ad863f2a3ca2fcb8bafb6` |

- **Windows**：下载 `datasim-gpui.exe` 双击即可（便携版，不写注册表、不装服务）；首次运行在同级创建 `data\` 与 `logs\`。国密 / 后量子证书生成需 OpenSSL 3.5+ 或铜锁 8.5+；随包的铜锁 8.5.0 位于仓库 `windows\dist\tools\tongsuo\`，与 exe 保持 `tools\tongsuo\` 的相对位置即会被优先选用（也可在证书页手动指定引擎路径）。
- **Linux**：解压后 `sudo bash install.sh`（安装 `datasim`、创建 `datasim` 用户与 systemd 单元），或 `./datasim --home /tmp/ds daemon --detach` 临时运行。
- **校验**：`md5sum <文件>`（Linux / Git Bash）或 `certutil -hashfile <文件> MD5`（Windows cmd）；仓库根 `MD5SUMS.txt` 列出交付物与校验值。

## 🔒 数据与隐私

DataSim 在本机处理与发送数据：配置、证书库、密钥与日志全部保存在本机数据目录（Windows 为 exe 同级 `data\`、`logs\`；Linux 为 `$DATASIM_HOME` 下的 `data/ logs/ run/ pki/`），不含使用遥测、广告跟踪或自动上报。

口令、SNMP 团体名与认证口令加密保存（Windows DPAPI，仅当前用户可解；Linux 为密钥文件 + AES-256-GCM）。AI 访问（MCP）仅面向本机：默认开启、可在界面关闭，写操作限定在 DataSim 自身数据目录与受信任的证书引擎目录，导出不覆盖已有文件，调用逐条记录审计日志。Linux 版 daemon 默认只监听回环地址并强制 HTTPS + Bearer 令牌，可用 mTLS 或国密 TLCP 进一步加固。

## 💻 系统要求

- **Windows**：Windows 10 / 11 x64；无需安装运行库；界面按系统 DPI 自适应（已在 200% 缩放下验证）。生成证书需要本机有 OpenSSL 3.x 或 Tongsuo 8.5+（后量子算法需 OpenSSL 3.5+ 或 Tongsuo 8.5+）。
- **Linux**：x86_64（已在 openEuler 24.03 LTS-SP3 上构建并全量验证，同代发行版可用）；运行需 OpenSSL 3 运行库（`libssl.so.3`、`libcrypto.so.3`）、`libz.so.1`；证书引擎使用 `/usr/bin/openssl`（3.0.12 即可）；systemd 可选。

## 📚 文档

| 文档 | 内容概览 |
| --- | --- |
| [变更说明 v3.9.1](shared/变更说明-v3.9.1.html) | 本次更新的业务化说明：安全防护、稳定性、体验、Linux 无界面版、交付校验 |
| [Linux 图文说明书](linux/docs/使用说明-linux.html) · [使用与部署手册](linux/docs/README-linux.md) | 安装、守护进程与 HTTPS / mTLS / TLCP、CLI、MCP 接入、持续监控、REST 接口、故障排查 |
| [Linux 无界面版设计](linux/docs/datasim-linux-headless-design-2026-12-26.md) | 架构取舍与决策记录（v4 定稿） |
| [Windows 功能规格](windows/spec/01-功能规格.md) · [界面规格](windows/spec/02-界面规格.md) | 逐页功能、输入约束与界面规范 |
| [配置文件格式](windows/spec/03-配置文件格式.md) | `data\config\*.json` 各字段说明 |
| [开发与维护手册](shared/维护手册.md) | 仓库结构、本机构建环境、打包、验收与回归、已知限制、交付物校验 |
| [UI 设计风格](shared/UI设计风格.md) | 色彩、排版、组件、动效与负面清单 |
| [代码审计报告](shared/rust-code-audit-2026-12-25.md) | 2026-12-25 全量审计（[2026-12-21 版](shared/rust-code-audit-2026-12-21.md)） |
| [更新日志](source/datasim-gpui/src/changelog.rs) | 历次版本变更（程序内「更新记录」页同源） |

## 💬 交流与反馈

使用问题、缺陷与改进建议请到 [GitHub Issues](https://github.com/ztsoft/DataSim/issues) 提交。反馈时附上版本号（界面左下角，或 `datasim --version`）与相关日志片段（Windows `logs\runtime.log`、Linux `$DATASIM_HOME/logs/runtime.log`）能更快定位。

## 🔧 从源码构建

源码位于 `source/datasim-gpui/`，Rust stable 工具链（1.101.0 验证）。

**Windows 桌面版**（在 `source\datasim-gpui\` 下）：

```powershell
cargo build --release -j 16     # 产物 target\x86_64-pc-windows-gnu\release\datasim-gpui.exe
```

**Linux 无界面版**（在 `source/datasim-gpui/` 下，需 `gcc`、`pkg-config`、`openssl-devel`、`perl`、`make`）：

```bash
bash scripts/build-linux.sh     # 产物 target/x86_64-unknown-linux-gnu/release/datasim
bash scripts/package-linux.sh   # 打包 tar.gz + 说明书 + MD5SUMS.txt（DATASIM_OUT_DIR 可改输出目录）
```

本机工具链配置（MinGW 路径、`rust-lld`、crates 镜像）、`--config` 镜像参数、vendor 补丁与打包细节见[开发与维护手册](shared/维护手册.md)。

## 🤝 参与贡献

欢迎通过 Issue 反馈问题、提出建议，或提交 Pull Request。参与开发前请先阅读 `CLAUDE.md` 的工程约定：每次功能变更须同步界面「使用说明」、更新记录、版本号与归档；交付前须完成构建自检与端到端回归（Windows 界面、Linux `selftest` / REST / MCP / mTLS / TLCP）。

## 🙏 致谢

DataSim 构建于以下开源项目之上，谨致谢忱：

| 项目 | 用途 |
| --- | --- |
| [GPUI Kit](https://gpui-kit.com/) · [GPUI](https://gpui.dev/) | Windows 原生桌面界面（gpui-kit 1.0，GPUI 0.3.0 后端） |
| [Tokio](https://tokio.rs/) | 异步运行时（发送任务、HTTPS 服务、证书与探测） |
| [OpenSSL](https://www.openssl.org/) · [native-tls](https://github.com/sfackler/rust-native-tls) | TLS 传输、证书引擎探测与 Linux 侧 mTLS 服务端 |
| [gm-tlcp](https://crates.io/crates/gm-tlcp) · [gm-crypto](https://crates.io/crates/gm-crypto) | 国密 TLCP 协议与 SM 系列算法 |
| [Tongsuo 铜锁](https://www.tongsuo.net/) | 随包国密 / 后量子密码引擎（8.5.0） |
| [rskafka](https://github.com/deviceinsight/rskafka) | Kafka 生产与订阅 |
| [x509-parser](https://github.com/rusticata/x509-parser) · [rustls-pki-types](https://github.com/rustls/pki-types) | X.509 证书解析与密钥类型 |
| [serde](https://serde.rs/) · [rand](https://github.com/rust-random/rand) · [RustCrypto](https://github.com/RustCrypto) | 序列化、随机数、摘要与对称加密等基础 crate |

## 📄 许可证

DataSim 以 [The Unlicense](LICENSE) 发布（公有领域，可自由使用、修改与分发）。

<div align="center">
<br>
<sub>DataSim · 网络安全数据模拟器 · © 2026 ztsoft</sub>
</div>
