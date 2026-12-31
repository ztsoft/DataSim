<div align="center">

<img src="../shared/images/logo.png" width="112" height="112" alt="DataSim 標誌">

# DataSim

**網路安全資料模擬傳送工具：Syslog · SNMP · Kafka · 憑證管理**

<!-- languages:start -->
<p align="center">
  <a href="../README.md"><picture><source media="(prefers-color-scheme: dark)" srcset="../shared/images/languages/zh-CN-inactive-dark.svg"><img src="../shared/images/languages/zh-CN-inactive-light.svg" alt="简体中文" height="32"></picture></a>
  <a href="#datasim"><picture><source media="(prefers-color-scheme: dark)" srcset="../shared/images/languages/zh-TW-active-dark.svg"><img src="../shared/images/languages/zh-TW-active-light.svg" alt="繁體中文" height="32"></picture></a>
  <a href="README.en.md"><picture><source media="(prefers-color-scheme: dark)" srcset="../shared/images/languages/en-inactive-dark.svg"><img src="../shared/images/languages/en-inactive-light.svg" alt="English" height="32"></picture></a>
</p>
<!-- languages:end -->

[![最新版本](https://img.shields.io/github/v/release/ztsoft/DataSim?sort=semver&label=%E6%9C%80%E6%96%B0%E7%89%88%E6%9C%AC&color=2f80ed)](https://github.com/ztsoft/DataSim/releases)
[![下載量](https://img.shields.io/github/downloads/ztsoft/DataSim/total?label=%E4%B8%8B%E8%BC%89%E9%87%8F&color=2ea44f)](https://github.com/ztsoft/DataSim/releases)
[![平台](https://img.shields.io/badge/%E5%B9%B3%E5%8F%B0-Windows%2010%20%2F%2011%20x64%20%C2%B7%20Linux%20x86__64-0078D4)](#-系統需求)
[![授權條款](https://img.shields.io/badge/%E6%8E%88%E6%AC%8A%E6%A2%9D%E6%AC%BE-AGPL--3.0--or--later-A42E2B?logo=gnu&logoColor=white)](../LICENSE)
[![CI](https://github.com/ztsoft/DataSim/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/ztsoft/DataSim/actions/workflows/ci.yml)

[特性](#-特性) · [下載](#-下載) · [文件](#-文件) · [從原始碼建置](#-從原始碼建置) · [致謝](#-致謝) · [授權條款](#-授權條款)

</div>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../shared/images/syslog.png">
  <img src="../shared/images/syslog-light.png" alt="DataSim 的 Syslog 傳送頁：傳輸協定 UDP / TCP / TLS / TLCP、傳送控制、訊息範本與頂部即時指標">
</picture>

<br>

DataSim 以 Rust 撰寫，面向安全營運與設備對接測試：在同一台機器上模擬產生 Syslog、SNMP Agent 回應、SNMP Trap 與 Kafka 訊息，簽發國密 / 後量子憑證，並探測對端服務的加密演算法與憑證設定，用來驗證收集器、SIEM、NMS 與 Kafka 消費端的解析、入庫與合規設定是否正確。Windows 版以 GPUI Kit 建構原生介面；Linux 版是單一執行檔 `datasim`，提供常駐 HTTPS 服務、命令列與 AI 助理（MCP）接入，並內建持續監控。兩種形態共用同一套業務程式碼與設定格式。

## ⚡ 兩種形態

| | Windows 桌面版 | Linux 無介面版 |
| --- | --- | --- |
| 程式形態 | `datasim-gpui.exe`，雙擊即用，GPUI 原生視窗（12 個功能頁面） | 單一檔案 `datasim`：常駐服務 `datasim daemon` + 命令列 + `datasim mcp` |
| 執行宿主 | 介面行程本身 | systemd 託管的 `datasim daemon`；命令列與 MCP 預設經 HTTPS 呼叫它（`--local` 行程內備援） |
| AI 接入（MCP） | 內建 stdio MCP 服務，37 個工具 | `datasim mcp`，39 個工具（多 2 個唯讀監控工具） |
| 對外介面 | — | HTTPS REST（預設 `https://127.0.0.1:18765`），自動自簽憑證 + Bearer Token；支援 mTLS 與國密 TLCP |
| 持續監控 | — | CPU / 記憶體 / 磁碟 / 網路 / 自身佔用；每秒取樣，歷史 CSV 保存 7 天，超過門檻告警 |
| 設定段 | 8 個模組設定 + `settings` | 另加 `monitor`、`api`（共 10 段） |
| 資料根目錄 | exe 同層 `data\`、`logs\` | `$DATASIM_HOME/{data,logs,run,pki}`（root 預設 `/var/lib/datasim`） |

## ✨ 特性

<table>
<tr>
<td width="50%" valign="top"><img src="../shared/images/syslog.png" width="440" alt="Syslog 傳送頁：傳輸協定 UDP / TCP / TLS / TLCP，傳送控制與訊息範本，頂部為即時指標"><br><b>Syslog 傳送</b>：UDP / TCP / TLS / TLCP（國密）四種傳輸，RFC 5424 / RFC 3164 / CEF / 華為等 28 個範本預設，自訂欄位、即時預覽與檔案資料來源（每次開始前重新讀取）；依速率傳送，可設總筆數、持續時間與訊息填滿；UDP 與 TCP 使用相同成幀規則，單筆超過 65507 位元組的訊息不傳送並告警。</td>
<td width="50%" valign="top"><img src="../shared/images/certs.png" width="440" alt="憑證管理頁：RSA / EC / Ed25519 / SM2 / ML-DSA / SLH-DSA 演算法，國密雙憑證、PKCS#12 與 ML-KEM 金鑰產生"><br><b>憑證管理</b>：RSA / EC / Ed25519 / 國密 SM2 / 後量子 ML-DSA、SLH-DSA 自簽憑證，國密雙憑證、PKCS#12 與對稱金鑰匯出，ML-KEM 金鑰產生與自檢；自動探測本機 OpenSSL / Tongsuo，隨包提供銅鎖 8.5.0（SM2 / PQC 同一引擎）。</td>
</tr>
<tr>
<td width="50%" valign="top"><img src="../shared/images/probe.png" width="440" alt="演算法探測頁：對 HTTPS / TLS / TLCP / SSH 目標探測加密套件、憑證鏈與後量子能力"><br><b>演算法探測</b>：對 HTTPS / TLS / TLCP / SSH 目標逐項探測加密套件、憑證鏈與後量子能力（ML-KEM / ML-DSA 等），依密評與等保 2.0 口徑給出判定；可切換完整 / 標準探測檔並限制並行數，另對 DSA、已棄用 DH 群、P-256 / Ed25519 等淘汰演算法給出獨立告警（不改變原有判定）。</td>
<td width="50%" valign="top"><img src="../shared/images/kafka.png" width="440" alt="Kafka 生產頁：叢集連線、訊息範本、資料來源與傳送控制"><br><b>Kafka 生產</b>：依速率生產文字或 Avro（Confluent 線格式）訊息，支援 SASL 驗證、壓縮與批次；即時指標顯示已生產、速率、失敗、流量與執行時間。</td>
</tr>
<tr>
<td width="50%" valign="top"><img src="../shared/images/agent.png" width="440" alt="SNMP Agent 頁：監聽位址與版本、OID 資料表與隨機 OID 批次產生"><br><b>SNMP Agent</b>：v1 / v2c / v3（USM）回應 GET / GETNEXT / WALK；OID 資料表支援 8 種值類型、隨機值產生與標準 MIB 預設，可依前綴批次產生隨機 OID，支援匯入 / 匯出 JSON。</td>
<td width="50%" valign="top"><img src="../shared/images/snmpget.png" width="440" alt="SNMP 查詢頁：目標位址、GET / GETNEXT / WALK 操作、OID 清單與查詢結果表"><br><b>SNMP 查詢</b>：對設備發起 GET / GETNEXT / WALK，支援 v1 / v2c / v3（先做引擎探索）、逾時重試與 WALK 列數上限；結果表可複製、匯出 CSV，內建 6 個常用 OID 快捷按鈕。</td>
</tr>
<tr>
<td width="50%" valign="top"><img src="../shared/images/trap.png" width="440" alt="SNMP Trap 頁：傳送目標、Trap 預設與週期、附加 Varbind 表"><br><b>SNMP Trap</b>：週期傳送 Trap / Inform（可設間隔與筆數，Inform 等待回應），內建 6 種標準 Trap 預設並支援附加 Varbind；v2c 自動附加 sysUpTime 與 snmpTrapOID。</td>
<td width="50%" valign="top"><img src="../shared/images/consume.png" width="440" alt="Kafka 訂閱頁：起始位點、筆數上限、Avro Schema 與訊息清單"><br><b>Kafka 訂閱</b>：從最早 / 最新 / 指定 offset 拉取，支援關鍵字篩選、自動編碼探測與 Avro（Confluent 標頭）解碼；唯讀消費，不回寫位點。</td>
</tr>
<tr>
<td colspan="2" valign="top"><img src="../shared/images/ai.png" width="806" alt="AI 存取頁：允許 AI 用戶端透過 MCP 查詢狀態並操作 DataSim，列出 37 個可用工具"><br><b>AI 存取（MCP）</b>：本機 AI 用戶端（WorkBuddy、Codex 等）透過 MCP 查詢狀態、修改設定、啟停任務、產生憑證、匯出結果等，呼叫逐筆記錄並遮罩敏感參數；預設開啟，可在介面隨時關閉。</td>
</tr>
<tr>
<td width="50%" valign="top"><img src="../shared/images/help.png" width="440" alt="使用說明頁：概述、範本變數與各功能要點速查卡片"><br><b>使用說明</b>：介面內速查功能地圖——範本變數全集，Syslog / SNMP / 演算法探測 / Kafka / 憑證 / 引擎各卡片要點。</td>
<td width="50%" valign="top"><img src="../shared/images/changelog.png" width="440" alt="更新記錄頁：依版本倒序顯示歷次更新要點"><br><b>更新記錄</b>：依版本倒序顯示歷次更新（目前版本標記「目前」），內容與儲存庫 <code>source/datasim-gpui/src/changelog.rs</code> 同源。</td>
</tr>
</table>

<table>
<tr>
<td width="50%" valign="top"><b>執行日誌與 AI 存取日誌</b><br>執行日誌即時寫入磁碟，支援等級篩選、搜尋與匯出 CSV；AI 存取紀錄單獨成區（時間 / 用戶端 / 呼叫端 IP / 工具 / 結果 / 耗時），密碼類參數已遮罩。</td>
<td width="50%" valign="top"><b>認證資料保護</b><br>密碼、SNMP 團體名與認證密碼加密保存（Windows 僅目前使用者可解；Linux 為金鑰檔 + AES-256-GCM；加密失敗拒絕儲存、不回退明文），介面清單、執行日誌與 AI 結果均不再原樣顯示。</td>
</tr>
<tr>
<td width="50%" valign="top"><b>任務管理</b><br>Syslog / SNMP Agent / Trap / Kafka 生產 / Kafka 訂閱各自獨立，可同時執行；達筆數、逾時或異常自動復位並寫入日誌。</td>
<td width="50%" valign="top"><b>設定持久化</b><br>每個模組一份 JSON 設定，儲存即生效、啟動自動還原；MCP 可讀取與修改（密碼遮罩），未知欄位直接報錯。</td>
</tr>
</table>

## 📦 下載

本版為 `v3.10.0`，已發布見 [GitHub Releases](https://github.com/ztsoft/DataSim/releases/tag/v3.10.0)。兩種形態各打包成一個完整包，解壓即用。

| 附件 | 內容 | 大小 | MD5 |
| --- | --- | --- | --- |
| `DataSim-3.10.0-Windows-x64.zip` | Windows 完整包：`datasim-gpui.exe`、`使用说明.html`、`变更说明-v3.10.0.html`、`LICENSE`、`tools\tongsuo\`（銅鎖 8.5.0）、`MD5SUMS.txt` | 11,346,002 B | `65b9b7e121ef14af417166685c1f1635` |
| `datasim-3.10.0-linux-x86_64.tar.gz` | Linux 完整包：`datasim`、`install.sh`、`systemd/`、`使用说明.html`、`README.md`、`变更说明-v3.10.0.html`、`LICENSE`、`MD5SUMS.txt` | 2,394,280 B | `6f5654000080494e99dfbcf89d0b493a` |
| `DataSim-3.10.0-ReleaseNotes.html` | 變更說明網頁版（與包內同名檔案一致） | 8,109 B | `8f75f5a1512f5386295a2bd41dce2def` |
| `MD5SUMS.txt` | 上述附件的校驗清單 | — | — |

- **Windows**：解壓 `DataSim-3.10.0-Windows-x64.zip` 後雙擊 `datasim-gpui.exe` 即可（可攜版，不寫登錄檔、不裝服務）；首次執行在同層建立 `data\` 與 `logs\`。包內已含隨包銅鎖 8.5.0（`tools\tongsuo\`，與 exe 保持相對位置即優先選用，用於國密 SM2 與後量子 ML-DSA / SLH-DSA 憑證產生；也可在憑證頁手動指定其他 OpenSSL 3.x / Tongsuo 引擎）。
- **Linux**：解壓後 `sudo bash install.sh`（安裝 `datasim`、建立 `datasim` 使用者與 systemd 單元），或 `./datasim --home /tmp/ds daemon --detach` 臨時執行。
- **校驗**：兩個完整包內各帶一份 `MD5SUMS.txt`；下載後可用 `md5sum -c MD5SUMS.txt`（Linux / Git Bash）或 `certutil -hashfile <檔案> MD5`（Windows cmd）與上表核對；儲存庫根目錄 `MD5SUMS.txt` 同樣列出上述附件與校驗值。

## 🔒 資料與隱私

DataSim 在本機處理與傳送資料：設定、憑證庫、金鑰與日誌全部保存在本機資料目錄（Windows 為 exe 同層 `data\`、`logs\`；Linux 為 `$DATASIM_HOME` 下的 `data/ logs/ run/ pki/`），不含使用遙測、廣告追蹤或自動回報。

密碼、SNMP 團體名與認證密碼加密保存（Windows DPAPI，僅目前使用者可解；Linux 為金鑰檔 + AES-256-GCM）。AI 存取（MCP）僅面向本機：預設開啟、可在介面關閉，寫入操作限定在 DataSim 自身資料目錄與受信任的憑證引擎目錄，匯出不會覆寫既有檔案，呼叫逐筆記錄稽核日誌。Linux 版 daemon 預設只監聽回環位址並強制 HTTPS + Bearer Token，可用 mTLS 或國密 TLCP 進一步強化。

## 💻 系統需求

- **Windows**：Windows 10 / 11 x64；無需安裝執行期函式庫；介面依系統 DPI 自動調整（已在 200% 縮放下驗證）。產生憑證需要本機有 OpenSSL 3.x 或 Tongsuo 8.5+（後量子演算法需 OpenSSL 3.5+ 或 Tongsuo 8.5+）。
- **Linux**：x86_64（已在 openEuler 24.03 LTS-SP3 建置並全量驗證，同世代發行版可用）；執行需 OpenSSL 3 執行期函式庫（`libssl.so.3`、`libcrypto.so.3`）、`libz.so.1`；憑證引擎使用 `/usr/bin/openssl`（3.0.12 即可）；systemd 選用。

## 📚 文件

| 文件 | 內容概覽 |
| --- | --- |
| [變更說明 v3.10.0](../shared/变更说明-v3.10.0.html) | 本次更新的業務化說明：探測兩檔與淘汰演算法警示、安全加固、CI 一致性、相依精簡、Linux 無介面版、交付校驗 |
| [Linux 圖文說明書](../linux/docs/使用说明-linux.html) · [使用與部署手冊](../linux/docs/README-linux.md) | 安裝、守護行程與 HTTPS / mTLS / TLCP、CLI、MCP 接入、持續監控、REST 介面、問題排除 |
| [Linux 無介面版設計](../linux/docs/datasim-linux-headless-design-2026-12-26.md) | 架構取捨與決策紀錄（v4 定稿） |
| [Windows 功能規格](../windows/spec/01-功能规格.md) · [介面規格](../windows/spec/02-界面规格.md) | 逐頁功能、輸入限制與介面規範 |
| [設定檔格式](../windows/spec/03-配置文件格式.md) | `data\config\*.json` 各欄位說明 |
| [開發與維護手冊](../shared/维护手册.md) | 儲存庫結構、本機建置環境、打包、驗收與回歸、已知限制、交付校驗 |
| [UI 設計風格](../shared/UI设计风格.md) | 色彩、排版、元件、動效與負面清單 |
| [程式碼稽核報告](../shared/rust-code-audit-2026-12-25.md) | 2026-12-25 全量稽核（[2026-12-21 版](../shared/rust-code-audit-2026-12-21.md)） |
| [更新日誌](../source/datasim-gpui/src/changelog.rs) | 歷次版本變更（程式內「更新記錄」頁同源） |

## 💬 交流與回饋

使用問題、缺陷與改進建議請到 [GitHub Issues](https://github.com/ztsoft/DataSim/issues) 提交。回報時附上版本號（介面左下角，或 `datasim --version`）與相關日誌片段（Windows `logs\runtime.log`、Linux `$DATASIM_HOME/logs/runtime.log`）能更快定位。

## 🔧 從原始碼建置

原始碼位於 `source/datasim-gpui/`，Rust stable 工具鏈（1.101.0 驗證）。

**Windows 桌面版**（在 `source\datasim-gpui\` 下）：

```powershell
cargo build --release -j 16     # 產物 target\x86_64-pc-windows-gnu\release\datasim-gpui.exe
```

**Linux 無介面版**（在 `source/datasim-gpui/` 下，需 `gcc`、`pkg-config`、`openssl-devel`、`perl`、`make`）：

```bash
bash scripts/build-linux.sh     # 產物 target/x86_64-unknown-linux-gnu/release/datasim
bash scripts/package-linux.sh   # 打包 tar.gz + 說明書 + MD5SUMS.txt（DATASIM_OUT_DIR 可改輸出目錄）
```

本機工具鏈設定（MinGW 路徑、`rust-lld`、crates 鏡像）、`--config` 鏡像參數、vendor 修補與打包細節見[開發與維護手冊](../shared/维护手册.md)。

## 🤝 參與貢獻

歡迎透過 Issue 回報問題、提出建議，或提交 Pull Request。參與開發前請先閱讀 `CLAUDE.md` 的工程約定：每次功能變更須同步介面「使用說明」、更新記錄、版本號與歸檔；交付前須完成建置自檢與端對端回歸（Windows 介面、Linux `selftest` / REST / MCP / mTLS / TLCP）。

## 🙏 致謝

DataSim 建構於以下開源專案之上，謹致謝忱：

| 專案 | 用途 |
| --- | --- |
| [GPUI Kit](https://gpui-kit.com/) · [GPUI](https://gpui.dev/) | Windows 原生桌面介面（gpui-kit 1.0，GPUI 0.3.0 後端） |
| [Tokio](https://tokio.rs/) | 非同步執行期（傳送任務、HTTPS 服務、憑證與探測） |
| [OpenSSL](https://www.openssl.org/) · [native-tls](https://github.com/sfackler/rust-native-tls) | TLS 傳輸、憑證引擎探測與 Linux 側 mTLS 伺服器 |
| [gm-tlcp](https://crates.io/crates/gm-tlcp) · [gm-crypto](https://crates.io/crates/gm-crypto) | 國密 TLCP 協定與 SM 系列演算法 |
| [Tongsuo 銅鎖](https://www.tongsuo.net/) | 隨包國密 / 後量子密碼引擎（8.5.0） |
| [rskafka](https://github.com/deviceinsight/rskafka) | Kafka 生產與訂閱 |
| [x509-parser](https://github.com/rusticata/x509-parser) · [rustls-pki-types](https://github.com/rustls/pki-types) | X.509 憑證解析與金鑰類型 |
| [serde](https://serde.rs/) · [rand](https://github.com/rust-random/rand) · [RustCrypto](https://github.com/RustCrypto) | 序列化、隨機數、摘要與對稱加密等基礎 crate |

## 📄 授權條款

DataSim 是自由軟體，依據 [GNU Affero General Public License](../LICENSE) 第 3 版或任何更高版本（`AGPL-3.0-or-later`）發布。修改後若透過網路向他人提供服務，須以相同授權公開對應原始碼。

<div align="center">
<br>
<sub>DataSim · 網路安全資料模擬傳送工具 · © 2026 ztsoft</sub>
</div>
