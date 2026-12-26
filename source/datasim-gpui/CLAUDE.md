# DataSim · 工程约定

## 每次功能变更必须同步的四件事

变更代码后，以下四处按实际情况一并更新，**缺一不可**：

1. **`src/pages.rs` 的 `help_page()`** —— 界面「使用说明」页。
   新增能力、改了默认值、加了限制，都要写进对应卡片；新增一整类能力就加一张卡片。
   用户只能通过这里了解软件能干什么，滞后即等于没有。

2. **`src/changelog.rs` 的 `RELEASES`** —— 数组**头部**加一条记录。
   一条记录说清「改了什么 + 为什么」，不要只写「优化」「修复」。

3. **`Cargo.toml` 的 `version`** —— 每次对外交付必须提升。

4. **`E:\Onedrive\AI Agentics\DataSim数据模拟器\`** —— 归档目录，**按系统分家**：
   Windows 相关进 `windows\`（`windows\dist\DataSim-<版本>-Windows-x64.zip` 完整包、`windows\dist\使用说明.html`、`windows\docs\` 开发记录、`windows\spec\`、`windows\scripts\`）；
   Linux 相关进 `linux\`（`linux\dist\`、`linux\docs\`）；共用文档进 `shared\`（变更说明、UI 设计风格、审计报告、`维护手册.md`、`images\`）；
   改动过的 `.rs` 同步到 `source\datasim-gpui\`；根 `README.md`（项目主页：特性 / 下载 / 文档，细节在 `shared\维护手册.md`；另有 `readme\README.zh-TW.md`、`readme\README.en.md` 两篇译文）、`LICENSE`（AGPL-3.0-or-later）与根 `MD5SUMS.txt` 涉及处同步；`cargo` 打包会带上 `$ROOT/LICENSE` 与 `docs/变更说明-v<版本>.html`。
   发版走 GitHub Actions（`.github\workflows\`）：推 `v<版本>` 标签触发 `release.yml` 自动打两个完整包并发 Release（标签须与 `Cargo.toml` 版本一致）；`ci.yml` 在 push / PR 时构建 Linux（selftest + 单测）与 Windows；`windows\tools\tongsuo\` 是 Windows 完整包的打包输入。
   **发版由助手全程自动执行（2026-12-26 用户明确）**：用户说「发版 / 发新版本 / 发 release」即视为授权，按 `shared\维护手册.md` 第九节 1–5 步做完（改版本与文档 → 提交推送 → 等 CI 绿 → 打 tag → 盯 Release 到绿 → 回填归档 / MD5 表 / README 下载表 → 再提交推送 → 汇报），不逐步等确认。

## 交付前自检

- `cargo build --release` 无 error（warning 可留，但新增的要清）
- 涉及界面的改动要截图确认，不能只靠编译通过
- 涉及算法/协议/子进程的改动要跑可验证的端到端路径（如 `--selftest-cert`）
- 图标：新增图标必须同时放 `assets/icons/` 并在 `assets.rs` 登记，否则静默缺失

## 技术约束（踩过的坑）

- **GPUI `cx.listener` 闭包签名是 `(this, event, window, cx)`**，第一个参数是 `&mut App`
- **文件对话框必须用 `AsyncFileDialog`**，同步 API 会在主线程跑模态泵，重入 GPUI 直接 abort
- **子进程一律用 `proc::hidden`**（`CREATE_NO_WINDOW`），否则闪黑窗
- **程序本身是 windows 子系统**（`#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]`），
  因此命令行自测要走「写文件」而不是 stdout
- **自编译铜锁的 OPENSSLDIR 是编译时路径**，调用时必须显式传 `OPENSSL_CONF`
- **msys 环境批量编译并发压到 4**，16 并发会触发 safe-delete 守卫导致整批失败

## 归档目录结构

```
E:\Onedrive\AI Agentics\DataSim数据模拟器\
  windows\dist\        DataSim-<版本>-Windows-x64.zip（完整包：exe + 使用说明 + 变更说明 + LICENSE + tools\tongsuo\ + 包内 MD5SUMS.txt）+ 使用说明.html + MD5SUMS.txt
  windows\docs\        开发记录（过程记录）
  windows\spec\        01-功能规格 / 02-界面规格 / 03-配置文件格式 / 04-验收清单 / 04-Tongsuo编译
  windows\scripts\     界面自动化脚本（shot.ps1 / make-icon.ps1 等）
  windows\tools\tongsuo\  铜锁 8.5.0：Windows 完整包的打包输入（Actions 与 scripts\package-windows.py 取用）
  .github\workflows\   GitHub Actions：ci.yml（push / PR 构建与自测）、release.yml（v* 标签自动发版）
  scripts\             仓库级打包脚本：package-windows.py、release_meta.py
  linux\dist\          datasim-<版本>-linux-x86_64.tar.gz（完整包：含 LICENSE 与变更说明）+ 使用说明.html + README.md + MD5SUMS.txt
  linux\docs\          README-linux.md / 使用说明-linux.html / Linux 设计文档
  shared\              变更说明-v*.html / UI设计风格.* / 代码审计与影响报告 / TLCP 互通记录 / 维护手册.md / images\（README 用图 + languages\）
  source\datasim-gpui\src\   与工程同步的源码（GUI 与 headless 共用）；仓库根另有 LICENSE（AGPL-3.0-or-later）
  LICENSE              AGPL-3.0-or-later 全文
  readme\              README.zh-TW.md / README.en.md（顶部带语言切换栏）
  MD5SUMS.txt          交付物统一校验清单（路径相对项目根）
  README.md            项目主页 · 简体中文（仿开源项目写法：徽章 / 特性 / 下载 / 文档 / 致谢 / 许可）
  CLAUDE.md            本文档
```
