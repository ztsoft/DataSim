# DataSim · 工程约定

## 每次功能变更必须同步的四件事

变更代码后，以下四处按实际情况一并更新，**缺一不可**：

1. **`src/pages.rs` 的 `help_page()`** —— 界面「使用说明」页。
   新增能力、改了默认值、加了限制，都要写进对应卡片；新增一整类能力就加一张卡片。
   用户只能通过这里了解软件能干什么，滞后即等于没有。

2. **`src/changelog.rs` 的 `RELEASES`** —— 数组**头部**加一条记录。
   一条记录说清「改了什么 + 为什么」，不要只写「优化」「修复」。

3. **`Cargo.toml` 的 `version`** —— 每次对外交付必须提升。

4. **`E:\Onedrive\AI Agentics\DataSim数据模拟器\`** —— 归档目录，**按系统分家，别混放**：
   - Windows 相关只进 `windows\`：`windows\dist\DataSim-<版本>-Windows-x64.zip`（Windows 完整包：exe + 使用说明 + 变更说明 + LICENSE + `tools\tongsuo\` + 包内 `MD5SUMS.txt`）、`windows\dist\使用说明.html`（散装）、`windows\docs\`（开发记录，过程资料不要放进 `dist\`）、`windows\spec\`、`windows\scripts\`；改动过的 `.rs` 同步到 `source\datasim-gpui\`。
   - Linux 相关只进 `linux\`：`linux\dist\`（tar 完整包：datasim + install.sh + systemd + 使用说明 + README + 变更说明 + LICENSE + 包内 `MD5SUMS.txt`；散装 `使用说明.html` / `README.md`、`MD5SUMS.txt`）、`linux\docs\`（`README-linux.md`、`使用说明-linux.html`、设计文档）；`source\datasim-gpui\docs\` 同步一份 `变更说明-v*.html` 供打包脚本入包。
   - 两平台共用文档放 `shared\`：`变更说明-v*.html`、`UI设计风格.*`、代码审计 / 影响报告、`维护手册.md`、`images\`（README 用图：logo、首屏深/浅色、11 页截图；`languages\` 12 个语言徽章 SVG）等。
   - 项目根只留 `README.md`（简体中文项目主页，仿开源项目写法：徽章 / 特性 / 下载 / 文档 / 致谢 / 许可）、`readme\`（`README.zh-TW.md` 繁體中文、`README.en.md` English）、`LICENSE`（AGPL-3.0-or-later 全文）、`CLAUDE.md`、`MD5SUMS.txt`、`windows\`、`linux\`、`shared\`、`source\`；构建 / 验收 / 校验 / 归档细节写在 `shared\维护手册.md`，README 只放摘要并链接过去。
   - README 多语言：三份 README 内容同步改；每份标题下方有 `<!-- languages:start --> … <!-- languages:end -->` 语言栏（`<picture>` 深/浅色 SVG 徽章，当前语言指 `#datasim`、其余指对应文件）；`readme\` 下文档的相对链接要带 `../` 前缀且锚点按本语言标题。
   - 发版走 GitHub Actions（`.github\workflows\`）：`ci.yml` 在 push main / PR 时构建 Linux（selftest + 单测）与 Windows（MSYS2 工具链 + 环境变量覆盖 linker/WINDRES）；`release.yml` 在推 `v<版本>` 标签时自动打两个完整包并创建 Release（4 个附件）。标签须与 `Cargo.toml` 版本一致；Actions 不回写仓库，`windows\dist\` / `linux\dist\` 的归档副本仍需从 Release 回填并提交。细节见 `shared\维护手册.md` 第九节。
   - **发版由助手全程自动执行（2026-12-26 用户明确）**：用户说「发版 / 发新版本 / 发 release」即视为授权，按 `shared\维护手册.md` 第九节「发新版流程」1–5 步一口气做完：改版本号 / changelog / 使用说明 / 变更说明 / 三份 README → 提交推送 → 等 CI 绿 → 打 `v<版本>` 标签推送 → 盯 `Release` 流水线到绿并核对 4 个附件 MD5 → 下载附件回填 `windows\dist\`、`linux\dist\`、`MD5SUMS.txt`、README 下载表与本手册第七节 → 再提交推送 → 汇报链接与校验值。不要停在“需要你手动做”的中间态，也不要在每步等确认。
   - 发版后同步：三份 README 的「📦 下载」表与 GitHub Release 附件名 / MD5 一致（附件名只用 ASCII），`MD5SUMS.txt` 与 `shared\维护手册.md` 第七节一致。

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
├─ README.md                    项目主页 · 简体中文（特性、下载、文档、致谢、许可；细节见 shared\维护手册.md）
├─ readme\                      README.zh-TW.md（繁體中文）、README.en.md（English）
├─ LICENSE                      AGPL-3.0-or-later 全文（两完整包内各带一份）
├─ CLAUDE.md                    本文档
├─ MD5SUMS.txt                  交付物统一校验清单（路径相对项目根）
├─ .github\workflows\           ci.yml（push main / PR 构建与自测）、release.yml（v* 标签自动打两个完整包并发 Release）
├─ scripts\                     仓库级打包脚本：package-windows.py（Windows 完整 zip）、release_meta.py（Release 正文与附件 MD5SUMS.txt）
├─ .gitignore / .gitattributes  构建产物与运行残留不入库；文本统一 LF、二进制声明
├─ windows\                     Windows 桌面版相关（全部）
│  ├─ dist\                     DataSim-<版本>-Windows-x64.zip（完整包：exe + 使用说明 + 变更说明 + LICENSE + tools\tongsuo\ + 包内 MD5SUMS.txt）+ 使用说明.html（散装）+ MD5SUMS.txt；不放运行数据与截图
│  ├─ docs\                     开发记录（过程记录）
│  ├─ spec\                     01-功能规格 / 02-界面规格 / 03-配置文件格式 / 04-验收清单 / 04-Tongsuo编译
│  ├─ scripts\                  界面自动化脚本（shot.ps1 / probe.ps1 / make-icon.ps1 等）
│  └─ tools\tongsuo\            铜锁 8.5.0：Windows 完整包打包输入（Actions 与 scripts\package-windows.py 取用）
├─ linux\                       Linux 无界面版相关（全部）
│  ├─ dist\                     datasim-<版本>-linux-x86_64.tar.gz（完整包：datasim + install.sh + systemd + 使用说明 + README + 变更说明 + LICENSE + 包内 MD5SUMS.txt）+ 使用说明.html + README.md + MD5SUMS.txt
│  └─ docs\                     README-linux.md / 使用说明-linux.html / Linux 设计文档
├─ shared\                      两平台共用：变更说明-v*.html、UI设计风格.*、代码审计与影响报告、TLCP 互通记录、维护手册.md、images\（README 用图 + languages\ 语言徽章）
└─ source\datasim-gpui\         与工程同步的源码（GUI 与 headless 共用；src\ + scripts\ + packaging\ + docs\）
```
