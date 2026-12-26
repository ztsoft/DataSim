# DataSim 数据模拟器

网络安全数据模拟发送工具：Syslog / SNMP（Agent、查询、Trap）/ Kafka（生产、订阅）/ 证书管理（RSA、EC、国密 SM2、后量子 ML-KEM 等）。

**当前版本 3.9.1（2026-12-26）**。同一套业务代码交付两种形态，归档目录按系统分家：

| 形态 | 位置 | 适用环境 | 入口 |
|---|---|---|---|
| Windows 桌面版（GPUI） | `windows\dist\datasim-gpui.exe`（单文件便携，17,084,928 B） | Windows 10/11 x64 | 双击运行：GPUI 原生界面 + 内置 MCP 服务（37 个工具） |
| Linux 无界面版（datasim） | `linux\dist\datasim-3.9.1-linux-x86_64.tar.gz` 内的 `datasim`（5,103,448 B） | Linux x86_64 服务器（需 OpenSSL 3 运行库） | `datasim daemon`（HTTPS REST）+ 命令行 + `datasim mcp`（39 个工具，含持续监控） |

本目录是**源码、文档、可执行交付物**的归档目录与正式交付位置。面向业务读者的 3.9.1 更新说明见 `shared\变更说明-v3.9.1.html`；程序内「更新记录」页与 `source\datasim-gpui\src\changelog.rs` 同源。

---

## 一、目录结构

```
DataSim数据模拟器\
├─ README.md                        本文档
├─ CLAUDE.md                        工程约定（每次变更须同步的四件事、踩坑清单、归档结构）
├─ MD5SUMS.txt                      交付物统一校验清单（路径相对项目根）
├─ windows\                         Windows 桌面版（全部）
│  ├─ dist\                         交付物（可直接分发）
│  │  ├─ datasim-gpui.exe           Windows 桌面版 3.9.1
│  │  ├─ 使用说明.html              Windows 用户说明书（单文件，浏览器打开）
│  │  ├─ MD5SUMS.txt                本目录交付物校验清单
│  │  └─ tools\tongsuo\             随包铜锁 Tongsuo 8.5.0（国密 / 后量子引擎，Windows 版优先使用）
│  ├─ docs\                         开发记录（过程记录）
│  │  └─ 开发记录-2026-11-29.md / 开发记录-2026-12-12.md
│  ├─ spec\                         规格文档
│  │  └─ 01-功能规格 / 02-界面规格 / 03-配置文件格式 / 04-验收清单 / 04-Tongsuo编译
│  └─ scripts\                      界面自动化脚本
│     └─ shot.ps1 / probe.ps1 / dlgtest.ps1 / enumwin.ps1 / abclick.ps1 / keys.ps1 / winlist.ps1 / make-icon.ps1 / extract-icon.ps1
├─ linux\                           Linux 无界面版（全部）
│  ├─ dist\                         交付目录（可直接分发）
│  │  ├─ datasim-3.9.1-linux-x86_64.tar.gz   含 datasim、install.sh、systemd\、使用说明.html、README.md
│  │  ├─ 使用说明.html              Linux 用户说明书（与 tar 包内同一份）
│  │  ├─ README.md                  Linux 使用与部署手册（与 tar 包内同一份）
│  │  └─ MD5SUMS.txt                本目录交付物校验清单
│  └─ docs\                         文档
│     ├─ README-linux.md / 使用说明-linux.html       手册与图文说明书（与 linux\dist\ 同源）
│     └─ datasim-linux-headless-design-2026-12-26.md  设计（v4 定稿，含决策定案）
├─ shared\                          两平台共用
│  ├─ 变更说明-v3.8.0.html / -v3.9.0.html / -v3.9.1.html
│  ├─ UI设计风格.md / UI设计风格.html   设计语言：色彩 / 排版 / 组件 / 动效 / 负面清单
│  ├─ rust-code-audit-2026-12-21.md / rust-code-audit-2026-12-25.md   代码审计报告
│  └─ rust-1.101-impact-2026-12-25.md、gm-tlcp-tongsuo-interop.md
└─ source\
   ├─ datasim-gpui\                 当前版本源码（3.9.1，可直接 cargo build）
   │  ├─ src\                       lib.rs + 两个薄入口（main.rs → GUI，bin\datasim.rs → headless）
   │  │                            gui.rs、engine\（界面无关业务核心）、core\（含 mcp\）、certs\、syslog\、snmp\、kafka\、probe\
   │  │                            api\（REST/HTTPS 服务端与客户端）、monitor\（持续监控）、headless\（CLI / daemon / MCP）、page_*.rs 等
   │  ├─ scripts\                   build-linux.sh（Linux 构建）、package-linux.sh（Linux 打包）
   │  ├─ packaging\systemd\         datasim.service（系统级）、datasim-user.service（用户级）
   │  ├─ docs\                      README-linux.md、使用说明-linux.html、Linux 设计文档（随源码归档）
   │  ├─ vendor\                    gm-tlcp-0.8.1（TLCP 互通补丁，参与构建）
   │  ├─ assets\ resources\ tools\ fakepre\ build.rs manifest_test.rc
   │  └─ Cargo.toml / Cargo.lock / .cargo\config.toml / rust-toolchain.toml
   └─ agent-skills\                 gpui-kit 设计/开发技能参考
```

> 路径约定：`windows\docs\`、`windows\spec\` 中的文档多写于分家之前，正文里的 `dist\…`、`scripts\…`、`spec\…`、`docs\…` 均指 `windows\` 下的同名目录；`source\datasim-gpui\` 内部的 `scripts/`、`docs/`、`packaging/` 属于源码仓库自身，路径以 `source\datasim-gpui\` 为根。

---

## 二、Windows 桌面版：直接运行

双击 `windows\dist\datasim-gpui.exe`。首次运行会在同级创建 `data\`（配置与证书）与 `logs\`（日志）（归档的 `windows\dist\` 不带这两个目录，运行时自动生成）：

| 路径（相对 exe 所在目录） | 说明 |
|---|---|
| `data\config\<模块>.json` | 各页「保存配置」写入：syslog / snmp_agent / snmp_trap / snmp_get / kafka / kafka_consume / probe / certs，以及 settings.json |
| `data\certs\<id>.crt / .key` | 证书页生成并入库的证书与私钥（PKCS#8 PEM） |
| `data\certs\<id>.p12 / .symkey` | 若勾选 PKCS#12 导出、对称密钥，会另存附属文件 |
| `logs\runtime.log` | 运行日志（超过 5 MB 自动轮转一次为 runtime.log.1） |
| `logs\panic.log / boot.log / selftest*.log / missing-icons.log` | 崩溃、启动打点、自测与缺图标排查日志 |

环境要求：Windows 10/11 x64，无需安装运行库；界面按系统 DPI 自适应（已在 200% 缩放下验证）。

---

## 三、Linux 无界面版（datasim）

面向 Linux 服务器长期运行，单个可执行文件 `datasim` 内含三种角色（外加兼容别名 `datasim --mcp`）：

| 形态 | 命令 | 说明 |
|---|---|---|
| 常驻服务 | `datasim daemon` | systemd 托管；提供 **HTTPS REST API**（默认 `https://127.0.0.1:18765`，自动自签证书 + Bearer 令牌；支持双向证书 mTLS 与国密 TLCP） |
| AI 客户端接入 | `datasim mcp [--local]` | stdio MCP 服务（39 个工具）；默认经 HTTPS 把调用转给 daemon，`--local` 为进程内兜底 |
| 命令行 | `datasim <子命令>` | 与 MCP 工具一一对应（同一套校验 / 脱敏 / 审计），退出码 0/1/2/3 |
| 持续监控 | `datasim monitor …` | CPU / 内存 / 磁盘 / 网络 / 自身资源，默认开启，按天 CSV 落盘，超阈值告警 |

快速体验（不改系统）：

```bash
tar xzf linux/dist/datasim-3.9.1-linux-x86_64.tar.gz
cd datasim-3.9.1-linux-x86_64
./datasim --home /tmp/ds selftest          # 9 项自检，期望 "全部通过"
./datasim --home /tmp/ds daemon --detach   # 后台启动，数据全部落在 /tmp/ds
./datasim --home /tmp/ds api info          # 地址 / 证书 / 令牌位置 / curl 示例
./datasim --home /tmp/ds status
./datasim --home /tmp/ds monitor show
sudo bash install.sh && sudo systemctl enable --now datasim   # 正式安装（root）
```

- 数据根目录 `$DATASIM_HOME`（`--home DIR` 等价）：root 未设置时默认 `/var/lib/datasim`，普通用户默认 `~/.local/share/datasim`；目录布局 `data/ logs/ run/ pki/`。
- 运行依赖：`libssl.so.3`、`libcrypto.so.3`（OpenSSL 3）、`libz.so.1`、`libc`、`libgcc_s`、`libm`。只有 OpenSSL 1.1.1 的系统（如 Kylin V10 早期版本）需补 OpenSSL 3 运行库，或在构建机以 vendored 方式重编。
- 证书生成 / 探测引擎：`/usr/bin/openssl`（openEuler 自带 OpenSSL 3.0.12 即可）；也可放 Tongsuo 到 `tools/` 或 `/opt/tongsuo/bin/`。
- 完整安装、证书与 TLS/mTLS/TLCP 运维、REST 接口表、systemd、故障排查见 `linux\dist\README.md`；图文版见 `linux\dist\使用说明.html`。

**与 Windows 版的主要差异**（详表见 Linux 手册 §5）：运行态宿主由 GUI 进程改为 `datasim daemon`；敏感字段加密由 DPAPI 改为 keyfile AES-256-GCM（`data/secret.key`，0600，两平台密文互不通用）；配置段多 `monitor` 与 `api`（共 10 段）；MCP 工具 39 个（多 `monitor_current` / `monitor_history`）；文件选择改为配置指定；单实例锁改为 `run/datasim.lock`。

---

## 四、从源码构建

### 4.1 Windows 桌面版

```powershell
cd source\datasim-gpui
cargo build --release -j 16
# 产物：target\x86_64-pc-windows-gnu\release\datasim-gpui.exe
```

`.cargo\config.toml` 里写死了几处**本机配置**，换机器前先确认：

1. `[build] target = "x86_64-pc-windows-gnu"` —— 走 MinGW 工具链，产物在 `target\x86_64-pc-windows-gnu\release\`；
2. `[env] PATH = "C:\\Users\\ztsoft\\mingw-gcc\\bin;C:\\Users\\ztsoft\\mingw-bin"` ——
   - `mingw-bin`：binutils（windres / dlltool 等）的无空格入口，是指向 `E:\AI Agents\Runtimes\toolchains\msys64\mingw64\bin` 的 junction（带空格路径会被 build script 拆断）；
   - `mingw-gcc`：gcc（C 预处理器）的无空格 junction（指向 `E:\AI Agents\Runtimes\toolchains\msys64\mingw64`，gcc 16.2.0）。gpui 的 `windows-manifest` build script 会调 `windres` 预处理 `.rc`，windres 默认要调 gcc；
   - 工具链统一放共享目录 `E:\AI Agents\Runtimes\toolchains\`，工程内不再保存副本；`build.rs` 内嵌图标调用的 windres 默认路径也指向该目录；
3. `[target.x86_64-pc-windows-gnu] linker = "...rust-lld.exe"` —— 本机未装 MSVC 构建工具，用 rustup 自带的 `rust-lld` + 自包含 MinGW 库；
4. `[source.crates-io] replace-with = "rsproxy-sparse"` —— crates.io 索引走 rsproxy 镜像（`index.crates.io` 在本机代理下常超时）。

Cargo 特性（`Cargo.toml`）：`default = ["gui"]`，`gui` 拉入 `gpui-kit / rfd / image / ttf-parser`；`headless` 不依赖界面库，是 Linux 版 `[[bin]] datasim` 的编译入口（`--no-default-features --features headless`）。库 `datasim_gpui` 承载全部业务代码，两个二进制入口都只是薄壳。

### 4.2 vendor 补丁

- `vendor\gm-tlcp-0.8.1\`：**参与构建**（`Cargo.toml` 的 `[patch.crates-io] gm-tlcp = { path = "vendor/gm-tlcp-0.8.1" }`）。把 TLCP 的 CertificateVerify 改为签 SM3(transcript) 摘要以与 Tongsuo NTLS 互通，`TlcpAcceptor` 同时接受新旧两种签名约定，其余行为与原版一致。**不要删除或改名。**
- `vendor\` 下不再有其它内容：3.5.0 起停用的旧 `gpui-pre*` 后端补丁已于 2026-12-26 清理（不参与构建，已删除）。

gpui-kit 1.0 的默认后端为官方 standalone GPUI 0.3.0（`gpui` / `gpui_platform` / `gpui_platform_windows` / `gpui_renderer_d3d11`），自带 D3D11 + DirectComposition 合成（透明 / Mica）与黑色窗口类背景刷；其 `windows-manifest` feature 自带与本项目相同内容的清单（兼容性声明 + PerMonitorV2 DPI + Common-Controls 6.0），因此 `manifest_test.rc` 只保留一行应用图标（再嵌一份 MANIFEST 会与 `libgpui.a` 资源重复，链接报 `duplicate resource: type MANIFEST`）。

### 4.3 依赖拉取

`.cargo\config.toml` 已配置 rsproxy 镜像。若本机需经代理访问外网，构建前设置环境变量（端口以实际代理为准）：

```powershell
$env:https_proxy = "http://127.0.0.1:<端口>"
$env:http_proxy  = "http://127.0.0.1:<端口>"
# cargo 不读环境变量时，用命令行参数：cargo --config 'http.proxy="http://127.0.0.1:<端口>"' build --release
```

### 4.4 Linux 无界面版：构建与打包

依赖：`rustup`（stable，1.101.0 验证）、`gcc`、`pkg-config`、`openssl-devel`（Debian 系 `libssl-dev`）、`perl`、`make`。以下命令在 `source\datasim-gpui\`（或 Linux 构建机上的源码副本）根目录执行：

```bash
bash scripts/build-linux.sh            # 产物 target/x86_64-unknown-linux-gnu/release/datasim
bash scripts/build-linux.sh --offline  # 离线（依赖已在 cargo 缓存时）
bash scripts/package-linux.sh          # 产物 dist/linux-x86_64/：tar.gz + 使用说明.html + README.md + MD5SUMS.txt
DATASIM_OUT_DIR=<目录> bash scripts/package-linux.sh   # 输出到指定目录（例如直接写进归档的 linux/dist）
```

- **不要直接在仓库根目录 `cargo build`**：仓库 `.cargo/config.toml` 是 Windows 专属（`[build] target`、`[env] GCC_EXEC_PREFIX` 指向 mingw），Linux 下会报 `cc: fatal error: '-fuse-linker-plugin', but liblto_plugin.so not found`。`build-linux.sh` 改为**在仓库上级目录用 `--manifest-path` 调用 cargo** 绕开，并用 `--config` 注入 crates 镜像（默认 rsproxy；若下载 504，可换 USTC sparse 源，见脚本注释）。
- `package-linux.sh` 默认输出到源码工作副本的 `dist/linux-x86_64/`（不进归档）；归档时把产物复制到 `linux\dist\`，或直接用 `DATASIM_OUT_DIR` 指向 `linux\dist`。脚本会在输出目录同时放一份散装的 `使用说明.html` / `README.md`，生成 `MD5SUMS.txt`（tar 包 + 两份文档，GNU md5sum 两空格格式），并回显包内 `datasim` 的 MD5。
- 构建机安装 rustup 可用 USTC 镜像：`RUSTUP_DIST_SERVER=https://mirrors.ustc.edu.cn/rust-static`、`RUSTUP_UPDATE_ROOT=https://mirrors.ustc.edu.cn/rust-static/rustup`。

### 4.5 发布配置（体积优先，见 `Cargo.toml` `[profile.release]`）

当前配置：`opt-level="z"` + `lto="fat"` + `strip=true` + `codegen-units=1`，`debug-assertions=false`，`panic="unwind"`（崩溃由 `main()` 安装的 panic hook 写入 `logs/panic.log`，含消息与 `文件:行:列`）。

2.0.1 时期按此路线实测把 exe 从 25.52 MB 压到 12.91 MB（-49.4%），各步收益如下（**历史数据**；3.9.1 因换用官方 GPUI 0.3.0 后端并新增证书探测、MCP 通道、探测页等大量业务功能，exe 为 17,084,928 B ≈ 16.29 MB，已不是当时的最小值）：

| 阶段 | 体积 | 相对原版 |
|---|---|---|
| 原配置（`opt-level="s"` + thin LTO） | 25.52 MB | — |
| + 图标资源 1830 → 144（`src/assets.rs`） | 25.44 MB | -0.3% |
| + `opt-level="z"` + `lto="fat"` | 19.81 MB | -22.4% |
| + 关闭调试断言等 | **12.91 MB** | **-49.4%** |

要点：

1. **图标资源**：上游 `gpui_kit::assets::AllAssets` 会把全部 1830 个 Lucide 图标编进 `.rdata`。本工程改用自己的 `AppAssets`，只嵌入实际用到的 144 个。新增图标时把 SVG 放进 `assets/icons/`，再重新生成本文件（`include_bytes!` 静态表）。
2. **调试断言关闭**：排查疑难问题时先把 `debug-assertions` 改回 `true` 再复现；`panic="abort"` 还能再省体积，但会失去栈回溯，是否启用需权衡后再改。
3. **构建时间**：fat LTO + `codegen-units=1` 让全量构建约 5~6 分钟，增量构建（只改业务代码）约 2~3 分钟。

### 4.6 系统对话框必须走后台线程（2026-12-13 修复）

`rfd` 的同步 API（`rfd::FileDialog::pick_file()`）会在**调用线程**上跑模态消息泵。若在 GPUI 的事件回调里直接调用，对话框关闭时消息会重入 GPUI，撞上已持有的 `App` 借用：

```
called `Result::unwrap()` on an `Err` value: RefCell already borrowed:
attempted mutable App borrow ... existing mutable borrow group began at
vendor\gpui-pre-0.3.16\src\window.rs:2520
```

**现全部使用 `rfd::AsyncFileDialog`**（内部 `std::thread::spawn`，不碰主线程消息循环），共 5 处：Syslog/Kafka 的「选择文件…」、SNMP 的「导出 CSV」、Agent 的「导出 JSON」「导入 JSON」。

回归验证入口：

```bash
datasim-gpui.exe --autotest-dialog     # 启动 1.5s 后自动弹一次对话框
# 按 ESC 取消 → logs\selftest.log 应写入 "picker returned: None"，进程继续运行
```

### 4.7 应用图标

- 图标文件：`source\datasim-gpui\assets\app.ico`（9 个尺寸：16/20/24/32/40/48/64/128/256，全部 PNG 压缩，34 KB）。
- 设计：深海军蓝圆角方块 + 青色脉冲折线（`#4CC2FF`），与界面左上角品牌标同源，16 px 下仍可辨认。
- **生成方式**：`windows\scripts\make-icon.ps1` 用 System.Drawing 矢量绘制（不是放大位图），小尺寸单独加粗线宽，改完重跑即可覆盖 ico：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File windows\scripts\make-icon.ps1 `
  -Ico source\datasim-gpui\assets\app.ico -Png256 D:\tmp\app-icon.png
```

- **嵌入方式**：`manifest_test.rc` 增加一行 `1 ICON "assets/app.ico"`，由 `build.rs` 里既有的 `fakepre → windres` 流程编成 `.res` 链进 EXE（`build.rs` 已声明 `rerun-if-changed=assets/app.ico`）。
- **资源 ID 必须是 1**：gpui 的 Windows 平台层用 `LoadImageW(module, MAKEINTRESOURCE(1), IMAGE_ICON, …)` 作为窗口类 `hIcon`，ID 改了任务栏 / Alt-Tab 会退回系统默认图标。
- 验证：`windows\scripts\extract-icon.ps1 -Exe windows\dist\datasim-gpui.exe -Out icon.png` 可从 exe 反取图标。

### 4.8 进一步压缩（可选，不推荐默认）

`upx -9` 曾在 2.0.1 时期把 12.91 MB 的 exe 再压到 4.66 MB（36%），实测能正常启动渲染（3.9.1 未再评估）。但 UPX 是杀软与 EDR 的高危特征，在安全监管场景极易被拦截或隔离，因此不纳入默认交付。

---

## 五、验收与复现

### 5.1 Windows 界面截图脚本

`windows\scripts\shot.ps1` 可无人值守地启动应用、执行点击 / 滚动 / 输入、并截取窗口：

```powershell
# 打开 Syslog 页并截图
powershell -NoProfile -ExecutionPolicy Bypass -File windows\scripts\shot.ps1 `
  -Page syslog -Out D:\tmp\syslog.png

# 启动 Trap 发送（点页头主按钮）后截图
powershell -NoProfile -ExecutionPolicy Bypass -File windows\scripts\shot.ps1 `
  -Page trap -Out D:\tmp\trap.png -ClickX 2729 -ClickY 127 -AfterClickMs 5000

# 滚动到页面底部并点击某个控件
powershell -NoProfile -ExecutionPolicy Bypass -File windows\scripts\shot.ps1 `
  -Page kafka -Out D:\tmp\kafka.png -Wheel 8 -Clicks "519,1171,1500"

# 点击输入框并键入（^a = Ctrl+A）
powershell -NoProfile -ExecutionPolicy Bypass -File windows\scripts\shot.ps1 `
  -Page syslog -Out D:\tmp\edit.png -Clicks "1390,884,700;type:^a500"
```

要点：`-Page` 可选 syslog / logs / agent / snmpget / trap / kafka / consume / certs / help / changelog；点击坐标是**窗口内物理像素**（1420×880 窗口 ≈ 2842×1741 物理，显示图坐标 ×2.62）；`-PrependPath` 可为证书页注入 openssl 所在目录。逐页验收步骤与预期结果见 `windows\spec\04-验收清单.md`。

### 5.2 Linux 自检

```bash
tar xzf linux/dist/datasim-3.9.1-linux-x86_64.tar.gz && cd datasim-3.9.1-linux-x86_64
./datasim --version                      # datasim 3.9.1
./datasim --home /tmp/ds selftest        # 9 项：数据/日志可写、配置加载、敏感字段加解密往返、写工具未知字段被拒、工具数 39、监控采样等
```

### 5.3 3.9.1 回归摘要（2026-12-26）

| 范围 | 结果 |
|---|---|
| Linux 全量编译 | 0 error / 0 warning（openEuler 24.03 LTS-SP3，rustc 1.101.0） |
| Linux 库单元测试 | 40 passed / 0 failed |
| Linux `selftest` | 9/9 |
| REST（TLS、鉴权、状态码、SIGHUP 热重载、kill -9 自愈、跨进程长任务、shutdown 清理） | 23/23 |
| MCP 经 daemon（HTTPS + HttpBackend） | 20/20 |
| mTLS（require / optional / 错证 / CN 入日志 / CLI 互操作） | 18/18 |
| TLCP（auto / store / 热切换 / syslog send / MCP over TLCP / 非法配置报错） | 全部通过（未在 Tongsuo NTLS 服务端上真机复测，沿用 vendor 补丁既有互通结论） |
| Windows 界面端到端回归 | 201/201，无 panic.log |

---

## 六、版本与已知限制

### 6.1 3.9.1 业务要点（详版见 `shared\变更说明-v3.9.1.html`）

- **安全防护加强**：AI 助手经 MCP 发送数据时不能再把证书、私钥、密钥或配置目录当数据文件外发；导出只能写到允许目录且绝不覆盖已有文件；证书生成只能使用系统或程序自带目录下的 OpenSSL / Tongsuo。
- **SNMPv3 更可靠**：认证加密用户始终按所选安全级别校验、不会被降级绕过；设备重启计数持久保存；「不加密」可直接使用；响应与请求严格配对，超界数值明确报错。
- **运行更稳定**：子进程超时不再拖住程序；证书引擎探测与 ML-KEM 密钥生成在后台进行；超大/异常数据（Avro）有上限保护；OID 条目有上限并按需分页。
- **配置与体验**：口令、团体名加密保存且旧明文不留残；长任务期间其他 AI 指令照常响应；配置校验更严（未知字段、Kafka 订阅范围、SNMP 团体名/口令必填）；历史 AI 访问记录自动脱敏。
- **Linux 无界面版（新增）**：常驻服务（HTTPS REST、自动自签、Bearer、mTLS、国密 TLCP）+ 命令行 + MCP 接入 + 持续监控（CPU/内存/磁盘/网络/自身占用，按天 CSV，超阈值告警）+ systemd 单元。

### 6.2 已知限制

**Windows 桌面版**

- 证书生成需要本机有 **Tongsuo 或 OpenSSL 3.x**；程序会按 C~G 盘扫描 WorkBuddy 自带 PortableGit 与常见安装路径，找不到时在证书页「手动路径」里指定一次即可。
- **后量子（PQC）证书需要 OpenSSL 3.5+ 或铜锁 Tongsuo 8.5+**；选中 PQC 算法时程序自动切到具备该能力的引擎。Windows SChannel（Syslog TLS 走的 native-tls）无法校验 PQC 证书，这类证书用于对端为 OpenSSL 3.5+ 的联调或导出给第三方。
- **随包提供自编译的 Tongsuo 8.5.0**（`windows\dist\tools\tongsuo\`，MinGW64 构建，基于 OpenSSL 3.5.4）：国密 SM2/SM3/SM4 与后量子 ML-DSA/SLH-DSA 用同一个引擎，程序启动后优先选中。重建方法见 `windows\spec\04-Tongsuo编译.md`。
- Kafka 生产/订阅需要可达的 broker；本机联调用的是临时 KRaft 单节点（详见 `windows\docs\开发记录-2026-12-12.md`）。
- Syslog 不支持伪造任意源 IP（需原始套接字与管理员权限）。
- Windows 版不含 Linux 无界面版的服务端能力（daemon / HTTPS REST / TLCP）；mTLS 在 Windows 上仍为告警降级（native-tls 无服务端客户端证书校验接口，配置了也只告警并按不校验运行）。
- `windows\docs\` 里的开发记录属于过程资料，不属于运行时依赖，可单独删除（不要放进 `windows\dist\`）。

**Linux 无界面版**

- 运行需 OpenSSL 3（`libssl.so.3`）；只有 OpenSSL 1.1.1 的系统需补库或 vendored 重编。
- 带口令私钥暂不支持（证书文件须为无口令 PEM）；证书文件来源限 `$DATASIM_HOME/pki` 或 `data/certs`。
- TLCP 下 `client_auth=optional` 等同 `require`；`api tls self-signed` 不改变 `cert_source`；`api info` 里的 curl 示例未适配 TLCP 客户端。
- `--token` 内联传参时仍会写入 `run/api_token`（供自动发现用）；`monitor export --json` 在 daemon 与 `--local` 两种模式下结构略有差异；daemon 模式 `logs --limit` 限制在 1..200。
- 持续监控中 LVM `/dev/mapper/*` 磁盘的 IO 可能匹配不到底层设备而显示 0。
- 容器内无 systemd 时需手工前台运行（`datasim daemon` 或 `--home` + `--detach`）。
- 升级保留数据：Windows 版直接覆盖 `datasim-gpui.exe`；Linux 版覆盖 `datasim` 后重启 daemon 即可，`$DATASIM_HOME` 下的配置与证书原样可用。旧版（≤3.8.0）写入的明文口令 / 团体名在读取时兼容，下次保存时转为密文，且备份文件不再残留明文。

---

## 七、交付物与校验（3.9.1）

| 文件（相对项目根） | 大小 | MD5 |
|---|---|---|
| `windows\dist\datasim-gpui.exe`（Windows 桌面版） | 17,084,928 B | `e0c19e7db632f52cd12d479170c37178` |
| `windows\dist\使用说明.html`（Windows 用户说明书） | 17,776 B | `d2c6204520e266719c77f777aba7a2bb` |
| `linux\dist\datasim-3.9.1-linux-x86_64.tar.gz` | 2,422,651 B | `6fe1ad79231c8ef606f5746402b8bf08` |
| ↳ 包内 `datasim`（Linux 可执行文件） | 5,103,448 B | `c1a448739deb814d0cbd684cc35857d9` |
| `linux\dist\使用说明.html` / 包内同名 | 18,780 B | `9d7b0d4df4be5e18580d30ec0f98c3a7` |
| `linux\dist\README.md` / 包内 `README.md` / `linux\docs\README-linux.md` | 18,506 B | `63fc3d274b1dc83d4346d55d6eb2af9c` |
| `shared\变更说明-v3.9.1.html` | 6,889 B | `7371a6de347ad863f2a3ca2fcb8bafb6` |

- 校验清单：根 `MD5SUMS.txt`（上表 6 个交付物文件，路径相对项目根）、`windows\dist\MD5SUMS.txt`（exe + 使用说明）、`linux\dist\MD5SUMS.txt`（tar + 使用说明 + README）。
- 校验方法：在项目根执行 `md5sum -c MD5SUMS.txt`（Git Bash）；Windows cmd 可用 `certutil -hashfile windows\dist\datasim-gpui.exe MD5`。
- `linux\docs\使用说明-linux.html` 与 `linux\dist\使用说明.html` 同源同 MD5；`linux\docs\README-linux.md`、`linux\dist\README.md` 与 `source\datasim-gpui\docs\README-linux.md` 同源同 MD5。
- 注：`package-linux.sh` 重新打包生成的 tar.gz 因 gzip 内含时间戳，MD5 可能与上表不同；**包内 `datasim` 的 MD5 才是二进制同一性的判据**（应为 `c1a448739deb814d0cbd684cc35857d9`）。本次归档的 tar.gz 即上文 MD5。

---

## 八、归档维护约定

源码变更后须同步四处（详见 `CLAUDE.md`）：界面「使用说明」页、`src/changelog.rs` 的 `RELEASES` 头部记录、`Cargo.toml` 的 `version`、本归档目录。归档**按系统分家**：

| 变更内容 | 同步位置 |
|---|---|
| Windows 版 | `windows\dist\datasim-gpui.exe`、（如需）`windows\dist\使用说明.html`、（历史文档）`windows\docs\`；源码镜像 `source\datasim-gpui\` |
| Linux 版 | `linux\dist\`（tar 包 + 散装 `使用说明.html` / `README.md` + `MD5SUMS.txt`）、`linux\docs\`；源码内 `source\datasim-gpui\docs\` |
| 两平台共用 | `shared\`（`变更说明-v*.html`、`UI设计风格.*`、审计报告） |
| 总说明 | 根 `README.md`（第七节 MD5 表）、根 `MD5SUMS.txt`、`CLAUDE.md` |

---

## 九、许可协议

本项目以 **The Unlicense** 发布（公有领域），详见根目录 [`LICENSE`](LICENSE)。
