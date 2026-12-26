# DataSim Linux 无界面版（参数 + MCP 控制）设计方案

> 版本：v4（2026-12-26）｜对象：DataSim GPUI 3.9.1（`datasim-gpui`）
> 状态：设计待确认（未动代码）｜v2：通道改为 REST；v3：REST 走 HTTPS（复用自身证书）；v4：**新增持续监控子系统（CPU / 内存 / 磁盘 / 网络）—— 采样、环形历史 + CSV 落盘、阈值告警，CLI / REST / MCP 三路可查**

---

## 0. 结论摘要

**推荐方案：同一份业务代码抽出一个无 UI 的 `Engine` 层；Linux 侧编译为单个可执行文件 `datasim`，内含三种角色——`daemon`（常驻运行态，systemd 托管）、CLI 子命令（参数控制）、`mcp`（stdio MCP 服务，37 个工具与 Windows 版同名同 schema，另加 2 个只读监控工具）；三者之间走 REST API over HTTPS（默认 `https://127.0.0.1:18765`，TLS 证书用 DataSim 自己的证书/证书引擎自动自签，Bearer Token 鉴权），另提供 `--local` 内嵌模式（不起 daemon，供脚本 / CI / 临时会话）；另内置持续监控子系统（CPU / 内存 / 磁盘 / 网络，默认 1 s 采样、内存保留 1 h + CSV 落盘 7 天、阈值告警写运行日志），`datasim monitor` CLI、`/api/v1/monitor/*` 与 MCP `monitor_current` / `monitor_history` 可查。**

三条支撑结论（均已核对代码）：

1. **业务逻辑与 UI 基本解耦。** `core/`、`syslog/`、`kafka/`、`snmp/`、`certs/`、`probe/` 共 44 个文件、约 17,230 行，**零处 `use gpui`**。真正带 UI 的只有 18 个文件（约 16,260 行），其中 `mcp_host.rs`（2,276 行，`impl App`）和 `state.rs`（2,275 行）里的运行态方法对 `cx` 的唯一用法是 `cx.notify()`（`mcp_host.rs` 13 处，全部是它；`state.rs` 37 处，另有 2 处 `cx.new`/2 处 `cx.observe` 属纯 UI 的 `text_field` 助手），**对 `self.fields/page/toast/trends/cache` 等 UI 字段零引用**。
2. **Windows 专属代码高度集中。** `#[cfg(windows)]` 全仓 17 处，只在 4 个文件（`core/dpapi.rs` 9 处、`core/timer.rs` 4 处、`core/proc.rs` 2 处、`main.rs` 2 处）；`main.rs:1363-1368` 已有 `#[cfg(not(windows))] mod single_instance` 空实现，`core/dpapi.rs`/`timer.rs`/`proc.rs` 也都有非 Windows 分支（能编译，但语义需替换，见 §5.1）。其余「平台假设」是路径/文件名层面（`.exe`、盘符、`\\?\`、`%TEMP%` 等），按平台分支替换即可。
3. **无头化不需要重写发送/协议栈。** Syslog（UDP/TCP/TLS/TLCP）、Kafka、SNMP v1/v2c/v3（含 Agent/Trap/USM）、证书生成、算法探测全部可以原样运行在 Linux；进程模型从「GUI 进程 = 运行态宿主，`--mcp` = 文件桥客户端」换成「daemon = 运行态宿主 + REST 服务端，CLI / MCP = REST 客户端」，**一一对应**。

**主要取舍**：`native-tls`/`tokio-native-tls` 会被无头模块用到（`syslog/tlsutil.rs`、`syslog/sender.rs`、`probe/tls.rs`），Linux 上走 OpenSSL，需要构建机装 `openssl-devel`/`pkg-config`（或启用 `vendored` 静态编 OpenSSL）；`gm-tlcp` 为纯 Rust 补丁版，无平台问题。

---

## 1. 现状与可行性依据

### 1.1 代码规模与 UI 耦合

| 类别 | 文件数 | 行数 | 说明 |
|---|---:|---:|---|
| 非 UI 模块（`core/` 21 + `syslog/` 3 + `kafka/` 3 + `snmp/` 8 + `certs/` 4 + `probe/` 4 + `changelog.rs`） | 44 | 17,230 | 全部 `use gpui` 0 处；可直接进 Linux 构建 |
| 运行态承载体（`mcp_host.rs` 2,276 + `state.rs` 2,275） | 2 | 4,551 | 挂在 `impl App` 上，但只靠 `cx.notify()` 与 UI 交互 → 可抽为 `Engine` |
| 纯 UI（`page_*.rs` × 7 = 6,778 + `pages/forms/shell/style/sparkline/vitals/icons/assets` 8 个 = 3,449） | 15 | 10,227 | 不进入 Linux 构建，`#[cfg(feature = "gui")]` 门控 |
| 入口（`main.rs`：GPUI 宿主 + `struct App` + `--mcp` 分支） | 1 | 1,482 | 拆为 GUI 入口 + 无头入口 |
| **合计** | **62** | **33,490** | |

依据（`datasim-gpui` 3.9.1）：
- `src/mcp_host.rs:365` 为 `impl App {`，其 `cmd_*` / `handle_command` / `poll_pending_op` 方法对 `cx` 的调用只有 `cx.notify()`（13 处：`:588, 662, 949, 1025, 1050, 1422, 1853, 2013, 2081, 2109, 2211, 2253, 2273`）。
- `src/state.rs` 中 `start_*` / `stop_*` / `generate_cert` / `generate_kem` / `run_query` / `poll_pages` 等同样只写 `cx.notify()`；`cx.new`/`cx.observe` 仅出现在 `text_field`/`text_area` 两个 UI 助手（`state.rs:144-227`）。
- `src/main.rs:311` `pub struct App` 的字段：9 个运行态（`syslog/agent/snmp_get/probe/trap/kafka/consume/certs/ai`）+ `mcp_pending` + `mcp_log_pos` 为纯数据，其余（`page/fields/trends/cache/search: Entity<InputState>` 等）为 UI 专属。
- `#[cfg(windows)]`/`#[cfg(not(windows))]` 共 17 处、4 个文件：`main.rs`（2：`:1209-1361` 的 Windows 单实例 FFI 模块与 `:1363-1368` 的非 Windows `acquire() -> true` stub）、`core/dpapi.rs`（9）、`core/timer.rs`（4）、`core/proc.rs`（2）。手写 FFI 3 组：`crypt32`（dpapi）、`kernel32`（dpapi `LocalFree`）、`winmm`（timer）、`kernel32+user32`（main 单实例）；不依赖任何 `windows`/`winapi` crate。
- **待解耦点**：`core/mcp/answers.rs:20` 引用 `crate::state::{CertFile, ProbeFile, SnmpGetFile}` —— 三个 serde 结构必须从 `state.rs` 挪到 `engine/types.rs`，否则排除 `state.rs` 后无头路径断链。
- **运行态方法的隐性 UI 副作用**：`start_sending`（`main.rs:666`）、`stop_sending`（`:728`）、`reapply_syslog_if_running`（`:744`）、`start_agent/trap/kafka/consume`、`run_query`、`start_probe`（`page_probe.rs:734`）、`save_*` 内部调 `toast_save/toast_custom`（`main.rs:813-836`，写 `self.toast` + `cx.notify()`）；抽取时改为返回 `Result<(), String>` / 写状态字段，由 UI 层弹 toast、无头层写日志或回给 CLI。另有若干「运行态逻辑寄居在 UI 文件里」需搬出：`page_probe.rs:734 start_probe`、`page_syslog.rs:18 / page_kafka.rs:40 make_preview`、`page_certs.rs:30 save_certs_config`、`page_ai.rs::AiState`；crate 根上的 `tokiort()`（`main.rs:193-207`）、`fmt_num()`（`:1116`）、`validate_syslog_cfg()`（`:150`）、`warn_if_insecure_tls()`（`:181`）、`publish_runtime_status()`（`:589-649`）被 `state.rs`/`mcp_host.rs` 直接调用，须一并下沉到 `engine/`。`runtime_status.json` 与 Kafka 订阅快照（`write_consume`，最近 50 条）目前由 tick 每秒落盘供 `--mcp` 读工具使用 —— 无头版 **daemon 的 `Engine::tick` 继续按同样频率写这两个文件**，既保持 `answers.rs` 的读语义，也方便外部监控/脚本。
- **构建配置锁定**：`.cargo/config.toml:1-2` `[build] target = "x86_64-pc-windows-gnu"`、`:8-17` 的 `[env] PATH/GCC_EXEC_PREFIX`（mingw 专属，Linux 上若被继承会污染 C 编译）、`:27-34` 的 Windows 链接器；`rust-toolchain.toml:2` `channel = "stable-x86_64-pc-windows-gnu"`。Linux 构建必须绕开/拆分这些设置（见 §5.3）。

### 1.2 现有控制通道（Windows 版）

```
AI 客户端 ──stdio JSON-RPC──► datasim-gpui.exe --mcp（core/mcp/serve）
                                 │ 读工具：tools.rs → answers.rs 直接读 data/config/*.json
                                 │ 写工具：bridge::submit 写 data/config/mcp_cmds/<uuid>.json
                                 ▼
GUI 进程 App（每 500 ms App::sample → poll_pages → poll_mcp_host → handle_command）
                                 │ 执行：改状态 / 起任务 / 起线程；结果写 mcp_results/<id>.json
                                 └─ 运行态：syslog 发送、kafka 生产/消费、SNMP Agent/Trap、探测、证书
```

Linux 无头版保留同一套工具语义，把「GUI 进程 + 文件桥」替换为「daemon + REST API（HTTP/JSON）」。

---

## 2. 进程模型选型

| 方案 | 形态 | 优点 | 缺点 |
|---|---|---|---|
| **A 纯内嵌** | `datasim mcp` 进程内同时承载 Engine 与 stdio；CLI 每条命令一个进程 | 最简单、零 IPC、单文件 | 长任务随 MCP 会话/CLI 退出而终止；不能多客户端共享同一运行态；SNMP Agent 等常驻场景要靠 nohup/tmux |
| **B daemon + REST API + 客户端（推荐）** | `datasim daemon` 常驻并暴露本机 **REST API（HTTP/JSON）**；`datasim <子命令>` 与 `datasim mcp` 均为 HTTP 客户端 | 运行态与客户端生命周期解耦；多客户端并发（WorkBuddy + 脚本 + 另一 MCP 客户端）；REST 可直接用 curl / Postman / 任意语言调用，协议是标准 HTTP 而非自研；systemd 托管；MCP 会话断开不影响正在发送的任务；同一套 REST 以后也能被 Windows GUI 复用 | 多一个进程与 HTTP 层；需管理监听端口与 Token；`--listen` 若放开到非回环地址需自行加 TLS / 反向代理 |
| C 复用文件桥 | daemon 轮询 `mcp_cmds/`，CLI/MCP 走文件队列 | 复用 `bridge.rs` | 500 ms 轮询延迟；无状态推送/订阅；文件权限与清理麻烦；CLI 体验差 |

**推荐 B，并保留 A 作为 `--local` 模式**：同一个 `Engine`，`--local` 下命令同步执行、不连 daemon；`datasim mcp --local` 用于没有 daemon 的临时会话/CI。CLI 默认连 daemon；连不上时给出明确提示（可按配置自动 `daemon --detach` 拉起）。

**为什么用 REST 而不是自研 RPC**：① curl / 浏览器插件 / Postman 即可调试，bash、Python、Ansible 等脚本无需专用客户端；② HTTP/JSON 工具链成熟（服务端 `axum`，客户端 `ureq` 或最小的 `TcpStream` HTTP/1.1 实现，只跑回环）；③ HTTP 状态码 + JSON 信封错误语义清晰；④ 将来 Windows GUI 版可暴露同一 REST，或让同一脚本跨平台调用。代价是端口与 Token 管理——用「默认只监听 `127.0.0.1` + 0600 Token 文件 + `run/daemon.json` 自动发现」把复杂度收住。传输加密也不依赖外部证书体系：DataSim 本身就有证书库（`data/certs`）与证书生成（`certs/gen.rs`，支持 RSA/EC/SM2），API 服务端直接复用 —— **默认 HTTPS + 自动自签**，可切换为证书库条目或外部 PEM，并可加 mTLS。

判定依据：用户场景里既有「跑几分钟就结束」的探测/出证/单次查询，也有「必须长期在线」的 SNMP Agent 应答、按 eps 持续发送的 Syslog、持续消费的 Kafka；daemon 是唯一能同时覆盖两类且支持多客户端的形态。**新加的「持续监控 CPU/内存/磁盘/网络」本身也是一个需要长期在线的采集任务**：B 下由 daemon 持续采样（与 MCP 会话是否在线无关），A 下只在 MCP 会话 / CLI 进程存活期间采样、断开即停。

---

## 3. 目标架构

### 3.1 组件图

```
┌─────────────┐   stdio NDJSON    ┌──────────────────────────────┐
│ AI 客户端    │◄─────────────────►│ datasim mcp  （MCP 协议层）   │──┐
└─────────────┘                   │  tools/list 本地生成          │  │ HTTPS/JSON (TLS/TLCP)
                                  │  tools/call ──► REST client  │  │ REST API + Bearer Token
┌─────────────┐   参数/表格/JSON    ├──────────────────────────────┤  │ Bearer Token
│ 运维脚本/人  │◄─────────────────►│ datasim <子命令> （CLI）      │──┤ https://127.0.0.1:18765
│ curl / 脚本 │───────────────────►│                              │  │（信任锚来自 daemon.json）
└─────────────┘                   └──────────────────────────────┘  │
                                                                     ▼
                                  ┌──────────────────────────────────────────┐
                                  │ datasim daemon（常驻，systemd 托管）       │
                                  │  REST server（axum + TLS/TLCP：路由/鉴权/并发）│
                                  │  Engine 任务循环（单所有权，无锁）          │
                                  │   ├─ Engine::tick 定时驱动（pending / 统计 / │
                                  │   │   runtime_status.json 落盘）             │
                                  │   ├─ 子系统状态：syslog/kafka/agent/trap/  │
                                  │   │   consume/certs/probe/snmp_get         │
                                  │   └─ 运行任务：tokio 任务 / 线程（spawn_guarded）│
                                  │  配置与数据：$DATASIM_HOME/{data,logs,run,pki}│
                                  └──────────────────────────────────────────┘
```

### 3.2 一次 `tools/call` 的流程（daemon 模式）

1. `datasim mcp` 读一行 JSON-RPC，`tools/list` 本地返回（与 Windows 版同一份 `tools::list()`）。
2. `tools/call` → 先在 `datasim mcp` 本地判定 `ai_access` 开关（读同一份 `settings.json`，与现版一致，关闭时不发请求）→ 发 `POST https://127.0.0.1:18765/api/v1/tools/{name}`（TLS 默认开启，信任锚取 `run/daemon.json` 里的 `tls.certFile`；`Authorization: Bearer <token>`；body 为该工具的 arguments JSON）→ 读回 `{ok, isError, text, data}`（`text` 即与现版一致的 `content[0].text`）。
3. daemon 的 Engine 执行：
   - 同步工具（配置修改、列表、启停、导出、SNMP 查询外的删除类…）直接调用 `Engine::handle_command`，立即回包。
   - 异步工具（`generate_cert`/`generate_kem`/`snmp_query`/`probe_tls`/`probe_ssh`）置 `PendingOp` 并登记等待者 `oneshot`；Engine 的 100 ms tick 轮询完成槽位后回包（超时秒数沿用现版：证书 150 s、SNMP `timeout×(retries+1)+8 s` 限 15–240 s、探针/KEM 30 s）。
   - tick 另按 1 s 节流写 `data/config/runtime_status.json` 与 Kafka 订阅快照（与现版 `publish_runtime_status` 同语义），保证 `answers.rs` 读工具与外部监控看到的运行态一致。
4. `datasim mcp` 把 `{isError, text}` 原样写回 MCP 响应；daemon 在服务端追加 `mcp_access.jsonl`（调用端记回环地址 + `X-DataSim-Client` 头，脱敏规则不变）。

### 3.3 CLI 与 daemon 的连接

- CLI 子命令 → 一次 HTTP 请求（`POST /api/v1/tools/{name}` 或 `GET /api/v1/status` / `logs` / `config` 等）→ 打印结果 → 退出；默认从 `run/daemon.json` 读监听地址与 Token 文件位置，`--url` / `DATASIM_URL` 可覆盖。
- 长任务子命令（`syslog send`、`snmp agent start`）默认**提交后即返回**（`started, id=...`）；加 `--follow` / `--wait` 则每 500 ms 轮询 `GET /api/v1/status`（或 `GET /api/v1/logs?after=<offset>`）跟踪到结束并打印汇总。这样既能进 systemd/脚本，也能前台观感。
- 跨进程「哪个客户端发起了哪个任务」仅用于日志展示；daemon 不区分来源。

---

## 4. 代码改造设计

### 4.1 目录结构（单 crate + 双 bin，后续可拆 workspace）

```
datasim-gpui/
  Cargo.toml            # [features] default=["gui"]; gui=[...]; headless=[]
                        # [[bin]] datasim-gpui (required-features=["gui"])
                        # [[bin]] datasim      (required-features=["headless"])
  src/
    lib.rs              # 导出 core / syslog / kafka / snmp / certs / probe / engine / api（供两个 bin 与集成测试）
    core/                # 不变 + secret.rs（新），mcp 增加 Backend 抽象
    syslog/ kafka/ snmp/ certs/ probe/    # 不变，少量平台适配
    monitor/             # 新增：持续监控（Linux 采集 /proc、statvfs、cgroup v2；只读，无第三方采集依赖）
      mod.rs             # MonitorState：采样调度、环形历史、阈值告警
      procfs.rs          # /proc/stat|meminfo|loadavg|diskstats|net/dev|self 解析
      fs.rs              # statvfs 挂载点容量；/proc/self/mountinfo 设备与挂载点映射
      store.rs           # 环形缓冲 + Downsample(avg/max) + CSV 按天落盘与过期清理
      report.rs          # 表格/JSON 输出、CSV 导出
    engine/
      mod.rs            # struct Engine { syslog, agent, snmp_get, probe, trap, kafka, consume, certs, ai, mcp_pending, mcp_log_pos, monitor }
      runtime.rs        # 从 state.rs 搬入的 start_*/stop_*/generate_*/run_query/poll_pages/tick
      commands.rs       # 从 mcp_host.rs 搬入的 handle_command/poll_pending_op/cmd_*（impl Engine）
      paths.rs          # safe_export_path / check_mcp_log_file / reject_tricky_path 等（按平台分支）
    api/
      mod.rs            # REST 路由与处理器（axum）：/api/v1/... 与 JSON 信封
      server.rs         # 监听、Bearer Token 生成/校验、daemon.json 写入
      client.rs         # HTTP 客户端（ureq 或最小 HTTP/1.1 实现）：tools / status / config / logs
    headless/
      main.rs           # bin datasim：参数解析 + 子命令派发
      daemon.rs         # flock 锁、REST 服务、Engine 任务循环、信号处理
      cli.rs            # 子命令定义与输出（表格 / --json）
      mcp.rs            # MCP stdio（复用 core::mcp::serve，Backend=Http）
      local.rs          # --local：进程内 Engine 直接执行
    bin/datasim-gpui/   # 或保留 src/main.rs 并 cfg(feature="gui")
      main.rs           # 现 main.rs，改为 let mut app = App { engine: Engine::new(), ... }
      state.rs mcp_host.rs pages...  # UI 层：调 engine 方法 + cx.notify；mcp_host 仅保留 bridge 适配
```

### 4.2 `Engine` 抽取（Phase 1，Windows 也受益）

| 步骤 | 内容 |
|---|---|
| 1 | 新建 `src/engine/mod.rs`，把 `main.rs:311` `struct App` 中的 9 个运行态 + `mcp_pending` + `mcp_log_pos` 移入 `struct Engine`（`Default` 构造，去掉 `App::new` 里的 UI 初始化）。 |
| 2 | `state.rs` 的运行态方法（`start_agent:1494`、`start_trap:1557`、`start_kafka:1619`、`start_consume:1710`、`run_query:1819`、`generate_kem:1862`、`generate_cert:1892`、`poll_pages:1997` 等）改为 `impl Engine` 方法，**签名去掉 `cx: &mut Context<Self>`**，删除方法内所有 `cx.notify()`；`toast_save/toast_custom` 改为返回 `Result<(), String>`（UI 层接住后弹 toast，无头层写日志/回包）；返回值携带「需要刷新」语义。同步把寄居在 UI 文件里的运行态函数搬入 `engine/`：`start_probe`（`page_probe.rs:734`）、`make_preview`（`page_syslog.rs:18`、`page_kafka.rs:40`）、`save_certs_config`（`page_certs.rs:30`）、`AiState`（`page_ai.rs`），以及 `tokiort`/`fmt_num`/`validate_syslog_cfg`/`warn_if_insecure_tls`/`publish_runtime_status`（`main.rs`）。`State` 结构里纯 UI 用途字段（`SyslogState.preview`、`cert_choices/cert_loaded`、`ProbeState.tab`、`KafkaState.preview/avro_msg`、`ConsumeState.selected`、`CertState.selected/status`）可暂时随 `Engine` 保留不读，或移到 UI 侧 `ViewState`。 |
| 3 | `mcp_host.rs` 的 `impl App` 改为 `impl Engine`：`handle_command(&mut self, cmd: &Command) -> Option<CommandResult>`（原样返回结果，不再直接 `bridge::write_result`）、`poll_pending_op(&mut self) -> Option<CommandResult>`；`cmd_*` 去掉 `cx` 参数与 `cx.notify()`。 |
| 4 | 新增 `Engine::tick(&mut self)`：按顺序做「回收引擎探测槽位 → KEM → 证书 → SNMP 查询 → 探针 → pending 结果」等现在 `poll_pages`/`poll_pending_op` 的工作（纯数据，无渲染）。 |
| 5 | UI 侧 `App { engine, page, fields, … }`：`App::sample` 改为 `engine.tick()` + 收集结果 → UI 刷新；按钮处理函数改为 `self.engine.xxx(…)` 后 `cx.notify()`；`mcp_host` 只保留 `poll_mcp_host`：`take_command → engine.handle_command → drain 待写结果 → bridge::write_result`。 |
| 6 | 验收：**Windows 3.9.1 的 e2e 201 项保持全绿**（证明纯重构无行为变化），再进入 Linux 阶段。 |

> 说明：`Engine` 为单线程所有权，daemon 用「一个任务持有 Engine，其他任务经 mpsc 送请求」的方式访问，不给 Engine 加锁——与现在 GUI 单线程模型完全同构。

### 4.3 核心复用清单

| 模块 | 复用方式 | 需改动 |
|---|---|---|
| `core/mcp/{mod,tools,answers}` | 协议、37 工具 schema、访问记录、脱敏 | `tools::call` 的写分支从 `bridge::submit` 改为 `Backend::call`（三种实现：`Bridge`（Windows GUI）/ `Http`（Linux mcp，调 REST）/ `InProc`（local））；`INSTRUCTIONS` 文案按平台替换「DataSim 窗口」→「datasim daemon」 |
| `core/mcp/bridge.rs` | Windows 保留；Linux 不编译（或仅留 cleanup 兼容） | 无 |
| `core/{config,settings,util,validate,task,proc,logbus,avro,template,fields,rate,stats,encoding,generator}` | 原样 | `util` 数据根改 `DATASIM_HOME`；`proc` 超时杀进程组；`secret` 替换/并列为 dpapi |
| `syslog/`、`kafka/`、`snmp/`、`certs/`、`probe/` | 原样 | 引擎候选/校验按平台；证书文件权限 0600；临时目录 0700 |
| `state.rs` 中的 `validate_*` 与纯函数 | 随 Engine 走 | 无 |
| `page_*`、`forms`、`shell`、`style`、`icons`、`assets`、`sparkline`、`vitals` | 不编译 | 无 |

---

## 5. Linux 平台适配

### 5.1 平台差异总表

| 项 | Windows 现状 | Linux 方案 |
|---|---|---|
| 敏感字段落盘 | DPAPI `enc:v1:<hex>`（`core/dpapi.rs`，crypt32）；**注意非 Windows 分支当前是「原样透传」**：`enc:v1:` 会被当成字面量口令使用，Linux 写出的则是明文 | 新 `core/secret.rs`：`enc:kf:v1:<hex>`；密钥 `$DATASIM_HOME/data/secret.key`（32 字节随机，0600，首次启动生成），算法 AES-256-GCM（新增 `aes-gcm` 依赖；或用已有 `aes`+`ctr`+`hmac` 组合）。支持 `DATASIM_SECRET_KEY_FILE` 指向外部密钥（systemd `LoadCredential`）。**明确语义**：Linux 上读到 `enc:v1:`（DPAPI 或外来密文）一律视为不可解 → 走 3.9.1 的 `DECRYPT_FAILED` 占位符 + 错误日志，引导重填（绝不原样当明文用）；`protect` 失败写 Error 日志且不静默写明文。7 个字段落点（`snmp/agent.rs:31,35,56`、`snmp/client.rs:44,47,70`、`snmp/trap.rs:29`）的 `serde(with = "…dpapi::serde_str")` 统一改指 `core::secret::serde_str`（`core::dpapi` 在 Windows 下转调）。诚实声明：密钥与数据同机，只防备份/同步泄漏，不抗 root/same-uid；data 目录 0700、配置文件 0600 是底线。 |
| 单实例 | `CreateMutexW` + `EnumWindows` 唤起（`main.rs` single_instance） | daemon：`flock($RUN_DIR/datasim.lock)` 独占；PID 文件；`--detach` 二次启动直接连已有 daemon。REST 端口由 `--listen` 指定（默认 `127.0.0.1:18765`），绑定失败即报错退出并提示换端口。UI 无此需求。 |
| REST 传输加密 | 无（Windows 版 MCP 走 stdin/stdout，不经网络） | 默认 HTTPS：`tls`（`native-tls`/OpenSSL，RSA/EC 证书，TLS 1.2/1.3）或 `tlcp`（`gm-tlcp`，SM2 签+加密双证书）；证书来源 `auto`（用 DataSim 证书引擎自签）/`store`（复用证书库条目）/`file`（外部 PEM）；可选 mTLS；`run/daemon.json` 记录 `url / tls.certFile / tls.spkiSha256` 供客户端信任与发现；私钥与 Token 0600；`pki/` 0700 |
| 高精度定时器 | `timeBeginPeriod(1)`（`core/timer.rs`，winmm） | 删除（`#[cfg(windows)]`），Linux 无需。 |
| 子进程控制 | `CREATE_NO_WINDOW`；超时 `child.kill()` 仅杀直接子进程 | 无需隐藏窗口；超时用进程组：`Command::process_group(0)`（std `CommandExt`）→ `kill(-pid, SIGKILL)` 杀整树；输出仍经 `mpsc + recv_timeout`（沿用 3.9.1 的 `core/proc.rs`）。 |
| 数据根目录 | exe 同级 `data`、`logs`；不可写回退 `%USERPROFILE%\DataSimulator`（`core/util.rs:129-160`） | 优先级：`--home` > `DATASIM_HOME` > 若 root 且未设置则 `/var/lib/datasim` > `$XDG_DATA_HOME/datasim`（默认 `~/.local/share/datasim`）。其下 `data/`、`logs/`、`run/`（`daemon.json`、`api_token`、`datasim.lock`、`datasim.pid`）。`OnceLock` 缓存逻辑保留（注意 `OnceLock` 下测试切换目录需进程级）。 |
| 证书引擎候选 | `certs/engine.rs:162-232`：4 条 `exe_dir` 相对 + 9 条 `C:\…\*.exe` + `%LOCALAPPDATA%\Programs\Git\…` + 5 个盘符扫 PortableGit + PATH 中的 `tongsuo`/`openssl`（Linux 上仅最后两条 PATH 项会命中） | 按平台分清单：`<exe_dir>/tools/tongsuo/bin/{tongsuo,openssl}`、`<exe_dir>/../tools/tongsuo/bin/*`、`/usr/local/tongsuo/bin/tongsuo`、`/opt/tongsuo/bin/tongsuo`、`/opt/openssl/bin/openssl`、`/usr/local/ssl/bin/openssl`、`/usr/local/bin/{tongsuo,openssl}`、`/usr/bin/{tongsuo,openssl}` + PATH 中 `tongsuo`/`openssl`。 |
| 引擎文件名校验 | `certs/engine.rs:105-112` 必须 `openssl.exe` / `tongsuo.exe`（3.9.1 精确匹配；`detect_all` 不走这里，所以 PATH 的 `openssl` 目前反而能被自动探测到） | Linux 必须 `openssl` / `tongsuo`（`file_name` 精确、忽略大小写），无 `.exe`；拒绝目录名、`.so`、`.sh`。 |
| 引擎用户路径校验 | `certs/engine.rs:88-122`：绝对、非 UNC、无 `..`、冒号仅盘符 `i==1`、非 `%TEMP%` 内（canonicalize 比较） | 绝对、无 `..`、去掉盘符冒号规则、非 `temp_dir()`（`/tmp`）内（canonicalize 比较）、拒绝 `/proc`/`/sys`/`/dev` 下文件；仍要求 `looks_like_openssl` 且**只认 stdout**。 |
| MCP 引擎信任目录 | `certs/engine.rs:127-153`：`exe_dir/tools`、`exe_dir/../tools`、`$ProgramFiles`、`$ProgramFiles(x86)`、`$LOCALAPPDATA\Programs`、`$SystemRoot\System32`（兜底 `C:////Windows`）—— Linux 上环境变量全无、信任根形同死路 | `<exe_dir>/tools`、`/usr/bin`、`/usr/local/bin`、`/opt/tongsuo`、`/opt/openssl`，并支持 `settings.json` 的 `engine_trusted_dirs` 追加（默认为空）。`check_mcp_engine_path` 的错误文案同步改为 Linux 目录名。 |
| 导出/配置路径校验 | `mcp_host.rs:32-40` 拒 UNC `\\`/`//`、`\\?\`、`\\.\`、除盘符外冒号；`util.rs:196-209` `norm_path_key` 把 `/`→`\`、**小写折叠**、`path_within` 字符串前缀；禁写 `data/config|certs|keys` 用 `real_path` 比较 | 去掉盘符/verbatim 规则；新增 `util::same_path_key`（Unix：不折叠大小写、不换分隔符；用 `Path::starts_with` 按组件比较）；必须绝对（相对则 `absolute()`）、扩展名白名单、父目录必须存在、`real_path` 比较禁止写 `data/config|certs|keys`；导出用 `create_new`（O_EXCL，不跟随符号链接）拒绝覆盖；`export_cert` 的 `.key/.p12` 同等校验。`mcp_host.rs:171` 等错误文案里的 Windows 目录名改平台化。 |
| 文件权限 | 依赖目录 ACL | `data/` 0700、`data/config|certs|keys|export` 0700；新建 `*.key`、`*.p12`、`*.symkey`、`secret.key` 一律 0600；生成/复制文件时显式 `OpenOptionsExt::mode`/`PermissionsExt`，不依赖进程 umask。 |
| 临时目录 | `%TEMP%\datasim-gen-*`，启动清理 >1 h | 同逻辑走 `std::env::temp_dir()`（`/tmp`）；目录创建 0700；文件名 `datasim-gen-<uuid>`；panic/失败由 DropGuard 清理（3.9.1 已做）。 |
| 日志 | `logs/runtime.log`、`panic.log`、`selftest-cert.log` | 同路径规则（在 `$DATASIM_HOME/logs`）；daemon `--foreground` 时同步写 stderr（journald 收集）；`datasim logs -f` 轮询 `GET /api/v1/logs?after=<offset>`（或直接 tail 文件）。 |
| 持续监控采集 | 无（Windows 版只有任务自身的发送/接收统计） | 由 Engine tick 调度采样；Linux 读 `/proc`（stat/meminfo/loadavg/diskstats/net/dev/self）、`statvfs`、cgroup v2（容器内优先）与 `/sys/class/net/*/speed`；纯只读、不引入第三方采集件（`libc` 作为直接依赖，Cargo.lock 已有） |
| 单实例/窗口唤起 | EnumWindows 匹配 exe 全路径 | 不移植。 |
| 关闭/信号 | 窗口关闭即退出 | 捕获 `SIGTERM`/`SIGINT`：Engine 依序停任务（与 stop_* 同路径）→ 停 REST 服务、删 `daemon.json`/`api_token`、释放锁 → 退出 0；`SIGHUP` 可做日志重开（可选）。 |
| 编译属性/入口 | `main.rs:4` `#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]` 无平台门控；无头入口 `--mcp` 在 `main.rs:1376-1378` 提前 return（已绕过单实例/定时器） | 改为 `cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")`；无头 bin 独立 `main`，不继承该属性。 |

### 5.2 外部依赖与构建风险

| 依赖 | 现状 | Linux 影响 |
|---|---|---|
| `gpui-kit`（含 gpui 0.3.0 / D3D11 渲染，及其传递的 `gpui-kit-assets → reqwest → hyper-rustls → rustls → ring`） | crates.io 依赖 | 仅 `gui` feature；headless 不引入（去掉后 `ring`/`quinn`/`hyper-rustls` 预计随之消失，P2 用 `cargo tree --no-default-features --features headless -i ring` 确认）。gpui-kit 能否在 Linux 编译**未核实**，本方案不依赖它。 |
| `rfd`、`image`、`ttf-parser` | UI 依赖（`rfd` 在 8 处文件对话框；image/ttf 实为 gpui 的 feature 需要） | 随 `gui` feature 一起排除 |
| `native-tls` + `tokio-native-tls` | **被无头模块使用**：`syslog/tlsutil.rs:7`、`syslog/sender.rs:402`、`probe/tls.rs:551` | Linux 走 OpenSSL：`Cargo.lock` 中 `native-tls 0.2.18` → `openssl-sys 0.9.118` → 构建机必须装 `gcc` + `pkg-config` + `libssl-dev`（openEuler/Kylin 为 `openssl-devel`）；运行时需 `libssl.so.3`（openEuler 22.03 / Kylin V10 自带）。要单文件分发则开 `openssl` crate `vendored` 特性（编译期再要 perl/make，产物静态）。 |
| `gm-tlcp 0.8.1`（vendor 补丁） | 纯 Rust（`build = false`，无 cc/pkg-config，依赖全纯 Rust） | 无平台问题（其 `rsa`/`crypto-bigint` 公告与 Windows 相同） |
| `rskafka`（含 snappy/gzip）、`if-addrs 0.15`、`x509-parser`、`rustls-pki-types`、`gm-crypto` | 纯 Rust（`if-addrs` 的 Linux 后端未逐行核验，`core/util.rs:41` 仅一处调用） | 无已知阻塞 |
| `tokio` | multi-thread | 无；无头版 worker 同样 `clamp(2,8)` |
| **`axum`（REST 服务端）+ `ureq`（CLI/MCP 客户端）**（新增，仅 `headless` feature） | 现无 HTTP 服务依赖（`hyper`/`reqwest` 只在 gpui-kit 的传递依赖里） | 纯 Rust；`axum 0.8` 只需 `tokio`（已有）与 `serde_json`（已有），只跑 HTTP/1.1 回环；`gui` feature 不引入。首次需在 Linux 构建机经 rsproxy 拉取并更新 `Cargo.lock`（Windows 之后 `--offline` 沿用同一 lock）。若不想增依赖：服务端可换 `tiny_http`（同步线程模型），客户端用约 80 行 `TcpStream` 最小 HTTP/1.1 实现 |
| REST TLS（服务端） | 无新依赖：`native-tls` / `tokio-native-tls` 已在依赖中（`syslog/tlsutil.rs`、`sender.rs` 已用；服务器侧用 `native_tls::TlsAcceptor::new(Identity::from_pkcs8/from_pkcs12)` + `tokio_native_tls` 包装 TCP 接入循环，或 hyper 直接 serve TLS 流）；`tlcp` 复用 `gm-tlcp` 的 `TlcpAcceptor`（需把 TLCP 流适配 hyper IO） | 无新增第三方 TLS 栈；`openssl-devel` 已是 `native-tls` 的既有构建要求 |
| 平台 cfg | 4 个文件 17 处 | `core/secret.rs` 跨平台分发（Windows 继续走 DPAPI 模块，Linux 走 keyfile） |

### 5.3 构建环境与构建配置锁定（当前本机实测）

- 本机仅装了 `x86_64-pc-windows-gnu` 与 `x86_64-pc-windows-msvc` 两个 target；无 docker、无 zig/cargo-zigbuild/cross，WSL 被安全策略禁用。
- **仓库内有三处 Windows 硬锁定**，Linux 构建前必须处理：
  1. `.cargo/config.toml:1-2` `[build] target = "x86_64-pc-windows-gnu"` → 构建命令显式 `--target x86_64-unknown-linux-gnu` 覆盖；
  2. `.cargo/config.toml:8-17` `[env] PATH=…mingw…`、`GCC_EXEC_PREFIX=C:/Users/ztsoft/mingw-gcc/lib/gcc/` → 前者无害，后者会污染 Linux 上 `openssl-sys`/`cc` 的 C 编译；Cargo `[env]` 不覆盖已存在的同名环境变量，构建脚本里 `unset GCC_EXEC_PREFIX` 即可（更干净的做法：把 `[build] target` 与 mingw 环境移出仓库配置，由 Windows 构建脚本注入）；
  3. `rust-toolchain.toml:2` `channel = "stable-x86_64-pc-windows-gnu"` → Linux 上 rustup 不认，构建脚本 `export RUSTUP_TOOLCHAIN=stable-x86_64-unknown-linux-gnu` 覆盖，或把文件改成 `channel = "stable"` 并让 Windows 构建命令显式 `cargo +stable-x86_64-pc-windows-gnu`。
- **建议**：在现有 Linux 服务器上直接构建（openEuler / Kylin 均可，装 rustup 1.100.1/1.101.0 + `gcc` `openssl-devel` `pkg-config` `perl`，crates 走 rsproxy 镜像），产物 `datasim-x86_64-linux.tar.gz` 回传归档；Windows 本机不做交叉编译（避免 sysroot 折腾）。提供 `scripts/build-linux.sh` 封装上述环境变量。`build.rs` 已有 `TARGET` 守卫（`build.rs:23-26`，非 windows-gnu 直接 return），Linux 下自动空操作，无需改动。
- 可选：Dockerfile（`rust:1.100` builder + `debian:bookworm-slim`/`openeuler` runtime）与 `docker buildx` 在服务器上出包；musl 静态目标留作后续（需 `native-tls` 改 rustls 或 vendored openssl）。
- release profile 沿用现有（`opt-level="z"`、`lto="fat"`、`strip=true`、`codegen-units=1`、`panic="unwind"`）；无头版可按需升 `opt-level="s"`（先保持一致便于对比）。

---

## 6. 控制接口与监控子系统

### 6.1 二进制与子命令（`datasim`）

全局选项：`--home <DIR>`、`--url <URL>`、`--token <TOKEN>`、`--cacert <FILE>`、`--insecure`、`--client-cert <FILE> --client-key <FILE>`、`--json`、`--quiet`、`--timeout <secs>`、`--yes`（`DATASIM_HOME` / `DATASIM_URL` / `DATASIM_API_TOKEN` 环境变量同效；未给 `--url` 时自动读 `$DATASIM_HOME/run/daemon.json`，并默认以其中的 `tls.certFile` 为信任锚校验服务端证书）。

```
datasim --version | --help | selftest

# 守护进程（HTTPS REST API 服务端；默认 https://127.0.0.1:18765，TLS 默认开启）
datasim daemon [--foreground] [--detach] [--listen ADDR] [--token TOKEN] [--allow-remote]
               [--tls tls|tlcp|off] [--tls-cert-id ID | --tls-cert FILE --tls-key FILE]
datasim status [--json]
datasim api info                      # REST 地址 / TLS 模式与证书（SAN、有效期）/ Token 文件位置（便于 curl）

# REST 的 HTTPS 证书（复用 DataSim 自己的证书库与证书生成；证书变更后 SIGHUP 热重载）
datasim api tls status                # 当前 TLS 模式、证书来源、指纹、剩余有效期
datasim api tls self-signed [--algo ec-p256|rsa2048|sm2] [--days 825] [--san DNS,IP,...] [--force]
datasim api tls use <cert-id|name>    # 改用 DataSim 证书库条目（RSA/EC；TLCP 需 SM2 双证书条目）
datasim api tls set --cert FILE --key FILE [--chain FILE] [--key-password @env:VAR] [--client-ca FILE] [--require-client-cert]
datasim api tls reload                # 热重载证书/acceptor（等价 kill -HUP <daemon-pid>）

# MCP（stdio，给 AI 客户端；`datasim --mcp` 等价别名）
datasim mcp [--local] [--url URL]
datasim mcp install-config [--client claude|workbuddy|codex] [--print]   # 可选：生成客户端配置片段

# 配置与日志
datasim config list
datasim config get <syslog|kafka|kafka_consume|snmp_agent|snmp_trap|snmp_get|certs|probe|settings|api|monitor> [--redact|--json]
datasim config set <section> --json '{"target_ip":"10.0.0.1"}'   # 或 key=value 形式（--set target_ip=... 可重复）
datasim config export <file> | import <file> [--force]
datasim config validate
datasim logs [-n 200] [--level warn|error] [--contains S] [--follow]
datasim logs clean

# 持续监控（CPU / 内存 / 磁盘 / 网络；采样、历史、导出、告警）
datasim monitor show [--watch [--interval 1s]] [--json]        # 当前快照；--watch 每秒刷新（top 风格）
datasim monitor history [--minutes 15] [--interval 5s] [--metric cpu|mem|disk|net] [--json]
datasim monitor export --csv <file> | --json <file> [--minutes 60]
datasim monitor alerts [--limit 20]

# Syslog（配置持久化 + 启停；一次性 send 也可行）
datasim syslog start | stop | status
datasim syslog send --target 10.0.0.1 --port 514 [--transport udp|tcp|tls|tlcp]
                    [--eps 100] [--count 1000 | --duration 10m]
                    [--body builtin | --body-file data/xxx.txt] [--template '...']
                    [--format rfc3164|rfc5424|custom] [--src-ip 10.0.0.5] [--follow]
                    # 等价于「patch 一份临时配置 → 启动 → 到量停止」，不改已保存的 syslog.json（--save 才保存）

# Kafka
datasim kafka produce start | stop | status
datasim kafka consume start | stop | status | show [--limit N] | clear

# SNMP
datasim snmp agent start | stop | status
datasim snmp trap send --target 10.0.0.1 --port 162 --version 2c --community X [--count 1]
datasim snmp get  --target 10.0.0.1 --port 161 --version 2c --community X --oid 1.3.6.1.2.1.1.1.0
datasim snmp walk --target 10.0.0.1 --port 161 --version 3 --v3-user U --auth SHA --auth-pass @env:AP --priv AES --priv-pass @env:PP --oid 1.3.6.1.2.1.1
                    [--timeout-ms 2000] [--retries 2] [--format table|json|csv|raw] [--csv path]

# OID / 证书 / KEM / 探测
datasim oid list [--limit N --offset N] | random ... | import <file> | export <file> | upsert ... | delete <n> | clear
datasim cert list | generate ... | delete <id> | export <id> --out <file> [--with-key] | import <crt> [--key k] [--name N]
datasim cert engine list | probe [<path>] | set <path|auto>
datasim kem generate --algo ml-kem-768 --name N
datasim probe tls --target host:443 [--sni S] [--json] [--csv out.csv]
datasim probe ssh --target host:22 [--json] [--csv out.csv]
```

设计要点：

1. **长任务与一次性任务**：`start/send/consume` 默认提交即回（打印任务状态行）；`--follow`/`--wait` 阻塞到结束并打印汇总（sent/failed/bytes/avg rate）。`get/walk/probe/cert generate/kem/oid random` 同步等结果。
2. **输出双轨**：默认中文表格（复用 `answers`/`mcp_host` 的 `data` 结构）；`--json` 输出稳定 JSON（与 MCP 工具 `data` 同构），退出码：`0` 成功、`1` 参数/校验错误、`2` 执行失败、`3` 连不上 daemon、`4` 超时。
3. **口令不落 shell 历史**：`--community`/`--auth-pass`/`--priv-pass`/`--p12-password` 支持 `@env:VAR`、`@file:path`、`@stdin`。
4. **与 MCP 一致性**：每个子命令都对应到 daemon 的 `POST /api/v1/tools/{name}`（同一套 `handle_command`），所以校验、脱敏、审计日志、安全边界（导出拒覆盖、禁写目录、引擎白名单）全部共用一份实现，不出现「CLI 能绕过 MCP 限制」的分叉。
5. **`syslog send` 语义**：不落盘配置（除非 `--save`），内部构造一份 `SyslogConfig` 走同一校验 + 启动路径；`--count/--duration` 到量自动停并回汇总。便于脚本 `datasim syslog send --target ... --count 100 && echo ok`。
6. 可选：`--config-dir` 仅用于测试隔离；`DATASIM_HOME` 环境变量同样生效。
7. **TLS 客户端参数**：CLI/`datasim mcp` 默认从 `run/daemon.json` 取 `url` 与 `tls.certFile` 做信任锚并校验证书（主机名 + 有效期）；`--cacert` 换信任锚（企业 CA 或自签证书），`--insecure` 跳过校验（仅调试，stderr 打警告）；`client_auth=require` 时用 `--client-cert/--client-key` 提供客户端证书（PEM；`--client-p12` 可选）。
8. **监控输出**：`monitor show` 一次采样打印四块——CPU（总/分核/load）、内存与交换、磁盘（容量 + IO）、网卡（B/s、pps、错包丢包），并附 DataSim 自身 CPU/RSS 与最近告警；`--watch` 用 REST 轮询 `/api/v1/monitor/current`（`--local` 时直接读进程内 Engine）；`--json` 输出见 §6.4 数据模型。

### 6.2 MCP 兼容性

- **工具清单**：原 37 个工具的名称、input schema、`destructiveHint`/`readOnlyHint`/`idempotentHint`、返回 `content[0].text` 结构**逐字段不变**（同一份 `core/mcp/tools.rs`）；**Linux 版新增 2 个只读监控工具** `monitor_current`、`monitor_history`（共 **39** 个；`readOnlyHint=true`、`destructiveHint=false`、不写文件，返回结构见 §6.4）。仅 `description` 文案做平台化替换：其中 12 处工具描述里的 `data\\config\\…`、`logs\\runtime.log`、`tongsuo.exe / openssl.exe`（`tools.rs:220,232,335,397,408,489,495,508,518,532,541,603`）在 Linux 下输出为 `data/config/…`、`openssl / tongsuo`；`INSTRUCTIONS` 改两处：`data/config/mcp_access.jsonl` 与「写操作需要 datasim daemon 正在运行（`datasim daemon --detach` 或 `systemctl --user start datasim`）」。Windows 版 `tools/list` 不受影响。
- **客户端配置**（以 stdio 为例）：
  ```json
  { "mcpServers": { "datasim": { "command": "datasim", "args": ["mcp"] } } }
  ```
  旧配置里写 `datasim-gpui.exe --mcp` 的，Linux 上换成上面的即可；`datasim --mcp` 作为兼容别名保留。
- **后端抽象**：`core/mcp` 的 `tools::call` 写分支改为调用 trait `Backend { fn call(&self, tool, args, timeout) -> Result<CommandResult, String>; }`：
  - `BridgeBackend`：Windows GUI 版，走 `core::mcp::bridge::submit`（行为不变）。
  - `HttpBackend`：Linux `datasim mcp`（daemon 模式），`POST https://…/api/v1/tools/{name}`（Bearer Token 来自 `run/api_token` 或 `DATASIM_API_TOKEN`；服务端证书默认以 `run/daemon.json` 的 `tls.certFile` 为信任锚校验，`--cacert`/`--insecure` 可覆盖）。
  - `InProcBackend`：`--local` 模式，直接持有 `Engine` + 定时 `tick()`（单进程内用 `std::sync::mpsc`，MCP 主线程阻塞等待）。
  - 读工具也走 `Backend`（daemon 统一执行 `answers::*`，保证 `status`/`running` 是实时值且与写操作同一致视图）。
- **`ai_access` 开关**：继续生效；由 `datasim mcp` 在本地按 `settings.json` 判定（与现版 `core/mcp` 的前置检查相同），关闭时所有工具直接返回 `isError:true`、不发 HTTP 请求；默认开启策略不变（`ai_access_default` 沿用）。REST 端点面向持有 Token 的本机运维方（CLI / 脚本），不受 `ai_access` 约束。
- **访问日志**：`mcp_access.jsonl` 由 daemon 写：调用端记 `127.0.0.1`（回环）＋请求头 `X-DataSim-Client`（`datasim mcp` 填 `mcp:<clientInfo.name>`，curl 可自填 `curl`）；`list_logs` 出口脱敏不变。
- **进程生命周期**：MCP 会话断开只关 HTTP 连接，daemon 与其上的任务不受影响；`datasim mcp --local` 退出则会停止其内部 Engine 的所有任务（文档写明）。

### 6.3 REST API（daemon ↔ 客户端）

- **地址**：默认 `https://127.0.0.1:18765`（**TLS 默认开启**，见下），路由前缀 `/api/v1`；`--listen` / `DATASIM_LISTEN` 可改（`127.0.0.1:0` 取随机端口并写入 `run/daemon.json`）。HTTP/1.1 + JSON（UTF-8）；TLS 1.2/1.3（`tlcp` 模式为国密 TLCP）；不启用 CORS。
- **鉴权**：`Authorization: Bearer <token>`；Token 来自 `$DATASIM_HOME/run/api_token`（首次启动自动生成 32 字节随机 hex，0600）或 `DATASIM_API_TOKEN`（固定值，便于容器/自动化，此时不再生成文件）；`GET /health` 免鉴权；缺/错 Token 返回 `401`。默认只绑回环；显式把 `--listen` 设为非回环地址时必须同时给 `--allow-remote`，并在启动日志打醒目警告（此时 TLS 已默认开启；建议同时启用 mTLS 或防火墙限制来源）。TLS 开启后同端口不接受明文 HTTP（明文请求在握手阶段直接失败）；`client_auth=require` 时还须出示受信任的客户端证书（mTLS，见下）。
- **自动发现**：daemon 启动后写 `$DATASIM_HOME/run/daemon.json`（0600）：`{"pid":1234,"version":"3.9.1","url":"https://127.0.0.1:18765","listen":"127.0.0.1:18765","tls":{"mode":"tls","certFile":"/…/pki/api-server.crt","spkiSha256":"…"},"tokenFile":"/…/run/api_token"}`；CLI / `datasim mcp` 未指定 `--url` 时读它；正常退出时删除（残留的旧文件会在下次启动时被覆盖）。

**传输层安全（HTTPS / TLS / TLCP）—— 用 DataSim 自己的证书**

DataSim 本身就有证书库（`data/certs/<id>.crt|.key|.p12`）与证书生成能力（`certs/gen.rs` 调 OpenSSL/Tongsuo，支持 RSA/EC/SM2，含 SM2 双证书与 PKCS#12），REST 服务端直接复用，不依赖外部 CA 或 Web 服务器：

| 模式（`tls_mode`） | 说明 | 适用 |
|---|---|---|
| `tls`（默认） | 标准 HTTPS，TLS 1.2/1.3（`native-tls` / `tokio-native-tls`，Linux 走 OpenSSL，与 syslog TLS 同一套依赖）；服务器证书为 RSA / ECDSA（P-256 等），PEM 或 PKCS#12 | curl、任意 HTTPS 客户端、`datasim` CLI/MCP |
| `tlcp`（可选，国密） | 国密 HTTPS（TLCP/NTLS）：SM2 **签名证书 + 加密证书**双证书，复用 `gm-tlcp` 的 `TlcpAcceptor`（`syslog/tlsutil.rs` 已有同款）与证书库里的 SM2 双证书条目 | 密评场景；客户端用 Tongsuo 版 curl / 国密浏览器或 `datasim` 客户端 |
| `off` | 明文 HTTP；**仅允许回环地址**（非回环需 `--allow-remote` 且启动日志打警告），不推荐 | 本地临时调试 |

**证书来源**（`cert_source`）：

1. `store`：复用 DataSim 证书库条目 —— `datasim api tls use <cert-id|name>`（或 `api.json` 的 `cert_id`）。读 `data/certs/<id>.crt` + `<id>.key`（0600）；若私钥有口令，口令放 `key_password`（`secret::serde_str` 加密落盘；CLI 可用 `@env:`/`@stdin` 传入）；`tlcp` 模式要求 SM2 双证书条目（`cert_id` 或分别指定 `sign_cert_id`/`enc_cert_id`）。PQC 证书（ML-DSA/SLH-DSA 等）不支持用于 API TLS，仅作测试资产。
2. `file`：外部 PEM —— `cert_file` / `key_file` / `chain_file`（路径必须绝对、无 `..`，且位于 `$DATASIM_HOME/pki`、`data/certs` 或受信任目录）；`key_password` 同上。用于企业已有证书。
3. `auto`（默认）：**自动自签** —— 启动时若既未选 `store` 也未给 `file`，daemon 用 DataSim 自己的证书生成链路（`certs/gen.rs::generate`）生成服务器证书并写到 `$DATASIM_HOME/pki/api-server.crt` + `api-server.key`（0600，不进证书库，避免被 `delete_cert`/`export_cert` 误删误导出）：默认 `ec-p256`（可配 `rsa2048`；`tlcp` 时生成 SM2 双证书），`CN=DataSim API`，SAN 自动包含 `localhost`、`127.0.0.1`、`::1`、本机 hostname 与各网卡 IP（`core/util.rs` 已用 `if_addrs` 取本机 IP），有效期 825 天（`api.json` 的 `self_signed.{algo,days,san}` 可改）。找不到可用的 OpenSSL/Tongsuo 引擎时**不静默降级**：报错并提示「安装 openssl / 用 `datasim api tls set --cert/--key` 指定 / 或在回环下 `--tls off`」。

**配置** `data/config/api.json`（新配置段，注册进 `CONFIG_SECTIONS`，CLI 与 MCP `get_config`/`patch_config` 可见；`key_password` 脱敏）：

```json
{
  "listen": "127.0.0.1:18765",
  "tls_mode": "tls",
  "cert_source": "auto",
  "cert_id": "",
  "cert_file": "",
  "key_file": "",
  "chain_file": "",
  "key_password": "",
  "client_auth": "none",
  "client_ca_file": "",
  "self_signed": { "algo": "ec-p256", "days": 825, "san": [] }
}
```

- `client_auth`：`none`（默认）｜`optional`（有客户端证书则校验并把 CN 记入访问日志）｜`require`（**mTLS**：必须出示由 `client_ca_file` 签发的客户端证书，否则在 TLS 握手阶段被拒，连接直接断开）。mTLS 是 Bearer Token 之外的第二道门；客户端证书可用 DataSim 证书库导出的 PEM（CLI/MCP 用 `--client-cert/--client-key`）。
- **生效方式**：证书 / 口令 / `client_auth` 变更后 `SIGHUP` 或 `datasim api tls reload` 热重载（重建 TLS acceptor，不中断监听）；`listen` / `tls_mode` 变更需重启 daemon。`api` 段校验：`tls_mode`、`cert_source` 三选一，端口 1–65535，证书文件存在可读，非回环不允许 `tls_mode=off`。
- **客户端信任**：`datasim` CLI 与 `datasim mcp` 默认以 `run/daemon.json` 的 `tls.certFile` 为唯一信任锚并校验证书主机名（SAN）与有效期；`--cacert FILE` 替换信任锚，`--insecure` 跳过校验（仅调试，stderr 警告）；`tls_mode=tlcp` 时客户端走 `gm-tlcp` 并以同一证书文件为锚。
- **到期提醒**：`datasim api tls status` 显示剩余天数（及 SAN、指纹）；剩余 < 30 天时 daemon 启动及每天写一条 Warn 日志，并提示 `datasim api tls self-signed --force` 重新自签或 `api tls use <id>`。

**资源与端点**

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/health` | 免鉴权：`{status:"ok", version, pid, uptimeSecs, listen}` |
| GET | `/api/v1/status` | 运行态摘要：各任务 running、统计快照、最近错误、版本，以及监控摘要（cpu% / mem% / 总收发 B/s）（CLI `status`、`--follow` 轮询用） |
| GET | `/api/v1/tools` | 37 个工具的元数据（name / description / inputSchema / hints），与 MCP `tools/list` 同源 |
| POST | `/api/v1/tools/{name}` | **执行工具**：body = 工具 arguments JSON（可省略为 `{}`）；响应 `{ok, isError, text, data}`，`text` 与 MCP `content[0].text` 逐字一致 |
| GET | `/api/v1/config` | 配置段列表及校验状态 |
| GET | `/api/v1/config/{section}` | 打码后的配置（= `get_config`） |
| PATCH | `/api/v1/config/{section}` | JSON 合并补丁（= `patch_config`：未知字段报错、段级校验、文件源校验、写盘）；响应 `{ok, isError, text}` |
| POST | `/api/v1/config/validate` | 全段校验（各段 `validate_*` 汇总，返回逐段错误） |
| GET | `/api/v1/logs?limit=200&level=&contains=&after=` | 运行日志（= `list_logs`）；`after=<offset>` 供 `--follow` 增量轮询 |
| GET | `/api/v1/logs/access?limit=100` | AI 访问日志（= `recent_accesses`，读取时再脱敏） |
| GET | `/api/v1/certs` | 证书列表（= `list_certs`） |
| GET | `/api/v1/monitor/current` | 最新监控快照（CPU / 内存 / 磁盘 / 网络 + DataSim 自身 + 最近告警），结构见 §6.4 |
| GET | `/api/v1/monitor/history?minutes=15&interval=5&metric=` | 历史序列（按桶降采样：百分比类给 avg+max，速率类给 avg） |
| GET | `/api/v1/monitor/export?minutes=60&format=csv` | 历史导出（`text/csv; charset=utf-8`，与 `datasim monitor export --csv` 同源） |
| POST | `/api/v1/shutdown` | 优雅停止 daemon（仅接受回环来源 + 有效 Token）；`SIGTERM` 同效 |

> **设计口径**：读资源用 REST 名词（status / config / logs / certs / tools）；**有副作用或参数复杂的操作统一走 `POST /api/v1/tools/{name}`**（37 个工具即操作目录，请求体就是 MCP 的 `arguments`，零转换）。这样 CLI、MCP 与外部脚本三方共享同一套校验与语义，API 面不会随工具增减而膨胀。

**响应信封**（HTTP 200；工具级成功/失败都走它，与 MCP 一一对应）：

```json
{ "ok": true,  "isError": false, "text": "{\"running\":true,\"sent\":120}", "data": {"running": true, "sent": 120} }
{ "ok": false, "isError": true,  "text": "配置字段不合法：速率必须在 0 到 10000000 之间", "data": null }
```

`text` 为字符串（与 MCP `content[0].text` 相同）；`data` 是 `text` 可解析为 JSON 时的对象，否则 `null`。

**HTTP 状态码**（只表达协议 / 传输层；工具业务失败仍是 `200 + isError:true`）：

| 状态码 | 含义 |
|---|---|
| 200 | 已处理（含业务失败 `isError:true`） |
| 400 | JSON 解析失败或信封不合法 |
| 401 | 缺少 / 错误 Token |
| 403 | 来源不允许（非回环且未 `--allow-remote`）；mTLS `optional` 模式下客户端证书校验失败时亦回 403 |
| 404 | 未知路径 / 工具名 / 配置段 |
| 405 | 方法不允许 |
| 413 | 请求体超过 1 MiB |
| 500 | 服务端内部错误 |

错误信封：`{"error":{"code":"unauthorized|forbidden|not_found|bad_request|payload_too_large|internal","message":"…"}}`。异步工具忙时的「引擎正忙」沿用现版语义，放在 `200 + isError:true` 的 `text` 里，便于 `datasim mcp` 原样透传。

**超时与长任务**：`POST /api/v1/tools/{name}` 默认同步等待工具完成（服务端超时沿用现版：证书 150 s、`snmp_query` 为 `timeout×(retries+1)+8 s` 限 15–240 s、探针/KEM 30 s）；调用方 HTTP 超时应设 ≥ 这些值。可选扩展（v1.1）：请求头 `Prefer: respond-async` → `202 Accepted` + `Location: /api/v1/operations/{id}`，`GET /api/v1/operations/{id}` 查询结果；v1 不实现，长任务用 CLI `--follow` 轮询 `/status` 即可。

**curl 示例**

```bash
export DATASIM_HOME=~/.local/share/datasim
TOKEN=$(cat "$DATASIM_HOME/run/api_token")
CA="$DATASIM_HOME/pki/api-server.crt"     # 自签证书即信任锚；若用企业证书/证书库条目，换成对应 CA 或证书文件
curl -s --cacert "$CA" https://127.0.0.1:18765/health
curl -s --cacert "$CA" -H "Authorization: Bearer $TOKEN" https://127.0.0.1:18765/api/v1/status
curl -s --cacert "$CA" -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{}' https://127.0.0.1:18765/api/v1/tools/start_syslog
curl -s --cacert "$CA" -X PATCH -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{"target_ip":"10.0.0.5","target_port":514,"eps":100}' https://127.0.0.1:18765/api/v1/config/syslog
curl -s --cacert "$CA" -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{"name":"k1","algo":"rsa2048","days":30}' https://127.0.0.1:18765/api/v1/tools/generate_cert
curl -s --cacert "$CA" -H "Authorization: Bearer $TOKEN" "https://127.0.0.1:18765/api/v1/logs?limit=50&level=warn"
# mTLS（client_auth=require 时）：附客户端证书
curl -s --cacert "$CA" --cert client.crt --key client.key -H "Authorization: Bearer $TOKEN" https://127.0.0.1:18765/api/v1/status
# 国密 TLCP 模式（tls_mode=tlcp，用 Tongsuo 版 curl / 国密客户端，以 SM2 签+加密双证书访问 https://127.0.0.1:18765）
```

**并发模型**

- daemon 用 `axum` 跑在现有 tokio runtime 上；route handler 不直接碰 `Engine`，而是把 `(ApiRequest, oneshot::Sender<ApiResponse>)` 经 mpsc 发给独占 `Engine` 的单一任务（与 GUI 单线程模型同构，`Engine` 无需加锁）。
- Engine 任务 `select!`：「API 请求通道」+ 100 ms tick（回收槽位 / 推进 `PendingOp` / 每 1 s 落盘 `runtime_status.json` 与订阅快照）。`POST /tools/{name}` 若进入 `PendingOp`，Engine 记下该请求的 oneshot，tick 发现完成后回包。
- 单次仅一个异步 pending（与现版一致）：忙时新的异步调用返回 `isError:true`「引擎正忙」，同步调用照常处理。
- `--follow`（CLI）与 `logs?after=` 只是反复 `GET`，不占长连接；keep-alive 由 axum 默认处理。

**安全**：默认 HTTPS（TLS 1.2+，优先 TLS 1.3；`off` 仅允许回环并写警告）；Token 文件 0600、启动随机生成；API 私钥 0600、`pki/` 0700；默认回环监听；请求体 1 MiB 上限；`shutdown` 仅回环；mTLS 可选；全部工具调用仍经 Engine 的同一套校验（`safe_export_path`、`check_mcp_engine_path`、`reject_unknown_keys` 等）。

### 6.4 监控子系统（CPU / 内存 / 磁盘 / 网络，v4 新增）

**目标与边界**：持续采集 DataSim 所在 Linux 主机的 CPU、内存、磁盘（容量 + IO）、网络（速率 + 包 + 错误/丢包）以及 DataSim 自身资源占用；固定间隔采样、内存保留短期历史并落盘 CSV、超阈值写告警日志；CLI / REST / MCP 三处可查。**默认只监控本机**，不监控远端主机（远端需另加 agent / SSH 采集，列为后续扩展）；不引入 Prometheus / node_exporter 等外部组件。

**采集源与指标**（Linux 原生文件，无新增采集依赖；`libc` 仅用于 `statvfs`，`Cargo.lock` 已有）

| 维度 | 采集源 | 指标 |
|---|---|---|
| CPU | `/proc/stat`（`cpu` 与 `cpuN` 行）、`/proc/loadavg`、`/proc/cpuinfo`；容器内优先 `/sys/fs/cgroup/cpu.stat`、`cpu.max` | 总使用率 %、iowait %、逐核使用率 %、load1/5/15、核数、型号；容器内按 cgroup 口径并标注 `scope` |
| 内存 | `/proc/meminfo`；容器内优先 `/sys/fs/cgroup/memory.current`、`memory.max` | 总量 / 已用 / 可用 / 缓存 / Swap 总量与已用 %；容器内报 cgroup 用量与上限 |
| 磁盘容量 | `statvfs(2)`（`/` + 数据目录所在挂载点 + 配置的挂载点；`/proc/self/mountinfo` 枚举） | 每挂载点 总量 / 已用 / 可用 / 使用率 %（df 口径：`used/(used+avail)`） |
| 磁盘 IO | `/proc/diskstats`（读/写完成数、扇区数、`io_in_progress`、`ms_io` 等；1 扇区 = 512 B） | 每设备 读/写 B/s、读/写 IOPS、IO 利用率 %（Δms_io / Δt）、在途 IO；过滤 `loop*`/`ram*` |
| 网络 | `/proc/net/dev`、`/sys/class/net/<if>/speed`（可选）、`/proc/net/route`（默认路由网卡标注） | 每网卡 收/发 B/s、包/s、错包/丢包累计与增量；链路速率与占用 %（能读到 speed 时）；默认跳过 `lo`（可配） |
| DataSim 自身 | `/proc/self/stat`、`/proc/self/status`、`/proc/self/fd` | 进程 CPU %（单核口径）、RSS、线程数、打开 fd 数（对照「高 eps 发送吃多少资源」） |
| 宿主机静态信息 | `/proc/sys/kernel/osrelease`、`uname`、`/proc/cpuinfo` | hostname、kernel、CPU 型号、逻辑核数、是否容器 |

**数据模型**（`GET /api/v1/monitor/current`、`monitor show --json`、`monitor_current` 工具返回同构；首拍无速率，`*_bps / *_pps` 为 `null`）：

```json
{
  "ts": "2026-12-26T12:48:00+08:00", "uptime_secs": 86400, "interval_ms": 1000, "scope": "host",
  "cpu": { "usage_pct": 12.5, "iowait_pct": 0.3, "per_core_pct": [8.0, 17.0, 9.5, 15.5], "load1": 0.42, "load5": 0.38, "load15": 0.35, "cores": 4, "model": "..." },
  "mem": { "total_bytes": 16777216000, "used_bytes": 5200000000, "available_bytes": 11000000000, "used_pct": 31.0, "cached_bytes": 3000000000, "swap_total_bytes": 0, "swap_used_pct": 0.0 },
  "disks": [
    { "device": "nvme0n1", "mount": "/", "total_bytes": 100000000000, "used_pct": 42.1, "read_bps": 1048576, "write_bps": 524288, "read_iops": 12, "write_iops": 8, "util_pct": 1.2 }
  ],
  "nets": [
    { "iface": "eth0", "rx_bps": 1250000, "tx_bps": 980000, "rx_pps": 420, "tx_pps": 380, "rx_errors": 0, "tx_errors": 0, "rx_drops": 0, "tx_drops": 0, "speed_mbps": 1000, "default_route": true }
  ],
  "self": { "cpu_pct": 3.4, "rss_bytes": 48234496, "threads": 18, "fds": 64 },
  "alerts": [ { "ts": "2026-12-26T12:47:10+08:00", "metric": "cpu.usage_pct", "value": 95.2, "threshold": 90, "level": "warn", "message": "CPU 使用率 95.2% 超过阈值 90%（连续 5 次采样）" } ]
}
```

**采样、历史与落盘**

- 采样间隔 `interval_ms` 默认 1000（范围 200–60000）。CPU / 磁盘 IO / 网络速率全部由**两次采样的计数器差值**按单调时钟（`Instant`）计算，墙钟只用于时间戳（不受 NTP 校时/休眠影响）。
- 内存环形缓冲：`retention_secs` 默认 3600（1 小时，最多 86400），`max_points = retention_secs*1000/interval_ms` 封顶（约 3600 条 × ~1.5 KB ≈ 5 MB）。
- 持久化（默认开）：每 `persist.interval_ms`（默认 5000 ms）追加一行到 `logs/monitor/monitor-YYYYMMDD.csv`（按天切分；超过 `keep_days` 默认 7 天自动清理；单文件超 64 MiB 也轮转）；重启后 `monitor history` 仍可读到落盘段。
- `monitor history` 查询：按 `interval` 分桶降采样，百分比类给 `avg` 与 `max`，速率类给 `avg`，返回 `{metric, interval_secs, from, to, points:[{ts, avg, max}]}`；`GET /api/v1/monitor/export?format=csv` 直接吐 CSV。

**配置** `data/config/monitor.json`（新配置段，注册进 `CONFIG_SECTIONS`；`config get/set` 与 MCP `get_config`/`patch_config` 可见）：

```json
{
  "enabled": true,
  "interval_ms": 1000,
  "retention_secs": 3600,
  "include_loopback": false,
  "disk_mounts": [],
  "persist": { "enabled": true, "interval_ms": 5000, "keep_days": 7 },
  "thresholds": {
    "cpu_usage_pct": 90, "mem_used_pct": 90, "disk_used_pct": 90,
    "net_err_per_sec": 100, "consecutive": 5, "cooldown_secs": 60
  }
}
```

- **阈值告警**：连续 `consecutive`（默认 5）次采样超阈即向运行日志写一条 Warn（分类「监控」），同一指标 `cooldown_secs` 内不重复；明细存 `MonitorState` 的最近 50 条告警环形表（`monitor alerts` / `current.alerts` 可取）。
- **校验**：`interval_ms ∈ 200..=60000`、`retention_secs ≤ 86400`、`thresholds.consecutive ≥ 1`、`disk_mounts` 必须是绝对路径且存在；`enabled=false` 时后台不采样，REST `current` 返回 `200 + {enabled:false}`、`monitor show` 提示未启用。
- **资源开销**：每秒读约 8 个 `/proc` 小文件 + 少量 `statvfs`，预计 < 0.5% 单核；1 小时环形缓冲 ≈ 5 MB；按 5 s 落盘约 4–6 MB/天。

**三处入口（同一份数据 / 同一套格式化）**

| 入口 | 形式 |
|---|---|
| CLI | `datasim monitor show [--watch] [--json]`、`monitor history`、`monitor export`、`monitor alerts`（`--local` 直读进程内 Engine；默认走 REST `/api/v1/monitor/*` 或 `--local`） |
| REST | `GET /api/v1/monitor/current`、`GET /api/v1/monitor/history?minutes=&interval=&metric=`、`GET /api/v1/monitor/export?minutes=&format=csv`；`GET /api/v1/status` 附带监控摘要 |
| MCP | 新增 2 个**只读**工具：`monitor_current`（可选 `{wait_ms≤2000}` 等下一拍）与 `monitor_history`（`{minutes≤1440, interval_secs, metric?}`）；随 `ai_access` 开关一并受限；Linux 工具总数 37 → **39** |

**进程模型关系**：采样由 `Engine::tick` 驱动（`monitor: MonitorState` 作为 Engine 的一个子系统）—— B（daemon）下**会话断开也持续采样与落盘**；A（`--local` / `mcp --local`）下只在进程存活期间采样、退出即停（落盘文件保留）。`monitor show --watch` 只是轮询 `current`，不占长连接。

**Windows 版**：不改 Windows 3.9.1 的 37 工具；`monitor/` 后续如要上 Windows，可把 `procfs.rs` 换成 `sysinfo` / WinAPI 实现（数据模型不变），本期只做 Linux。

---

## 7. 数据布局与配置兼容

```
$DATASIM_HOME/                     # 默认 root → /var/lib/datasim；普通用户 → ~/.local/share/datasim
  data/
    config/*.json                  # 与 Windows 版同 schema（syslog/kafka/kafka_consume/snmp_agent/snmp_trap/snmp_get/certs/probe/settings）
    config/mcp_access.jsonl
    certs/                         # <id>.crt/.key/.p12（0600）
    keys/<name>/                   # ML-KEM 密钥（0600）
    secret.key                     # 0600（Linux keyfile 加密密钥）
    export/                        # 默认导出目录（若启用目录白名单）
  logs/runtime.log, panic.log, selftest-cert.log
  logs/monitor/monitor-YYYYMMDD.csv  # 监控历史落盘（默认 5 s 一行，保留 7 天）
  pki/api-server.crt, api-server.key  # 自动自签的 API 服务器证书/私钥（0600；不进证书库，避免被 delete_cert/export_cert 动到）
  data/config/api.json           # 新增配置段：REST 监听 / TLS 模式 / 证书来源 / mTLS
  data/config/monitor.json       # 新增配置段：监控采样 / 保留 / 落盘 / 阈值
  run/daemon.json                # 自动发现：{pid, version, url:"https://127.0.0.1:18765", listen, tls:{mode, certFile, spkiSha256}, tokenFile}
  run/api_token                  # REST Bearer Token（0600，首次启动生成；或 DATASIM_API_TOKEN 固定）
  run/datasim.lock, datasim.pid
```

- **配置兼容**：JSON 字段与 Windows 完全一致，可互拷（`syslog.json` 等直接可用）；新增的 `api.json` 仅 Linux 无头版使用（Windows 版忽略未知段）；**例外**：`snmp_agent.json`/`snmp_trap.json`/`snmp_get.json` 中 DPAPI 密文字段（`enc:v1:`）在 Linux 解不开，会变成占位符 `!解密失败-请重新填写!` 并记一条错误日志，需重新填写团体名/口令——属预期，文档写明。
- **新增配置段 `api`**：注册进 `CONFIG_SECTIONS`（`core/mcp/answers.rs`），CLI `config get/set` 与 MCP `get_config`/`patch_config` 可见；`key_password` 用 `secret::serde_str` 加密落盘、读取打码 `***`；`patch_config` 改 `api` 走同一校验（`tls_mode`/`cert_source` 三选一、证书路径必须存在且在 `$DATASIM_HOME/pki` 或 `data/certs` 或受信任目录内、非回环不允许 `tls_mode=off`）。
- **单根目录**：不用 XDG 拆分（`XDG_DATA_HOME`/`XDG_STATE_HOME`/`XDG_RUNTIME_DIR` 各指一处会让运维困惑）；对外只暴露 `DATASIM_HOME` 一个变量。systemd unit 用 `StateDirectory=datasim` + `Environment=DATASIM_HOME=/var/lib/datasim`。
- **便携/容器**：`--home` 可指向任意目录（含挂载卷），容器里 `-v ./datasim:/data -e DATASIM_HOME=/data`。

---

## 8. 构建、部署与 systemd

### 8.1 构建

- 在 Linux 构建机（或现有服务器）装 rustup（1.100.1 与 Windows 对齐或统一升 1.101.0）+ `gcc` `openssl-devel` `pkg-config` `perl`；crates 走 rsproxy 镜像（与 Windows 一致）。
- 命令：`cargo build --release --offline --no-default-features --features headless`；产物 `target/release/datasim`（单个二进制，含 daemon/cli/mcp 三形态）。
- 可选 `--features vendored-openssl`（让 `native-tls` 链的 `openssl-sys` 内置编译，摆脱运行时 `libssl.so` 版本依赖；以构建时长换取可移植性）。
- 打包：`tar.gz`（`datasim` + `datasim.service` + `datasim@.service` 用户版 + `README` + `使用说明`）；可选 `deb`/`rpm`（nFPM 或手写 spec，不强制）。

### 8.2 systemd unit（系统级）

```ini
[Unit]
Description=DataSim headless simulator daemon
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=datasim
Group=datasim
Environment=DATASIM_HOME=/var/lib/datasim
Environment=DATASIM_LISTEN=127.0.0.1:18765
ExecStart=/usr/local/bin/datasim daemon --foreground
StateDirectory=datasim
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
Restart=on-failure
RestartSec=2
TimeoutStopSec=15
# 可选：软限提高（大并发 syslog/kafka）
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
```

要点：REST 默认只监听回环 `127.0.0.1:18765`（非特权端口，无需额外授权；`DATASIM_LISTEN` 或 `--listen` 可改；要远程访问必须显式 `--listen 0.0.0.0:18765 --allow-remote`，并置于带 TLS 的反向代理之后）。`StateDirectory=datasim` 创建 `/var/lib/datasim`（0700、属主 `datasim`），`run/daemon.json` 与 `run/api_token`（0600）都在其下——同用户或 root 可读，其它用户调用 CLI 用 `--token` 传入。`AmbientCapabilities=CAP_NET_BIND_SERVICE` 让非 root 也能绑 SNMP 161 / syslog 514；`PrivateTmp=yes` 下临时目录私有（证书生成临时目录清理逻辑照常）。用户级版 `systemctl --user` 时去掉 `User=`/`AmbientCapabilities`（161 端口需 ≥1024 或由管理员配置）。首次启动若未配置证书，daemon 会自动在 `/var/lib/datasim/pki/` 自签 API 证书（需要 `/usr/bin/openssl` 或 `tongsuo` 在 PATH 或 `tools/` 下）；也可在启动前以同一用户执行 `datasim api tls self-signed` 预生成（或 `datasim api tls set --cert/--key` 指定已有证书）。

### 8.3 容器

`FROM debian:bookworm-slim`（或 openEuler）+ 拷贝 `datasim`；`ENTRYPOINT ["/usr/local/bin/datasim"]`，默认 `CMD ["daemon","--foreground"]`；挂载 `/var/lib/datasim`。

---

## 9. 实施阶段（每阶段可独立验收）

| 阶段 | 内容 | 主要涉及 | 验收标准 |
|---|---|---|---|
| **P1 Engine 抽取（Windows 先行）** | `engine/{mod,runtime,commands,paths,types}.rs`（`CertFile`/`ProbeFile`/`SnmpGetFile` 从 `state.rs` 挪入 `types.rs`，`answers.rs:20` 改引用）；`App` 改持 `Engine`；`mcp_host` 仅留 bridge 适配；`Engine::tick` 取代 `poll_pages/poll_pending_op` | `state.rs`、`mcp_host.rs`、`main.rs`、`core/mcp/answers.rs`、新增 `engine/*` | Windows release 编译 0 error/0 warning；**e2e 201/201 保持全绿**；clippy 无新增 correctness |
| **P2 Linux 可编译 + 平台层** | `Cargo.toml` features/双 bin；`scripts/build-linux.sh`（`RUSTUP_TOOLCHAIN`/`--target`/unset `GCC_EXEC_PREFIX`）；`main.rs:4` 属性门控；`core/secret.rs` + 7 处 serde 字段改指；`util` 根目录与 `same_path_key`；`timer`/single_instance；`certs/engine` 候选/文件名/信任目录；`certs/gen` 权限与清理；`paths` 规则按平台；`proc` 进程组；`mcp` 的 `Backend` trait | 约 18 个文件 | Linux 服务器 `cargo build --release --offline --no-default-features --features headless` 0 error；`cargo tree --no-default-features --features headless -i ring` 确认无 ring/openssl 之外的意外 C 依赖；`datasim selftest` 通过；`--help` 中文完整 |
| **P3 无头 local + CLI + MCP + 监控** | `datasim` 子命令全集；`--local` Engine 直接跑；`datasim mcp [--local]`；37 工具在无头下全部可用；**监控子系统**：`monitor/*`（`/proc`、`statvfs`、cgroup v2 采集）、环形历史 + CSV 落盘、阈值告警、`monitor.json`、CLI `monitor show/history/export/alerts`、MCP 工具 `monitor_current`/`monitor_history` | `headless/*`、`cli.rs`、`monitor/*`、`engine` | Linux e2e：MCP 37 工具一致性对照（与 Windows 3.9.1 的 tools/list JSON 逐字段 diff）；**2 个监控工具在真机 / 容器内的数值与 `top`/`free`/`df`/`ip -s link` 对照合理**；UDP syslog 抓包、SNMP v1/v2c/v3 get/walk/agent/trap、证书生成/导出、TLS/TLCP 探测、Kafka 本地 mock、G18/G19 安全项（路径/覆盖/引擎/私钥外发）全绿 |
| **P4 daemon + REST API（HTTPS）+ systemd** | `api/*`（axum 路由 + Bearer Token + TLS 接受器：`tls` 用 native-tls；`tlcp` 可选用 gm-tlcp；`run/daemon.json` 含 url/cert/spki；监控端点 `/api/v1/monitor/*`）、自动自签证书（复用 `certs/gen.rs`）、`api tls` 子命令与 SIGHUP 热重载、`daemon.rs`（flock、监听、Engine 任务循环、信号）；CLI 与 mcp 改 HTTPS 客户端（默认信任 `daemon.json` 的证书）；`--detach`；systemd unit；`curl --cacert` 调试示例 | `api/*`、`daemon.rs`、`certs` 复用、`headless/cli.rs` | `curl --cacert pki/api-server.crt https://…` 冒烟：`/health`、`/api/v1/status`、`/api/v1/tools/{name}`、`PATCH /api/v1/config/{section}`、`/api/v1/logs`、`/api/v1/monitor/*` 全通；断掉 MCP 会话后监控历史继续增长（daemon 持续采样）；明文 HTTP 打 TLS 端口失败；无/错 Token → 401；未知工具/路径 → 404，错方法 → 405，body 超限 → 413；`api tls use <证书库 id>` + reload 后证书指纹变化；`client_auth=require` 时无客户端证书 TLS 握手失败、有则 200 且访问日志记 CN；自签 SAN 覆盖 127.0.0.1/::1/localhost/主机名；两个 MCP 客户端 + CLI 并发操作无错；异步工具超时文案与现版一致；kill -9 daemon 后重启：任务清空、配置保留、`daemon.json` 覆盖自愈；`systemctl` 起停正常；`--listen` 非回环但无 `--allow-remote` 被拒；TLCP（若做）以 Tongsuo `s_client -enable_ntls` 握手通过 |
| **P5 交付与文档** | 使用说明（Linux 版，HTML + 终端 `--help`）、部署手册、MCP 客户端配置示例、Windows↔Linux 差异表、构建脚本、归档 `dist-linux/` | docs、打包脚本 | 服务器干净环境（无 rust）按手册 3 步可跑；tar.gz 解压即用；MD5 记录；最终全量回归 + 审计遗留项在 Linux 上复测 |

**工作量估计（相对）**：P1 是机械重构但面广（~4,500 行代码搬家 + 编译回归）；P2 中等（平台分支 + 加密）；P3 中（CLI 参数面广，但每个子命令只是映射到已有工具）；P4 中（REST 层新增，~500–800 行：axum 路由/鉴权/客户端封装）；P5 文档。若先只做到 P3，就已有「可用 MCP + 参数控制」的 Linux 版（无 daemon，长任务随进程退出）；P4 才补齐常驻运行态。

---

## 10. 测试与验收要点（Linux 新增）

1. **MCP 工具面一致性**：`tools/list` 输出与 3.9.1 Windows 版做 JSON diff（仅允许 `INSTRUCTIONS` 两处平台文案差异）；`tools/call` 每个工具的成功/失败样例各一。
2. **Linux e2e**（移植 `e2e_341.py`）：本机已有 Python 3.13 可跑测试脚本（对远程 Linux 用 ssh 或直接拷到服务器跑）；用例按平台分叉（路径分隔符、`.exe`、`/tmp`、无 DPAPI 密文断言、`.desktop`/窗口相关项去除）；G19 的安全断言在 Linux 上改为对应语义（`/tmp` 路径、`/usr/bin` 之外的引擎、导出已存在拒绝覆盖等）。
3. **并发与生命周期**：两个 MCP 客户端 + `curl` 并发 `start_syslog`/`generate_cert`；客户端中途断开不影响任务；daemon `SIGTERM` 优雅停任务；`kill -9` 后重启：`flock` 可重取、`daemon.json` 被覆盖、原端口可重新绑定（被占用则提示换 `--listen`）。
4. **REST 契约测试**：用 curl/脚本覆盖 `/health`（免鉴权）、`/status`、`/tools`、`POST /api/v1/tools/{name}`（成功与业务失败两种信封）、`PATCH /api/v1/config/{section}`、`/logs?after=` 游标、`401`（缺/错 Token）、`404`（未知工具/段名）、`405`（方法错）、`413`（body > 1 MiB）、`403`（非回环来源未 `--allow-remote`）。
5. **安全复测**：3.9.1 复审的 PoC 在 Linux 上重放（`log_file` 指 `data/certs`、`/tmp` 符号链接/`..`、导出覆盖、伪装引擎、`patch_config` 未知字段、v2c 空团体名等）应全部被拒。
6. **打包验收**：干净 openEuler/Kylin 最小系统（无 rust、无 gcc 运行期）上解压运行 `datasim selftest`、`datasim mcp` 握手。
7. **HTTPS / 证书验收**：`curl --cacert pki/api-server.crt https://…` 各接口通过；`curl https://…`（不信任自签）失败；明文 `http://` 打 TLS 端口握手失败；`--tls off` 仅回环可用、非回环需 `--allow-remote` 且写警告；`api tls use <证书库 id>` + `SIGHUP` 后证书序列号/指纹变化且旧连接不受影响；`client_auth=require`：无客户端证书 TLS 握手失败、有证书 200 且访问日志记 CN；自签 SAN 含 `127.0.0.1/::1/localhost/<hostname>/<网卡 IP>`；`api tls status` 显示剩余天数，剩余 < 30 天写 Warn；无 openssl 引擎时启动报错且不降级（提示 `--cert/--key` 或 `--tls off`）；TLCP（若做）用 Tongsuo `s_client -enable_ntls` 验证握手。
8. **监控验收**：`datasim monitor show` 与 `top`/`free`/`df`/`ip -s link` 数值对照（CPU ±5%、内存/磁盘 ±2%、网卡速率打流时同量级）；`--watch` 每秒刷新；`monitor history --minutes 15 --interval 5` 桶数与 avg/max 正确；`monitor export --csv` 行数与落盘文件一致；重启 daemon 后历史仍可读（落盘段）；阈值：`stress-ng`/`dd` 打满 CPU 或磁盘后 5 拍内出现 Warn 日志且 60 s 冷却内不重复；`enabled=false` 时返回未启用、不落盘；容器内 `scope=cgroup` 数值与 `docker stats` 一致；`ai_access` 关闭时 MCP `monitor_current`/`monitor_history` 被拒。

---

## 11. 风险与未决事项

| 风险 | 影响 | 缓解 |
|---|---|---|
| `native-tls` 在 Linux 链 OpenSSL（`openssl-sys 0.9.118`，编译需 `gcc`+`pkg-config`+`openssl-devel`，运行需 `libssl.so`） | 构建失败或跨发行版运行失败 | 构建机装 `openssl-devel`/`pkg-config`；分发用 `vendored` 特性（或后续换 rustls）；首版目标锁定 openEuler 22.03 / Kylin V10 |
| `.cargo/config.toml` 的 `[build] target`/`[env] GCC_EXEC_PREFIX`/`rust-toolchain.toml` 把构建锁死在 Windows gnu | Linux 上 `cargo` 直接去打 Windows，或 `GCC_EXEC_PREFIX` 污染 C 编译 | 构建脚本覆盖（`RUSTUP_TOOLCHAIN`、`--target`、`unset GCC_EXEC_PREFIX`）；后续把 Windows 专属项移出仓库级配置 |
| `gpui-kit` 能否在 Linux 编译未核实 | 若未来想在 Linux 也做 GUI 可能受阻 | 本方案不依赖；无头构建通过 `--no-default-features` 完全排除 |
| `Engine` 抽取面广（约 4,500 行） | 回归风险 | P1 完成后先跑 Windows e2e 201 项；不改逻辑只搬代码；`cx.notify()` 由调用点补回 |
| `OnceLock` 数据目录缓存 | 测试切换 `--home` 不生效（进程级只探测一次） | 无头版改为显式 `Engine::new(home)` 或测试独立进程；`--home` 在进程启动参数里先于 `OnceLock` 设置 |
| HTTP 客户端断连/超时（如 `generate_cert` 等待 150 s 期间 curl 超时退出） | 悬挂 oneshot / 状态残留 | HTTP 等待者丢弃即释放，Engine 不依赖等待者、照常完成并把结果留在状态与 `runtime_status.json`；v1.1 可加 `Prefer: respond-async` → `202 + /operations/{id}` 轮询 |
| REST 暴露面（Token 泄漏 / 误监听 `0.0.0.0` / 无 TLS） | 未授权调用写工具（可执行引擎、写导出文件） | 默认只绑 `127.0.0.1`；Token 文件 0600、启动随机生成；非回环监听必须同时 `--allow-remote` 并写醒目警告日志；文档建议反向代理 + TLS；`shutdown` 仅回环；请求体 1 MiB 上限；`ai_access` 只约束 MCP 通道，REST 凭 Token 授权 |
| 默认端口 `18765` 被占用 | daemon 启动失败 | 报错提示换 `--listen 127.0.0.1:<port>` 或 `--listen 127.0.0.1:0`（随机端口写 `run/daemon.json`）；`--detach` 二次启动先读已有 `daemon.json` |
| 新增 `axum`/`ureq` 需首次联网拉取 | Windows 离线构建可能受影响 | 仅在 `headless` feature 引入；在 Linux 构建机经 rsproxy 拉取并回传更新后的 `Cargo.lock`，Windows 之后 `--offline` 沿用 |
| 自动自签依赖本机 OpenSSL/Tongsuo 引擎；或证书库条目被删 / 私钥口令变化 | API 启动失败 | 引擎缺失时报错并提示「装 openssl / `api tls set --cert/--key` / 回环 `--tls off`」，不静默降级；`cert_id` 不存在同样 fail loud；预生成证书可在 systemd 启动前完成 |
| 自签证书过期（默认 825 天）或重签后客户端信任变化 | 客户端校验失败 | `api tls status` 可查剩余天数；剩余 < 30 天每天写 Warn；重签后 `run/daemon.json` 自动更新 `certFile/spkiSha256`，`datasim` CLI/MCP 自动跟随；`curl` 用 `--cacert` 指向新证书即可 |
| TLCP 客户端兼容面窄（仅 Tongsuo 版 curl / 国密浏览器支持 NTLS） | 通用工具连不上 | 默认 `tls_mode=tls`（标准 HTTPS）；`tlcp` 作为可选模式，仅在需要国密演示时切换；文档给出 Tongsuo curl 用法 |
| `api.json` 被 MCP `patch_config` 改成 `tls_mode=off` 或指向不受信证书目录 | 传输降级 / 读任意文件当密钥 | `api` 段走同一校验：非回环禁止 `off`；证书路径限定 `$DATASIM_HOME/pki`、`data/certs` 或受信任目录且必须存在；`key_password` 用 `secret::serde_str` 加密落盘、读取打码；`patch_config` 改 `listen`/`tls_mode` 后需重启 daemon 才生效（并在返回 text 中提示） |
| 容器/虚拟化内指标口径不一致（`/proc/meminfo`、`/proc/stat` 常为宿主机值；veth 无 speed） | 监控数值与业务体感不符 | 检测到 cgroup v2（`memory.max`/`cpu.max` 非 `max`）时优先报 cgroup 口径并标 `scope=cgroup`；`speed` 读不到时 `speed_mbps:null` 不显示占用率；文档写明口径 |
| 监控落盘长期增长 / 磁盘写满 | logs 目录膨胀，甚至影响模拟任务 | 默认 5 s 落盘 + `keep_days=7` + 单文件 64 MiB 轮转 + 总量上限（超限自动停 `persist` 并写 Warn）；环形表由 `retention_secs ≤ 86400` 限制内存 |
| 时间跳变（NTP 校时 / 休眠）导致速率算错 | CPU/网络速率出现负值或尖峰 | 速率一律用 `Instant` 单调时钟差值；墙钟只做时间戳；计数器回绕/设备重置导致的负差值按 0 处理并在下一拍重建基线 |
| SNMP 161 / syslog 514 端口权限 | 非 root 绑定失败 | systemd `AmbientCapabilities=CAP_NET_BIND_SERVICE`；文档说明高位端口替代 |
| `enc:v1:`（DPAPI）在 Linux 无法解密 | 从 Windows 拷贝的 SNMP 配置需重填敏感字段 | 沿用 3.9.1 占位符 + 错误日志；文档写明 |
| Linux 无 GUI 也就没有「文件选择对话框」 | 界面里可选的任意本地文件路径，在 CLI/MCP 侧沿用相同校验口径（MCP 限制 data 目录内数据源；CLI 参数可传任意路径但同样受导出/私钥保护限制） | 文档写明差异；CLI 的 `--body-file` 允许任意可读文件（与 Windows 界面同权，操作者即本机用户） |

---

## 12. 决策定案（2026-12-26 用户授权「按最稳妥的定，先开工」）

| # | 决策 | 定案 | 说明 |
|---|---|---|---|
| 1 | 进程模型 | **B：daemon + REST API + 客户端 + `--local` 兜底** | 实施顺序 P1→P3 先得到 A 形态（local），P4 升级为 B |
| 2 | 二进制形态 | **单二进制 `datasim`**（daemon / mcp / CLI 子命令） | 与 Windows 单 exe 风格一致 |
| 3 | 加密方案 | **keyfile AES-256-GCM**（`data/secret.key` 0600，`enc:kf:v1:`） | Linux 上读到 `enc:v1:`（DPAPI）一律视为不可解 → 占位符 + 报错 |
| 4 | 构建方式 | **Linux 服务器直编**（`scripts/build-linux.sh` 封装，产物 tar.gz 回传） | 本机不做交叉编译 |
| 5 | 首个里程碑 | **按 P1→P5 顺序推进，每阶段验收**；P3 先出可用预览包，P4 补 daemon + REST | 不跳阶段 |
| 6 | REST 监听与鉴权 | **`127.0.0.1:18765` + Bearer Token**（`run/api_token` 0600 自动生成） | 非回环需 `--allow-remote` + 警告 |
| 7 | REST 的 TLS 默认 | **默认开启 + 自动自签**（`pki/api-server.{crt,key}` 0600） | 可 `--tls off`（仅回环）/ `api tls use` / `api tls set` |
| 8 | mTLS 与 TLCP 范围 | **v1 做 TLS + mTLS（`client_auth`），TLCP 列二期** | 复用 `gm-tlcp` 的 `TlcpAcceptor` 预留 |
| 9 | 监控默认配置 | **默认开启：1 s 采样、内存 1 h、5 s 落盘 CSV 留 7 天、阈值 90% × 连续 5 次、冷却 60 s** | `data/config/monitor.json` 可改 |
| 10 | 监控暴露形式 | **CLI + REST + 2 个 MCP 只读工具 + CSV 落盘** | Prometheus `/metrics` 放 v1.1 |

### 附：关键证据索引（文件:行号，datasim-gpui 3.9.1）

- `src/mcp_host.rs:365` `impl App`；13 处 `cx.notify()`（`:588, 662, 949, 1025, 1050, 1422, 1853, 2013, 2081, 2109, 2211, 2253, 2273`）；`cmd_*` 25 个。
- `src/state.rs:144-227`（UI 助手 `text_field`/`text_area` 里的 `cx.new`/`cx.observe`）、`:1494/1557/1619/1710/1819/1862/1892/1997`（运行态方法）、`:1997` `poll_pages`。
- `src/main.rs:311` `struct App` 字段；`:1372-1420` `main()`（`--mcp` 提前返回、`attach_file`、`single_instance::acquire`、`HighResTimer::start`、`gpui_kit::application()`）；`:1216-1275` 单实例 FFI。
- `src/core/util.rs:123-162` `exe_dir/data_root/logs_dir`（`OnceLock` 缓存；回退 `%USERPROFILE%`/`HOME` → `~/DataSimulator`）。
- `src/core/dpapi.rs`（`#[cfg(windows)]` 9 处，`crypt32`/`kernel32` FFI）；`src/core/timer.rs`（`winmm` 4 处）；`src/core/proc.rs:59-63` 附近 `CREATE_NO_WINDOW`（2 处 cfg）。
- `src/certs/engine.rs:180-232` Windows 引擎候选清单；`:235-253` `detect_all`；`:256-263` `resolve`；`:279-299` `sm_supported`。
- `src/core/mcp/mod.rs:37-46` `run/serve` 入口；`src/core/mcp/bridge.rs:21-36` `Command`/`CommandResult`；`:90-121` `submit`；`:124-168` `take_command`。
- `Cargo.toml:7-42` 依赖（`gpui-kit=1.0.0`、`native-tls`、`tokio-native-tls`、`rfd`、`image`、`ttf-parser`、`gm-tlcp=0.8.1` 经 `[patch.crates-io]` 指向 `vendor/gm-tlcp-0.8.1`、`rskafka`）。
- 监控可对照的现有能力：`src/core/util.rs:41`（`if_addrs` 取本机网卡 IP，可作自签 SAN 来源；监控网卡列表另从 `/proc/net/dev` 取）、`src/core/stats.rs`（任务自身的 sent/failed/bytes 统计，与监控的 `self` 段互补）。
- 证书链路（HTTPS 复用依据）：`src/certs/gen.rs`（`GenRequest` / `generate`：调 OpenSSL/Tongsuo 出 RSA/EC/SM2/PQC 证书与私钥；`dual_cert` 出 SM2 签+加密双证书）、`src/certs/mod.rs`（`CertStore` 导入/导出 `data/certs/<id>.crt/.key/.p12`）、`src/syslog/tlsutil.rs`（`native-tls` 客户端与 TLCP 连接/接受端用法）、`src/core/util.rs:41`（`if_addrs` 取本机网卡 IP，可作自签 SAN 来源）。
