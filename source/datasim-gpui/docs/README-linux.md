# DataSim 3.10.0 —— Linux 无界面版（datasim）使用与部署手册

单个可执行文件 `datasim`，内含三种角色：

| 形态 | 命令 | 说明 |
|---|---|---|
| 常驻服务 | `datasim daemon` | systemd 托管；对外提供 **HTTPS REST API**（默认 `https://127.0.0.1:18765`，自签证书 + Bearer Token） |
| AI 客户端接入 | `datasim mcp [--local]` | stdio MCP 服务；默认把工具调用经 HTTPS 转给 daemon，`--local` 为进程内兜底 |
| 参数控制 | `datasim <子命令>` | 全部子命令与 MCP 工具一一对应（同一套校验 / 脱敏 / 审计） |
| 可选 | `datasim --mcp` | `datasim mcp` 的兼容别名 |

> 与 Windows 版（GPUI 界面）共用同一份业务代码与配置格式；无界面版额外内置**持续监控子系统**（CPU / 内存 / 磁盘 / 网络，默认开启）。

---

## 1. 安装

### 1.1 运行环境
- Linux x86_64（已在 **openEuler 24.03 LTS-SP3** 上构建并全量验证；openEuler 22.03 / Debian 12 / Ubuntu 22.04+ 等同代系统可用）
- 动态库：`libssl.so.3`、`libcrypto.so.3`（OpenSSL 3）、`libz.so.1`、`libc`、`libgcc_s`、`libm`
  - 若目标系统只有 OpenSSL 1.1.1（如 Kylin V10 早期版本），需自行补齐 OpenSSL 3 运行库，或在构建机以 `vendored` 方式重编（见 §7）
- 证书生成 / 探测引擎：`/usr/bin/openssl`（openEuler 自带 OpenSSL 3.0.12 即可）；也可放 Tongsuo 到 `tools/` 或 `/opt/tongsuo/bin/`
- 权限：非 root 运行即可（回环端口 18765 非特权端口）；SNMP 161 / syslog 514 等低端口需 systemd `CAP_NET_BIND_SERVICE`（见 §3.2）

### 1.2 快速安装（root）
```bash
tar xzf datasim-3.10.0-linux-x86_64.tar.gz
cd datasim-3.10.0-linux-x86_64
sudo bash install.sh          # 装 /usr/local/bin/datasim、建 datasim 用户、装 systemd 单元
sudo systemctl enable --now datasim
sudo -u datasim DATASIM_HOME=/var/lib/datasim datasim api info
```

### 1.3 手工 / 临时运行（不改系统）
```bash
./datasim --home /tmp/ds daemon --detach   # 后台启动；数据都在 /tmp/ds
./datasim --home /tmp/ds api info          # 地址 / 证书 / Token 位置 / curl 示例
./datasim --home /tmp/ds monitor show      # 本机监控
./datasim --home /tmp/ds status
DATASIM_HOME=/tmp/ds ./datasim daemon      # 停止：Ctrl-C 或 POST /api/v1/shutdown
```
> 数据根目录 `$DATASIM_HOME`（`--home DIR` 等价于环境变量 `DATASIM_HOME`）：root 且未设置时默认 `/var/lib/datasim`；普通用户默认 `~/.local/share/datasim`。

---

## 2. 快速上手

### 2.1 守护进程与自动发现
`datasim daemon --detach` 启动后写入 `$DATASIM_HOME/run/daemon.json`（0600）：
```json
{ "pid": 17654, "version": "3.10.0", "url": "https://127.0.0.1:18765", "listen": "127.0.0.1:18765",
  "tls": { "mode": "tls", "certFile": "/var/lib/datasim/pki/api-server.crt", "spkiSha256": "016a96…" },
  "tokenFile": "/var/lib/datasim/run/api_token" }
```
CLI 与 `datasim mcp` 未给 `--url` 时自动读它：地址、Token 文件、以及 TLS 信任锚（`tls.certFile`）。正常退出时删除；`kill -9` 后的残留文件下次启动会被覆盖。

`datasim daemon` 选项：`--foreground`（默认，日志同时写 `logs/runtime.log` 与 stderr）｜`--detach`｜`--listen ADDR`（或 `DATASIM_LISTEN`，支持 `127.0.0.1:0` 随机端口）｜`--token TOKEN`（或 `DATASIM_API_TOKEN`，最终都会落 `run/api_token` 0600）｜`--allow-remote`（非回环监听必须同时给出）｜`--tls tls|off`｜`--tls-cert-id ID`｜`--tls-cert F --tls-key F`。

### 2.2 HTTPS / 证书（复用 DataSim 自己的证书引擎）
- 默认 `tls_mode=tls`，证书来源 `cert_source=auto`：首次启动若无证书，用本机 OpenSSL 自动自签 → `$DATASIM_HOME/pki/api-server.crt`（0644）/ `api-server.key`（0600），`CN=DataSim API`，SAN 含 `localhost / 127.0.0.1 / ::1 / 主机名 / 各网卡 IP`，有效期 825 天（`api.json` 的 `self_signed.{algo,days,san}` 可改：`ec-p256`（默认）/`rsa2048`/`sm2`）。**找不到可用引擎时启动报错、不静默降级**。
- 换证书：`datasim api tls self-signed [--algo rsa2048] [--days 825] [--force]`（重签）｜`datasim api tls use <证书库id>`（用 `datasim cert generate` 生成并入库的 RSA/EC 证书）｜`datasim api tls set --cert F --key F [--chain F]`（外部 PEM，须位于 `$DATASIM_HOME/pki` 或 `data/certs` 下）。改完自动向 daemon 发 **SIGHUP 热重载**（等价 `datasim api tls reload` 或 `kill -HUP <pid>`），不中断监听；`daemon.json` 的 `certFile/spkiSha256` 同步更新，CLI/MCP 自动跟随新信任锚。
- 查看：`datasim api tls status`（模式/来源/CN/SAN/有效期/剩余天数/指纹/spki；剩余 < 30 天提示续签）。
- 私钥暂不支持口令（请导出无口令 PEM）。
- **mTLS**（`tls_mode=tls`，Linux）：`client_auth=none|optional|require` + `client_ca_file`（openssl 服务端实现）。`require` 时无客户端证书/证书不受信在 TLS 握手阶段失败；`optional` 有证书则校验；带有效客户端证书时访问日志 `client` 字段记 CN（形如 `rest[cn=cli]` 或 `自定义头[cn=cli]`）。客户端用 `curl --cert cli.crt --key cli.key` 或 `datasim --client-cert/--client-key`；改配置后 `api tls reload`（SIGHUP）热生效。
  `datasim config set api --set client_auth=require --set client_ca_file=/abs/path/cli.crt && datasim api tls reload`
- **国密 TLCP**（`tls_mode=tlcp`）：SM2 双证书（签名+加密）。`cert_source=auto` 自动自签 4 个文件 `pki/api-server{,-enc}.{crt,key}`；`cert_source=store` 用证书库条目 `cert_id`（签名）+ `enc_cert_id`（缺省 `<cert_id>-enc`，`datasim cert generate --algo sm2 --dual-cert` 生成）；`cert_source=file` 不支持。`datasim` CLI/MCP 自动发现 `daemon.json` 后自动走 TLCP 客户端（显式 `--url` 不支持 TLCP）；未给 `--client-cert` 时客户端惰性生成匿名 SM2 双证书 `pki/api-client{,-enc}.*`；TLCP 下 `client_auth!=none` 用 `client_ca_file` 校验客户端链（等价 require）。与 Tongsuo NTLS 的互通沿用 gm-tlcp 既有互通补丁（本机验证为 gm-tlcp 客户端↔服务端）。
- curl 调试：
```bash
export DATASIM_HOME=/var/lib/datasim
TOKEN=$(cat $DATASIM_HOME/run/api_token); CA=$DATASIM_HOME/pki/api-server.crt
curl --cacert $CA https://127.0.0.1:18765/health
curl --cacert $CA -H "Authorization: Bearer $TOKEN" https://127.0.0.1:18765/api/v1/status
curl --cacert $CA -H "Authorization: Bearer $TOKEN" -X POST -d '{}' https://127.0.0.1:18765/api/v1/tools/start_syslog
```
`--tls off` 仅允许回环监听（明文 HTTP，不推荐）；非回环监听必须 `--listen 0.0.0.0:18765 --allow-remote` 且 TLS 默认开启（强烈建议前面再套反向代理 / 防火墙限制来源）。

### 2.3 接入 AI 客户端（MCP）
```json
{ "mcpServers": { "datasim": { "command": "datasim", "args": ["mcp"] } } }
```
- `datasim mcp`：默认连 daemon（`run/daemon.json` 自动发现）；工具清单 **39 个**（Windows 版 37 个 + 只读 `monitor_current` / `monitor_history`），名称/schema/提示与 Windows 版逐字段一致（仅路径分隔符、`openssl` 等文案平台化）。
- 可选参数：`--local`（不起 daemon，进程内 Engine，任务随会话退出停止）｜`--url URL`｜`--token T`｜`--cacert FILE`｜`--insecure`（仅调试）｜`--client-cert/--client-key`（预留 mTLS）｜`--client-name S`。
- `ai_access` 开关沿用：`datasim mcp` 本地读 `settings.json`，关闭时所有工具返回「AI 访问已关闭」；REST 由 Bearer Token 授权（不受该开关约束）。
- 调用记录写 `data/config/mcp_access.jsonl`（daemon 侧记 `client=datasim-mcp` / `ip=127.0.0.1`；MCP 进程侧照旧记客户端名与来源 IP）。

### 2.4 CLI 子命令速览（`datasim help <子命令>` 看完整用法）
```
datasim status [--json]                         运行态摘要（走 /api/v1/status）
datasim config list|get|set|validate|export|import      配置读写（10 段：syslog snmp_agent snmp_trap snmp_get kafka kafka_consume probe certs monitor api）
datasim logs [-n N] [--level warn] [--contains S] [--follow]
datasim syslog start|stop|status|send --target IP --port N [--count N|--duration 10m] [--follow]
datasim kafka produce start|stop|status ; kafka consume start|stop|status|show|clear
datasim snmp agent start|stop|status ; snmp trap send ; snmp get|walk --target … --oid …
datasim cert list|generate|delete|export ; cert engine list|probe|set
datasim oid list|random|import|export|upsert|delete|clear
datasim kem generate --algo ml-kem-768 --name N
datasim probe tls|ssh --target host:port [--mode full|standard] [--concurrency 1..64]
datasim monitor show [--watch] | history | export --csv F | alerts
datasim api info | api tls status|self-signed|use|set|reload
```
全局选项：`--json`、`--quiet`、`--timeout <秒>`、`--local`（进程内执行，不连 daemon）、`--url/--token/--cacert/--insecure/--client-cert/--client-key`、`--home <目录>`（须写在最前）。
退出码：`0` 成功｜`1` 参数/校验错误｜`2` 执行失败或 HTTP 错误｜`3` 连不上 daemon（未发现 `daemon.json` 或缺 Token）。
口令类参数（`--community/--auth-pass/--priv-pass/--p12-password`）支持 `@env:VAR`、`@file:path`、`@stdin`，避免进 shell 历史。
- 算法探测：`probe tls` 支持 `--mode full|standard`（默认 `full` 完整枚举；`standard` 每个协议版本精选代表套件、握手更少，仍保留证书抓取与 PQC 探测）与 `--concurrency N`（1–64，默认 32，PQC 同受上限）；`probe ssh` 为单连接探测，两项仅校验并忽略。报告新增「淘汰算法告警」（DSA、已弃用 DH 群、除 P-384/P-521 外的素域 ECC，如 P-256/Ed25519 等），仅作附加信息，不改变密评/等保结论；SM2 不误报，配对密码（SM9 等）不在探测范围；TLS ≤1.2 的 ECDHE 套件不绑定曲线、DHE 位长不能仅凭套件名判定。

### 2.5 持续监控（CPU / 内存 / 磁盘 / 网络）
- 默认开启：1 s 采样；内存保留 1 h；每 5 s 追加一行 CSV 到 `logs/monitor/monitor-YYYYMMDD.csv`（保留 7 天、单文件 >64 MiB 轮转）；阈值：CPU/内存/磁盘使用率 90%、网络错包 100/s，连续 5 次超阈 → 运行日志 Warn（分类「监控」）+ 告警环（最近 50 条），同指标 60 s 冷却。
- 配置：`data/config/monitor.json`（`datasim config get monitor` / `datasim config set monitor --set interval_ms=2000` 可改；改后即时生效）：
  `enabled, interval_ms(200..60000), retention_secs(≤86400), include_loopback, disk_mounts[], persist{enabled,interval_ms,keep_days}, thresholds{cpu_usage_pct,mem_used_pct,disk_used_pct,net_err_per_sec,consecutive,cooldown_secs}`。
- 三处入口：CLI `datasim monitor …`；REST `GET /api/v1/monitor/{current,history,export}`（`/api/v1/status` 附 `monitor` 摘要）；MCP 工具 `monitor_current`（`{wait_ms≤2000}`）/ `monitor_history`（`{minutes≤1440, interval_secs≤3600, metric: cpu|mem|disk|net}`）。
- 容器内自动识别 cgroup v2（`memory.max != max` → `scope=cgroup`，内存用 `memory.current/max`、CPU 用 `cpu.stat`）。
- 说明：监控的是 **datasim 所在 Linux 主机**；盘符设备若为 LVM `/dev/mapper/*`，IO 指标可能匹配不到底层盘（显示 0，属已知项）。

---

## 3. 部署

### 3.1 数据布局（单根目录 `$DATASIM_HOME`）
```
data/config/*.json        与 Windows 版同 schema（syslog / snmp_agent / snmp_trap / snmp_get / kafka / kafka_consume / probe / certs / settings）
data/config/api.json      新增：listen / tls_mode / cert_source / cert_id / cert_file / key_file / chain_file / key_password(加密) / client_auth / client_ca_file / self_signed
data/config/monitor.json  新增：监控采样/落盘/阈值
data/config/mcp_access.jsonl
data/certs/  data/keys/  data/secret.key(0600, keyfile 加密密钥)
logs/runtime.log  logs/monitor/monitor-YYYYMMDD.csv
pki/api-server.crt|.key   自动自签的 API 证书（不进证书库）
run/daemon.json  run/api_token(0600)  run/datasim.lock  run/datasim.pid
```
目录权限：`data/`、`pki/`、`run/` 0700；私钥 / Token / `secret.key` / `.p12` 0600。
> **从 Windows 拷来的配置**：`snmp_*` 里 DPAPI 密文字段（`enc:v1:`）在 Linux 无法解密，会变成占位符 `!解密失败-请重新填写!` 并记一条错误日志，请重新填写团体名/口令。

### 3.2 systemd（系统级，包内 `systemd/datasim.service`）
```ini
[Unit]  Description=DataSim headless simulator daemon / After=network-online.target
[Service]
User=datasim  Group=datasim
Environment=DATASIM_HOME=/var/lib/datasim
Environment=DATASIM_LISTEN=127.0.0.1:18765
ExecStart=/usr/local/bin/datasim daemon --foreground
StateDirectory=datasim
AmbientCapabilities=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes  ProtectSystem=strict  ProtectHome=yes  PrivateTmp=yes
Restart=on-failure  RestartSec=2  TimeoutStopSec=15  LimitNOFILE=65536
[Install] WantedBy=multi-user.target
```
- 常用：`systemctl enable --now datasim`、`systemctl status datasim`、`journalctl -u datasim -f`。
- 用户级（`systemd/datasim-user.service`）：`mkdir -p ~/.config/systemd/user && cp datasim-user.service ~/.config/systemd/user/datasim.service && systemctl --user enable --now datasim`（无法绑 <1024 端口，SNMP/syslog 请用高位端口）。
- 对外提供远程访问：`--listen 0.0.0.0:18765 --allow-remote`（TLS 默认开启；建议前置反向代理并限制来源，或用 `--tls-cert/--tls-key` 换企业证书）。

---

## 4. REST API 摘要（前缀 `/api/v1`；`/health` 免鉴权，其余 `Authorization: Bearer <token>`）

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/health` | `{status,version,pid,uptimeSecs,listen}`（免鉴权） |
| GET | `/api/v1/status` | 运行态摘要 + `daemon` + `monitor{cpuPct,memPct,rxBps,txBps}` |
| GET | `/api/v1/tools` | 39 个工具元数据（与 MCP `tools/list` 同源） |
| POST | `/api/v1/tools/{name}` | 执行工具（body=arguments JSON）；响应 `{ok,isError,text,data}`，`text` 与 MCP `content[0].text` 一致 |
| GET | `/api/v1/config` | 各配置段存在/可解析状态 |
| GET / PATCH | `/api/v1/config/{section}` | 打码后的配置 / JSON 合并补丁（未知字段报错、段级校验） |
| POST | `/api/v1/config/validate` | 全段校验 |
| GET | `/api/v1/logs?limit=&level=&contains=` | 运行日志 |
| GET | `/api/v1/logs/access?limit=` | AI 访问 / REST 调用记录（脱敏） |
| GET | `/api/v1/certs?limit=` | 证书列表 |
| GET | `/api/v1/monitor/current` | 最新监控快照（CPU/内存/磁盘/网络/自身/告警） |
| GET | `/api/v1/monitor/history?minutes=&interval=&metric=` | 历史分桶（avg/max） |
| GET | `/api/v1/monitor/export?minutes=60&format=csv` | 历史 CSV 导出（`text/csv`） |
| POST | `/api/v1/shutdown` | 优雅停止（仅回环来源 + Token） |

状态码：200（含业务失败 `isError:true`）/ 400 / 401 / 403 / 404 / 405 / 408（读取请求超时 `request_timeout`）/ 413（体 >1 MiB）/ 431 / 500；错误信封 `{"error":{"code","message"}}`。单连接一个请求（`Connection: close`），不支持 keep-alive/chunked。
读取时限：每条连接读取请求头与请求体的总时限为 **15 秒**，超时返回 HTTP 408；该时限只限制读取请求，不限制工具执行（最长 150 秒）与响应写回。运行日志中的换行、Unicode 行分隔符（U+2028/U+2029）与双向控制字符会被安全替换，防止伪造日志行。
**注意**：`POST /api/v1/config/validate` 是 POST（GET 返回 405）；工具级参数错误放在 `text` 里（HTTP 仍是 200）。

---

## 5. 与 Windows 版的差异

| 项 | Windows GPUI 3.10.0 | Linux 无界面版 3.10.0 |
|---|---|---|
| 界面 | GPUI 桌面窗口 | 无界面：CLI + MCP + HTTPS REST |
| 运行态宿主 | GUI 进程（`--mcp` 走文件桥） | `datasim daemon`（CLI/MCP 走 HTTPS，`--local` 进程内兜底） |
| MCP 工具数 | 37 | 39（+ `monitor_current`/`monitor_history`，只读） |
| 敏感字段加密 | DPAPI `enc:v1:` | keyfile AES-256-GCM `enc:kf:v1:`（`data/secret.key` 0600；两平台密文互不通用，解不开显示占位符）；两平台加密失败均拒绝保存并提示，不再明文落盘（历史明文仍可读） |
| 持续监控 | 无 | CPU/内存/磁盘/网络/自身资源，CLI+REST+MCP+CSV 落盘 |
| 配置段 | 8 段（+settings） | +`monitor` +`api`（共 10 段可见于 config get/set） |
| 数据根 | exe 同级 `data/`、`logs/` | `$DATASIM_HOME/{data,logs,run,pki}`（root 默认 `/var/lib/datasim`） |
| 文件选择对话框 | 有（`rfd`） | 无（文件源由 `log_file` 配置指定；MCP `patch_config` 仍限 data 目录内） |
| 单实例 | CreateMutex + 唤起窗口 | `run/datasim.lock` flock；端口占用报错提示换 `--listen` |

---

## 6. 故障排查
| 现象 | 处理 |
|---|---|
| `datasim status` 退出码 3「未发现 daemon.json」 | 先 `datasim daemon --detach`；或 `--local` 进程内执行；或 `--url` 指定地址 |
| daemon 启动报「未找到可用的 OpenSSL/Tongsuo 引擎」 | 安装 `openssl`（openEuler 自带）；或 `api tls set --cert/--key`；或回环调试用 `--tls off` |
| 端口被占用 | `--listen 127.0.0.1:18766` 或 `--listen 127.0.0.1:0`（随机端口写 `daemon.json`） |
| curl 报证书不受信 | 用 `--cacert $DATASIM_HOME/pki/api-server.crt`；换过证书要重新指向新文件（CLI/MCP 自动跟随 `daemon.json`） |
| 401 | `TOKEN=$(cat $DATASIM_HOME/run/api_token)`；或 `--token` / `DATASIM_API_TOKEN` |
| SNMP/syslog 低端口绑定失败 | 用 systemd `CAP_NET_BIND_SERVICE` 或改高位端口（`config set snmp_agent --set port=1161`） |
| 证书剩余 < 30 天 | `datasim api tls self-signed --force`（自动 SIGHUP 热重载） |
| 日志 | `datasim logs -n 100` 或 `$DATASIM_HOME/logs/runtime.log`；daemon 后台模式 stderr 在 `logs/daemon.log` |

---

## 7. 从源码构建与打包（Linux 构建机）
依赖：`rustup`（stable，1.101.0 验证）、`gcc`、`pkg-config`、`openssl-devel`（Debian 系 `libssl-dev`）、`perl`、`make`。
```bash
bash scripts/build-linux.sh            # 产物 target/x86_64-unknown-linux-gnu/release/datasim
bash scripts/build-linux.sh --offline  # 离线（依赖已在 cargo 缓存时）
bash scripts/package-linux.sh          # 产物 dist/linux-x86_64/datasim-3.10.0-linux-x86_64.tar.gz
```
- 构建脚本要点：开发者本机的 `.cargo/config.toml`（不入库）可能包含 Windows 专属设置（`[build] target=windows-gnu`、`[env] GCC_EXEC_PREFIX` 指向 mingw），Linux 下直接 `cargo build` 会链接失败（gcc 找不到 `liblto_plugin.so`）；脚本改为**在仓库上级目录用 `--manifest-path` 调用 cargo** 绕开，并用 `--config` 注入 crates 镜像（默认 rsproxy；若 504 可换 USTC：见 `scripts/build-linux.sh` 注释）。
- 构建机缺省离线安装 rustup：`RUSTUP_DIST_SERVER=https://mirrors.ustc.edu.cn/rust-static RUSTUP_UPDATE_ROOT=https://mirrors.ustc.edu.cn/rust-static/rustup`。

---

## 8. 交付物与 MD5（3.10.0 Linux）
| 文件 | 大小 | MD5 |
|---|---|---|
| `datasim`（二进制，tar 内） | 4,996,392 B | `4f5253a21d8107cba92ececf2770aa60` |
| `datasim-3.10.0-linux-x86_64.tar.gz` | 见归档同目录 `MD5SUMS.txt` | 见归档同目录 `MD5SUMS.txt` |

验收摘要：GitHub Actions Linux release 构建成功（0 error / 0 warning，`--locked`）；`datasim selftest` 9/9 通过；本地库单元测试 66 passed（核心库）、107 passed（headless 特性）；Windows release 构建 0 warning，`--selftest-cert` 通过（ML-DSA-65 / SLH-DSA-SHA2-128s）。
