use crate::core::param_specs as ps;

pub(crate) fn help_text(topic: Option<&str>) -> String {
    match topic {
        None | Some("") | Some("all") | Some("global") => help_overview(),
        Some("status") => help_status(),
        Some("config") => help_config(),
        Some("logs") => help_logs(),
        Some("syslog") => help_syslog(),
        Some("kafka") => help_kafka(),
        Some("snmp") => help_snmp(),
        Some("cert") => help_cert(),
        Some("oid") => help_oid(),
        Some("kem") => help_kem(),
        Some("probe") => help_probe(),
        Some("monitor") => help_monitor(),
        Some(other) => format!(
            "未找到子命令 `{other}` 的帮助。\n\n{}",
            help_overview()
        ),
    }
}

pub(crate) fn help_overview() -> String {
    format!(
        r#"DataSim {ver} 无界面版（datasim）· Syslog / SNMP / Kafka 模拟发送、证书管理、算法探测

用法
  datasim <子命令> [选项]
  datasim help [子命令]        查看总览或某个子命令的详细用法
  datasim --version            打印版本
  datasim selftest             无界面版自检
  datasim mcp [--local]        stdio MCP 服务（与 CLI 共用同一套工具实现）
  datasim daemon [--detach]    常驻 REST API 服务（HTTPS，推荐：任务与监控采样常驻）

全局选项（任意子命令可用）
  --json              以纯 JSON 输出到 stdout（写操作输出 {{"ok":..,"message":..,"data":..}}）
  --quiet             抑制非必要输出（错误仍写 stderr）
  --timeout <秒>      覆盖等待引擎完成本次操作的超时秒数（默认口径同 tools.rs）
  --local             进程内执行（兜底）：不连 daemon，本进程内启动引擎，任务随进程退出停止
  --url <URL>         覆盖 daemon 地址（形如 https://127.0.0.1:18765）；默认取
                      $DATASIM_HOME/run/daemon.json 的 url
  --token <TOKEN>     Bearer 令牌；默认取环境变量 DATASIM_API_TOKEN 或 daemon.json 的 tokenFile
  --cacert <FILE>     信任锚 PEM；默认用 daemon.json 的 tls.certFile（自签服务端证书）
  --insecure          跳过服务端证书校验（仅本机调试用，不要用于生产）
  --client-cert <FILE>  mTLS 客户端证书 PEM（须与 --client-key 同时给出）
  --client-key <FILE>   mTLS 客户端私钥 PEM
  --home <目录>       数据根目录（等价环境变量 DATASIM_HOME），须写在命令最前面
  口令类参数          支持 @env:VAR、@file:路径、@stdin 取值（无前缀原样使用）

P4 说明
  默认模式连 `datasim daemon`：先 `datasim daemon --detach` 启动常驻服务，CLI 按
  $DATASIM_HOME/run/daemon.json 自动发现（url + 证书信任锚 + 令牌文件），读写都经
  HTTPS REST 打到 daemon，因此 start / stop 启动的任务、监控采样与历史都由 daemon
  常驻持有，跨进程可见。`--local` 是进程内兜底（等同 P3 行为）：在本进程内启动本地
  引擎、执行操作、打印结果后退出，任务随退出停止。两种模式都复用 MCP 工具的参数校验、
  脱敏与配置保存逻辑，不绕过工具另写一套实现。

子命令一览（详细用法：datasim help <子命令>）
  status                                  打印运行态总览
  config list|get|set|validate|export|import
                                          配置段的查看、修改、校验、导出与导入
  logs [-n N] [--level ..] [--contains ..] [--follow]
                                          查看运行日志（可按级别与关键字过滤、--follow 跟随）
  syslog start|stop|status                启动 / 停止 / 查看 Syslog 发送
  syslog send --target IP --port N        按本次参数发送（结束后默认恢复原配置）
  kafka produce start|stop|status         Kafka 生产
  kafka consume start|stop|status|clear|show
                                          Kafka 订阅与消息查看
  snmp agent start|stop|status            SNMP Agent
  snmp trap send --target IP              发送 SNMP Trap
  snmp get|walk --target IP --oid OID     SNMP 查询（get / getnext / walk）
  cert list|generate|delete|export        证书库操作
  cert engine list|probe|set              证书生成引擎（Tongsuo / OpenSSL）探测与切换
  oid list|random|import|export|upsert|delete|clear
                                          SNMP Agent 的 OID 条目（MIB）管理
  kem generate --name N                   ML-KEM 后量子密钥对生成与自检
  probe tls --target host:port            HTTPS/TLS/TLCP 能力与合规探测
  probe ssh --target host:port            SSH 算法与合规探测
  monitor show|history|export|alerts      本机资源监控

退出码
  0  成功
  1  参数或校验错误（含未知子命令）
  2  执行失败（引擎拒绝、超时、IO 错误、HTTP 非 200 等）
  3  连不上 daemon（未发现 $DATASIM_HOME/run/daemon.json 或无法建立连接）
"#,
        ver = crate::changelog::VERSION
    )
}

pub(crate) fn help_status() -> String {
    r#"datasim status [--json]

打印运行态总览：版本、本机时间、运行快照新鲜度、AI 访问开关、四个发送任务
（Syslog / SNMP Agent / SNMP Trap / Kafka）的状态与计数、证书数量与过期情况、
运行日志大小与内置样本数。

选项
  --json     输出 get_overview 的完整 JSON（daemon 模式另含 daemon 与 monitor 摘要）

说明
  默认走 REST：`GET /api/v1/status`（daemon 侧 = get_overview + daemon 信息 + 监控
  摘要），因此能看到 daemon 里常驻运行的任务。`--local` 才在本进程内启动引擎读本地
  快照（「运行中」只反映该进程，看不到已退出的上一次调用启动的任务）。
"#
    .to_string()
}

pub(crate) fn help_config() -> String {
    r#"datasim config <子操作> [选项]

子操作
  list [--json]
        列出全部配置段（data/config/<段>.json；文件不存在时使用内置默认值），
        每段显示来源与字段数。--json 输出每段的 get_config 结果。
  get <section> [--json]
        读取某段的已保存配置（团体名 / SASL 密码 / USM 口令等敏感字段打码为 ***）。
        section 可用：syslog、snmp_agent、snmp_trap、snmp_get、kafka、kafka_consume、
        probe、certs（以 `datasim config list` 为准）。
  set <section> --json '<patch>'  |  --set k=v [--set k=v ...]
        修改并保存配置（写工具 patch_config，与 MCP 同一套校验与保存逻辑）。
        --json 给一整块 JSON 对象补丁；--set 给单个字段，值先按 JSON 解析
        （100 → 数字、true → 布尔、"10.0.0.5" → 字符串），解析失败按字符串。
        可混用（--set 后生效）。字段名与 data/config/<段>.json 一致，例如：
          datasim config set syslog --set target_ip=10.0.0.5 --set eps=100
          datasim config set certs --json '{"engine_path":""}'
        注意：本节里的 --json 是「补丁 JSON」，不是输出开关；结果用 config get 查看。
  validate [--json]
        逐段校验：先检查 data/config/<段>.json 是否为有效 JSON（无效时不会改动文件），
        再调用 get_config 确认可读。有任何一段失败则退出码 1。
  export <目录> [--force]
        把配置段文件（<段>.json，按 config list 的段清单）拷到目标目录；
        目标文件已存在时需要 --force 覆盖（否则退出码 1）。
  import <目录> [--force]
        把源目录里的配置段文件拷入 data/config（--force 覆盖已存在）。
        导入后可运行 `datasim config validate` 复核。

退出码：0 成功 / 1 参数或校验错误（含目标已存在需 --force）/ 2 执行失败
"#
    .to_string()
}

pub(crate) fn help_logs() -> String {
    r#"datasim logs [选项]

查看运行日志（logs/runtime.log）末尾若干行；行首时间只有时分秒、没有日期。

选项
  -n N | --limit N        返回条数上限（1~200，默认 30）
  --level L               级别过滤：all（默认）/ info / ok / warn / error
  --contains S            只保留包含关键字 S 的行（不区分大小写）
  --follow                持续跟随：每 500ms 拉取最新 200 行，按内容去重只打印新增行，
                          直到 Ctrl-C 退出
  --json                  输出 list_logs 的 JSON（source / level / matched / lines）
  --quiet                 不打印提示行（--follow 的起始提示）

说明
  默认走 REST：`GET /api/v1/logs?limit=&level=&contains=`（daemon 侧等价 list_logs，
  读 logs/runtime.log），结果与 `--local` 读本地 list_logs 同源。本子命令能看到的日志
  是落盘的运行日志，历史调用留下的行都在。

示例
  datasim logs -n 50 --level error
  datasim logs --contains 证书 --follow
"#
    .to_string()
}

pub(crate) fn help_syslog() -> String {
    r#"datasim syslog <子操作> [选项]

子操作
  start                   按已保存配置启动 Syslog 发送（写工具 start_syslog）
  stop                    停止 Syslog 发送（写工具 stop_syslog）
  status [--json]         配置摘要 + 最近一次采样的统计（读工具 get_syslog_status）
  send [选项]             按本次参数覆盖配置 → 启动 → 等到量/到时 → 停止 →（默认）恢复配置

send 选项
  --target IP                     目标地址（写入 syslog.target_ip）
  --port N                        目标端口（syslog.target_port）
  --transport udp|tcp|tls|tlcp    传输协议（syslog.transport；tls/tlcp 的证书等参数请先用
                                  `datasim config set syslog --json '...'` 设置）
  --eps N                         每秒发送条数（syslog.eps）
  --count N                       总条数上限（syslog.total_limit）；sent 达到 N 后停止
  --duration 10m|30s|1h|90        持续时间（syslog.duration_secs；纯数字按秒）
  --body-file F                   把数据源改为文件（body_source=File、log_file=F）；
                                  与 MCP 同口径：文件必须位于 DataSim 的 data 目录内
  --save                          保留本次写入的配置（默认结束后把 syslog.json 恢复原样）
  --follow                        等待期间每秒打印一行进度（已发条数）
  --timeout S                     覆盖单次引擎调用的超时秒数

send 流程（与 MCP 同口径，全部经 patch_config / start_syslog / stop_syslog 工具）
  1) 备份 data/config/syslog.json 原字节
  2) patch_config(syslog, 本次参数)
  3) start_syslog
  4) 给了 --count 或 --duration 时：每 200ms 轮询 get_syslog_status，直到
     sent >= --count 或到达 --duration（另设等待上限兜底）
  5) stop_syslog
  6) 未给 --save 时把 syslog.json 恢复为第 1 步的原字节（原文件不存在则删除）
  未给 --count / --duration / --follow 时不等待：打印启动结果后进程退出。
  daemon 模式下发送任务继续在 daemon 里运行（跨进程可见）；`--local` 下任务随本进程
  退出而停止。

示例
  datasim syslog send --target 10.0.0.5 --port 514 --eps 200 --count 1000 --follow
  datasim syslog send --target 10.0.0.5 --port 514 --duration 30s
  datasim syslog send --target 10.0.0.5 --port 601 --transport tcp --count 100 --save
"#
    .to_string()
}

pub(crate) fn help_kafka() -> String {
    r#"datasim kafka produce <start|stop|status> [--json]
datasim kafka consume <start|stop|status|clear|show> [选项]

produce（Kafka 生产）
  start                   按已保存配置启动生产（写工具 start_kafka_produce）
  stop                    停止生产（stop_kafka_produce）
  status [--json]         brokers / topic / 速率等配置摘要 + 统计（读工具 get_kafka_status）

consume（Kafka 订阅）
  start                   启动订阅（start_kafka_consume）
  stop                    停止订阅（stop_kafka_consume）
  clear                   清空已拉取的消息缓冲区（clear_kafka_consume，不影响订阅任务）
  status [--json]         订阅状态与配置摘要（get_kafka_consume_status，默认取最近 10 条）
  show [--limit N] [--json]
                          查看最近拉取到的消息（get_kafka_consume_status {limit}，1~50，默认 10）
                          --json 输出完整 JSON；默认人读列表（partition:offset 时间 key value）

说明
  daemon 模式（默认）：start 启动的任务常驻在 daemon 里，可用 status / show 跨进程
  查看计数。`--local`：进程内一次性执行，start 启动的任务随本进程退出而停止，需要观察
  运行中的计数时请在同一次调用里用 --json 查看结果。
"#
    .to_string()
}

pub(crate) fn help_snmp() -> String {
    r#"datasim snmp agent <start|stop|status> [--json]
datasim snmp trap send --target IP [选项]
datasim snmp get --target IP --oid OID [选项]
datasim snmp walk --target IP --oid OID [选项]

agent
  start / stop            启动 / 停止 SNMP Agent（start_snmp_agent / stop_snmp_agent）
  status [--json]         Agent 与 Trap 的配置摘要与统计（读工具 get_snmp_status）

trap send 选项
  --target IP             目标地址（必填，snmp_trap.target_ip）
  --port N                目标端口（默认沿用配置 162）
  --version 1|2c|3        SNMP 版本（写入 snmp_trap.version：1 / 2 / 3）
  --community X           团体名（写入 snmp_trap.community；支持 @env:/@file:/@stdin）
  --count N               发送条数（默认 1；写入 snmp_trap.count）
  --interval-ms N         发送间隔毫秒（写入 snmp_trap.interval_ms）
  --timeout S             覆盖单次引擎调用的超时秒数

trap send 流程：patch_config(snmp_trap, 本次参数) → start_snmp_trap →
每 200ms 轮询 get_snmp_status 直到 trap 统计 sent >= --count → stop_snmp_trap。
**不恢复配置文件**：目标 / 团体名等是用户显式给出的配置，会保留在 snmp_trap.json 中。

get / walk 选项
  --target IP             目标地址（必填，targetIp）
  --port N                目标端口（默认沿用配置 161）
  --version 1|2c|3        SNMP 版本（1 / 2 / 3；给了 v3 参数时自动取 3）
  --community X           团体名（v1/v2c；支持 @env:/@file:/@stdin）
  --v3-user U             SNMPv3 USM 用户名
  --auth PROTO            认证协议：MD5 / SHA / SHA1 / SHA224 / SHA256 / SHA384 / SHA512
  --auth-pass P           认证口令（≥8 字符；支持 @env:/@file:/@stdin）
  --priv PROTO            加密协议：NONE / DES / AES / AES128 / AES192 / AES256
  --priv-pass P           加密口令（≥8 字符；支持 @env:/@file:/@stdin）
  --context S             SNMPv3 上下文名（contextName）
  --oid OID               要查询的 OID（必填；get 可用逗号分隔多个）
  --op get|getnext|walk   查询方式（get 默认 get；walk 默认 walk）
  --timeout-ms N          单次请求超时毫秒（100~60000）
  --retries N             超时重试次数（0~10）
  --max-rows N            WALK 最大行数（walk 默认 200；get/getnext 不传则用配置值）
  --format table|json|csv|raw
                          输出格式（默认 table）：
                            table 对齐表格 / json 结果 JSON / csv CSV 文本 / raw `oid = 值`
  --csv <file>            把完整结果导出为 CSV（工具 exportPath；扩展名须 .csv，
                          不能写入 data/config、data/certs、data/keys）
  --json                  输出写工具的完整结果信封（ok / message / data）
  --timeout S             覆盖等待引擎完成查询的超时秒数

说明
  结果行由引擎返回（最多 200 行）；行数更多时请用 --csv 导出完整结果。
  v3 参数与 --community 同时给时由引擎按版本决定（version=3 用 v3 参数）。

示例
  datasim snmp get --target 10.0.0.5 --community public --oid 1.3.6.1.2.1.1.1.0
  datasim snmp walk --target 10.0.0.5 --version 2c --community public --oid 1.3.6.1.2.1.1 --format csv
  datasim snmp walk --target 10.0.0.5 --v3-user monitor --auth SHA --auth-pass @env:SNMP_AUTHPASS \
      --priv AES --priv-pass @env:SNMP_PRIVPASS --oid 1.3.6.1.2.1.2.2.1 --max-rows 300 --csv /tmp/if.csv
"#
    .to_string()
}

pub(crate) fn help_cert() -> String {
    r#"datasim cert list [--limit N] [--json]
datasim cert generate --name N --algo ALGO [选项]
datasim cert delete <id>
datasim cert export <id> --out <file> [--with-key] [--password P]
datasim cert engine list|probe [<path>]|set <path|auto>

list
  --limit N               返回条数上限（1~200，默认 50）
  --json                  输出 list_certs 的 JSON（含主题、算法、有效期、状态等）

generate（写工具 generate_cert，耗时随算法不同，最长几十秒）
  --name N                证书名称（同时用作入库 id，必填）
  --algo A                算法（默认 rsa2048）：rsa2048 / rsa3072 / rsa4096 / ec-p256 / ec-p384 /
                          ec-p521 / ed25519 / sm2 / ml-dsa-44 / ml-dsa-65 / ml-dsa-87 /
                          slh-dsa-sha2-128s …（全表见 MCP 工具 generate_cert）
  --cn S                  主题 CN；--org O；--ou U；--country C；--state ST；--locality L
  --days N                有效期天数（1~3650）
  --san-dns S             SAN DNS（逗号或分号分隔）；--san-ip S  SAN IP
  --is-ca                 生成 CA 证书（isCa=true）
  --digest D              sha256（默认，沿用配置）/ sha384 / sha512（RSA / EC 有效）
  --bits N                RSA 密钥长度（1024~16384，仅 RSA 算法可给）
  --sym-algo none|aes128|aes192|aes256|sm4   同时生成的对称密钥算法
  --embed-sym             把对称密钥写入证书扩展（测试用途）
  --export-p12            同时导出 PKCS#12
  --p12-cipher aes128|aes256|sm4             PKCS#12 私钥保护算法
  --p12-password P        PKCS#12 保护口令（支持 @env:/@file:/@stdin）
  --dual-cert             国密双证书（仅 SM2 有效）
  --engine <path|auto>    本次生成用的引擎路径（enginePath；auto 表示恢复自动选择）
  --timeout S             覆盖等待生成的超时秒数（默认 150 秒）

delete <id>               从证书库删除证书及其证书/私钥文件（不可恢复）

export <id> --out <file>  导出证书到 .crt 文件（写工具 export_cert {id, path}）；
                          同目录同名会自动写出 .key（私钥在库时）与 .p12（已生成时）。
                          --with-key / --password 为兼容参数：export_cert 总是自动连同
                          .key / .p12 导出，这两项被接受但不产生额外效果
                          （PKCS#12 口令请在 generate 时用 --p12-password 指定）。

engine（生成引擎管理）
  list [--json]           探测本机可用引擎（crate::certs::engine::detect_all()，只读），
                          并显示 certs.engine_path 当前配置（空 = 自动选择）
  probe [<path>]          给出路径时校验该可执行文件是否可用的 Tongsuo / OpenSSL（只读）；
                          不给路径时等同于 list
  set <path>              校验并切换到指定引擎（写工具 set_cert_engine）
  set auto                把 certs.engine_path 写回空串恢复自动选择（patch_config）
"#
    .to_string()
}

pub(crate) fn help_oid() -> String {
    r#"datasim oid <子操作> [选项]

SNMP Agent 的 MIB OID 条目（对应界面 SNMP Agent 页的 OID 数据表）。

子操作
  list [--limit N] [--offset N] [--json]
        查看条目（读工具 list_mib；limit 1~2000 默认 200，offset ≥0 默认 0）
  random --count N [选项]
        随机生成一批条目（写工具 random_oids；写入后立即保存配置）
          --prefix S        OID 前缀（默认沿用配置：1.3.6.1.4.1.99999）
          --count N         生成条数（1~1000，必填）
          --depth-min N     前缀之后最少段数（0~12）
          --depth-max N     前缀之后最多段数（0~12）
          --sequential      末段使用连续索引
          --kind K          integer / octetstring / counter32 / gauge32 / timeticks /
                            ipaddress / oid / counter64
          --mode M          fixed（固定值）/ random（随机）
          --min S           固定值或随机最小值；--max S  随机最大值
          --replace         替换当前列表（默认追加）
          --save            接受并忽略：random_oids 总是立即保存配置
  import <file.json> | --mib
        从 JSON 文件导入并替换当前列表（import_oids {path}），
        或 --mib 载入内置标准 MIB（import_oids {mib:true}）；二者互斥
  export <file.json>
        把当前条目导出为 JSON 文件（export_oids {path}）
  upsert [--index N] [--oid OID] [--kind K] [--mode M] [--min S] [--max S]
        新增或修改一条（upsert_oid）：给 --index 修改该下标（0 起，未给的字段保留原值）；
        不给 --index 则新增（此时 --oid 必填）
  delete <index> | delete --oid OID
        删除一条（delete_oid）：index 与 oid 二选一
  clear 清空全部条目（clear_oids）

说明：--kind / --mode 的取值与 MCP 工具一致（小写）；list 输出里的类型/取值方式
为配置中的枚举名（Integer / OctetString / Fixed / Random …）。
"#
    .to_string()
}

pub(crate) fn help_kem() -> String {
    r#"datasim kem generate --name N [--algo ml-kem-768] [--json]

生成一对 ML-KEM 后量子密钥并做一次封装/解封装自检（写工具 generate_kem）。
产物落在 data/keys/<name>/（私钥、公钥、密文）。

选项
  --name N        名称（字母、数字、-、_；同时作为产物目录名，必填）
  --algo A        ml-kem-512 / ml-kem-768（默认）/ ml-kem-1024
  --json          输出结果信封 JSON
  --timeout S     覆盖等待生成的超时秒数

说明：需要 OpenSSL 3.5+ 或 Tongsuo 8.5+ 引擎（`datasim cert engine list` 可查看）。
"#
    .to_string()
}

pub(crate) fn help_probe() -> String {
    format!(
        r#"datasim probe tls --target host:port [选项]
datasim probe ssh --target host:port [选项]

算法能力与合规探测（写工具 probe_tls / probe_ssh；耗时数秒到几十秒）。

选项
  --target H[:PORT]    {target}
  --port N             覆盖端口（{port_min}~{port_max}，优先于 --target 里的端口）
  --sni S              （tls）{sni}
  --timeout-ms N       {timeout}
  --mode M             （tls）{mode}
  --concurrency N      （tls）{concurrency}
                       {ssh_note}
  --export <file.csv>  把探测报告按界面「导出 CSV」同格式写入文件（exportPath）
  --json               输出完整结果 JSON（含逐条测评项与实测证据）
  --timeout S          覆盖等待探测完成的超时秒数（默认 60 秒）

告警口径
  {policy}。

输出（默认人读）：结论行 + 等保 2.0 三级 / 密评三级总体结论、差距项清单；
完整测评项对照（符合 / 部分符合 / 不符合 / 不适用）请用 --json 或 --export。

示例
  datasim probe tls --target 10.0.0.5:443 --sni example.com
  datasim probe tls --target 10.0.0.5:443 --mode standard --concurrency 8
  datasim probe ssh --target 10.0.0.5 --export /tmp/ssh-report.csv
"#,
        target = ps::probe_target_desc(),
        port_min = ps::PROBE_PORT_MIN,
        port_max = ps::PROBE_PORT_MAX,
        sni = ps::PROBE_SNI_DESC,
        timeout = ps::probe_timeout_ms_desc(),
        mode = ps::probe_tls_mode_desc(),
        concurrency = ps::probe_concurrency_desc(),
        ssh_note = ps::PROBE_SSH_MODE_CONCURRENCY_NOTE,
        policy = ps::PROBE_OBSOLETE_ALARM_POLICY,
    )
}

pub(crate) fn help_monitor() -> String {
    r#"datasim monitor <子操作> [选项]

本机资源监控。默认走 REST（daemon 模式）：show=`GET /api/v1/monitor/current`、
history=`GET /api/v1/monitor/history`、export=CSV 走 `GET /api/v1/monitor/export`
（JSON 则由 current + 4 个 metric 的 history 组装）；采样与历史由 daemon 常驻累积。
`--local` 才在本进程内启动 EngineHost 采样（一次性，历史样本随退出丢弃）。

子操作
  show [--watch] [--interval N] [--json]
        当前快照。--json 直接输出 current_json()；
        默认输出 format_current_text()（人读文本）。
        --watch           每 --interval 秒（默认 1）清屏重绘，直到 Ctrl-C
  history [--minutes N] [--interval N] [--metric M] [--json]
        历史曲线数据（history_json）。--minutes 默认 15；--interval 采样间隔秒，默认 5；
        --metric 指标：cpu（默认）/ mem / disk / net。默认人读文本（format_history_text）
  export --csv <file> | --json <file> [--minutes N] [--interval N] [--metric M]
        导出监控数据：
          --csv <file>     用 export_csv(minutes) 写 CSV 文件（--minutes 默认 60）
          --json <file>    把 history_json 写 JSON 文件；给了 --metric 只写该指标，
                           否则写 cpu / mem / disk / net 四个指标
        注意：本子操作里的 --json 是「输出文件路径」，不是全局 JSON 输出开关。
  alerts [--limit N] [--json]
        告警列表（alerts_json；--limit 默认 20）。默认输出 format_alerts_text()

说明
  监控采样与阈值告警的开关在配置里（若监控被关闭，快照会显示 enabled=false、
  历史与告警为空）。默认连 daemon：采样、历史样本与告警由 daemon 常驻累积，跨进程
  可见；`--local` 为进程内一次性采样（进程退出后历史样本不保留）。
"#
    .to_string()
}
