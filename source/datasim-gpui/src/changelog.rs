//! 版本信息与更新记录。
//!
//! **维护约定**：每次对外交付都要
//! 1. 提升 `Cargo.toml` 的 `version`；
//! 2. 在 `RELEASES` 数组**头部**新增一条记录（版本、日期、变更要点）；
//! 3. 界面「使用说明」页与 README 会自动呈现这里的记录。

pub struct Release {
    pub version: &'static str,
    pub date: &'static str,
    pub highlights: &'static [&'static str],
}

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub const RELEASES: &[Release] = &[
    Release {
        version: "3.10.0",
        date: "2026-12-31",
        highlights: &[
            "算法探测更灵活：新增「完整 / 标准」两档模式（完整档默认，保持逐协议版本逐套件枚举；标准档每个协议版本精选代表套件，握手更少），并发上限可配置（1–64，默认 32，PQC 探测同受上限）；SSH 仍为单连接探测，模式与并发仅对 TLS/TLCP 生效",
            "新增「淘汰算法告警」：探测报告单独列出 DSA、已弃用 DH 群与除 P-384/P-521 外的素域 ECC（含 P-256、Ed25519 等），仅作附加告警，不改变密评/等保测评结论与通过项；SM2 保持国密合规加分、不误报，配对密码（SM9 等）不在探测范围。界面、CLI（--mode / --concurrency）、MCP（mode / concurrency）与已有 probe.json 配置同步兼容",
            "Syslog 发送修正：UDP 现在同样应用换行/八位组计数成帧与填充设置，单报文超过 65507 字节上限时不再发送、计入失败并明确告警；修复发送批次随机源每批重复初始化的问题，提升随机变量质量",
            "安全加固：SNMP 团体名与 SNMPv3 报文认证校验改为常量时间比较；敏感配置字段加密失败时拒绝保存并提示原因，不再回退明文落盘（历史明文仍可读取）；无界面 REST API 为每条连接读取请求头与请求体设置 15 秒总时限，超时返回 HTTP 408 request_timeout；运行日志清洗新增 Unicode 行分隔符与双向控制字符防护",
            "体积与依赖：精简内置 TLCP 库，默认构建不再引入未使用的 SM9 配对密码库与 rsa 0.9 依赖（确需 RSA/SM9 TLCP 能力时可显式开启对应 feature）；补充核心库单元测试、Windows CI 单测与文档/交付物一致性检查脚本",
            "工程质量：CLI、MCP 与界面使用说明的探测参数描述统一由共享规格生成，避免三处口径漂移；拆分多个超大源文件并补充纯逻辑单测，行为保持不变；CI 增补一致性校验与格式/静态检查参考项",
        ],
    },
    Release {
        version: "3.9.1",
        date: "2026-12-25",
        highlights: &[
            "安全防护加强：AI 助手通过 MCP 发送数据时，不能再把证书、私钥、密钥或配置目录当成数据文件外发；导出类操作只能写到允许的目录、绝不覆盖已有文件，导出证书/私钥/口令包同样受保护；证书生成只能使用系统或程序自带目录下的 OpenSSL / Tongsuo，防止被引导执行来路不明的程序",
            "SNMPv3 更可靠：开启认证加密的用户始终按所选安全级别校验，不会被降级绕过；设备重启计数持久保存，重放报文无效；选择「不加密」时可直接正常使用；响应与请求严格配对，超界数值明确报错",
            "运行更稳定：子进程超时不再拖住程序；证书引擎探测与 ML-KEM 密钥生成都在后台进行，界面不再卡顿；超大或异常数据（Avro）有明确上限保护，不再拖慢或误报；OID 条目有合理上限并按需分页返回，单次结果不会过大",
            "配置与体验：口令、团体名加密保存，升级后旧明文不留残；长任务（发送、查询）进行期间其他 AI 指令照常响应；配置校验更严格（未知字段、Kafka 订阅范围、SNMP 团体名/口令必填），错误提示更清楚；历史 AI 访问记录自动脱敏",
            "Linux 无界面版（新增）：同一安装包风格的单文件程序 datasim，提供常驻服务（HTTPS REST 接口，自带证书/自动自签、Bearer 令牌、支持双向证书 mTLS 与国密 TLCP）、命令行控制与 AI 客户端（MCP）接入；新增本机持续监控（CPU/内存/磁盘/网络/自身占用，按天存 CSV、超阈值告警）；提供 systemd 服务单元，适合服务器长期运行",
        ],
    },
    Release {
        version: "3.9.0",
        date: "2026-12-21",
        highlights: &[
            "稳定性：Syslog / Kafka 生产与订阅 / SNMP Agent / Trap 等发送任务出现异常时不再让界面一直显示「运行中」，会自动复位并记录日志；补齐字节数、Kafka 批大小、发送速率都有合理上限，避免误填导致异常",
            "数据安全：口令与 SNMP 团体名/认证口令加密保存在本机（仅当前 Windows 用户可解），界面列表与运行日志不再原样显示；PKCS#12 口令不再出现在命令行参数中；导出结果自动清理公式/换行风险，避免被表格软件误当公式执行",
            "AI 助手（MCP）更安全可控：只能调用受信任目录的证书引擎，导出限定文件类型与目录并逐次记审计日志；数据文件只能取自 DataSim 自己的数据目录；多个客户端并发调用互不干扰、不丢指令、不误删结果；各类等待超时提示更准确（证书生成、SNMP 查询按重试次数动态等待）",
            "体验与健壮性：证书页首次探测引擎改为后台进行不冻结界面；证书生成有超时保护并自动清理临时私钥文件；默认不校验证书时有醒目提示与警告日志；Kafka 订阅设内存上限；SNMP 查询/发送细节（批量读取数量、v1 缺失项提示、大整数与 OID 解析）逐项修正",
        ],
    },
    Release {
        version: "3.8.0",
        date: "2026-12-18",
        highlights: &[
            "文件数据源改为「每次点击开始发送前重新读取」：Syslog 发送与 Kafka 生产选择「导入文件 / 导入日志文件」时，每次点「开始发送 / 开始生产」都在点击时刻重新读取文件最新内容（含编码自动探测、空文件/文件缺失即时拦截并提示，不再先启动空任务）；运行日志记录「已重新读取数据文件：路径（N 行，本次发送使用该内容）」",
            "文件内容随点击生效：停止后修改文件再点开始即用新内容；Syslog 单行文件未循环发完后任务自动结束、按钮自动恢复「开始发送」（修复此前发完仍显示运行中、无法再次点击开始的问题）",
            "启动前预检在界面线程完成：读取失败（文件被删/为空/编码异常）直接弹出「参数有误」提示并写运行日志，不创建发送句柄；发送中保存配置触发的自动重启同样重新读取文件",
            "回归验证覆盖：修改文件后再次发送只收到新内容、单行文件未循环发完自动结束并恢复按钮、文件缺失时 Syslog 与 Kafka 点击开始均被拦截提示",
            "实时预览自动刷新：Syslog「实时预览」与 Kafka「消息预览」在页面可见时每秒自动重算（时间 / 随机变量随秒变化，文件模式同时重新读取文件最新内容）；「刷新预览」按钮保留用于立即刷新",
        ],
    },
    Release {
        version: "3.7.6",
        date: "2026-12-16",
        highlights: &[
            "「AI 访问 → 交给 AI 配置」三个复制按钮改为一眼可懂的命名并各附一句用途说明：「复制提示词」（主按钮，发给 WorkBuddy / Codex 等 AI 客户端自动写入 MCP 配置，推荐）、「复制 MCP 配置」（mcpServers.datasim JSON，手动粘贴到客户端配置文件）、「复制启动命令」（仅 ·--mcp 启动命令行，客户端分「命令 / 参数」两栏时使用）；复制后的提示文案同步区分",
        ],
    },
    Release {
        version: "3.7.5",
        date: "2026-12-16",
        highlights: &[
            "「AI 访问」页把「交给 AI 配置」与「客户端配置」两张卡片合并为一张「交给 AI 配置」：正文保留给 WorkBuddy / Codex 等 AI 客户端的自然语言指令，右上按钮依次为「复制配置」（MCP JSON）、「复制命令」（启动命令）、「复制指令」（主按钮）；复制后按内容提示已复制指令 / 配置 JSON / 命令，减少重复入口",
        ],
    },
    Release {
        version: "3.7.4",
        date: "2026-12-16",
        highlights: &[
            "「AI 访问」页移除「访问状态」卡片（已开/已关闭徽标、上次访问与日志提示）：访问状态已由顶部开关直接体现，调用记录统一在「运行日志 → AI 访问日志」框展示，避免重复；页面结构简化为 允许访问 → 交给 AI 配置 → 客户端配置 → 可用工具",
            "启动默认开启保持在程序启动流程内（3.7.3 起）：每次启动读取 settings.json 的 ai_access_default（缺省为 true），若 ai_access 为 false 则自动置 true 并写回 settings.json，无需额外配置",
        ],
    },
    Release {
        version: "3.7.3",
        date: "2026-12-16",
        highlights: &[
            "「AI 访问」新增「启动时默认开启」参数（settings.json 的 ai_access_default，默认开启）：每次启动程序自动把「允许 AI 客户端访问」置为开启并落盘，运行日志记录「AI 访问已按『启动时默认开启』自动开启」，无需每次打开程序再手动设置；可在 AI 访问页切换该选项（开启时若总开关关闭会同时打开本次访问），仍可随时用总开关临时关闭（总开关安全边界不变，MCP 不能自行开启）",
            "get_overview 新增 aiAccessDefault 字段（与 aiAccess 一并返回）；使用说明与帮助页同步默认开启说明与 settings.json 参数位置",
            "端到端测试：初始 settings.json 仅 ai_access=false 且不含 ai_access_default 时启动界面，验证自动置 true 并回写 ai_access_default=true、运行日志含自动开启行、get_overview 返回 aiAccessDefault=true",
        ],
    },
    Release {
        version: "3.7.2",
        date: "2026-12-16",
        highlights: &[
            "MCP 调用记录新增「调用端 IP」：data\\config\\mcp_access.jsonl 每条记录新增 ip 字段（本机 stdio 为 127.0.0.1；AI 客户端运行在 SSH 会话时取 SSH_CONNECTION / SSH_CLIENT 的客户端地址；可用环境变量 DATASIM_MCP_CLIENT_IP 覆盖），运行日志行同步显示为「客户端@IP」，最近访问表格新增 IP 列",
            "AI 访问日志统一到「运行日志」页：页面分为上下两个框——上方「运行日志」（系统 / 任务日志，不含 MCP 调用行）与下方「AI 访问日志」（MCP 调用记录：时间 / 客户端 / 调用端 IP / 工具 / 结果 / 耗时 / 参数与说明，口令类参数已打码，来源 data\\config\\mcp_access.jsonl）；两框各自可滚动，顶部搜索框同时筛选两个框；「AI 访问」页移除「最近访问」卡片，改为提示调用记录查看位置，访问状态保留上次访问信息",
            "复制 / 导出 CSV 仍按当前级别与搜索条件导出全部运行日志（含 MCP 调用行）；端到端测试增加访问记录 ip 字段与运行日志「客户端@IP」格式断言",
        ],
    },
    Release {
        version: "3.7.1",
        date: "2026-12-16",
        highlights: &[
            "「算法探测」导出 CSV 的默认文件名改为「被探测对象_时间戳.csv」（如 127.0.0.1_8547_20261216-111545.csv）：目标中的端口冒号等非法文件名字符替换为下划线，时间戳取本地导出时刻，并限定 CSV 文件类型",
            "单实例锁按程序所在目录隔离：同一目录仍只允许一个界面实例（重复启动会唤起已有窗口），不同目录各自使用独立的 data / logs，可同时运行（便于测试副本与正式副本共存）",
        ],
    },
    Release {
        version: "3.7.0",
        date: "2026-12-16",
        highlights: &[
            "模块配置统一规格：8 份模块配置（syslog / snmp_agent / snmp_trap / snmp_get / kafka / kafka_consume / probe / certs）全部支持页面「保存配置」、启动自动恢复、成功/失败浮动提示与运行日志；新增 probe.json（算法探测：页签 / 主机 / 端口 / SNI / 超时）与 certs.json（证书页：引擎选择与手动路径、算法与表单默认值、ML-KEM 参数；PKCS#12 密码不落盘），证书页启动时按保存的引擎路径恢复选择，「重新探测」保留已选引擎",
            "MCP 配置能力补全：新增只读工具 get_config（读取 8 段模块配置，团体名/口令打码 ***）；patch_config 从 5 段扩展到 8 段（新增 snmp_get、probe、certs，均为深合并 + 字段校验 + 保存 + 配置日志）；工具总数 32 → 37（10 只读 + 27 操作）",
            "功能 MCP 全覆盖：新增 get_kafka_consume_status（Kafka 订阅状态与最近消息快照）、clear_kafka_consume（清空订阅缓冲区）、set_cert_engine（重新探测引擎 / 使用指定引擎路径并保存）、export_logs（按级别与关键字导出运行日志 CSV）；probe_tls / probe_ssh / snmp_query 新增可选 exportPath 导出 CSV；AI 访问总开关保持为安全边界（仅界面可开启）",
            "AI 访问开关切换写入配置日志（AI 访问已开启/已关闭）；使用说明与 AI 访问页工具清单更新为 37 个工具及配置统一规格说明",
            "端到端测试扩展：配置保存/读取与口令打码、probe/certs/snmp_get patch_config、set_cert_engine、export_logs、订阅消息快照与清空、探测/查询导出 CSV 等回归",
        ],
    },
    Release {
        version: "3.6.1",
        date: "2026-12-16",
        highlights: &[
            "「算法探测」新增 PQC 抗量子能力探测：TLS 1.3 逐组探测 X25519MLKEM768 / SecP256r1MLKEM768 / SecP384r1MLKEM1024 / MLKEM512 / MLKEM768 / MLKEM1024 / X25519Kyber768Draft00（supported_groups 仅列该组、空 key_share，以 HelloRetryRequest 回选判定支持），并以仅 ML-DSA（0x0904-0x0906）的签名算法列表探测抗量子证书；SSH 识别 KEXINIT 中的 mlkem / sntrup / ml-dsa / slh-dsa 等算法。页面新增「PQC 抗量子能力」卡片、指标带 PQC 计数与导出字段（能力加分项，不改变合规判定）",
            "结论升级为等保/密评测评项分析：逐条对照等保 2.0 三级（GB/T 22239-2019 8.1.2.2 通信传输完整性/保密性）与密评三级（GB/T 39786-2021 8.2.1 身份鉴别、8.2.2 完整性、8.2.3 机密性、8.2.4 边界访问控制信息完整性、总体密码算法要求），给出「符合 / 部分符合 / 不符合 / 不适用」、实测证据与总体结论（符合 / 基本符合 / 不符合），并附结论适用范围说明；JSON / 文本 / CSV 导出与 MCP 返回同步新增测评项",
            "侧栏布局调整：「运行日志」移到下方工具组（与证书管理、AI 访问、使用说明、更新记录同组），「算法探测」移到上方主导航最后一项",
            "端到端测试新增 PQC 与测评项回归：Tongsuo TLS 1.3 ML-DSA-65 对端（PQC 密钥交换组与 ML-DSA 签名均命中）、默认 TLS 对端 X25519MLKEM768、SSH 对端 mlkem / sntrup / ml-dsa 识别、等保/密评测评项状态与结论校验",
        ],
    },
    Release {
        version: "3.6.0",
        date: "2026-12-16",
        highlights: &[
            "新增「算法探测」页：对端 HTTPS/TLS/TLCP 逐协议版本（SSL 3.0 / TLS 1.0 / 1.1 / 1.2 / 1.3 / TLCP）与逐套件主动握手枚举（约 156 次探测、通常 1 秒内完成），识别铜锁 Tongsuo NTLS（TLCP）国密双证书套件与 TLS 1.3 国密套件（TLS_SM4_GCM_SM3 / TLS_SM4_CCM_SM3），并抓取解析服务端证书（主题/签发者/公钥/签名/有效期/SAN）",
            "新增 SSH 算法探测：读取 banner 与 SSH_MSG_KEXINIT 全量算法清单（密钥交换 / 主机密钥 / 加密 / MAC），按算法名识别国密 SM2/SM3/SM4 与弱算法，不登录、不认证；页面与报告注明 SSH 协议不使用 TLS/TLCP（TLCP 不适用）",
            "合规判定采用「密评/等保口径（国密必选）」：国密传输加密（TLCP 或 TLS 1.3 国密套件）/ 国密 SSH 四要素为必须项；老旧协议、弱套件与弱算法、证书问题计为差距项，逐条列出差距项与通过项；支持复制结果与导出 CSV",
            "MCP 新增 probe_tls / probe_ssh（总计 32 个：只读 8 + 操作 24），返回版本/套件/算法清单、证书、合规结论与差距项；使用说明与 AI 访问页工具清单同步更新",
            "端到端测试新增本地对端回归：单套件 TLS1.2、默认 TLS1.2/1.3、铜锁 Tongsuo NTLS（TLCP）、混合/纯国密 SSH KEXINIT 应答器",
        ],
    },
    Release {
        version: "3.5.8",
        date: "2026-12-16",
        highlights: &[
            "TLCP（国密）与铜锁 Tongsuo NTLS 服务端互通：vendor gm-tlcp 0.8.1 补丁让客户端 CertificateVerify 改签 SM3(transcript) 摘要（匹配 Tongsuo 验签约定），本端 TlcpAcceptor 同时接受新旧两种约定；TLCP 客户端套件固定为 ECDHE-SM2-SM4-CBC-SM3（e011），规避 GCM 记录层与静态 ECC CKE 不兼容",
            "端到端测试新增 G8N：真实 Tongsuo 8.5 NTLS 服务端（双向认证 + -rev 回显）实测，校验握手通过（Verification: OK）且服务端收到并解出加密应用数据记录",
        ],
    },
    Release {
        version: "3.5.7",
        date: "2026-12-16",
        highlights: &[
            "运行日志页新增「复制」「导出 CSV」按钮：按当前级别筛选与搜索词整理结果（新→旧，最多 300 条），复制到剪贴板或导出 UTF-8（带 BOM，Excel 可直接打开）CSV，完成后弹出浮动提示显示条数与路径",
            "浮动提示增加动效：入场 160ms 淡入并轻微下滑 8px，结束前 260ms 淡出；动画期间按帧刷新，结束自动清理",
            "端到端测试新增 Syslog TLCP（国密）双向认证实测：本地 gm-tlcp 接收端使用 SM2 双证书完成 TLCP 握手并实收加密通道明文报文",
        ],
    },
    Release {
        version: "3.5.6",
        date: "2026-12-16",
        highlights: &[
            "配置备份细化：runtime_status.json / ai_access_last.json 等高频状态文件不再生成 .bak（仍原子写入），业务配置继续保留 <name>.json.bak",
            "mcp_access.jsonl 超过 2 MB 自动轮转为 mcp_access.jsonl.1（避免无限增长；界面读取在文件变短时自动从头跟踪）",
            "工程清理：编译警告 32 → 0（未使用成员标注、枚举命名、无用 mut/赋值修正、SyslogState 可见性），删除遗留 src/main.rs.bak，归档移除已停用的 vendor（约 12 MB）",
            "端到端测试补齐盲区：Syslog TLS 本地对端实收报文、本地最小 Kafka broker（ApiVersions/Metadata/Produce/Fetch/ListOffsets）真实生产与订阅、SNMP Trap 报文 BER 解码校验（v2c/community/PDU/sysUpTime/snmpTrapOID）",
        ],
    },
    Release {
        version: "3.5.5",
        date: "2026-12-16",
        highlights: &[
            "配置写入改原子操作：先写 <name>.json.tmp 并刷盘，再把上一份有效配置备份为 <name>.json.bak，最后 rename 覆盖；写盘中断不再留下半截/空配置文件",
            "配置读取失败不再静默回退：损坏的 JSON 保留为 <name>.json.bad，优先从 <name>.json.bak 恢复，仍失败才用默认值；原因写入运行日志并在启动时弹出红色「配置读取失败」提示（停留 10 秒）",
            "单实例保护：界面启动前创建命名互斥量，已有 DataSim 窗口时把现有窗口调到前台并退出，避免两个窗口同时写同一份配置与日志；--mcp 与自测入口不受影响",
            "运行中保存提示：SNMP Agent / SNMP Trap / Kafka 生产 / Kafka 订阅在运行中保存时，成功提示与日志会注明「运行中，需停止后重新启动生效」（Syslog 仍为保存即重启生效）",
            "保存/启动前参数校验：目标地址（IP/主机名）、端口范围、源地址必须是本机地址（Syslog / Trap）、速率、并发连接数、Broker 地址格式、Topic、超时/重试/最大行数、OID 非空等；不合法时给出红色「参数有误」提示并带字段名，不写配置也不启动任务；MCP 启动命令同样返回该错误",
        ],
    },
    Release {
        version: "3.5.4",
        date: "2026-12-15",
        highlights: &[
            "SNMP 查询页配置持久化：新增「保存配置」按钮，把查询参数（目标地址 / 端口 / 团体名 / v1-v2c-v3 与 v3 USM 用户 / 超时 / 重试 / 最大行数）、查询方式（GET / GETNEXT / WALK）与 OID 列表写入 data\\config\\snmp_get.json，下次启动自动恢复；缺失字段按默认值补齐",
            "SNMP 查询页保存同样有顶部浮动提示（绿色「保存成功」/ 红色「保存失败」），运行日志写入「配置」来源行（如「SNMP 查询配置已保存：127.0.0.1:161（v2c）」）",
        ],
    },
    Release {
        version: "3.5.3",
        date: "2026-12-15",
        highlights: &[
            "MCP 保存配置补留痕：patch_config 保存成功后按配置段追加一条与界面保存同格式的「配置」日志（如「Syslog 配置已保存：60 条/秒 → 127.0.0.1:5515（TCP）（来自 MCP patch_config）」；SNMP Agent / SNMP Trap / Kafka 生产 / Kafka 订阅同样补对应一行），运行日志里按「配置」来源即可核对 MCP 改了哪份配置",
        ],
    },
    Release {
        version: "3.5.2",
        date: "2026-12-15",
        highlights: &[
            "保存配置反馈：5 个带「保存配置」按钮的页面（Syslog 发送 / SNMP Agent / SNMP Trap / Kafka 生产 / Kafka 订阅）点击后在窗口上方居中弹出浮动提示——成功为绿色「保存成功」+ 具体说明（如「Syslog 配置已保存，发送已按新配置重启」），失败为红色「保存失败」+ 错误原因，3 秒后自动消失；页面底部原有状态行保留",
        ],
    },
    Release {
        version: "3.5.1",
        date: "2026-12-15",
        highlights: &[
            "修复：Syslog 正在发送时修改目的地址（或端口、协议、速率等）点「保存配置」只写盘不生效——发送任务是启动时的配置快照。现在保存后立即按新配置重启发送，已发送条数/失败数/流量与运行时长接着上一轮不归零；提示「配置已保存，发送已按新配置重启」",
            "MCP 的 patch_config 修改 syslog 同理：正在发送时自动重启应用，返回值带 restarted=true；其余配置段行为不变（需重新 start）",
            "3.4.1 的输入框回写修复（保存前以输入框当前文本为准）已在新后端 gpui-kit 1.0 / gpui-base 1.0 下实测确认有效：界面改目标地址 → 保存配置，配置文件与运行日志均为新地址",
        ],
    },
    Release {
        version: "3.5.0",
        date: "2026-12-15",
        highlights: &[
            "界面层升级到 gpui-kit 1.0.0（原 0.13.0）：默认后端由 gpui-pre 0.3.16 快照切到官方 standalone GPUI 0.3.0（gpui / gpui_platform / gpui_platform_windows / gpui_renderer_d3d11），业务源码零改动通过编译（Kit 1.0 保持应用层 API 兼容）",
            "窗口表现实测与 0.13 版一致：普通窗口 2842×1741，内容区 40,40,40、边框与四角 32,32,32（Mica 深灰、无白边）；11 个页面逐页截图渲染正常（字体、图标、布局无差异）",
            "构建调整：官方 gpui 0.3.0 通过 windows-manifest 自带与项目相同的应用清单，清单改由它提供，manifest_test.rc 只保留应用图标（两份 MANIFEST 会重复导致链接失败）；windres 预处理 .rc 需要 gcc，构建环境 PATH 增加 mingw-gcc（junction C:\\Users\\ztsoft\\mingw-gcc）；crates.io 索引走 rsproxy 镜像",
            "运行时依赖随 Kit 1.0 更新（gpui-base / gpui-component / gpui-kit-assets 1.0、wgpu 31、zed 系列 0.3.0 等）；[patch.crates-io] 的 gpui-pre / gpui-pre-windows vendor 补丁停用（vendor/ 保留作历史对照，不参与构建）",
        ],
    },
    Release {
        version: "3.4.1",
        date: "2026-12-15",
        highlights: &[
            "修复：Syslog 目标地址等输入框在少数时序下「界面已改、配置未改」—— 输入框的变更回调没来得及执行或被并进重渲染时，界面显示新值而配置里还是旧值，保存配置写进去的也是旧值（目标地址保存不生效）。现在每次渲染都会把输入框当前文本与登记值比对，不一致即以输入框为准回写配置，保存前不会再丢输入（多行文本框同样处理）",
            "保存配置日志带上实际写入的内容，便于核对：如「Syslog 配置已保存：100 条/秒 → 10.0.0.5:514（UDP）」",
        ],
    },
    Release {
        version: "3.4.0",
        date: "2026-12-14",
        highlights: &[
            "日志文件统一挪到 exe 同级 logs\\ 目录：runtime.log（运行日志，超 5MB 轮转为 runtime.log.1）、panic.log、boot.log、selftest.log、selftest-cert.log、missing-icons.log 不再写进 data\\",
            "旧 data\\ 下的同名日志在界面启动时自动迁到 logs\\（不覆盖已存在的新文件）；MCP 的 list_logs 与总览里的日志大小同步改读 logs\\runtime.log（list_logs 的 source 字段改为 logs/runtime.log）",
            "使用说明命令行章节：--selftest-cert 结果路径更新为 logs\\selftest-cert.log",
        ],
    },
    Release {
        version: "3.3.0",
        date: "2026-12-14",
        highlights: &[
            "MCP 参数对齐界面（一）：generate_cert 补齐证书页全部参数 —— digest（sha256/sha384/sha512）、bits（RSA 密钥长度）、ou / state / locality、symAlgo（none/aes128/aes192/aes256/sm4）、embedSym、exportP12、p12Cipher、p12Password、dualCert（国密双证书）、enginePath（指定引擎或 auto）；选后量子算法时与界面一样自动切到支持 PQC 的引擎",
            "MCP 参数对齐界面（二）：snmp_query 补齐查询页全部参数 —— version（1/2/3）、timeoutMs、retries、maxRows 与 v3（user / authProto / authPass / privProto / privPass / contextName）；传 v3 时 version 自动取 3",
            "MCP 新增 8 个操作工具（总计 30 个：只读 8 + 操作 22）：export_cert（导出 .crt/.key/.p12）、generate_kem（ML-KEM 密钥对 + 封装/解封装自检）、random_oids（随机 OID 全参数，追加或替换）、import_oids（JSON 或内置标准 MIB）、export_oids、upsert_oid（单条新增/修改）、delete_oid、clear_oids；对应 SNMP Agent 页的 MIB 与 OID 表操作",
            "MCP 访问记录的参数脱敏补上口令类字段（authPass / privPass / p12Password 等一律 ***）；新工具与界面按钮走同一套方法与保存逻辑（如 random_oids 直接写入并保存 snmp_agent 配置）",
            "界面文案：AI 访问页「可用的工具」列出只读 8 / 操作 22；使用说明「MCP 能力矩阵」更新为 22 个操作工具并补全各工具参数说明；「AI 访问」章节同步更新",
        ],
    },
    Release {
        version: "3.2.0",
        date: "2026-12-14",
        highlights: &[
            "MCP 访问全程留痕：--mcp 进程把每次 initialize 与 tools/call（客户端名、工具、参数摘要、成功/失败、耗时）追加到 data\\config\\mcp_access.jsonl；界面采样时把新记录写进「运行日志」（来源列 MCP），AI 访问页新增「最近访问」卡片（最近 12 次）",
            "MCP 从只读扩展到可操作：新增 14 个写工具 —— start_syslog / stop_syslog、start_snmp_agent / stop_snmp_agent、start_snmp_trap / stop_snmp_trap、start_kafka_produce / stop_kafka_produce、start_kafka_consume / stop_kafka_consume、snmp_query（GET/GETNEXT/WALK，可覆盖目标与团体名）、generate_cert（RSA / EC / Ed25519 / SM2 / ML-DSA / SLH-DSA）、delete_cert、patch_config（递归合并并按界面同一套规则保存配置）",
            "写操作经界面命令桥执行：--mcp 把命令写成 data\\config\\mcp_command.json，界面每 500ms 采样时取走、调用与按钮相同的函数（start_agent / generate_cert / run_query 等），结果写回 mcp_result.json；证书生成与 SNMP 查询为异步命令，完成后回写结果。界面未运行时写工具返回「DataSim 界面没有响应」",
            "patch_config 支持 syslog / snmp_agent / snmp_trap / kafka / kafka_consume 五段配置，syslog.transport 接受 udp/tcp/tls/tlcp；kafka 的 SASL 密码不落盘；访问记录里的参数对 password/secret 字段脱敏",
            "使用说明新增「MCP 能力矩阵」卡片：只读 8 个 / 操作 14 个逐一列出工具名与用途；「AI 访问」章节同步更新",
            "修复：运行日志从未落盘（logbus::attach_file 此前无调用点，data\\runtime.log 一直为空），现在启动即挂接，list_logs 也能读到日志",
        ],
    },
    Release {
        version: "3.1.0",
        date: "2026-12-14",
        highlights: &[
            "新增「AI 访问」页（侧栏底部，参照 Argus 的设置 → AI 访问）：允许 AI 客户端访问开关（默认关闭）、访问状态（正在等待 / 上次访问的客户端与时间 / 已开启或已关闭徽标）、交给 AI 配置（复制指令）、客户端配置（复制配置 JSON / 复制命令）与可查询内容清单",
            "新增 MCP 只读服务：datasim-gpui.exe --mcp 以 stdio（按行 JSON-RPC 2.0）应答 AI 客户端，支持 initialize 协议版本协商（2025-11-25 / 2025-06-18 / 2025-03-26 / 2024-11-05）、ping、tools/list、tools/call；不启动界面、stdout 只写协议消息、诊断走 stderr",
            "8 个只读工具：get_overview（总览与运行快照）、get_syslog_status、get_kafka_status、get_snmp_status（配置摘要 + 运行统计）、list_logs（runtime.log 尾部，按级别/关键字过滤）、list_certs（证书元信息）、list_samples（syslog 30 条 / kafka 27 条模板样本）、list_mib（SNMP Agent OID 条目）",
            "访问控制：开关存 data/config/settings.json；关闭时握手与工具清单照常，但 tools/call 返回 isError 提示「AI 访问已关闭」。回答不包含私钥内容、SASL 密码、SNMP 团体名与 USM 口令、证书绝对路径",
            "界面每 500ms 采样后节流 1s 写 data/config/runtime_status.json，--mcp 进程读它回答运行统计（带 updatedAt 与 ageSeconds，界面没运行时数据标为陈旧）；--mcp 每次成功调用写 data/config/ai_access_last.json 供界面显示「上次访问」",
            "命令行：新增 --page <页名> 参数（此前仅支持环境变量 DATASIM_PAGE），并纳入使用说明",
            "使用说明新增「AI 访问」章节；命令行章节补 --mcp 与页面列表",
        ],
    },
    Release {
        version: "3.0.0",
        date: "2026-12-14",
        highlights: &[
            "窗口层与渲染器整体更换：vendor/gpui-pre-windows 换成 Argus 的定制版（DirectComposition 合成，IDCompositionDevice + CreateSwapChainForComposition），共 54 个源文件；渲染器从「不透明直呈」变为「合成层呈现」",
            "启用 Mica 底材（WindowBackgroundAppearance::MicaBackdrop）：非客户区那一圈由 DWM 绘制毛玻璃，实测右下边框像素 32,32,32，不再是之前的白色 255,255,255；同时窗口恢复 DWM 投影阴影（之前为消白边把边框整个去掉了）",
            "恢复窗口边框：WM_NCCALCSIZE 回到「只还原 top、保留左右底内缩」的 Argus 结构，普通状态 window-client 差 26×13，最大化 26×26",
            "标题栏按钮与拖动区改用 WindowControlArea 原生区域（与 Argus 一致）：最小化/最大化-还原、贴靠布局、双击最大化、按住拖动全部由系统处理",
            "稳定性：换渲染器后连续 40 次改变窗口尺寸，进程存活、panic.log 为空",
            "升级说明：3.0 是大版本，窗口呈现链路变了；界面布局、功能页、样本库与 2.1 一致，仅窗口外观与标题栏交互不同",
        ],
    },
    Release {
        version: "2.1.0",
        date: "2026-12-13",
        highlights: &[
            "标题栏对齐 Argus：最小化/最大化/关闭按钮与拖动区改用 GPUI 的 WindowControlArea 注册为原生区域，最大化-还原切换、贴靠布局、双击最大化、按住拖动全部交给系统处理；移除自绘的 user32 调用，图标按 window.is_maximized() 切换",
            "修复：窗口右侧与底部有白边。gpui-pre-windows 的 WM_NCCALCSIZE 只还原 top，左右与底部保留 DefWindowProc 算出的边框内缩（DPI 200% 下各 13px），而窗口类的 hbrBackground 为 NULL，那圈非客户区不被绘制、露出白色；改为任何状态都把客户区恢复成整个窗口，实测普通与最大化下 window/client 尺寸差均为 0×0。代价是窗口不再有 DWM 投影阴影",
            "修复：最大化状态下仍能拖动标题栏，窗口被拖出屏幕后右上角关闭按钮不可见。最大化时 start_drag 直接返回，不进入系统移动循环",
            "修复：拖动窗口边缘调整大小时进程直接退出。500ms 采样定时器的 this.update() 与 GPUI 的输入事件处理共用同一个 RefCell，resize 连续触发时命中 borrow_mut 重入 panic，而 release 的 panic=abort 会立刻终止进程；改为 catch_unwind 兜住借用冲突（丢一拍不退出），panic 策略恢复为 unwind",
            "修复：标题栏依然拖不动。补 ReleaseCapture 释放 GPUI 的鼠标捕获，并把 GetActiveWindow 换成 GetForegroundWindow，系统才会接收 WM_NCLBUTTONDOWN 进入自己的移动循环",
            "修复：使用说明新增卡片的图标缺失（variable / terminal / zap 三个 svg 未随包），改用已有的 braces / square-terminal / activity",
            "修复：双击标题栏只能最大化、无法还原。GPUI 的 zoom_window 底层固定是 ShowWindow(SW_MAXIMIZE)，不再走它，改为按 IsZoomed 判断在 SW_MAXIMIZE / SW_RESTORE 之间切换",
            "修复：长按标题栏拖不动窗口。start_window_move 在 Windows 平台是空实现（GPUI 源码注释写明只支持 Linux/macOS），改为发送 WM_NCLBUTTONDOWN + HTCAPTION 交给系统接管拖动",
            "修复：最大化按钮的图标不随窗口状态变化。现在按 IsZoomed 在「单方块」（最大化）与「双方块」（还原）之间切换，点击与双击后主动重绘",
            "使用说明按当前功能重写：5 个章节扩到 8 个，新增「模板变量」（18 类变量与 12 种时间格式）、「引擎」（随包铜锁 8.5）、「命令行」；证书章节补 PQC、ML-KEM 密钥交换与导出；Syslog/Kafka 章节补样本数量与国内厂商",
            "修复：启动时闪一个黑窗口。程序以 console 子系统编译，双击 exe 会先建控制台；已声明 windows_subsystem = windows",
            "Kafka 与 Syslog 的内置样本互相对齐：Syslog 19 → 22（补纯文本、Web 访问日志、Nginx combined），Kafka 8 → 19（补 Check Point、防火墙、Cisco、华为、H3C、Palo Alto、Fortinet、F5、Snort、Zeek、Snare）；Syslog 独有的套上 <PRI> 头，Kafka 独有的去掉头",
            "新增「国内厂商」样本分组（两端各 8 条）：深信服 AF / AC、绿盟 NF·IPS、天融信、启明星辰天清汉马、山石网科 Hillstone、安恒明御 WAF、奇安信天眼（JSON）",
            "证书导出默认文件名改为「算法-位数_时间戳」（如 RSA-2048_20261213-215500.crt），同一张证书重复导出不会互相覆盖",
            "证书生成支持后量子签名：ML-DSA-44 / 65 / 87（FIPS 204，格基）与 SLH-DSA 全 12 个参数集（FIPS 205，哈希签名，SHA-2 / SHAKE × 128/192/256 × s/f）",
            "引擎能力检测：PQC 需 OpenSSL 3.5 及以上或铜锁 8.5 及以上，选中后量子算法时自动切到具备该能力的引擎并提示；引擎详情显示 [SM2 / PQC] 能力标记",
            "随包提供自编译的铜锁 Tongsuo 8.5.0（MinGW64，基于 OpenSSL 3.5.4）：国密 SM2/SM3/SM4 与后量子 ML-DSA/SLH-DSA 可用同一个引擎，无需再在铜锁与 OpenSSL 之间切换",
            "引擎探测新增 WorkBuddy 内置 PortableGit 与用户级 Git 安装路径，本机 OpenSSL 3.5.7 可被自动发现，不必再手动指定",
            "证书库支持导出：行尾下载图标点开后选保存路径，证书落到该路径，私钥与 PKCS#12 自动写到同目录，一次拿到 mTLS 联调所需的全部材料",
            "随包铜锁改为 NASM 汇编构建：AES-128-GCM 从 51 MB/s 提升到 3.5 GB/s（约 67 倍，走 AES-NI），SM4-GCM 从 33 MB/s 到 93 MB/s（约 2.8 倍）；同时打开 enable-ntls，s_server/s_client 具备 NTLS 双证书参数",
            "证书页新增「PQC 密钥交换（ML-KEM）」：生成 ML-KEM-512/768/1024 密钥对并现场跑一遍封装/解封装自检，产物落在 data\\keys\\<名称>\\（私钥、公钥、密文），可用于验证对端设备的后量子能力",
            "证书库识别 PQC 的 OID：ML-DSA / SLH-DSA / ML-KEM 不再显示裸 OID，算法列直接显示名称",
            "界面按算法给出体积提示（ML-DSA-65 签名 3309 字节、SLH-DSA 最大约 50 KB），并说明 Windows SChannel 无法校验 PQC 证书，这类证书用于对端为 OpenSSL 3.5+ 的联调",
        ],
    },
    Release {
        version: "2.0.1",
        date: "2026-12-13",
        highlights: &[
            "修复：系统文件对话框点「取消」后进程直接退出。rfd 同步 API 会在主线程跑模态消息泵，消息重入 GPUI 时撞上已持有的 App 借用（RefCell already borrowed），panic=abort 下即终止；五处调用全部改为 AsyncFileDialog（后台线程弹窗）",
            "修复：所有下拉菜单的选项点击无效。菜单项误用 PopupMenuItem::label 构造（Label 变体），其 on_click 被丢弃；改为 PopupMenuItem::new。影响报文分帧、证书选择、文件编码、源地址、预设模板等全部下拉",
            "报文模板 / 消息内容模板下拉按分类分组（标准 / 安全设备 / 网络设备 / 主机与终端 / 安全告警 / 应用日志 / 日志平台 / 通用），与 v1.x 的预设选择器对齐",
            "卡片标题下改为显示当前预设的格式说明（如 CEF 的转义注意事项），不再需要悬停逐项查看",
            "崩溃时写 data/panic.log（时间、文件:行:列、消息），便于从事件日志的 0xc0000409 反查原因",
            "修复：标题栏关闭按钮不可见。图标名写成 x 但资源包里没有 x.svg，Icon 静默不渲染；已补入资源，并在资源加载器里记录缺失项到 data/missing-icons.log，同类问题不再靠肉眼发现",
        ],
    },
    Release {
        version: "2.0.0",
        date: "2026-12-12",
        highlights: &[
            "界面迁移到 GPUI（gpui-kit 0.13 / gpui-component 0.13）：版式、配色、字体与动效对齐 Argus，工具栏 48、侧栏 184/48、页头 38、状态栏 32",
            "六个业务页面全部落地，参数可编辑、任务可启停：SNMP Agent、SNMP 查询、SNMP Trap、Kafka 生产、Kafka 订阅、证书管理",
            "Agent 支持 v1/v2c/v3（USM 用户表）、OID 数据表逐行编辑与取值预览、随机 OID 树批量生成、MIB 导入导出",
            "SNMP 查询支持 GET / GETNEXT / WALK、v3 认证加密与引擎发现、结果复制与导出 CSV",
            "Trap 支持六种标准预设、Inform 应答、间隔与条数上限、附加 Varbind 编辑",
            "Kafka 生产支持模板预设、Avro schema 校验、文件回放、SASL、压缩与速率控制；订阅支持起始位点、跟随、关键字过滤与消息展开",
            "证书管理支持 RSA / EC / Ed25519 / SM2（国密双证书）、对称密钥、PKCS#12 导出；引擎自动探测（铜锁优先）或手动指定路径",
            "状态栏与指标卡随页面切换；速率改为 2 秒滑动窗口，1 条/秒等低频发送不再在 0 与 2 之间跳动",
            "Syslog 页补齐完整编辑：传输协议 / 源地址 / 并发 / 分帧、TLS 与 TLCP 证书及校验、速率与上限、报文模板与预设、数据来源与编码、自定义字段、实时预览",
            "Kafka 生产页补齐自定义字段编辑器（模板 {{f:字段名}}，支持固定值 / 列表 / 范围 / 随机串 / 随机 IP / 时间）",
            "任务发满条数、到时或异常退出后自动回到「空闲」，不再一直显示运行中",
            "修正行内删除按钮不可见：lucide 已把 trash-2 改名为 trash，图标名不存在时会静默不渲染",
        ],
    },
    Release {
        version: "1.11.0",
        date: "2026-12-12",
        highlights: &[
            "界面整体改为桌面原生风格：去掉卡片圆角与描边，改用四层背景明度分层（标题栏 / 侧栏 / 主体 / 日志区），强调色只出现在数据上",
            "指标卡重做为「顶部 2px 强调线 + 标签 + 右上单位 + 大数值」，完全手绘，不再用带边框的分组框",
            "左侧导航选中态改为左侧 2px 竖条 + 极淡底色 + 近白文字，取代整块色块填充",
            "分区标题改为 2px 竖条 + 小字，页面标题降为 15px 加粗，整体字号收紧到 13px、行高 22px",
            "顶栏改为标题栏层级，右侧运行状态用「名称 + 小圆点」，与内容区之间有 1px 交界线",
            "日志区过滤按钮改为带下划线的窄标签，时间戳与来源列调亮，长列表更易扫读",
            "配色重定：强调色换为 Windows 原生蓝（#4CC2FF / #0067C0），移除原来的青绿主色；新增五个指标色",
            "修正亮色主题下输入框没有边界、卡片与背景难以区分的问题：亮色背景压到 #F1F2F4，控件恢复 1px 淡描边",
            "修正若干布局缺陷：标题与按钮同行时按钮被挤出窗口、Trap 的 Varbinds 表格溢出右边缘（改为横向滚动）、更新记录卡片宽度不齐",
            "折叠面板去掉默认底色，避免在亮色主题下出现整条白色横带",
        ],
    },
    Release {
        version: "1.10.0",
        date: "2026-11-30",
        highlights: &[
            "Kafka 支持 Avro 二进制消息：模板渲染出 JSON 记录，按 Avro schema 编码后发送，覆盖 null/boolean/int/long/float/double/bytes/string 与 record/enum/array/map/union/fixed 全部类型",
            "支持 Confluent 线格式（0x00 + 4 字节大端 schema ID），可直接投递给注册过 Schema Registry 的集群；也可输出裸 Avro",
            "启动预检：真正编一条验证 schema 与记录模板是否匹配，不匹配当场拒绝启动并指出具体字段，避免发了几千条才失败",
            "订阅端可填 schema 解码：带 Confluent 头的消息自动还原成格式化 JSON，其余消息仍按文本编码显示",
            "编码失败与数据源耗尽分开处理：单条不合 schema 只丢这一条并计入失败数，不会让整批发送停住",
            "零依赖自实现编解码（不引入 apache-avro 及其压缩后端），体积仅增加约 50 KB",
            "界面：「更新记录」从「使用说明」中独立成页；新增命令行 --page 指定启动页",
            "工程：自动化测试增至 55 项，新增 Avro 编解码、规范字节对照、外部数据互操作、生成器端到端等 15 组",
        ],
    },
    Release {
        version: "1.9.0",
        date: "2026-11-30",
        highlights: &[
            "报文预设由 5 个扩充到 19 个，覆盖标准协议、安全设备、网络设备、安全告警、主机终端与日志平台六类",
            "新增 CEF（ArcSight）与 LEEF 2.0（QRadar）两大 SIEM 通用格式，含 7 段头与扩展键值对，可直接被主流 SIEM 解析",
            "新增厂商私有格式：华为 VRP、H3C Comware、Palo Alto PAN-OS、Fortinet FortiGate、F5 BIG-IP、Check Point、Cisco ASA",
            "新增告警引擎输出：Snort fast、Suricata eve.json、Zeek conn.log，以及 Windows 安全日志（Snare）",
            "新增时间格式别名：cef（MMM dd yyyy HH:mm:ss）、huawei/h3c、panos/slash、date、time、iso",
            "预设下拉改为按分类分组并支持悬停说明；Syslog 与 Kafka 共用同一套选择器",
            "工程：自动化测试增至 40 项，新增预设可渲染、CEF 结构、JSON 合法性、厂商格式特征、时间别名五组",
        ],
    },
    Release {
        version: "1.8.0",
        date: "2026-11-30",
        highlights: &[
            "高精度定时器：调用 timeBeginPeriod(1) 把 Windows 定时器粒度从 15.6ms 降到 1ms，实测单次 1ms 延时由 15.53ms 降至 2.47ms，高 EPS 发送不再「每 15.6ms 突发一批」",
            "自定义字段表：字段名 + 取值方式（固定值/列表随机/整数范围/随机字符串/随机 IP/当前时间），模板中用 {{f:字段名}} 引用",
            "日志字段结构化改写：导入日志时可把行内同名字段的值就地替换（支持 name=v、\"name\":\"v\"、name: v 四种写法，保留原引号风格），不再只能整行当 body",
            "工程：自动化测试增至 35 项（新增定时器精度、字段生成、日志改写格式、字段改写端到端四组）",
        ],
    },
    Release {
        version: "1.7.0",
        date: "2026-11-30",
        highlights: &[
            "字符编码全链路支持：Syslog 报文与 Kafka 消息值可选 UTF-8 / GBK / GB18030 / Big5 / Latin-1，对接国内设备的 GBK 场景不再乱码",
            "导入日志文件按编码解码：自动探测（BOM → 纯 ASCII → 合法 UTF-8 → GB18030）或手动指定，GBK 日志文件不再整体读取失败",
            "Kafka Key 默认保持 UTF-8 直通：Key 多为纯 ASCII 设备标识，若跟随消息值的编码会插入 NUL 字节、破坏分区哈希与下游匹配",
            "订阅端支持指定显示编码或自动探测，消息详情标注实际使用的编码；UTF-16 仅用于解码（作为输出会让英文翻倍并插入 NUL）",
            "纯 ASCII 报文在所有可输出编码下字节完全一致，已由测试锁定；中英混排往返无损",
            "探测逻辑改进：识别「GBK 字节恰好是合法 UTF-8」的陷阱（如「中文」的 GBK 字节会被 UTF-8 解成希伯来+希腊字母）",
            "体积 4.13 → 4.32 MB（编码表 +190 KB）",
        ],
    },
    Release {
        version: "1.6.1",
        date: "2026-11-30",
        highlights: &[
            "新增命令行截图：`DataSim.exe --shot 界面.png --theme dark`，启动后自动截取界面并退出，支持 PNG / BMP",
            "截图可用于界面回归验证（改配色后对比截图），也方便把当前配置效果发给他人查看",
            "修复：命令行 `--theme` 因覆盖时序过晚而不生效（日志与实际界面都用配置文件里的主题）",
        ],
    },
    Release {
        version: "1.6.0",
        date: "2026-11-30",
        highlights: &[
            "外观三态：跟随系统 / 暗色 / 亮色，暗色与亮色各配一套完整视觉方案；选「跟随系统」时随 Windows 浅色深色设置实时切换，无需重启",
            "亮色配色按 WCAG 4.5:1 对比度校核（正文、标题、次要文字、强调、成功/警告/错误共 7 项，自动化测试守住）",
            "界面字体可选：枚举系统字体并识别是否含汉字（本机 174 个字面中 36 个含汉字），带 ★ 标记推荐简体中文字体，选择后即时生效并记忆",
            "顶栏新增「设置」入口，集中管理外观与字体；字体扫描结果缓存到 data/font-cache.json，可一键重新扫描",
            "修复：配置文件带 UTF-8 BOM 时被静默丢弃的问题（外部编辑器保存后配置失效）",
            "工程：自动化测试增至 27 项（新增主题切换、亮色对比度、字体扫描三组）",
        ],
    },
    Release {
        version: "1.5.0",
        date: "2026-11-30",
        highlights: &[
            "体积从 6.41 MB 进一步降到 4.06 MB（相对最初 15.24 MB 为 -73%）：opt-level 改为按尺寸优化，并移除内嵌字体",
            "界面改为纯文字：去掉 ▶ ■ ● ○ ✕ ✓ ✗ ＋ ◈ 等图标符号，按钮与状态直接显示中文（启动 Agent / 停止发送 / 删除 / 运行中）",
            "字体改用系统字体：按 微软雅黑 → 黑体 → 等线 → 宋体 顺序探测，并支持扫描字体目录兜底；界面全部字符经字体映射表校验，无缺字",
            "release 优化下 24 项自动化测试全部通过（含真实 UDP/TLS/TLCP 收发、SNMPv3 认证加密、四类算法证书实生成）",
        ],
    },
    Release {
        version: "1.4.0",
        date: "2026-11-29",
        highlights: &[
            "体积从 15.24 MB 降到 6.41 MB（-58%）：启用全量 LTO（lto=fat）与单 codegen unit，跨 crate 内联后大量未调用的泛型实例与死代码被消除",
            "功能与行为完全不变：release 优化下 24 项自动化测试全部通过（含真实 UDP/TLS/TLCP 收发、SNMPv3 认证加密、四类算法证书实生成）",
            "启动更快：窗口出现约 280 毫秒；内存占用约 16 MB",
            "代价：全量编译时间从约 10 秒（增量）增至约 70~140 秒，属一次性成本",
        ],
    },
    Release {
        version: "1.3.1",
        date: "2026-11-29",
        highlights: &[
            "修复：启动时闪现黑窗口。根因是本机地址枚举调用 ipconfig（控制台程序），GUI 程序调用它会新建控制台窗口",
            "改为直接调用系统网卡枚举接口（if-addrs，纯 Rust 绑定），不再启动任何子进程，启动更快且不受系统语言影响",
            "网卡列表增加缓存：原先每个页面初始化都会重扫一次（启动瞬间 3 次），现在只扫一次，刷新按钮走强制重扫",
            "工程：所有子进程调用统一走 core::proc::hidden（证书引擎探测与 openssl 生成不再各自维护标志，避免后续遗漏）",
        ],
    },
    Release {
        version: "1.3.0",
        date: "2026-11-29",
        highlights: &[
            "Syslog 新增 TLCP 传输（GB/T 38636-2020 国密 SSL）：SM2 双证书 + SM4 + SM3，基于纯 Rust 实现 gm-tlcp 0.8",
            "TLCP 支持双向认证：客户端同时提供签名证书与加密证书（可自动关联 {条目}-enc），服务端证书公钥用于 SKE 验签",
            "TLCP 信任模型：服务端签名证书作为锚，可叠加 CA 链；采用 Permissive distid 策略以兼容 OpenSSL 签发的 SM2 证书",
            "工程：新增国密握手闭环测试（自签双证书 + 真实 TLCP 握手 + 数据投递），自动化测试增至 23 项",
        ],
    },
    Release {
        version: "1.2.0",
        date: "2026-11-29",
        highlights: &[
            "SNMPv3（USM）完整支持：认证覆盖 HMAC-MD5-96、HMAC-SHA1-96、HMAC-SHA-224/256/384/512（RFC 7860）",
            "SNMPv3 加密：DES-CBC 与 AES-128/192/256-CFB（RFC 3826），口令按 RFC 3414 派生并本地化",
            "SNMP 查询端 v3：自动引擎发现、时间窗口同步、认证与解密；authPriv / authNoPriv 两种安全级别",
            "SNMP Agent v3：可配置 USM 用户表与引擎 ID，按请求安全级别响应；认证失败、未知用户、引擎不匹配、时间越界均回 Report PDU",
            "工程：密码学依赖全部为纯 Rust（无 C 编译器依赖），自动化测试增至 22 项，含 v3 加密查询闭环与错误口令拒绝",
        ],
    },
    Release {
        version: "1.1.0",
        date: "2026-11-29",
        highlights: &[
            "SNMP 查询（新增）：主动发起 GET / GETNEXT / WALK，可一次携带多个 OID，支持超时与重试、WALK 行数上限",
            "SNMP 查询：结果表格展示 OID/类型/值/耗时/失败原因，支持一键复制与导出 CSV；内置 sysDescr、sysName、sysUpTime、system、interfaces 等常用 OID 快捷入口",
            "SNMP 查询：与本地 Agent 形成闭环自测（GET 多值、GETNEXT 单步、WALK 子树、community 错误超时）",
            "工程：自动化测试增至 21 项",
        ],
    },
    Release {
    version: "1.0.0",
    date: "2026-11-29",
    highlights: &[
        "Syslog：UDP / TCP / TLS 三种传输，支持 RFC6587 两种分帧、令牌桶限速（0.1~20 万条/秒）、1~64 并发连接与指数退避重连",
        "Syslog：模板变量引擎（时间/主机/序号/随机数/随机串/区间整数/随机选择），内置 RFC5424、RFC3164、Cisco、JSON、防火墙事件预设，支持导入日志文件回放",
        "SNMP：自实现 BER 编解码，Agent 响应 GetRequest / GetNextRequest / GetBulkRequest，可被 snmpwalk 正常遍历",
        "SNMP：OID 表支持 8 种取值类型与固定/随机取值，每次查询重新生成；支持按前缀批量生成随机 MIB 树",
        "SNMP：Trap 支持 v1（enterprise/generic/specific 自动映射）与 v2c，含 Inform 应答等待与标准 Trap 预设",
        "Kafka 生产：多 broker、指定分区或全分区轮询、批量发送、gzip/snappy 压缩、Key 四种模式、Headers 变量渲染、连续失败熔断",
        "Kafka 订阅：按分区拉取查看数据，支持最早/最新/指定 offset 起步、持续跟随、关键字过滤、JSON 美化、导出 JSONL；不加入消费组、不提交位点",
        "Kafka 认证：生产端与订阅端均支持 SASL/PLAIN、SCRAM-SHA-256、SCRAM-SHA-512；密码不落盘",
        "证书：导入 PEM/DER 证书、私钥、CA，展示 Subject/Issuer/SAN/有效期/KeyUsage/SHA-256 指纹，识别国密 SM2/SM3/SM4 OID 与曲线",
        "证书：新增生成能力，可选 RSA(2048/3072/4096)、EC(P-256/384/521)、Ed25519、SM2(SM3)，支持 SAN、CA、有效期自定",
        "对称与非对称同持：生成证书时可同时产出对称密钥（AES-128/192/256、SM4-128），可选写入证书私有扩展 1.3.6.1.4.1.99999.1.100（非标准测试做法）",
        "对称包装：一键导出 PKCS#12，私钥由 AES-128-CBC / AES-256-CBC / SM4-CBC 对称算法加密保护，口令自设",
        "国密双证书：一键生成签名证书（digitalSignature/nonRepudiation）与加密证书（keyEncipherment/keyAgreement），各自独立 SM2 密钥对，符合 GM/T 0024 双证书习惯",
        "证书引擎可插拔：默认使用系统 OpenSSL 3.x，若本机已有铜锁 Tongsuo 则自动优先使用（不随程序分发任何密码库，保持体积）",
        "工程：运行日志落盘 runtime.log、配置 JSON 持久化、自动化测试覆盖协议链路与证书生成",
    ],
    },
];

/// 供界面使用的版本展示串
#[allow(dead_code)]
pub fn version_text() -> String {
    format!("v{VERSION}")
}
