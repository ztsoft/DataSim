//! MCP 工具清单与参数校验。
//!
//! 清单只给模型看（inputSchema），校验是手写的（不引 jsonschema crate），
//! 口径同 Argus：协议级错误（未知工具）走 -32602，参数写错与执行失败走工具结果 `isError:true`。
//!
//! 读工具直接查本机文件（answers）；写工具经 `bridge` 交给界面进程执行 —— 需要 DataSim 窗口在跑。

use std::time::Duration;

use serde_json::{json, Map, Value};

use super::answers;

pub enum CallError {
    Unknown,
    Arguments(String),
    /// 界面执行失败或界面不可达（以 isError 文本返回给模型）
    Failed(String),
}

impl std::fmt::Display for CallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CallError::Unknown => write!(f, "未知工具"),
            CallError::Arguments(m) => write!(f, "{m}"),
            CallError::Failed(m) => write!(f, "{m}"),
        }
    }
}

/// 工具名全集（顺序即 tools/list 顺序）：前 10 个只读，其余 27 个写操作
///
/// 无头版（headless）末尾多 2 个只读的监控工具（`monitor_current` / `monitor_history`），
/// 因此按 feature 给出两份 const（`list_is_consistent` 用 `NAMES.len()` 对齐 `list()`）。
#[cfg(not(feature = "headless"))]
const NAMES: &[&str] = &[
    "get_overview",
    "get_syslog_status",
    "get_kafka_status",
    "get_kafka_consume_status",
    "get_snmp_status",
    "get_config",
    "list_logs",
    "list_certs",
    "list_samples",
    "list_mib",
    "start_syslog",
    "stop_syslog",
    "start_snmp_agent",
    "stop_snmp_agent",
    "start_snmp_trap",
    "stop_snmp_trap",
    "start_kafka_produce",
    "stop_kafka_produce",
    "start_kafka_consume",
    "stop_kafka_consume",
    "clear_kafka_consume",
    "snmp_query",
    "probe_tls",
    "probe_ssh",
    "generate_cert",
    "delete_cert",
    "export_cert",
    "generate_kem",
    "set_cert_engine",
    "export_logs",
    "patch_config",
    "random_oids",
    "import_oids",
    "export_oids",
    "upsert_oid",
    "delete_oid",
    "clear_oids",
];

#[cfg(feature = "headless")]
const NAMES: &[&str] = &[
    "get_overview",
    "get_syslog_status",
    "get_kafka_status",
    "get_kafka_consume_status",
    "get_snmp_status",
    "get_config",
    "list_logs",
    "list_certs",
    "list_samples",
    "list_mib",
    "start_syslog",
    "stop_syslog",
    "start_snmp_agent",
    "stop_snmp_agent",
    "start_snmp_trap",
    "stop_snmp_trap",
    "start_kafka_produce",
    "stop_kafka_produce",
    "start_kafka_consume",
    "stop_kafka_consume",
    "clear_kafka_consume",
    "snmp_query",
    "probe_tls",
    "probe_ssh",
    "generate_cert",
    "delete_cert",
    "export_cert",
    "generate_kem",
    "set_cert_engine",
    "export_logs",
    "patch_config",
    "random_oids",
    "import_oids",
    "export_oids",
    "upsert_oid",
    "delete_oid",
    "clear_oids",
    "monitor_current",
    "monitor_history",
];

/// 可被 patch_config / get_config 使用的配置段（与 data/config/<name>.json 对应）
const SECTIONS: &[&str] = answers::CONFIG_SECTIONS;

/// generate_cert 的 digest 取值（RSA / EC 有效）
const GEN_DIGESTS: &[&str] = &["sha256", "sha384", "sha512"];

/// generate_cert 的 symAlgo 取值：none 表示不生成对称密钥
const SYM_ALGOS: &[&str] = &["none", "aes128", "aes192", "aes256", "sm4"];

/// generate_cert 的 p12Cipher 取值
const P12_CIPHERS: &[&str] = &["aes128", "aes256", "sm4"];

/// generate_kem 的 algo 取值
const KEM_ALGOS: &[&str] = &["ml-kem-512", "ml-kem-768", "ml-kem-1024"];

/// OID 条目的数据类型（对应 SNMP Agent 页「类型」下拉）
const OID_KINDS: &[&str] = &[
    "integer",
    "octetstring",
    "counter32",
    "gauge32",
    "timeticks",
    "ipaddress",
    "oid",
    "counter64",
];

/// OID 条目的取值方式（对应 SNMP Agent 页「方式」下拉）
const OID_MODES: &[&str] = &["fixed", "random"];

/// snmp_query 的 v3.authProto 取值
const AUTH_PROTOS: &[&str] = &["md5", "sha1", "sha224", "sha256", "sha384", "sha512"];

/// snmp_query 的 v3.privProto 取值
const PRIV_PROTOS: &[&str] = &["none", "des", "aes128", "aes192", "aes256"];

/// generate_cert 的 algo 取值（界面 mcp_host 侧按同一张表解析）
const GEN_ALGOS: &[&str] = &[
    "rsa2048",
    "rsa3072",
    "rsa4096",
    "ec-p256",
    "ec-p384",
    "ec-p521",
    "ed25519",
    "sm2",
    "ml-dsa-44",
    "ml-dsa-65",
    "ml-dsa-87",
    "slh-dsa-sha2-128s",
    "slh-dsa-sha2-128f",
    "slh-dsa-sha2-192s",
    "slh-dsa-sha2-192f",
    "slh-dsa-sha2-256s",
    "slh-dsa-sha2-256f",
    "slh-dsa-shake-128s",
    "slh-dsa-shake-128f",
    "slh-dsa-shake-192s",
    "slh-dsa-shake-192f",
    "slh-dsa-shake-256s",
    "slh-dsa-shake-256f",
];

pub fn exists(name: &str) -> bool {
    NAMES.contains(&name)
}

fn tool(
    name: &str,
    description: &str,
    properties: Value,
    required: &[&str],
    read_only: bool,
    destructive: bool,
    idempotent: bool,
) -> Value {
    json!({
        "name": name,
        "description": description,
        "inputSchema": {
            "type": "object",
            "properties": properties,
            "required": required,
            "additionalProperties": false
        },
        "annotations": {
            "readOnlyHint": read_only,
            "destructiveHint": destructive,
            "idempotentHint": idempotent,
            "openWorldHint": false
        }
    })
}

fn ro(name: &str, description: &str, properties: Value, required: &[&str]) -> Value {
    tool(name, description, properties, required, true, false, true)
}

fn wr(name: &str, description: &str, properties: Value, required: &[&str]) -> Value {
    tool(name, description, properties, required, false, false, true)
}

/// 有破坏性 / 会覆盖文件或执行程序的操作工具：destructiveHint = true，便于客户端提示用户确认
fn wrd(name: &str, description: &str, properties: Value, required: &[&str]) -> Value {
    tool(name, description, properties, required, false, true, false)
}

/// 写操作、非破坏性但非幂等（如不带 index 时追加的 upsert）：destructiveHint=false，idempotentHint=false
fn wri(name: &str, description: &str, properties: Value, required: &[&str]) -> Value {
    tool(name, description, properties, required, false, false, false)
}

fn limit_prop(max: usize, default: usize) -> Value {
    // 注意：默认值只写在 description 里，schema 不带 default 键（与 Argus 一致）
    json!({
        "type": "integer",
        "minimum": 1,
        "maximum": max,
        "description": format!("返回条数上限，默认 {default}。")
    })
}

/// 工具清单（MCP `tools/list` 与 REST `/api/v1/tools` 同源）。
/// Unix（Linux 无头版）下对 description 做平台化替换（路径分隔符、可执行文件名、daemon 措辞），
/// Windows 下原样返回（3.9.1 的 37 个工具、tt 文案逐字不变）。
pub fn list() -> Vec<Value> {
    #[allow(unused_mut)]
    let mut tools = list_raw();
    #[cfg(unix)]
    for t in tools.iter_mut() {
        if let Some(d) = t.get("description").and_then(Value::as_str) {
            let nd = platform_text(d);
            if nd != d {
                t["description"] = json!(nd);
            }
        }
    }
    tools
}

/// Linux 文案替换：`data\config\`→`data/config/`、`logs\runtime.log`→`logs/runtime.log`、
/// `openssl.exe`/`tongsuo.exe`→`openssl`/`tongsuo`、`DataSim 窗口`→`datasim daemon`。
#[cfg(unix)]
fn platform_text(s: &str) -> String {
    s.replace("data\\config\\", "data/config/")
        .replace("logs\\runtime.log", "logs/runtime.log")
        .replace("openssl.exe", "openssl")
        .replace("tongsuo.exe", "tongsuo")
        .replace("DataSim 窗口", "datasim daemon")
}

fn list_raw() -> Vec<Value> {
    // Windows GUI（默认 features）不 push 任何工具，此处的 mut 只有 headless 才用得上
    #[allow(unused_mut)]
    let mut tools = vec![
        // ---------------- 只读 ----------------
        ro(
            "get_overview",
            "DataSim 当前状态总览：版本、AI 访问开关、四个发送任务（Syslog / SNMP Agent / SNMP Trap / Kafka）是否在运行与计数、证书数量、模板样本数量，以及运行快照的时间与新鲜度。建议首先调用：返回里的 now 是本机当前时间。",
            json!({}),
            &[],
        ),
        ro(
            "get_syslog_status",
            "Syslog 发送的配置摘要（传输协议、目标、源地址、速率、模板等）与最近一次采样的统计（已发、失败、字节、瞬时与平均速率、已运行时长）。",
            json!({}),
            &[],
        ),
        ro(
            "get_kafka_status",
            "Kafka 生产的配置摘要（brokers、topic、分区、速率、批量、压缩、编码、模板）与最近一次采样的统计。不返回 SASL 凭据。",
            json!({}),
            &[],
        ),
        ro(
            "get_kafka_consume_status",
            "Kafka 订阅页状态：是否订阅中、已拉取条数、缓存条数、最近消息快照（最多保留最近 50 条，单条内容超过 4096 字符会截断为 …）与订阅配置摘要（brokers、topic、分区、follow、关键字等，不含 SASL 凭据）。界面没开或尚未采样时数据为上次快照（live=false）。",
            json!({ "limit": limit_prop(50, 10) }),
            &[],
        ),
        ro(
            "get_snmp_status",
            "SNMP Agent 与 SNMP Trap 的配置摘要（监听地址、端口、版本、OID 条目数、目标与 Inform 设置）与运行统计。不返回团体名与 USM 口令。",
            json!({}),
            &[],
        ),
        ro(
            "get_config",
            "读取任一模块已保存的配置（data\\config\\<section>.json；文件不存在时返回内置默认值）。section 可选：syslog、snmp_agent、snmp_trap、snmp_get、kafka、kafka_consume、probe、certs。团体名、SASL 密码、USM 认证/加密口令等敏感字段打码为 ***。",
            json!({
                "section": {
                    "type": "string",
                    "enum": SECTIONS,
                    "description": "配置段：syslog、snmp_agent、snmp_trap、snmp_get、kafka、kafka_consume、probe、certs。"
                }
            }),
            &["section"],
        ),
        ro(
            "list_logs",
            "DataSim 运行日志（exe 同级 logs\\runtime.log）的最近若干行，可按级别与关键字过滤。行首时间只有时分秒，没有日期。",
            json!({
                "limit": limit_prop(200, 30),
                "level": {
                    "type": "string",
                    "enum": ["all", "info", "ok", "warn", "error"],
                    "description": "按级别过滤：all（默认）、info 信息、ok 成功、warn 警告、error 错误。"
                },
                "contains": {
                    "type": "string",
                    "description": "只保留包含该关键字的行，不区分大小写。"
                }
            }),
            &[],
        ),
        ro(
            "list_certs",
            "证书库里的证书元信息：名称、主题、签发者、签名与公钥算法、有效期与剩余天数、是否自签/CA、私钥是否在库。不返回私钥内容和绝对路径。",
            json!({ "limit": limit_prop(200, 50) }),
            &[],
        ),
        ro(
            "list_samples",
            "内置模板样本库：protocol=syslog 共 30 条（标准协议、安全设备、网络设备、安全告警、主机终端、日志平台、国内厂商），protocol=kafka 共 27 条；可按 category 过滤，返回名称、说明与模板文本。",
            json!({
                "protocol": {
                    "type": "string",
                    "enum": ["syslog", "kafka"],
                    "description": "样本库：syslog（默认）或 kafka。"
                },
                "category": {
                    "type": "string",
                    "description": "只保留该分类（如 安全设备、网络设备、国内厂商），支持部分匹配。"
                },
                "limit": limit_prop(60, 30)
            }),
            &[],
        ),
        ro(
            "list_mib",
            "SNMP Agent 当前 MIB 的 OID 条目：OID、数据类型、取值模式（Fixed/Random）、最小值与最大值。配置里没有保存过条目时返回内置默认 MIB。条目较多时分页返回（limit 默认 200，最多 2000；offset 默认 0），单条 min/max 超过 64 字节会被截断。",
            json!({
                "limit": limit_prop(2000, 200),
                "offset": { "type": "integer", "minimum": 0, "maximum": 1000000, "description": "跳过前多少条，默认 0。" }
            }),
            &[],
        ),
        // ---------------- 发送任务启停 ----------------
        wr(
            "start_syslog",
            "启动 Syslog 发送（使用界面当前配置：目标、速率、模板等）。需要 DataSim 窗口正在运行；返回操作结果。",
            json!({}),
            &[],
        ),
        wr(
            "stop_syslog",
            "停止 Syslog 发送，返回本轮已发送条数。",
            json!({}),
            &[],
        ),
        wr(
            "start_snmp_agent",
            "启动 SNMP Agent（按界面当前配置的监听地址、端口、community 与 MIB 条目）。需要 DataSim 窗口正在运行。",
            json!({}),
            &[],
        ),
        wr("stop_snmp_agent", "停止 SNMP Agent。", json!({}), &[]),
        wr(
            "start_snmp_trap",
            "启动 SNMP Trap 发送（按界面当前配置的目标、间隔与条数）。需要 DataSim 窗口正在运行。",
            json!({}),
            &[],
        ),
        wr("stop_snmp_trap", "停止 SNMP Trap 发送。", json!({}), &[]),
        wr(
            "start_kafka_produce",
            "启动 Kafka 生产（按界面当前配置的 brokers、topic、速率与模板）。需要 DataSim 窗口正在运行。",
            json!({}),
            &[],
        ),
        wr("stop_kafka_produce", "停止 Kafka 生产。", json!({}), &[]),
        wr(
            "start_kafka_consume",
            "启动 Kafka 订阅（按界面当前配置）。需要 DataSim 窗口正在运行。",
            json!({}),
            &[],
        ),
        wr("stop_kafka_consume", "停止 Kafka 订阅。", json!({}), &[]),
        wrd(
            "clear_kafka_consume",
            "清空 Kafka 订阅页已拉取的消息缓冲区（对应界面「清空」按钮），不影响正在进行的订阅任务。需要 DataSim 窗口正在运行。",
            json!({}),
            &[],
        ),
        // ---------------- SNMP 查询 ----------------
        wrd(
            "snmp_query",
            "发起一次 SNMP 查询并返回结果行：op 为 get / getnext / walk（默认 get）；oid 必填（GET 可用逗号分隔多个 OID）。可覆盖界面 SNMP 查询页的全部参数：targetIp / targetPort / community / version / timeoutMs / retries / maxRows / v3（SNMPv3 认证：user、authProto、authPass、privProto、privPass、contextName）；不传的沿用界面当前设置。传 v3 时 version 自动取 3。可选 exportPath：把结果按界面「导出 CSV」同格式（OID,类型,值,耗时(ms),备注）写入指定文件，返回 exported 路径。需要 DataSim 窗口正在运行。",
            json!({
                "oid": {
                    "type": "string",
                    "description": "要查询的 OID，如 1.3.6.1.2.1.1.1.0；GET 可逗号分隔多个。"
                },
                "exportPath": { "type": "string", "description": "可选，把查询结果导出为 CSV 的文件路径（扩展名必须 .csv；不能写入 data\\config、data\\certs、data\\keys）。" },
                "op": {
                    "type": "string",
                    "enum": ["get", "getnext", "walk"],
                    "description": "查询方式，默认 get。"
                },
                "targetIp": { "type": "string", "description": "可选，覆盖本次目标 IP。" },
                "targetPort": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 65535,
                    "description": "可选，覆盖本次目标端口。"
                },
                "community": { "type": "string", "description": "可选，覆盖本次团体名（v1/v2c）。" },
                "version": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 3,
                    "description": "可选，SNMP 版本：1 = SNMPv1，2 = SNMPv2c，3 = SNMPv3。"
                },
                "timeoutMs": {
                    "type": "integer",
                    "minimum": 100,
                    "maximum": 60000,
                    "description": "可选，单次请求超时（毫秒）。"
                },
                "retries": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": 10,
                    "description": "可选，超时重试次数。"
                },
                "maxRows": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 100000,
                    "description": "可选，WALK 的最大行数。"
                },
                "v3": {
                    "type": "object",
                    "description": "可选，SNMPv3 USM 认证参数；字段都可省略，未给的沿用界面当前值。",
                    "properties": {
                        "user": { "type": "string", "description": "USM 用户名。" },
                        "authProto": { "type": "string", "enum": AUTH_PROTOS, "description": "认证协议，默认 sha256。" },
                        "authPass": { "type": "string", "description": "认证口令。" },
                        "privProto": { "type": "string", "enum": PRIV_PROTOS, "description": "加密协议，none 表示不加密。" },
                        "privPass": { "type": "string", "description": "加密口令。" },
                        "contextName": { "type": "string", "description": "上下文名称。" }
                    }
                }
            }),
            &["oid"],
        ),
        // ---------------- 算法探测 ----------------
        wrd(
            "probe_tls",
            "探测 HTTPS/TLS/TLCP 服务端的加密能力：逐协议版本（SSL 3.0 / TLS 1.0 / 1.1 / 1.2 / 1.3 / TLCP）与逐套件主动握手，列出支持的套件（含国密 TLCP 套件与 TLS 1.3 国密套件 TLS_SM4_GCM_SM3 / TLS_SM4_CCM_SM3）及服务端证书；探测 PQC 抗量子能力（ML-KEM / Kyber 混合密钥交换组、ML-DSA 签名证书）；并按等保 2.0 三级（GB/T 22239-2019 8.1.2.2 通信传输）与密评三级（GB/T 39786-2021 8.2 网络和通信安全）逐条返回测评项对照（符合 / 部分符合 / 不符合 / 不适用 及实测证据）、总体结论（符合 / 基本符合 / 不符合）、差距项与通过项。host 必填（IP 或域名）；port 默认 443；sni 可选（默认用 host，IP 字面量不发送 SNI）；timeoutMs 默认 2500（200-30000）；可选 exportPath 把结果按界面「导出 CSV」同格式写入文件。完整枚举约 164 次握手，通常数秒完成。需要 DataSim 窗口正在运行。",
            json!({
                "host": { "type": "string", "description": "目标主机 IP 或域名。" },
                "port": { "type": "integer", "minimum": 1, "maximum": 65535, "description": "目标端口，默认 443。" },
                "sni": { "type": "string", "description": "可选，TLS SNI / 证书主机名；默认使用 host。" },
                "timeoutMs": { "type": "integer", "minimum": 200, "maximum": 30000, "description": "可选，单次握手超时（毫秒），默认 2500。" },
                "exportPath": { "type": "string", "description": "可选，把探测报告导出为 CSV 的文件路径（扩展名必须 .csv；不能写入 data\\config、data\\certs、data\\keys）。" }
            }),
            &["host"],
        ),
        wrd(
            "probe_ssh",
            "探测 SSH 服务端的加密算法：读取 banner 与 SSH_MSG_KEXINIT 全量算法清单（密钥交换、主机密钥、加密、MAC，标注国密 SM2/SM3/SM4、PQC 抗量子算法如 mlkem / sntrup / ml-dsa 与弱算法），并按等保 2.0 三级（GB/T 22239-2019 8.1.2.2 通信传输）与密评三级（GB/T 39786-2021 8.2 网络和通信安全）逐条返回测评项对照（符合 / 部分符合 / 不符合 / 不适用 及实测证据）、总体结论（符合 / 基本符合 / 不符合）、差距项与通过项。SSH 协议不使用 TLS/TLCP（结果中注明不适用）。不登录、不认证。host 必填；port 默认 22；timeoutMs 默认 2500；可选 exportPath 把结果按界面「导出 CSV」同格式写入文件。需要 DataSim 窗口正在运行。",
            json!({
                "host": { "type": "string", "description": "目标主机 IP 或域名。" },
                "port": { "type": "integer", "minimum": 1, "maximum": 65535, "description": "目标端口，默认 22。" },
                "timeoutMs": { "type": "integer", "minimum": 200, "maximum": 30000, "description": "可选，超时（毫秒），默认 2500。" },
                "exportPath": { "type": "string", "description": "可选，把探测报告导出为 CSV 的文件路径（扩展名必须 .csv；不能写入 data\\config、data\\certs、data\\keys）。" }
            }),
            &["host"],
        ),
        // ---------------- 证书 ----------------
        tool(
            "generate_cert",
            "生成一张自签证书并入库（与证书管理页同一套引擎与流程）：name 必填；algo 默认 rsa2048，还可选 rsa3072 / rsa4096 / ec-p256 / ec-p384 / ec-p521 / ed25519 / sm2 / ml-dsa-44 / ml-dsa-65 / ml-dsa-87 / slh-dsa-*；可覆盖证书页全部参数：cn、org、ou、country、state、locality、days、sanDns、sanIp、isCa、digest（sha256 / sha384 / sha512，RSA/EC 有效）、bits（RSA 密钥长度）、symAlgo（none / aes128 / aes192 / aes256 / sm4）、embedSym、exportP12、p12Cipher（aes128 / aes256 / sm4）、p12Password、dualCert（国密双证书，SM2 有效）、enginePath（引擎路径，auto 恢复自动选择）。生成耗时随算法不同，最长约几十秒。需要 DataSim 窗口正在运行。",
            json!({
                "name": { "type": "string", "description": "证书名称（同时用作入库 id）。" },
                "algo": {
                    "type": "string",
                    "enum": GEN_ALGOS,
                    "description": "算法，默认 rsa2048。"
                },
                "cn": { "type": "string", "description": "主题 CN，默认沿用当前设置（datasim-test）。" },
                "org": { "type": "string", "description": "主题 O。" },
                "ou": { "type": "string", "description": "主题 OU。" },
                "country": { "type": "string", "description": "主题 C（两位国家码）。" },
                "state": { "type": "string", "description": "主题 ST（省/州）。" },
                "locality": { "type": "string", "description": "主题 L（城市）。" },
                "days": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 3650,
                    "description": "有效期天数，默认沿用当前设置（365）。"
                },
                "sanDns": { "type": "string", "description": "SAN DNS 名称，逗号或分号分隔。" },
                "sanIp": { "type": "string", "description": "SAN IP 地址，逗号或分号分隔。" },
                "isCa": { "type": "boolean", "description": "是否生成 CA 证书（isCa=true）。" },
                "digest": {
                    "type": "string",
                    "enum": GEN_DIGESTS,
                    "description": "签名摘要（RSA / EC 有效），默认沿用界面当前值（sha256）。"
                },
                "bits": {
                    "type": "integer",
                    "minimum": 1024,
                    "maximum": 16384,
                    "description": "RSA 密钥长度（仅 RSA 算法有效），默认沿用界面当前值（2048）。"
                },
                "symAlgo": {
                    "type": "string",
                    "enum": SYM_ALGOS,
                    "description": "同时生成的对称密钥算法；none 表示不生成。"
                },
                "embedSym": { "type": "boolean", "description": "是否把对称密钥写入证书扩展（测试用途）。" },
                "exportP12": { "type": "boolean", "description": "是否同时导出 PKCS#12（.p12）。" },
                "p12Cipher": {
                    "type": "string",
                    "enum": P12_CIPHERS,
                    "description": "PKCS#12 私钥保护算法，默认 aes256。"
                },
                "p12Password": { "type": "string", "description": "PKCS#12 保护口令。" },
                "dualCert": { "type": "boolean", "description": "是否生成国密双证书（签名 + 加密两张，仅 SM2 有效）。" },
                "enginePath": {
                    "type": "string",
                    "description": "指定生成引擎可执行文件路径（对应界面「手动路径」+「使用此路径」）；传 auto 恢复自动选择。"
                }
            }),
            &["name"],
            false,
            true,
            false,
        ),
        tool(
            "delete_cert",
            "从证书库删除一张证书（按 id），同时删除对应的证书与私钥文件。不可恢复。需要 DataSim 窗口正在运行。",
            json!({
                "id": { "type": "string", "description": "证书库里的 id（见 list_certs）。" }
            }),
            &["id"],
            false,
            true,
            false,
        ),
        wrd(
            "export_cert",
            "把证书库里的证书导出到指定文件（对应证书管理页每行的导出按钮）：path 是 .crt 目标路径；同目录同名还会写出 .key（若私钥在库）与 .p12（若已生成）。需要 DataSim 窗口正在运行。",
            json!({
                "id": { "type": "string", "description": "证书库里的 id（见 list_certs）。" },
                "path": { "type": "string", "description": "目标 .crt / .pem / .cer 文件路径（目录必须已存在；不能写入 data\\config、data\\certs、data\\keys）。同目录同名写出 .key / .p12。" }
            }),
            &["id", "path"],
        ),
        wrd(
            "generate_kem",
            "生成一对 ML-KEM 后量子密钥并现场做一次封装/解封装自检（对应证书管理页的「PQC 密钥交换（ML-KEM）」卡片）：name 必填（字母、数字、-、_；产物落在 data\\keys\\<name>\\，含私钥、公钥、密文）；algo 默认 ml-kem-768，可选 ml-kem-512 / ml-kem-768 / ml-kem-1024。需要 OpenSSL 3.5+ 或 Tongsuo 8.5+ 引擎与 DataSim 窗口正在运行。",
            json!({
                "name": { "type": "string", "description": "名称（同时作为产物目录名）。" },
                "algo": {
                    "type": "string",
                    "enum": KEM_ALGOS,
                    "description": "ML-KEM 参数集，默认 ml-kem-768。"
                }
            }),
            &["name"],
        ),
        wrd(
            "set_cert_engine",
            "证书管理页的生成引擎管理：不传 path 时重新探测本机可用的 Tongsuo / OpenSSL 引擎（对应「重新探测」）；传 path 时校验并切换到指定的 tongsuo.exe / openssl.exe（对应「使用此路径」）。成功后立即保存到 data\\config\\certs.json。需要 DataSim 窗口正在运行。",
            json!({
                "path": { "type": "string", "description": "可选，引擎可执行文件绝对路径；省略表示重新探测。" }
            }),
            &[],
        ),
        wrd(
            "export_logs",
            "把运行日志按条件筛选后导出为 CSV 文件（UTF-8 带 BOM，列：时间,级别,来源,消息；与界面「导出 CSV」同格式，新→旧，最多 1000 条）。path 必填；level 默认 all；contains 为关键字（不区分大小写）；limit 默认 300。当前筛选条件下没有日志时返回错误。需要 DataSim 窗口正在运行。",
            json!({
                "path": { "type": "string", "description": "输出 CSV 文件路径（目录必须已存在；扩展名必须 .csv；不能写入 data\\config、data\\certs、data\\keys）。" },
                "level": {
                    "type": "string",
                    "enum": ["all", "info", "ok", "warn", "error"],
                    "description": "按级别过滤，默认 all。"
                },
                "contains": { "type": "string", "description": "可选，关键字过滤（消息 / 来源 / 时间）。" },
                "limit": limit_prop(1000, 300)
            }),
            &["path"],
        ),
        // ---------------- 配置 ----------------
        wrd(
            "patch_config",
            "修改并保存配置：section 指定哪一份（syslog / snmp_agent / snmp_trap / snmp_get / kafka / kafka_consume / probe / certs 共 8 段），patch 是要覆盖的字段（对象按字段递归合并，数组与标量整体替换）。字段名与 data\\config\\<section>.json 一致，例如 {\"target_ip\":\"10.0.0.5\",\"eps\":100}；各段保存前按界面同一套规则校验；MCP 写入的 syslog / kafka 若使用文件数据源（body_source=File），log_file 必须位于 DataSim 的 data 目录内；syslog.transport 可写 udp / tcp / tls / tlcp；snmp_get.op 可写 get / getnext / walk；probe.tab 为 0（HTTPS/TLS）或 1（SSH），字段 host / port / sni / timeout_ms；certs 字段见 data\\config\\certs.json（engine_path、kind、bits、digest、curve、pqc_level、slh_variant、name、cn、org、ou、country、state、locality、san_dns、san_ip、days、is_ca、sym_algo、embed_sym、export_p12、p12_cipher、dual_cert、kem_algo、kem_name；engine_path 为空串表示自动选择引擎，PKCS#12 密码不落盘）。syslog 正在发送时保存后会立即按新配置重启发送（计数保留，返回 restarted=true）；其余任务已运行的需重新 start 才会使用新配置。",
            json!({
                "section": {
                    "type": "string",
                    "enum": SECTIONS,
                    "description": "配置段：syslog、snmp_agent、snmp_trap、snmp_get、kafka、kafka_consume、probe、certs。"
                },
                "patch": {
                    "type": "object",
                    "description": "要覆盖的字段对象；与 data\\config\\<section>.json 的字段名一致。"
                }
            }),
            &["section", "patch"],
        ),
        // ---------------- SNMP Agent 的 OID 条目（对应 Agent 页按钮） ----------------
        wrd(
            "random_oids",
            "按前缀与深度随机生成一批 OID 条目并写入 SNMP Agent 的 MIB（对应 SNMP Agent 页「随机 OID 批量生成」）：可覆盖 prefix、count、depthMin、depthMax、sequential（末段是否连续索引）、kind、mode、min、max；replace=true 替换当前列表，否则追加。未传的字段沿用界面当前设置。写入后立即保存配置。需要 DataSim 窗口正在运行。",
            json!({
                "prefix": { "type": "string", "description": "OID 前缀，默认沿用界面设置（1.3.6.1.4.1.99999）。" },
                "count": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 1000,
                    "description": "生成条数，默认沿用界面设置（20）。"
                },
                "depthMin": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": 12,
                    "description": "前缀之后的最少段数，默认沿用界面设置（1）。"
                },
                "depthMax": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": 12,
                    "description": "前缀之后的最多段数，默认沿用界面设置（2）。"
                },
                "sequential": { "type": "boolean", "description": "末段是否使用连续索引。" },
                "kind": {
                    "type": "string",
                    "enum": OID_KINDS,
                    "description": "条目的数据类型，默认沿用界面设置（integer）。"
                },
                "mode": {
                    "type": "string",
                    "enum": OID_MODES,
                    "description": "取值方式：fixed 固定值 / random 随机，默认沿用界面设置（random）。"
                },
                "min": { "type": "string", "description": "固定值或随机最小值，默认沿用界面设置（0）。" },
                "max": { "type": "string", "description": "随机最大值，默认沿用界面设置（100）。" },
                "replace": {
                    "type": "boolean",
                    "description": "true = 生成并替换当前列表；默认 false = 生成并追加。"
                }
            }),
            &[],
        ),
        wrd(
            "import_oids",
            "导入 OID 条目到 SNMP Agent 的 MIB 并替换当前列表：path 指向 JSON 文件（OidEntry 数组，对应界面「导入 JSON」），或 mib=true 载入内置标准 MIB（对应「载入标准 MIB」）。path 与 mib 二选一。写入后立即保存配置。需要 DataSim 窗口正在运行。",
            json!({
                "path": { "type": "string", "description": "JSON 文件路径（内容为 OID 条目数组）。" },
                "mib": { "type": "boolean", "description": "true 时载入内置标准 MIB（忽略 path）。" }
            }),
            &[],
        ),
        wrd(
            "export_oids",
            "把 SNMP Agent 当前的 OID 条目导出为 JSON 文件（对应界面「导出 JSON」）。需要 DataSim 窗口正在运行。",
            json!({
                "path": { "type": "string", "description": "目标 JSON 文件路径（目录必须已存在；扩展名必须 .json；不能写入 data\\config、data\\certs、data\\keys）。" }
            }),
            &["path"],
        ),
        wri(
            "upsert_oid",
            "新增或修改 SNMP Agent 的一条 OID 条目（对应界面 OID 数据表每行的编辑与「添加条目」）：传 index 修改该位置（0 起，未传的字段保留原值），不传 index 则追加一条（此时 oid 必填，其余未传字段用默认值 integer / random / 0 / 100）。写入后立即保存配置。需要 DataSim 窗口正在运行。",
            json!({
                "index": { "type": "integer", "minimum": 0, "maximum": 100000, "description": "要修改的条目下标（0 起）；不传表示新增。" },
                "oid": { "type": "string", "description": "OID 字符串，如 1.3.6.1.2.1.1.3.0；新增时必填。" },
                "kind": { "type": "string", "enum": OID_KINDS, "description": "数据类型。" },
                "mode": { "type": "string", "enum": OID_MODES, "description": "fixed 固定值 / random 随机。" },
                "min": { "type": "string", "description": "固定值（fixed）或最小值（random）。" },
                "max": { "type": "string", "description": "随机最大值（random）。" }
            }),
            &[],
        ),
        wrd(
            "delete_oid",
            "删除 SNMP Agent 的一条 OID 条目（对应界面每行的删除按钮）：用 index（0 起）或 oid 字符串指定，二选一。写入后立即保存配置。需要 DataSim 窗口正在运行。",
            json!({
                "index": { "type": "integer", "minimum": 0, "maximum": 100000, "description": "要删除的条目下标（0 起）。" },
                "oid": { "type": "string", "description": "要删除的 OID 字符串（删除第一条匹配的）。" }
            }),
            &[],
        ),
        wrd(
            "clear_oids",
            "清空 SNMP Agent 的全部 OID 条目（对应界面「清空」按钮）。写入后立即保存配置。需要 DataSim 窗口正在运行。",
            json!({}),
            &[],
        ),
    ];
    // Linux 无头版：持续监控的两个只读工具（Windows GUI 仍是 37 个工具）
    #[cfg(feature = "headless")]
    {
        tools.push(ro(
            "monitor_current",
            "本机持续监控当前快照：CPU 使用率/分核/load、内存与交换、磁盘容量与 IO、网卡速率与错包丢包、DataSim 自身占用，以及最近告警。可用 wait_ms（≤2000）等待下一拍采样。",
            json!({
                "wait_ms": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": 2000,
                    "description": "等待下一拍采样完成的毫秒数（默认 0 = 立即返回当前快照）。"
                }
            }),
            &[],
        ));
        tools.push(ro(
            "monitor_history",
            "本机持续监控的历史分桶：取最近 minutes（默认 15，最多 1440）分钟的采样，按 interval_secs（默认 5）归桶，每桶给出平均值与峰值。metric 可选 cpu（默认）/ mem / disk / net（net 为收发速率合计，字节/秒）。",
            json!({
                "minutes": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 1440,
                    "description": "回溯分钟数，默认 15。"
                },
                "interval_secs": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 3600,
                    "description": "分桶秒数，默认 5。"
                },
                "metric": {
                    "type": "string",
                    "enum": ["cpu", "mem", "disk", "net"],
                    "description": "指标：cpu（默认）、mem、disk、net。"
                }
            }),
            &[],
        ));
    }
    tools
}

// ---------------------------------------------------------------------------
// 参数校验
// ---------------------------------------------------------------------------

/// 读取参数对象并把未知键挡掉
fn object<'a>(
    name: &str,
    args: &'a Value,
    known: &[&str],
) -> Result<Option<&'a Map<String, Value>>, CallError> {
    match args {
        Value::Null => Ok(None),
        Value::Object(map) => {
            for key in map.keys() {
                if !known.contains(&key.as_str()) {
                    let what = if known.is_empty() {
                        "it takes no argument".to_string()
                    } else {
                        format!("it takes {}", known.join(", "))
                    };
                    return Err(CallError::Arguments(format!(
                        "{name} takes no argument `{key}`; {what}."
                    )));
                }
            }
            Ok(Some(map))
        }
        _ => Err(CallError::Arguments(format!(
            "{name}: the arguments are a JSON object."
        ))),
    }
}

fn limit(o: Option<&Map<String, Value>>, default: usize, max: usize) -> Result<usize, CallError> {
    let Some(o) = o else { return Ok(default) };
    match o.get("limit") {
        None | Some(Value::Null) => Ok(default),
        Some(v) => match v.as_u64() {
            Some(n) if n >= 1 && (n as usize) <= max => Ok(n as usize),
            _ => Err(CallError::Arguments(format!("`limit` is 1 to {max}."))),
        },
    }
}

fn choice(
    o: Option<&Map<String, Value>>,
    key: &str,
    options: &[&str],
    default: &str,
) -> Result<String, CallError> {
    let Some(o) = o else {
        return Ok(default.to_string());
    };
    match o.get(key) {
        None | Some(Value::Null) => Ok(default.to_string()),
        Some(Value::String(s)) if options.contains(&s.as_str()) => Ok(s.clone()),
        _ => Err(CallError::Arguments(format!(
            "`{key}` is one of {}.",
            options.join(", ")
        ))),
    }
}

/// 可选的枚举参数：未传返回 None（不覆盖既有值），传了必须合法
fn opt_choice(
    o: Option<&Map<String, Value>>,
    key: &str,
    options: &[&str],
) -> Result<Option<String>, CallError> {
    let Some(o) = o else { return Ok(None) };
    match o.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if options.contains(&s.as_str()) => Ok(Some(s.clone())),
        _ => Err(CallError::Arguments(format!(
            "`{key}` is one of {}.",
            options.join(", ")
        ))),
    }
}

fn required_choice(
    o: Option<&Map<String, Value>>,
    key: &str,
    options: &[&str],
) -> Result<String, CallError> {
    let Some(o) = o else {
        return Err(CallError::Arguments(format!("`{key}` is required.")));
    };
    match o.get(key) {
        None | Some(Value::Null) => Err(CallError::Arguments(format!("`{key}` is required."))),
        Some(Value::String(s)) if options.contains(&s.as_str()) => Ok(s.clone()),
        _ => Err(CallError::Arguments(format!(
            "`{key}` is one of {}.",
            options.join(", ")
        ))),
    }
}

/// 单个字符串参数上限（字节）：防止异常超长参数写入配置或触发大内存占用
const MAX_TEXT_BYTES: usize = 64 * 1024;

fn text(o: Option<&Map<String, Value>>, key: &str) -> Result<Option<String>, CallError> {
    let Some(o) = o else { return Ok(None) };
    match o.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            if s.len() > MAX_TEXT_BYTES {
                return Err(CallError::Arguments(format!(
                    "`{key}` is too long (max {MAX_TEXT_BYTES} bytes)."
                )));
            }
            Ok(Some(s.clone()))
        }
        _ => Err(CallError::Arguments(format!("`{key}` is a string."))),
    }
}

fn required_text(o: Option<&Map<String, Value>>, key: &str) -> Result<String, CallError> {
    match text(o, key)? {
        Some(s) if !s.trim().is_empty() => Ok(s),
        _ => Err(CallError::Arguments(format!("`{key}` is required."))),
    }
}

fn integer(
    o: Option<&Map<String, Value>>,
    key: &str,
    min: u64,
    max: u64,
) -> Result<Option<u64>, CallError> {
    let Some(o) = o else { return Ok(None) };
    match o.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => match v.as_u64() {
            Some(n) if n >= min && n <= max => Ok(Some(n)),
            _ => Err(CallError::Arguments(format!("`{key}` is {min} to {max}."))),
        },
    }
}

fn boolean(o: Option<&Map<String, Value>>, key: &str) -> Result<Option<bool>, CallError> {
    let Some(o) = o else { return Ok(None) };
    match o.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        _ => Err(CallError::Arguments(format!("`{key}` is true or false."))),
    }
}

/// 工具调用的等待时长口径（远端模式与 action 共用）
fn tool_timeout(name: &str, args: &Value) -> Duration {
    if name == "generate_cert" {
        // 界面侧生成上限 120 秒 + 余量
        Duration::from_secs(150)
    } else if name == "snmp_query" {
        // 与界面等待时长同口径：单次超时 ×（重试+1）+ 余量（界面最多等 240 秒）
        let t = args.get("timeoutMs").and_then(Value::as_u64).unwrap_or(2000);
        let r = args.get("retries").and_then(Value::as_u64).unwrap_or(1);
        let secs = (t.saturating_mul(r + 1) / 1000 + 15).clamp(30, 260);
        Duration::from_secs(secs)
    } else if name == "probe_tls" || name == "probe_ssh" {
        Duration::from_secs(60)
    } else {
        Duration::from_secs(10)
    }
}

/// 把写操作交给界面执行；界面返回 ok=false 或超时都按工具失败回给模型
fn action(name: &str, args: Value) -> Result<Value, CallError> {
    let timeout = tool_timeout(name, &args);
    match super::backend::get().call(name, &args, timeout) {
        Ok(res) if res.ok => {
            let mut out = json!({ "ok": true, "message": res.message });
            if !res.data.is_null() {
                out["data"] = res.data;
            }
            Ok(out)
        }
        Ok(res) => Err(CallError::Failed(res.message)),
        Err(e) => Err(CallError::Failed(e)),
    }
}

/// 工具调用入口：远程模式（`datasim mcp` 连 daemon）下读工具也送 daemon 执行
/// （运行态/监控与写操作同一视图）；GUI 与 `--local` 读工具本地直接查（原行为）。
/// 只读工具（读工具远程模式下也送 daemon；写工具仍走 `action` 以保持返回形状不变）
fn is_read_only(name: &str) -> bool {
    matches!(
        name,
        "get_overview"
            | "get_syslog_status"
            | "get_kafka_status"
            | "get_kafka_consume_status"
            | "get_snmp_status"
            | "get_config"
            | "list_logs"
            | "list_certs"
            | "list_samples"
            | "list_mib"
            | "monitor_current"
            | "monitor_history"
    )
}

pub fn call(name: &str, args: &Value) -> Result<Value, CallError> {
    if super::backend::remote_all() && is_read_only(name) {
        let timeout = tool_timeout(name, args);
        return match super::backend::get().call(name, args, timeout) {
            Ok(res) if res.ok => {
                if !res.data.is_null() {
                    Ok(res.data)
                } else {
                    Ok(serde_json::from_str::<Value>(&res.message).unwrap_or(Value::Null))
                }
            }
            Ok(res) => Err(CallError::Failed(res.message)),
            Err(e) => Err(CallError::Failed(e)),
        };
    }
    call_local(name, args)
}

fn call_local(name: &str, args: &Value) -> Result<Value, CallError> {
    match name {
        // ---------------- 只读 ----------------
        "get_overview" => {
            object(name, args, &[])?;
            Ok(answers::overview())
        }
        "get_syslog_status" => {
            object(name, args, &[])?;
            Ok(answers::syslog_status())
        }
        "get_kafka_status" => {
            object(name, args, &[])?;
            Ok(answers::kafka_status())
        }
        "get_kafka_consume_status" => {
            let o = object(name, args, &["limit"])?;
            let limit = limit(o, 10, 50)?;
            Ok(answers::kafka_consume(limit))
        }
        "get_snmp_status" => {
            object(name, args, &[])?;
            Ok(answers::snmp_status())
        }
        "get_config" => {
            let o = object(name, args, &["section"])?;
            let section = required_choice(o, "section", SECTIONS)?;
            Ok(answers::config_section(&section))
        }
        "list_logs" => {
            let o = object(name, args, &["limit", "level", "contains"])?;
            let limit = limit(o, 30, 200)?;
            let level = choice(o, "level", &["all", "info", "ok", "warn", "error"], "all")?;
            let contains = text(o, "contains")?;
            Ok(answers::logs(limit, &level, contains.as_deref()))
        }
        "list_certs" => {
            let o = object(name, args, &["limit"])?;
            let limit = limit(o, 50, 200)?;
            Ok(answers::certs(limit))
        }
        "list_samples" => {
            let o = object(name, args, &["protocol", "category", "limit"])?;
            let protocol = choice(o, "protocol", &["syslog", "kafka"], "syslog")?;
            let category = text(o, "category")?;
            let limit = limit(o, 30, 60)?;
            Ok(answers::samples(&protocol, category.as_deref(), limit))
        }
        "list_mib" => {
            let o = object(name, args, &["limit", "offset"])?;
            let lim = limit(o, 200, 2000)?;
            let off = match o.and_then(|m| m.get("offset")) {
                None | Some(Value::Null) => 0usize,
                Some(v) => match v.as_u64() {
                    Some(n) if n <= 1_000_000 => n as usize,
                    _ => return Err(CallError::Arguments("`offset` is 0 to 1000000.".into())),
                },
            };
            Ok(answers::mib(lim, off))
        }
        // ---------------- 启停（无参数） ----------------
        "start_syslog" | "stop_syslog" | "start_snmp_agent" | "stop_snmp_agent"
        | "start_snmp_trap" | "stop_snmp_trap" | "start_kafka_produce"
        | "stop_kafka_produce" | "start_kafka_consume" | "stop_kafka_consume"
        | "clear_kafka_consume" => {
            object(name, args, &[])?;
            action(name, json!({}))
        }
        // ---------------- SNMP 查询 ----------------
        "snmp_query" => {
            let o = object(
                name,
                args,
                &[
                    "oid", "op", "targetIp", "targetPort", "community", "version", "timeoutMs",
                    "retries", "maxRows", "v3", "exportPath",
                ],
            )?;
            let oid = required_text(o, "oid")?;
            let op = choice(o, "op", &["get", "getnext", "walk"], "get")?;
            let mut a = json!({ "oid": oid, "op": op });
            if let Some(p) = text(o, "exportPath")? {
                a["exportPath"] = json!(p);
            }
            if let Some(ip) = text(o, "targetIp")? {
                a["targetIp"] = json!(ip);
            }
            if let Some(port) = integer(o, "targetPort", 1, 65535)? {
                a["targetPort"] = json!(port);
            }
            if let Some(c) = text(o, "community")? {
                a["community"] = json!(c);
            }
            if let Some(v) = integer(o, "version", 1, 3)? {
                a["version"] = json!(v);
            }
            if let Some(v) = integer(o, "timeoutMs", 100, 60000)? {
                a["timeoutMs"] = json!(v);
            }
            if let Some(v) = integer(o, "retries", 0, 10)? {
                a["retries"] = json!(v);
            }
            if let Some(v) = integer(o, "maxRows", 1, 100000)? {
                a["maxRows"] = json!(v);
            }
            if let Some(v3) = o.and_then(|m| m.get("v3")) {
                if !v3.is_null() {
                    let Some(map) = v3.as_object() else {
                        return Err(CallError::Arguments("`v3` is a JSON object.".into()));
                    };
                    for key in map.keys() {
                        if ![
                            "user",
                            "authProto",
                            "authPass",
                            "privProto",
                            "privPass",
                            "contextName",
                        ]
                        .contains(&key.as_str())
                        {
                            return Err(CallError::Arguments(format!(
                                "v3 takes no argument `{key}`; it takes user, authProto, authPass, privProto, privPass, contextName."
                            )));
                        }
                    }
                    let sub = Some(map);
                    let mut out = json!({});
                    if let Some(v) = text(sub, "user")? {
                        out["user"] = json!(v);
                    }
                    if let Some(v) = opt_choice(sub, "authProto", AUTH_PROTOS)? {
                        out["authProto"] = json!(v);
                    }
                    if let Some(v) = text(sub, "authPass")? {
                        out["authPass"] = json!(v);
                    }
                    if let Some(v) = opt_choice(sub, "privProto", PRIV_PROTOS)? {
                        out["privProto"] = json!(v);
                    }
                    if let Some(v) = text(sub, "privPass")? {
                        out["privPass"] = json!(v);
                    }
                    if let Some(v) = text(sub, "contextName")? {
                        out["contextName"] = json!(v);
                    }
                    a["v3"] = out;
                    match a.get("version").and_then(Value::as_u64) {
                        Some(3) => {}
                        Some(_) => {
                            return Err(CallError::Arguments(
                                "`v3` is only for `version` 3.".into(),
                            ))
                        }
                        None => a["version"] = json!(3),
                    }
                }
            }
            action(name, a)
        }
        // ---------------- 算法探测 ----------------
        "probe_tls" => {
            let o = object(name, args, &["host", "port", "sni", "timeoutMs", "exportPath"])?;
            let host = required_text(o, "host")?;
            let port = integer(o, "port", 1, 65535)?.unwrap_or(443);
            let mut a = json!({ "host": host, "port": port });
            if let Some(sni) = text(o, "sni")? {
                a["sni"] = json!(sni);
            }
            if let Some(t) = integer(o, "timeoutMs", 200, 30000)? {
                a["timeoutMs"] = json!(t);
            }
            if let Some(p) = text(o, "exportPath")? {
                a["exportPath"] = json!(p);
            }
            action(name, a)
        }
        "probe_ssh" => {
            let o = object(name, args, &["host", "port", "timeoutMs", "exportPath"])?;
            let host = required_text(o, "host")?;
            let port = integer(o, "port", 1, 65535)?.unwrap_or(22);
            let mut a = json!({ "host": host, "port": port });
            if let Some(t) = integer(o, "timeoutMs", 200, 30000)? {
                a["timeoutMs"] = json!(t);
            }
            if let Some(p) = text(o, "exportPath")? {
                a["exportPath"] = json!(p);
            }
            action(name, a)
        }
        // ---------------- 证书 ----------------
        "generate_cert" => {
            let o = object(
                name,
                args,
                &[
                    "name", "algo", "cn", "org", "ou", "country", "state", "locality", "days",
                    "sanDns", "sanIp", "isCa", "digest", "bits", "symAlgo", "embedSym",
                    "exportP12", "p12Cipher", "p12Password", "dualCert", "enginePath",
                ],
            )?;
            let cert_name = required_text(o, "name")?;
            let algo = choice(o, "algo", GEN_ALGOS, "rsa2048")?;
            let mut a = json!({ "name": cert_name, "algo": algo });
            for key in [
                "cn",
                "org",
                "ou",
                "country",
                "state",
                "locality",
                "sanDns",
                "sanIp",
                "enginePath",
            ] {
                if let Some(v) = text(o, key)? {
                    a[key] = json!(v);
                }
            }
            if let Some(days) = integer(o, "days", 1, 3650)? {
                a["days"] = json!(days);
            }
            if let Some(bits) = integer(o, "bits", 1024, 16384)? {
                if !algo.starts_with("rsa") {
                    return Err(CallError::Arguments(
                        "`bits` is for RSA algorithms only.".into(),
                    ));
                }
                a["bits"] = json!(bits);
            }
            if let Some(v) = opt_choice(o, "digest", GEN_DIGESTS)? {
                a["digest"] = json!(v);
            }
            if let Some(v) = opt_choice(o, "symAlgo", SYM_ALGOS)? {
                a["symAlgo"] = json!(v);
            }
            if let Some(v) = opt_choice(o, "p12Cipher", P12_CIPHERS)? {
                a["p12Cipher"] = json!(v);
            }
            if let Some(v) = text(o, "p12Password")? {
                a["p12Password"] = json!(v);
            }
            for key in ["isCa", "embedSym", "exportP12", "dualCert"] {
                if let Some(v) = boolean(o, key)? {
                    a[key] = json!(v);
                }
            }
            action(name, a)
        }
        "delete_cert" => {
            let o = object(name, args, &["id"])?;
            let id = required_text(o, "id")?;
            action(name, json!({ "id": id }))
        }
        "export_cert" => {
            let o = object(name, args, &["id", "path"])?;
            let id = required_text(o, "id")?;
            let path = required_text(o, "path")?;
            action(name, json!({ "id": id, "path": path }))
        }
        "generate_kem" => {
            let o = object(name, args, &["name", "algo"])?;
            let kem_name = required_text(o, "name")?;
            let algo = choice(o, "algo", KEM_ALGOS, "ml-kem-768")?;
            action(name, json!({ "name": kem_name, "algo": algo }))
        }
        "set_cert_engine" => {
            let o = object(name, args, &["path"])?;
            let mut a = json!({});
            if let Some(p) = text(o, "path")? {
                a["path"] = json!(p);
            }
            action(name, a)
        }
        "export_logs" => {
            let o = object(name, args, &["path", "level", "contains", "limit"])?;
            let path = required_text(o, "path")?;
            let level = choice(o, "level", &["all", "info", "ok", "warn", "error"], "all")?;
            let contains = text(o, "contains")?;
            let limit = limit(o, 300, 1000)?;
            let mut a = json!({ "path": path, "level": level, "limit": limit });
            if let Some(c) = contains {
                a["contains"] = json!(c);
            }
            action(name, a)
        }
        // ---------------- 配置 ----------------
        "patch_config" => {
            let o = object(name, args, &["section", "patch"])?;
            let section = required_choice(o, "section", SECTIONS)?;
            let patch = o
                .and_then(|m| m.get("patch"))
                .cloned()
                .unwrap_or(Value::Null);
            if !patch.is_object() {
                return Err(CallError::Arguments("`patch` is a JSON object.".into()));
            }
            if serde_json::to_string(&patch).map(|t| t.len() > 256 * 1024).unwrap_or(false) {
                return Err(CallError::Arguments(
                    "`patch` is too large (max 262144 bytes).".into(),
                ));
            }
            action(name, json!({ "section": section, "patch": patch }))
        }
        // ---------------- SNMP Agent 的 OID 条目 ----------------
        "random_oids" => {
            let o = object(
                name,
                args,
                &[
                    "prefix",
                    "count",
                    "depthMin",
                    "depthMax",
                    "sequential",
                    "kind",
                    "mode",
                    "min",
                    "max",
                    "replace",
                ],
            )?;
            let mut a = json!({});
            if let Some(v) = text(o, "prefix")? {
                a["prefix"] = json!(v);
            }
            if let Some(v) = integer(o, "count", 1, 1000)? {
                a["count"] = json!(v);
            }
            if let Some(v) = integer(o, "depthMin", 0, 12)? {
                a["depthMin"] = json!(v);
            }
            if let Some(v) = integer(o, "depthMax", 0, 12)? {
                a["depthMax"] = json!(v);
            }
            if let Some(v) = boolean(o, "sequential")? {
                a["sequential"] = json!(v);
            }
            if let Some(v) = opt_choice(o, "kind", OID_KINDS)? {
                a["kind"] = json!(v);
            }
            if let Some(v) = opt_choice(o, "mode", OID_MODES)? {
                a["mode"] = json!(v);
            }
            if let Some(v) = text(o, "min")? {
                a["min"] = json!(v);
            }
            if let Some(v) = text(o, "max")? {
                a["max"] = json!(v);
            }
            if let Some(v) = boolean(o, "replace")? {
                a["replace"] = json!(v);
            }
            action(name, a)
        }
        "import_oids" => {
            let o = object(name, args, &["path", "mib"])?;
            let path = text(o, "path")?;
            let mib = boolean(o, "mib")?.unwrap_or(false);
            if mib && path.is_some() {
                return Err(CallError::Arguments(
                    "`mib` and `path` are mutually exclusive.".into(),
                ));
            }
            if !mib && path.is_none() {
                return Err(CallError::Arguments(
                    "either `path` or `mib: true` is required.".into(),
                ));
            }
            let mut a = json!({});
            if let Some(p) = path {
                a["path"] = json!(p);
            }
            if mib {
                a["mib"] = json!(true);
            }
            action(name, a)
        }
        "export_oids" => {
            let o = object(name, args, &["path"])?;
            let path = required_text(o, "path")?;
            action(name, json!({ "path": path }))
        }
        "upsert_oid" => {
            let o = object(name, args, &["index", "oid", "kind", "mode", "min", "max"])?;
            let mut a = json!({});
            if let Some(v) = integer(o, "index", 0, 100000)? {
                a["index"] = json!(v);
            }
            if let Some(v) = text(o, "oid")? {
                a["oid"] = json!(v);
            }
            if a.get("index").is_none() && a.get("oid").is_none() {
                return Err(CallError::Arguments(
                    "`oid` is required when adding a new entry (no `index`).".into(),
                ));
            }
            if let Some(v) = opt_choice(o, "kind", OID_KINDS)? {
                a["kind"] = json!(v);
            }
            if let Some(v) = opt_choice(o, "mode", OID_MODES)? {
                a["mode"] = json!(v);
            }
            if let Some(v) = text(o, "min")? {
                a["min"] = json!(v);
            }
            if let Some(v) = text(o, "max")? {
                a["max"] = json!(v);
            }
            action(name, a)
        }
        "delete_oid" => {
            let o = object(name, args, &["index", "oid"])?;
            let index = integer(o, "index", 0, 100000)?;
            let oid = text(o, "oid")?;
            match (&index, &oid) {
                (None, None) => {
                    return Err(CallError::Arguments(
                        "either `index` or `oid` is required.".into(),
                    ))
                }
                (Some(_), Some(_)) => {
                    return Err(CallError::Arguments(
                        "`index` and `oid` are mutually exclusive.".into(),
                    ))
                }
                _ => {}
            }
            let mut a = json!({});
            if let Some(v) = index {
                a["index"] = json!(v);
            }
            if let Some(v) = oid {
                a["oid"] = json!(v);
            }
            action(name, a)
        }
        "clear_oids" => {
            object(name, args, &[])?;
            action(name, json!({}))
        }
        // ---------------- 持续监控（仅 Linux 无头版，只读） ----------------
        #[cfg(feature = "headless")]
        "monitor_current" => {
            let o = object(name, args, &["wait_ms"])?;
            if let Some(w) = integer(o, "wait_ms", 0, 2000)? {
                if w > 0 {
                    let _ = crate::monitor::wait_next_sample(w);
                }
            }
            Ok(crate::monitor::current_json())
        }
        #[cfg(feature = "headless")]
        "monitor_history" => {
            let o = object(name, args, &["minutes", "interval_secs", "metric"])?;
            let minutes = integer(o, "minutes", 1, 1440)?.unwrap_or(15);
            let interval_secs = integer(o, "interval_secs", 1, 3600)?.unwrap_or(5);
            let metric = choice(o, "metric", &["cpu", "mem", "disk", "net"], "cpu")?;
            Ok(crate::monitor::history_json(minutes, interval_secs, &metric))
        }
        _ => Err(CallError::Unknown),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_is_consistent() {
        let tools = list();
        assert_eq!(tools.len(), NAMES.len());
        for (t, n) in tools.iter().zip(NAMES.iter()) {
            assert_eq!(t["name"], *n);
            assert!(t["annotations"]["readOnlyHint"].is_boolean());
            // required 必须都在 properties 里
            let props = t["inputSchema"]["properties"].as_object().unwrap();
            for r in t["inputSchema"]["required"].as_array().unwrap() {
                assert!(props.contains_key(r.as_str().unwrap()));
            }
        }
        assert!(GEN_ALGOS.contains(&"rsa2048"));
        assert!(SECTIONS.contains(&"syslog"));
    }

    #[test]
    fn wrong_argument_is_told_to_the_model() {
        let err = call("list_logs", &json!({ "limit": 999 })).unwrap_err();
        assert!(matches!(err, CallError::Arguments(_)));
        let err = call("list_logs", &json!({ "bogus": 1 })).unwrap_err();
        assert!(matches!(err, CallError::Arguments(_)));
        assert!(matches!(
            call("nope", &json!({})),
            Err(CallError::Unknown)
        ));
        assert!(matches!(
            call("patch_config", &json!({ "section": "syslog" })),
            Err(CallError::Arguments(_))
        ));
        assert!(matches!(
            call("patch_config", &json!({ "section": "nope", "patch": {} })),
            Err(CallError::Arguments(_))
        ));
    }

    #[test]
    fn defaults_work_without_arguments() {
        assert!(call("list_samples", &Value::Null).is_ok());
        assert!(call("list_certs", &Value::Null).is_ok());
        assert!(call("list_logs", &json!({})).is_ok());
    }
}
