//! 模板引擎：把含 `{{变量}}` 的文本渲染为最终报文。
//!
//! 支持的内置变量：
//! - `{{ts}}`             RFC3339 本地时间
//! - `{{ts:rfc5424}}`     2024-05-01T12:00:00.123+08:00
//! - `{{ts:rfc3164}}`     May  1 12:00:00
//! - `{{ts:unix}}`        秒级时间戳
//! - `{{ts:unix_ms}}`     毫秒级时间戳
//! - `{{host}}`           主机名
//! - `{{ip}}`             当前源 IP
//! - `{{app}}` / `{{proc}}` / `{{msgid}}`
//! - `{{seq}}`            自增序号
//! - `{{body}}`           日志文件中的原始行（文件模式）
//! - `{{rand:N}}`         N 位随机数字
//! - `{{randstr:N}}`      N 位随机小写字母
//! - `{{hex:N}}`          N 位随机十六进制
//! - `{{int:a-b}}`        [a,b] 区间随机整数
//! - `{{pick:a|b|c}}`    随机取一项
//! - `{{uuid}}`
//! - `{{severity}}` / `{{facility}}` / `{{pri}}`

use chrono::{Local, Utc};
use rand::seq::SliceRandom;
use rand::Rng;

#[derive(Clone, Debug)]
pub enum Token {
    Lit(String),
    Var(String),
}

#[derive(Clone, Debug, Default)]
pub struct Template {
    pub raw: String,
    tokens: Vec<Token>,
}

impl Template {
    pub fn new(raw: &str) -> Self {
        let mut tokens = Vec::new();
        let bytes: Vec<char> = raw.chars().collect();
        let mut lit = String::new();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == '{' && i + 1 < bytes.len() && bytes[i + 1] == '{' {
                if let Some(end) = find_close(&bytes, i + 2) {
                    if !lit.is_empty() {
                        tokens.push(Token::Lit(std::mem::take(&mut lit)));
                    }
                    let expr: String = bytes[i + 2..end].iter().collect();
                    tokens.push(Token::Var(expr.trim().to_string()));
                    i = end + 2;
                    continue;
                }
            }
            lit.push(bytes[i]);
            i += 1;
        }
        if !lit.is_empty() {
            tokens.push(Token::Lit(lit));
        }
        Self {
            raw: raw.to_string(),
            tokens,
        }
    }

    /// 提取模板中出现的所有变量名（用于界面提示）
    #[allow(dead_code)]
    pub fn variables(&self) -> Vec<String> {
        self.tokens
            .iter()
            .filter_map(|t| match t {
                Token::Var(v) => Some(v.clone()),
                _ => None,
            })
            .collect()
    }

    pub fn render(&self, ctx: &RenderCtx, rng: &mut impl Rng) -> String {
        let mut out = String::with_capacity(self.raw.len() + 32);
        for t in &self.tokens {
            match t {
                Token::Lit(s) => out.push_str(s),
                Token::Var(v) => out.push_str(&eval(v, ctx, rng)),
            }
        }
        out
    }
}

fn find_close(chars: &[char], from: usize) -> Option<usize> {
    let mut i = from;
    while i + 1 < chars.len() {
        if chars[i] == '}' && chars[i + 1] == '}' {
            return Some(i);
        }
        i += 1;
    }
    None
}

pub struct RenderCtx<'a> {
    pub hostname: &'a str,
    pub ip: &'a str,
    pub app: &'a str,
    pub proc_id: &'a str,
    pub msgid: &'a str,
    pub seq: u64,
    pub severity: u8,
    pub facility: u8,
    /// 文件模式下的原始行
    pub body: Option<&'a str>,
    /// 自定义字段的当次取值，模板中用 `{{f:名称}}` 引用
    pub fields: &'a [(&'a str, &'a str)],
}

fn eval(expr: &str, ctx: &RenderCtx, rng: &mut impl Rng) -> String {
    let lower = expr.to_ascii_lowercase();
    let (name, arg) = match lower.split_once(':') {
        Some((n, a)) => (n.trim(), Some(a.trim().to_string())),
        None => (lower.trim(), None),
    };
    let raw_arg = expr.split_once(':').map(|(_, a)| a.trim().to_string());

    match name {
        "f" | "field" | "var" => {
            let key = raw_arg.as_deref().unwrap_or("");
            ctx.fields
                .iter()
                .find(|(k, _)| *k == key)
                .map(|(_, v)| (*v).to_string())
                .unwrap_or_default()
        }
        "ts" | "time" | "timestamp" => {
            let now = Local::now();
            match arg.as_deref() {
                Some("rfc5424") => now.format("%Y-%m-%dT%H:%M:%S%.3f%:z").to_string(),
                Some("rfc3164") => now.format("%b %e %H:%M:%S").to_string(),
                Some("unix") => now.timestamp().to_string(),
                Some("unix_ms") => now.timestamp_millis().to_string(),
                Some("utc") => Utc::now().format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
                // CEF / ArcSight 惯用「MMM dd yyyy HH:mm:ss」
                Some("cef") => now.format("%b %d %Y %H:%M:%S").to_string(),
                // 网络设备（华为 / H3C / Fortinet）惯用带日期不带毫秒
                Some("datetime") | Some("huawei") | Some("h3c") => {
                    now.format("%Y-%m-%d %H:%M:%S").to_string()
                }
                // PAN-OS / Squid 惯用斜杠日期
                Some("slash") | Some("panos") => now.format("%Y/%m/%d %H:%M:%S").to_string(),
                // Fortinet 把日期和时间分成两个字段
                Some("date") => now.format("%Y-%m-%d").to_string(),
                Some("time") => now.format("%H:%M:%S").to_string(),
                // 毫秒级 ISO8601（无时区），适合 ES / Loki
                Some("iso") => now.format("%Y-%m-%dT%H:%M:%S%.3f").to_string(),
                _ => now.format("%Y-%m-%d %H:%M:%S%.3f").to_string(),
            }
        }
        "host" | "hostname" => ctx.hostname.to_string(),
        "ip" | "srcip" | "src_ip" => ctx.ip.to_string(),
        "app" | "appname" => ctx.app.to_string(),
        "proc" | "procid" => ctx.proc_id.to_string(),
        "msgid" => ctx.msgid.to_string(),
        "seq" | "seqno" => ctx.seq.to_string(),
        "body" | "msg" | "message" => ctx.body.unwrap_or("").to_string(),
        "severity" | "sev" => ctx.severity.to_string(),
        "facility" => ctx.facility.to_string(),
        "pri" => {
            // facility 应为 0..=23；先 clamp 再用 u32 计算，避免 u8 溢出（debug panic / release 回绕）
            let f = ctx.facility.min(23) as u32;
            let sev = ctx.severity.min(7) as u32;
            (f * 8 + sev).to_string()
        }
        "uuid" => uuid::Uuid::new_v4().to_string(),
        "rand" => {
            let n = arg.and_then(|a| a.parse::<usize>().ok()).unwrap_or(6).clamp(1, 64);
            random_digits(rng, n)
        }
        "randstr" => {
            let n = arg.and_then(|a| a.parse::<usize>().ok()).unwrap_or(6).clamp(1, 128);
            random_alpha(rng, n)
        }
        "hex" => {
            let n = arg.and_then(|a| a.parse::<usize>().ok()).unwrap_or(8).clamp(1, 128);
            random_hex(rng, n)
        }
        "int" => {
            let a = arg.unwrap_or_default();
            let (lo, hi) = a.split_once('-').unwrap_or(("0", "100"));
            let lo: i64 = lo.trim().parse().unwrap_or(0);
            let hi: i64 = hi.trim().parse().unwrap_or(100);
            let (lo, hi) = if lo <= hi { (lo, hi) } else { (hi, lo) };
            rng.gen_range(lo..=hi).to_string()
        }
        "pick" => {
            let a = raw_arg.unwrap_or_default();
            let items: Vec<&str> = a.split('|').collect();
            items.choose(rng).copied().unwrap_or("").to_string()
        }
        _ => format!("{{{{{expr}}}}}"),
    }
}

fn random_digits(rng: &mut impl Rng, n: usize) -> String {
    let mut s = String::with_capacity(n);
    for _ in 0..n {
        s.push(char::from(b'0' + rng.gen_range(0u8..10)));
    }
    s
}

fn random_alpha(rng: &mut impl Rng, n: usize) -> String {
    let mut s = String::with_capacity(n);
    for _ in 0..n {
        s.push(char::from(b'a' + rng.gen_range(0u8..26)));
    }
    s
}

fn random_hex(rng: &mut impl Rng, n: usize) -> String {
    let digits = b"0123456789abcdef";
    let mut s = String::with_capacity(n);
    for _ in 0..n {
        s.push(char::from(digits[rng.gen_range(0usize..16)]));
    }
    s
}

/// 常用报文模板预设
///
/// `category` 只用于界面分组，不影响渲染。
pub struct Preset {
    pub category: &'static str,
    pub name: &'static str,
    pub template: &'static str,
    pub desc: &'static str,
}

/// Syslog 报文预设。
///
/// 覆盖标准协议、主流安全设备（CEF / LEEF）、网络设备厂商私有格式与常见
/// 告警引擎输出，便于直接对接 SIEM、日志平台与被仿真的设备。
pub const SYSLOG_PRESETS: &[Preset] = &[
    // ---------- 标准协议 ----------
    Preset {
        category: "标准",
        name: "RFC 5424",
        template: "<{{pri}}>1 {{ts:rfc5424}} {{host}} {{app}} {{proc}} {{msgid}} - {{body}}",
        desc: "RFC 5424 标准格式，头部含毫秒与时区，最通用",
    },
    Preset {
        category: "标准",
        name: "RFC 5424 + 结构化数据",
        template: "<{{pri}}>1 {{ts:rfc5424}} {{host}} {{app}} {{proc}} {{msgid}} [exampleSDID@32473 iut=\"{{int:0-9}}\" eventSource=\"{{app}}\" src=\"{{ip}}\"] {{body}}",
        desc: "带 SD 元素（[id 键=\"值\"]）的 RFC 5424，可携带结构化字段",
    },
    Preset {
        category: "标准",
        name: "RFC 3164",
        template: "<{{pri}}>{{ts:rfc3164}} {{host}} {{app}}[{{proc}}]: {{body}}",
        desc: "RFC 3164（BSD syslog）传统格式，老设备与多数采集器默认",
    },
    // ---------- 安全设备 ----------
    Preset {
        category: "安全设备",
        name: "CEF（ArcSight）",
        template: "<{{pri}}>{{ts:rfc3164}} {{host}} CEF:0|Security|DataSim|1.0|{{int:1000-1999}}|{{pick:Port Scan Detected|Brute Force Login|Malware Detected|Policy Violation}}|{{int:0-10}}|src={{ip}} dst=10.{{int:0-255}}.{{int:0-255}}.{{int:1-254}} spt={{int:1024-65535}} dpt={{pick:22|80|443|3389}} proto=TCP act={{pick:blocked|allowed}} cs1Label=RuleID cs1={{int:100000-999999}}",
        desc: "CEF:0 七段头 + 扩展键值对，ArcSight 与多数 SIEM 可直接解析；头部值内的 | 与 \\ 需自行转义",
    },
    Preset {
        category: "安全设备",
        name: "LEEF 2.0（QRadar）",
        template: "<{{pri}}>{{ts:rfc3164}} {{host}} LEEF:2.0|Security|DataSim|1.0|{{int:1000-1999}}|^|devTime={{ts:rfc5424}}^src={{ip}}^dst=10.{{int:0-255}}.{{int:0-255}}.{{int:1-254}}^sev={{int:1-10}}^cat={{pick:Authentication|Network|Malware}}^usrName={{pick:admin|root|guest}}",
        desc: "LEEF 2.0，第 6 段用 ^ 声明属性分隔符，IBM QRadar 原生格式",
    },
    Preset {
        category: "安全设备",
        name: "Check Point",
        template: "<{{pri}}>{{ts:rfc3164}} {{host}} CheckPoint {{int:10000-99999}} - [action:\"{{pick:Accept|Drop|Reject}}\"; ifdir:\"inbound\"; loguid:\"{0x{{hex:8}},0x{{hex:8}},0x{{hex:8}}}\"; src:\"{{ip}}\"; dst:\"10.{{int:0-255}}.{{int:0-255}}.{{int:1-254}}\"; proto:\"tcp\"; service_id:\"{{pick:http|https|ssh}}\"; ]",
        desc: "Check Point 日志导出器的方括号键值格式",
    },
    Preset {
        category: "安全设备",
        name: "防火墙事件（logfmt）",
        template: "{{ts:datetime}} {{host}} FIREWALL: src={{ip}} dst=10.{{int:0-255}}.{{int:0-255}}.{{int:1-254}} dport={{int:1-65535}} action={{pick:allow|deny|drop}} proto=TCP rule={{rand:4}}",
        desc: "含随机源 IP / 目的端口 / 动作的通用防火墙日志",
    },
    // ---------- 网络设备 ----------
    Preset {
        category: "网络设备",
        name: "Cisco IOS / ASA",
        template: "<{{pri}}>{{ts:rfc3164}} {{host}} %ASA-{{severity}}-{{rand:6}}: {{body}}",
        desc: "思科设备风格，含 %ASA-级别-事件号",
    },
    Preset {
        category: "网络设备",
        name: "华为 VRP",
        template: "<{{pri}}>{{ts:huawei}} {{host}} %%01{{pick:SHELL|IFNET|SECLOG|AAA}}/{{int:4-6}}/{{pick:LOGIN|LINK_STATE|AUTHFAIL}}(l)[{{seq}}]:{{body}}",
        desc: "华为交换机 / 路由器 VRP 格式，%%模块/级别/助记符",
    },
    Preset {
        category: "网络设备",
        name: "H3C Comware",
        template: "<{{pri}}>{{ts:h3c}} {{host}} %%10{{pick:SSH|IFNET|SECLOG}}/{{int:4-6}}/{{pick:SSH_LOGIN|LINK_UPDOWN}}(l)[{{seq}}]:{{body}}",
        desc: "H3C Comware 格式，与华为同源但模块号为 10",
    },
    Preset {
        category: "网络设备",
        name: "Palo Alto PAN-OS",
        template: "1,{{ts:panos}},001801000001,TRAFFIC,end,{{ts:panos}},{{ip}},10.{{int:0-255}}.{{int:0-255}}.{{int:1-254}},0,0,{{int:1024-65535}},{{pick:80|443|22}},allow,vsys1,trust,untrust,ethernet1/1,ethernet1/2,{{ts:panos}},{{int:1000-99999}},1,{{int:200-90000}},{{int:100-9000}},0x0,tcp,allow",
        desc: "PAN-OS TRAFFIC 日志的 CSV 格式（字段已精简）",
    },
    Preset {
        category: "网络设备",
        name: "Fortinet FortiGate",
        template: "date={{ts:date}} time={{ts:time}} devname=\"{{host}}\" devid=\"FG{{hex:10}}\" logid=\"{{int:1000000000-9999999999}}\" type=\"{{pick:traffic|event|utm}}\" subtype=\"{{pick:forward|allowed|webfilter}}\" level=\"{{pick:notice|warning|alert}}\" vd=\"root\" srcip={{ip}} srcport={{int:1024-65535}} dstip=10.{{int:0-255}}.{{int:0-255}}.{{int:1-254}} dstport={{pick:22|80|443}} action=\"{{pick:accept|deny|drop}}\" policyid={{int:1-999}}",
        desc: "FortiGate key=value 格式，date 与 time 分两个字段",
    },
    Preset {
        category: "网络设备",
        name: "F5 BIG-IP",
        template: "<{{pri}}>{{ts:rfc3164}} {{host}} tmm[{{int:1000-9999}}]: {{int:10000000-99999999}}:{{int:1-9}}: /Common/vs_{{pick:web|api|db}}: {{body}}",
        desc: "BIG-IP LTM 日志，含 tmm 进程号与消息 ID",
    },
    // ---------- 安全告警 ----------
    Preset {
        category: "安全告警",
        name: "Snort / Suricata alert",
        template: "[**] [{{int:1-3}}:{{int:1000000-1999999}}:{{int:0-9}}] {{pick:ET SCAN Port Scan Detected|ET POLICY Suspicious Inbound|GPL ATTACK_RESPONSE}} [**] [Classification: {{pick:Attempted Information Leak|Web Application Attack|Potentially Bad Traffic}}] [Priority: {{int:1-3}}] {TCP} {{ip}}:{{int:1024-65535}} -> 10.{{int:0-255}}.{{int:0-255}}.{{int:1-254}}:{{pick:80|443|22}}",
        desc: "Snort fast 告警格式，多数 IDS 采集器可识别",
    },
    Preset {
        category: "安全告警",
        name: "Suricata EVE JSON",
        template: r#"{"timestamp":"{{ts:utc}}","flow_id":{{int:100000-999999}},"event_type":"alert","src_ip":"{{ip}}","src_port":{{int:1024-65535}},"dest_ip":"10.{{int:0-255}}.{{int:0-255}}.{{int:1-254}}","dest_port":{{pick:80|443|22}},"proto":"TCP","alert":{"action":"allowed","gid":1,"signature_id":{{int:1000000-1999999}},"rev":{{int:1-9}},"signature":"{{pick:ET SCAN Port Scan|ET POLICY Suspicious}}","severity":{{int:1-3}}}}"#,
        desc: "Suricata eve.json 的 alert 事件，字段与官方输出对齐",
    },
    Preset {
        category: "安全告警",
        name: "Zeek conn.log",
        template: "{{ts:unix_ms}}\tC{{randstr:8}}\t{{ip}}\t{{int:1024-65535}}\t10.{{int:0-255}}.{{int:0-255}}.{{int:1-254}}\t{{pick:80|443|22}}\ttcp\thttp\t-\t-\t-\t0.000000\t{{int:100-9000}}\t{{int:100-90000}}\tSF\t-\t-\t-\t-\t-",
        desc: "Zeek（原 Bro）conn.log 的 TSV 格式，字段用制表符分隔",
    },
    // ---------- 主机与终端 ----------
    Preset {
        category: "主机与终端",
        name: "Windows（Snare）",
        template: "<{{pri}}>{{ts:rfc3164}} {{host}} MSWinEventLog\t1\tSecurity\t{{int:1000-99999}}\t{{ts:rfc3164}}\t{{pick:4624|4625|4688|4672}}\tMicrosoft-Windows-Security-Auditing\t{{pick:admin|SYSTEM}}\tN/A\t{{pick:Success|Failure}}\t{{body}}",
        desc: "Snare Agent 转发 Windows 安全日志的制表符分隔格式",
    },
    // ---------- 日志平台 ----------
    Preset {
        category: "日志平台",
        name: "JSON 结构化",
        template: r#"{"ts":"{{ts:rfc5424}}","host":"{{host}}","src":"{{ip}}","app":"{{app}}","sev":{{severity}},"seq":{{seq}},"msg":"{{body}}"}"#,
        desc: "扁平 JSON，便于 ES / Loki / ClickHouse 直接入库",
    },
    Preset {
        category: "日志平台",
        name: "logfmt 键值对",
        template: "ts={{ts:rfc5424}} host={{host}} app={{app}} src={{ip}} sev={{severity}} seq={{seq}} msg=\"{{body}}\"",
        desc: "logfmt 风格，人类可读且易解析，Vector / Loki 支持良好",
    },
    // ---------- 与 Kafka 样本对齐（Kafka 独有，补成带 Syslog 头的形式） ----------
    Preset {
        category: "应用日志",
        name: "纯文本（带 Syslog 头）",
        template: "<{{pri}}>{{ts:rfc3164}} {{host}} {{app}}: {{body}}",
        desc: "与 Kafka「纯文本」同一内容，套上 RFC 3164 头",
    },
    Preset {
        category: "应用日志",
        name: "Web 访问日志（JSON）",
        template: r#"<{{pri}}>{{ts:rfc3164}} {{host}} {"ts":"{{ts:unix_ms}}","client":"{{ip}}","method":"{{pick:GET|POST|PUT|DELETE}}","uri":"/api/v1/{{randstr:6}}","status":{{pick:200|200|200|301|403|500}},"rt":{{int:1-900}}}"#,
        desc: "与 Kafka「Web 访问日志」同一 JSON 体，前面挂 syslog 头",
    },
    Preset {
        category: "应用日志",
        name: "Nginx combined",
        template: "<{{pri}}>{{ts:rfc3164}} {{host}} {{ip}} - - [{{ts:slash}}] \"{{pick:GET|POST}} /{{randstr:6}} HTTP/1.1\" {{pick:200|200|304|403|500}} {{int:100-90000}} \"-\" \"{{pick:Mozilla/5.0|curl/8.0|python-requests/2.31}}\"",
        desc: "与 Kafka「Nginx combined」同一行内容，套上 syslog 头",
    },
    // ---------- 国内厂商 ----------
    Preset {
        category: "国内厂商",
        name: "深信服 AF（下一代防火墙）",
        template: "<{{pri}}>{{ts:rfc3164}} {{host}} AF: type=traffic src={{ip}} dst=10.{{int:0-255}}.{{int:0-255}}.{{int:1-254}} sport={{int:1024-65535}} dport={{pick:80|443|22}} proto=TCP action={{pick:accept|deny|drop}} rule={{pick:允许访问|拒绝访问}} app={{pick:HTTP|HTTPS|SSH}} user={{pick:zhangsan|lisi|admin}}",
        desc: "深信服 AF 的流量日志，KV 形式，规则名常为中文",
    },
    Preset {
        category: "国内厂商",
        name: "深信服 AC（上网行为管理）",
        template: "<{{pri}}>{{ts:rfc3164}} {{host}} AC: user={{pick:zhangsan|lisi}} ip={{ip}} dst=10.{{int:0-255}}.{{int:0-255}}.{{int:1-254}} url={{pick:www.example.com|www.baidu.com|www.qq.com}} category={{pick:新闻资讯|购物|游戏|社交}} action={{pick:允许|拒绝}} bytes={{int:100-900000}}",
        desc: "深信服 AC 上网行为管理，含用户、URL 分类与放行动作",
    },
    Preset {
        category: "国内厂商",
        name: "绿盟 NF / IPS",
        template: "<{{pri}}>{{ts:rfc3164}} {{host}} NSFOCUS|{{ts:datetime}}|{{pick:WEB-ATTACK|SCAN|BRUTE-FORCE}}|{{ip}}|10.{{int:0-255}}.{{int:0-255}}.{{int:1-254}}|{{pick:80|443}}|{{pick:高危|中危|低危}}|{{pick:SQL注入攻击|端口扫描|暴力破解}}|{{int:1-9999}}",
        desc: "绿盟 NF/IPS 竖线分隔告警，级别与事件名用中文",
    },
    Preset {
        category: "国内厂商",
        name: "天融信 Topsec",
        template: "<{{pri}}>{{ts:rfc3164}} {{host}} Topsec: time=\"{{ts:datetime}}\" devname=\"Topsec-FW\" src={{ip}} dst=10.{{int:0-255}}.{{int:0-255}}.{{int:1-254}} sport={{int:1024-65535}} dport={{pick:80|443|22}} proto=TCP action={{pick:permit|deny}} msg=\"{{pick:端口扫描|恶意代码|非法访问}}\"",
        desc: "天融信防火墙日志，KV 带引号，msg 为中文事件名",
    },
    Preset {
        category: "国内厂商",
        name: "启明星辰 天清汉马 USG",
        template: "<{{pri}}>{{ts:rfc3164}} {{host}} USG: %{{pick:THREAT|TRAFFIC}}-{{int:1-6}}-{{int:100000-999999}}: src={{ip}} dst=10.{{int:0-255}}.{{int:0-255}}.{{int:1-254}} sport={{int:1024-65535}} dport={{pick:80|443}} proto=TCP action={{pick:allow|deny}} threat={{pick:扫描探测|暴力破解|Web攻击}}",
        desc: "启明星辰天清汉马 USG，%类别-级别-事件号 后接 KV",
    },
    Preset {
        category: "国内厂商",
        name: "山石网科 Hillstone",
        template: "<{{pri}}>{{ts:rfc3164}} {{host}} Hillstone: type=traffic src={{ip}} dst=10.{{int:0-255}}.{{int:0-255}}.{{int:1-254}} sport={{int:1024-65535}} dport={{pick:80|443|22}} proto=6 action={{pick:allow|deny}} policy={{pick:trust-to-untrust|inside-to-dmz}} app={{pick:HTTP|SSH}}",
        desc: "山石网科 StoneOS 流量日志，proto 用数字、带策略名",
    },
    Preset {
        category: "国内厂商",
        name: "安恒 明御 WAF",
        template: "<{{pri}}>{{ts:rfc3164}} {{host}} DBAPPWAF: [{{ts:datetime}}] [{{pick:high|medium|low}}] {{pick:SQL注入|XSS跨站|命令执行|文件包含}} src={{ip}} url=\"{{pick:/login|/api/user|/admin}}\" action={{pick:block|alert}} rule_id={{int:10000-99999}}",
        desc: "安恒明御 WAF 告警，方括号级别加 KV",
    },
    Preset {
        category: "国内厂商",
        name: "奇安信 天眼（JSON）",
        template: r#"<{{pri}}>{{ts:rfc3164}} {{host}} {"time":"{{ts:rfc5424}}","vendor":"qianxin","product":"tianyan","src_ip":"{{ip}}","dst_ip":"10.{{int:0-255}}.{{int:0-255}}.{{int:1-254}}","threat":"{{pick:木马通信|漏洞利用|WebShell}}","level":"{{pick:high|medium|low}}","action":"{{pick:block|alert}}"}"#,
        desc: "奇安信天眼 NGSOC 的 JSON 告警，字段名对照其开放接口",
    },
];

/// Kafka 消息体预设。与 Syslog 共用同一套变量语法，但不含 Syslog 头部。
pub const KAFKA_PRESETS: &[Preset] = &[
    Preset {
        category: "安全设备",
        name: "CEF（纯格式）",
        template: "CEF:0|Security|DataSim|1.0|{{int:1000-1999}}|{{pick:Port Scan Detected|Brute Force Login|Malware Detected}}|{{int:0-10}}|src={{ip}} dst=10.{{int:0-255}}.{{int:0-255}}.{{int:1-254}} spt={{int:1024-65535}} dpt={{pick:22|80|443}} proto=TCP act={{pick:blocked|allowed}}",
        desc: "不含 Syslog 头的 CEF，消息体可直接投递给 SIEM",
    },
    Preset {
        category: "安全设备",
        name: "LEEF 2.0（纯格式）",
        template: "LEEF:2.0|Security|DataSim|1.0|{{int:1000-1999}}|^|devTime={{ts:rfc5424}}^src={{ip}}^sev={{int:1-10}}^cat={{pick:Authentication|Network|Malware}}",
        desc: "不含 Syslog 头的 LEEF 2.0",
    },
    Preset {
        category: "安全告警",
        name: "Suricata EVE JSON",
        template: r#"{"timestamp":"{{ts:utc}}","event_type":"alert","src_ip":"{{ip}}","src_port":{{int:1024-65535}},"dest_ip":"10.{{int:0-255}}.{{int:0-255}}.{{int:1-254}}","dest_port":{{pick:80|443|22}},"proto":"TCP","alert":{"signature_id":{{int:1000000-1999999}},"signature":"{{pick:ET SCAN Port Scan|ET POLICY Suspicious}}","severity":{{int:1-3}}}}"#,
        desc: "Suricata alert 事件，与官方 eve.json 字段一致",
    },
    Preset {
        category: "通用",
        name: "JSON 事件",
        template: r#"{"event_id":"{{uuid}}","ts":"{{ts:rfc5424}}","host":"{{host}}","src_ip":"{{ip}}","type":"{{pick:login|access|scan|malware}}","level":{{severity}},"seq":{{seq}}}"#,
        desc: "通用安全事件 JSON",
    },
    Preset {
        category: "通用",
        name: "纯文本",
        template: "{{ts}} {{host}} {{app}} {{body}}",
        desc: "简单文本行",
    },
    Preset {
        category: "通用",
        name: "logfmt",
        template: "ts={{ts:rfc5424}} level={{pick:info|warn|error}} service={{app}} src={{ip}} msg=\"{{body}}\" trace_id={{hex:16}}",
        desc: "logfmt 键值对，带 trace_id 便于链路关联",
    },
    Preset {
        category: "应用日志",
        name: "Web 访问日志",
        template: r#"{"ts":"{{ts:unix_ms}}","client":"{{ip}}","method":"{{pick:GET|POST|PUT|DELETE}}","uri":"/api/v1/{{randstr:6}}","status":{{pick:200|200|200|301|403|500}},"rt":{{int:1-900}}}"#,
        desc: "Web API 访问日志 JSON",
    },
    Preset {
        category: "应用日志",
        name: "Nginx combined",
        template: "\"{{ip}} - - [{{ts:slash}}] \"{{pick:GET|POST}} /{{randstr:6}} HTTP/1.1\" {{pick:200|200|304|403|500}} {{int:100-90000}} \"-\" \"{{pick:Mozilla/5.0|curl/8.0|python-requests/2.31}}\"",
        desc: "Apache / Nginx combined 访问日志格式",
    },
    // ---------- 与 Syslog 样本对齐（Syslog 独有，去掉 <PRI> 与 host 前缀） ----------
    Preset {
        category: "安全设备",
        name: "Check Point",
        template: "CheckPoint {{int:10000-99999}} - [action:\"{{pick:Accept|Drop|Reject}}\"; ifdir:\"inbound\"; loguid:\"{0x{{hex:8}},0x{{hex:8}},0x{{hex:8}}}\"; src:\"{{ip}}\"; dst:\"10.{{int:0-255}}.{{int:0-255}}.{{int:1-254}}\"; proto:\"tcp\"; service_id:\"{{pick:http|https|ssh}}\"; ]",
        desc: "Check Point 导出器的方括号键值格式，不含 syslog 头",
    },
    Preset {
        category: "安全设备",
        name: "防火墙事件（logfmt）",
        template: "{{ts:datetime}} FIREWALL: src={{ip}} dst=10.{{int:0-255}}.{{int:0-255}}.{{int:1-254}} dport={{int:1-65535}} action={{pick:allow|deny|drop}} proto=TCP rule={{rand:4}}",
        desc: "通用防火墙日志，保留时间戳、去掉主机名",
    },
    Preset {
        category: "网络设备",
        name: "Cisco IOS / ASA",
        template: "%ASA-{{severity}}-{{rand:6}}: {{body}}",
        desc: "思科 %ASA-级别-事件号 风格的消息体",
    },
    Preset {
        category: "网络设备",
        name: "华为 VRP",
        template: "%%01{{pick:SHELL|IFNET|SECLOG|AAA}}/{{int:4-6}}/{{pick:LOGIN|LINK_STATE|AUTHFAIL}}(l)[{{seq}}]:{{body}}",
        desc: "华为 VRP 的 %%模块/级别/助记符，不含 syslog 头",
    },
    Preset {
        category: "网络设备",
        name: "H3C Comware",
        template: "%%10{{pick:SSH|IFNET|SECLOG}}/{{int:4-6}}/{{pick:SSH_LOGIN|LINK_UPDOWN}}(l)[{{seq}}]:{{body}}",
        desc: "H3C Comware，模块号 10，不含 syslog 头",
    },
    Preset {
        category: "网络设备",
        name: "Palo Alto PAN-OS",
        template: "1,{{ts:panos}},001801000001,TRAFFIC,end,{{ts:panos}},{{ip}},10.{{int:0-255}}.{{int:0-255}}.{{int:1-254}},0,0,{{int:1024-65535}},{{pick:80|443|22}},allow,vsys1,trust,untrust,ethernet1/1,ethernet1/2,{{ts:panos}},{{int:1000-99999}},1,{{int:200-90000}},{{int:100-9000}},0x0,tcp,allow",
        desc: "PAN-OS TRAFFIC 的 CSV 行，本身不带 syslog 头",
    },
    Preset {
        category: "网络设备",
        name: "Fortinet FortiGate",
        template: "date={{ts:date}} time={{ts:time}} devname=\"{{host}}\" devid=\"FG{{hex:10}}\" logid=\"{{int:1000000000-9999999999}}\" type=\"{{pick:traffic|event|utm}}\" subtype=\"{{pick:forward|allowed|webfilter}}\" level=\"{{pick:notice|warning|alert}}\" vd=\"root\" srcip={{ip}} srcport={{int:1024-65535}} dstip=10.{{int:0-255}}.{{int:0-255}}.{{int:1-254}} dstport={{pick:22|80|443}} action=\"{{pick:accept|deny|drop}}\" policyid={{int:1-999}}",
        desc: "FortiGate key=value，date 与 time 分列",
    },
    Preset {
        category: "网络设备",
        name: "F5 BIG-IP",
        template: "tmm[{{int:1000-9999}}]: {{int:10000000-99999999}}:{{int:1-9}}: /Common/vs_{{pick:web|api|db}}: {{body}}",
        desc: "BIG-IP LTM 日志体，含 tmm 进程号与消息 ID",
    },
    Preset {
        category: "安全告警",
        name: "Snort / Suricata alert",
        template: "[**] [{{int:1-3}}:{{int:1000000-1999999}}:{{int:0-9}}] {{pick:ET SCAN Port Scan Detected|ET POLICY Suspicious Inbound|GPL ATTACK_RESPONSE}} [**] [Classification: {{pick:Attempted Information Leak|Web Application Attack|Potentially Bad Traffic}}] [Priority: {{int:1-3}}] {TCP} {{ip}}:{{int:1024-65535}} -> 10.{{int:0-255}}.{{int:0-255}}.{{int:1-254}}:{{pick:80|443|22}}",
        desc: "Snort fast 告警格式，本身不带 syslog 头",
    },
    Preset {
        category: "安全告警",
        name: "Zeek conn.log",
        template: "{{ts:unix_ms}}\tC{{randstr:8}}\t{{ip}}\t{{int:1024-65535}}\t10.{{int:0-255}}.{{int:0-255}}.{{int:1-254}}\t{{pick:80|443|22}}\ttcp\thttp\t-\t-\t-\t0.000000\t{{int:100-9000}}\t{{int:100-90000}}\tSF\t-\t-\t-\t-\t-",
        desc: "Zeek conn.log 的 TSV 行，字段用制表符分隔",
    },
    Preset {
        category: "主机与终端",
        name: "Windows（Snare）",
        template: "MSWinEventLog\t1\tSecurity\t{{int:1000-99999}}\t{{ts:rfc3164}}\t{{pick:4624|4625|4688|4672}}\tMicrosoft-Windows-Security-Auditing\t{{pick:admin|SYSTEM}}\tN/A\t{{pick:Success|Failure}}\t{{body}}",
        desc: "Snare 转发的 Windows 安全日志，制表符分隔",
    },
    // ---------- 国内厂商（与 Syslog 同一套，去掉 <PRI> 与 host） ----------
    Preset {
        category: "国内厂商",
        name: "深信服 AF（下一代防火墙）",
        template: "{{ts:datetime}} AF: type=traffic src={{ip}} dst=10.{{int:0-255}}.{{int:0-255}}.{{int:1-254}} sport={{int:1024-65535}} dport={{pick:80|443|22}} proto=TCP action={{pick:accept|deny|drop}} rule={{pick:允许访问|拒绝访问}} app={{pick:HTTP|HTTPS|SSH}} user={{pick:zhangsan|lisi|admin}}",
        desc: "深信服 AF 流量日志的 KV 消息体",
    },
    Preset {
        category: "国内厂商",
        name: "深信服 AC（上网行为管理）",
        template: "{{ts:datetime}} AC: user={{pick:zhangsan|lisi}} ip={{ip}} dst=10.{{int:0-255}}.{{int:0-255}}.{{int:1-254}} url={{pick:www.example.com|www.baidu.com|www.qq.com}} category={{pick:新闻资讯|购物|游戏|社交}} action={{pick:允许|拒绝}} bytes={{int:100-900000}}",
        desc: "深信服 AC 上网行为管理日志体",
    },
    Preset {
        category: "国内厂商",
        name: "绿盟 NF / IPS",
        template: "NSFOCUS|{{ts:datetime}}|{{pick:WEB-ATTACK|SCAN|BRUTE-FORCE}}|{{ip}}|10.{{int:0-255}}.{{int:0-255}}.{{int:1-254}}|{{pick:80|443}}|{{pick:高危|中危|低危}}|{{pick:SQL注入攻击|端口扫描|暴力破解}}|{{int:1-9999}}",
        desc: "绿盟 NF/IPS 竖线分隔告警体，不含 syslog 头",
    },
    Preset {
        category: "国内厂商",
        name: "天融信 Topsec",
        template: "Topsec: time=\"{{ts:datetime}}\" devname=\"Topsec-FW\" src={{ip}} dst=10.{{int:0-255}}.{{int:0-255}}.{{int:1-254}} sport={{int:1024-65535}} dport={{pick:80|443|22}} proto=TCP action={{pick:permit|deny}} msg=\"{{pick:端口扫描|恶意代码|非法访问}}\"",
        desc: "天融信防火墙 KV 日志体",
    },
    Preset {
        category: "国内厂商",
        name: "启明星辰 天清汉马 USG",
        template: "USG: %{{pick:THREAT|TRAFFIC}}-{{int:1-6}}-{{int:100000-999999}}: src={{ip}} dst=10.{{int:0-255}}.{{int:0-255}}.{{int:1-254}} sport={{int:1024-65535}} dport={{pick:80|443}} proto=TCP action={{pick:allow|deny}} threat={{pick:扫描探测|暴力破解|Web攻击}}",
        desc: "启明星辰 USG 的 %类别-级别-事件号 格式",
    },
    Preset {
        category: "国内厂商",
        name: "山石网科 Hillstone",
        template: "Hillstone: type=traffic src={{ip}} dst=10.{{int:0-255}}.{{int:0-255}}.{{int:1-254}} sport={{int:1024-65535}} dport={{pick:80|443|22}} proto=6 action={{pick:allow|deny}} policy={{pick:trust-to-untrust|inside-to-dmz}} app={{pick:HTTP|SSH}}",
        desc: "山石网科 StoneOS 流量日志体",
    },
    Preset {
        category: "国内厂商",
        name: "安恒 明御 WAF",
        template: "DBAPPWAF: [{{ts:datetime}}] [{{pick:high|medium|low}}] {{pick:SQL注入|XSS跨站|命令执行|文件包含}} src={{ip}} url=\"{{pick:/login|/api/user|/admin}}\" action={{pick:block|alert}} rule_id={{int:10000-99999}}",
        desc: "安恒明御 WAF 告警体，方括号级别",
    },
    Preset {
        category: "国内厂商",
        name: "奇安信 天眼（JSON）",
        template: r#"{"time":"{{ts:rfc5424}}","vendor":"qianxin","product":"tianyan","src_ip":"{{ip}}","dst_ip":"10.{{int:0-255}}.{{int:0-255}}.{{int:1-254}}","threat":"{{pick:木马通信|漏洞利用|WebShell}}","level":"{{pick:high|medium|low}}","action":"{{pick:block|alert}}"}"#,
        desc: "奇安信天眼 NGSOC 的 JSON 告警体",
    },
];
#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::StdRng;
    use rand::SeedableRng;
    fn ctx<'a>() -> RenderCtx<'a> {
        RenderCtx {
            hostname: "host-01",
            ip: "10.0.0.5",
            app: "sshd",
            proc_id: "4242",
            msgid: "SIM",
            seq: 7,
            severity: 2,
            facility: 4,
            body: Some("login failed"),
            fields: &[("user", "root"), ("Name", "KeepCase")],
        }
    }
    fn render(tpl: &str, seed: u64) -> String {
        let mut rng = StdRng::seed_from_u64(seed);
        Template::new(tpl).render(&ctx(), &mut rng)
    }
    #[test]
    fn template_parses_literals_and_variables() {
        let t = Template::new("a {{ host }} b {{seq}}");
        assert_eq!(t.variables(), vec!["host".to_string(), "seq".to_string()]);
        assert_eq!(render("a {{ host }} b {{seq}}", 0), "a host-01 b 7");
    }
    #[test]
    fn unclosed_braces_stay_literal() {
        assert_eq!(render("x {{host y", 0), "x {{host y");
        assert_eq!(render("single { brace } ok", 0), "single { brace } ok");
    }
    #[test]
    fn renders_builtin_fields() {
        assert_eq!(
            render("<{{pri}}> {{host}} {{ip}} {{app}} {{proc}} {{msgid}} {{seq}} {{severity}} {{facility}} {{body}}", 0),
            "<34> host-01 10.0.0.5 sshd 4242 SIM 7 2 4 login failed"
        );
        // 别名：hostname / src_ip / appname / procid，以及大小写不敏感的内置变量名
        assert_eq!(render("{{HOSTNAME}} {{src_ip}} {{appname}} {{procid}}", 0), "host-01 10.0.0.5 sshd 4242");
    }
    #[test]
    fn pri_clamps_out_of_range_values() {
        let mut c = ctx();
        c.facility = 24;
        c.severity = 255;
        let mut rng = StdRng::seed_from_u64(1);
        assert_eq!(Template::new("{{pri}}").render(&c, &mut rng), "191");
    }
    #[test]
    fn custom_fields_are_exact_key_lookup() {
        assert_eq!(
            render("u={{f:user}} n={{field:Name}} miss={{f:missing}}", 0),
            "u=root n=KeepCase miss="
        );
        // 字段名大小写敏感：f:name 与 f:Name 不同
        assert_eq!(render("{{f:name}}", 0), "");
        assert_eq!(render("{{var:Name}}", 0), "KeepCase");
    }
    #[test]
    fn unknown_variable_is_left_verbatim() {
        assert_eq!(render("{{unknown}} {{Foo}}", 0), "{{unknown}} {{Foo}}");
    }
    #[test]
    fn random_variables_respect_length_and_charset() {
        let out = render("{{rand:8}}|{{randstr:12}}|{{hex:16}}|{{uuid}}", 42);
        let parts: Vec<&str> = out.split('|').collect();
        assert_eq!(parts[0].len(), 8);
        assert!(parts[0].bytes().all(|b| b.is_ascii_digit()));
        assert_eq!(parts[1].len(), 12);
        assert!(parts[1].bytes().all(|b| b.is_ascii_lowercase()));
        assert_eq!(parts[2].len(), 16);
        assert!(parts[2]
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
        assert_eq!(parts[3].len(), 36);
        assert_eq!(parts[3].matches('-').count(), 4);
        // 默认值：rand 6 位、randstr 6 位、hex 8 位
        let out = render("{{rand}}|{{randstr}}|{{hex}}", 1);
        let lens: Vec<usize> = out.split('|').map(str::len).collect();
        assert_eq!(lens, vec![6, 6, 8]);
    }
    #[test]
    fn random_variables_clamp_extremes() {
        let out = render("{{rand:999}}|{{randstr:999}}|{{hex:0}}", 3);
        let lens: Vec<usize> = out.split('|').map(str::len).collect();
        assert_eq!(lens, vec![64, 128, 1]);
    }
    #[test]
    fn int_stays_in_range_and_accepts_reversed_bounds() {
        for seed in 0..64 {
            let v: i64 = render("{{int:10-20}}", seed).parse().unwrap();
            assert!((10..=20).contains(&v), "seed {seed}: {v}");
            let v: i64 = render("{{int:20-10}}", seed).parse().unwrap();
            assert!((10..=20).contains(&v), "seed {seed}: {v}");
        }
    }
    #[test]
    fn pick_preserves_case_and_selects_from_list() {
        for seed in 0..64 {
            let v = render("{{pick:Allow|Deny|其它}}", seed);
            assert!(
                matches!(v.as_str(), "Allow" | "Deny" | "其它"),
                "seed {seed}: {v}"
            );
        }
    }
    #[test]
    fn timestamp_formats_have_expected_shape() {
        let out = render(
            "{{ts:unix}}|{{ts:unix_ms}}|{{ts:rfc5424}}|{{ts:rfc3164}}|{{ts:datetime}}|{{ts:slash}}|{{ts:date}}|{{ts:time}}|{{ts:iso}}|{{ts:utc}}|{{ts:cef}}",
            0,
        );
        let p: Vec<&str> = out.split('|').collect();
        assert!(p[0].parse::<i64>().unwrap() > 1_000_000_000);
        assert!(p[1].parse::<i64>().unwrap() > 1_000_000_000_000);
        assert_eq!(p[2].len(), 29);
        assert!(p[2].contains('T'));
        assert_eq!(p[3].len(), 15);
        assert_eq!(p[4].len(), 19);
        assert_eq!(p[5].len(), 19);
        assert_eq!(p[6].len(), 10);
        assert!(p[6].contains('-'));
        assert_eq!(p[7].len(), 8);
        assert_eq!(p[8].len(), 23);
        assert_eq!(p[9].len(), 24);
        assert!(p[9].ends_with('Z'));
        assert_eq!(p[10].len(), 20);
        assert!(p[10].contains(':'));
        // 未带参数与未知参数走默认格式
        assert_eq!(render("{{ts}}", 0).len(), 23);
        assert_eq!(render("{{ts:weird}}", 0).len(), 23);
    }
    #[test]
    fn seeded_render_is_deterministic() {
        let tpl = "{{rand:10}}|{{pick:a|b|c|d}}|{{int:1-1000}}";
        assert_eq!(render(tpl, 7), render(tpl, 7));
    }
    #[test]
    fn all_presets_render_without_unresolved_variables() {
        let mut rng = StdRng::seed_from_u64(2026);
        for p in SYSLOG_PRESETS.iter().chain(KAFKA_PRESETS.iter()) {
            let out = Template::new(p.template).render(&ctx(), &mut rng);
            assert!(!out.is_empty(), "preset {} rendered empty", p.name);
            // JSON 类模板本身带有嵌套对象的 `}}` 闭合，不能把 `}}` 当作未解析标记；
            // 未知变量会按 `{{expr}}` 原样保留，检查 `{{` 即可覆盖。
            assert!(
                !out.contains("{{"),
                "preset {} left unresolved variable: {out}",
                p.name
            );
        }
    }
}
