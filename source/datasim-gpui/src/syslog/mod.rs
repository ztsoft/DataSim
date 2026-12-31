//! Syslog 模拟发送：UDP / TCP / TLS，支持速率控制、源 IP 绑定、文件回放。

pub mod sender;
pub mod tlsutil;

use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::core::stats::Stats;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Transport {
    Udp,
    Tcp,
    Tls,
    /// 国密 TLCP（GB/T 38636-2020），SM2 双证书 + SM4 + SM3
    Tlcp,
}

impl Transport {
    pub fn label(&self) -> &'static str {
        match self {
            Transport::Udp => "UDP",
            Transport::Tcp => "TCP",
            Transport::Tls => "TLS (TCP)",
            Transport::Tlcp => "TLCP（国密，TCP）",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Framing {
    /// 换行分隔（RFC6587 non-transparent framing）
    Newline,
    /// 八位组计数（RFC6587 octet-counting）
    OctetCounting,
}

impl Framing {
    pub fn label(&self) -> &'static str {
        match self {
            Framing::Newline => "换行分隔",
            Framing::OctetCounting => "八位组计数 (RFC6587)",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TlsConfig {
    /// 引用的证书库条目 ID
    pub cert_id: Option<String>,
    /// TLCP 加密证书条目 ID（双证书中的加密证书，用于双向认证）
    pub enc_cert_id: Option<String>,
    /// TLCP 服务端签名公钥（PEM），当不使用 CA 校验时预置
    pub tlcp_server_pubkey: String,
    /// SM2 用户标识（distid），默认 1234567812345678
    pub distid: String,
    /// 是否校验服务端证书
    pub verify_server: bool,
    /// 是否启用客户端证书（双向认证）
    pub client_auth: bool,
    /// SNI / 证书中的服务端名称，留空则用目标 IP
    pub server_name: String,
    /// "1.2" 或 "1.3"
    pub min_version: String,
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            cert_id: None,
            enc_cert_id: None,
            tlcp_server_pubkey: String::new(),
            distid: "1234567812345678".into(),
            verify_server: false,
            client_auth: false,
            server_name: String::new(),
            min_version: "1.2".into(),
        }
    }
}

pub use crate::core::generator::BodySource;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SyslogConfig {
    pub transport: Transport,
    pub target_ip: String,
    pub target_port: u16,
    /// 源地址绑定，0.0.0.0 表示由系统决定
    pub source_ip: String,
    /// 每秒发送条数
    pub eps: f64,
    /// TCP/TLS 并发连接数
    pub connections: usize,
    /// 补齐字节数：在 `frame()` 中把报文补到该字节数（不含帧头，0 = 不填充）；
    /// UDP 会按帧格式扣除 Newline / OctetCounting 帧头空间（最大补到 65506 / 65501），保证数据报不超过 65507 字节
    pub pad_to: usize,
    /// 持续时间（秒），0 表示不限
    pub duration_secs: u64,
    /// 总条数上限，0 表示不限
    pub total_limit: u64,

    pub template: String,
    pub hostname: String,
    pub app: String,
    pub proc_id: String,
    pub msgid: String,
    /// 0-7，255 表示每条随机
    pub severity: u8,
    pub facility: u8,

    pub body_source: BodySource,
    pub log_file: Option<String>,
    pub file_loop: bool,
    /// 报文输出编码（RFC 5424 建议 UTF-8，国内设备常用 GBK）
    #[serde(default)]
    pub encoding: crate::core::encoding::TextEncoding,
    /// 导入日志文件的源编码；None = 自动探测
    #[serde(default)]
    pub file_encoding: Option<crate::core::encoding::TextEncoding>,
    /// 自定义字段：模板用 {{f:名称}}，文件模式还会就地改写日志行中的同名字段
    #[serde(default)]
    pub fields: Vec<crate::core::fields::FieldSpec>,
    pub file_shuffle: bool,

    pub framing: Framing,
    pub tls: TlsConfig,
}

impl Default for SyslogConfig {
    fn default() -> Self {
        Self {
            transport: Transport::Udp,
            target_ip: "127.0.0.1".into(),
            target_port: 514,
            source_ip: "0.0.0.0".into(),
            eps: 100.0,
            connections: 1,
            pad_to: 0,
            duration_secs: 0,
            total_limit: 0,
            template: "<{{pri}}>1 {{ts:rfc5424}} {{host}} {{app}} {{proc}} {{msgid}} - {{body}}".into(),
            hostname: "sim-host-01".into(),
            app: "sshd".into(),
            proc_id: "{{rand:5}}".into(),
            msgid: "SIM".into(),
            severity: 255,
            facility: 4,
            body_source: BodySource::Builtin,
            log_file: None,
            file_loop: true,
            encoding: crate::core::encoding::TextEncoding::Utf8,
            file_encoding: None,
            fields: Vec::new(),
            file_shuffle: false,
            framing: Framing::Newline,
            tls: TlsConfig::default(),
        }
    }
}

pub struct SyslogHandle {
    pub cancel: Arc<AtomicBool>,
    pub stats: Arc<Stats>,
    #[allow(dead_code)]
    pub transport: Transport,
    /// 任务是否还活着（文件发完且未循环 / 出错退出时置 false，界面据此恢复「开始发送」）
    pub alive: Arc<AtomicBool>,
}

impl SyslogHandle {
    pub fn stop(&self) {
        self.cancel
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }
    pub fn is_running(&self) -> bool {
        !self.cancel.load(std::sync::atomic::Ordering::Relaxed)
            && self.alive.load(std::sync::atomic::Ordering::Relaxed)
    }
}

pub fn start(
    cfg: SyslogConfig,
    stats: Arc<Stats>,
    body_lines: Option<Vec<String>>,
) -> SyslogHandle {
    let cancel = Arc::new(AtomicBool::new(false));
    let alive = Arc::new(AtomicBool::new(true));
    let transport = cfg.transport;
    let c = cancel.clone();
    let st = stats.clone();

    crate::core::task::spawn_guarded("SYSLOG", alive.clone(), async move {
        if let Err(e) = sender::run(cfg, st, c, body_lines).await {
            crate::core::logbus::bus().push(
                crate::core::logbus::Level::Error,
                "SYSLOG",
                format!("发送任务终止: {e}"),
            );
        }
    });

    SyslogHandle {
        cancel,
        stats,
        transport,
        alive,
    }
}

/// 内置样例语料：用于 `{{body}}` 变量
pub const BUILTIN_LINES: &[&str] = &[
    "Failed password for root from 10.2.3.44 port 5522 ssh2",
    "Accepted password for admin from 10.2.3.45 port 44322 ssh2",
    "session opened for user root by (uid=0)",
    "Connection closed by authenticating user root 10.2.3.46 port 51234 [preauth]",
    "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=10.2.3.47",
    "Received disconnect from 10.2.3.48 port 60122:11: Bye Bye [preauth]",
    "反序列化攻击特征命中：java.lang.Runtime 执行尝试",
    "检测到横向移动行为：SMB 暴力破解，源 10.2.3.49",
    "数据库异常登录：用户 sa 来自 10.2.3.50，失败 5 次",
    "Web 攻击告警：SQL 注入特征 /union select/ 来自 10.2.3.51",
    "sudo: root : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/bin/bash",
    "kernel: [12345.678] Out of memory: Kill process 4321 (java)",
];
