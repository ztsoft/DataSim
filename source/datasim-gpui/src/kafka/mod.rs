//! Kafka 生产者：连接、分区选择、批量发送、压缩与速率控制。

pub mod consumer;
pub mod producer;

use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use anyhow::bail;
use rskafka::client::{Client, ClientBuilder, Credentials, SaslConfig};
use serde::{Deserialize, Serialize};

use crate::core::generator::BodySource;
use crate::core::stats::Stats;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Compress {
    None,
    Gzip,
    Snappy,
}

impl Compress {
    pub const ALL: &'static [Compress] = &[Compress::None, Compress::Gzip, Compress::Snappy];
    pub fn label(&self) -> &'static str {
        match self {
            Compress::None => "不压缩",
            Compress::Gzip => "gzip",
            Compress::Snappy => "snappy",
        }
    }
}

/// 消息体格式
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum MsgFormat {
    /// 模板渲染结果按字符编码直接转字节（现状）
    #[default]
    Text,
    /// 模板渲染出 JSON 记录，再按 Avro schema 编码为二进制
    Avro,
}

impl MsgFormat {
    pub const ALL: &'static [MsgFormat] = &[MsgFormat::Text, MsgFormat::Avro];

    pub fn label(self) -> &'static str {
        match self {
            MsgFormat::Text => "纯文本",
            MsgFormat::Avro => "Avro 二进制",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyMode {
    None,
    Fixed,
    Random,
    Template,
}

impl KeyMode {
    pub const ALL: &'static [KeyMode] = &[
        KeyMode::None,
        KeyMode::Fixed,
        KeyMode::Random,
        KeyMode::Template,
    ];
    pub fn label(&self) -> &'static str {
        match self {
            KeyMode::None => "不使用 key",
            KeyMode::Fixed => "固定值",
            KeyMode::Random => "随机值",
            KeyMode::Template => "模板变量",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KafkaConfig {
    /// 逗号分隔的 broker 地址，如 10.0.0.1:9092,10.0.0.2:9092
    pub brokers: String,
    pub client_id: String,
    pub topic: String,
    /// 分区号；-1 表示轮询所有分区
    pub partition: i32,
    pub key_mode: KeyMode,
    pub key_value: String,
    pub template: String,
    pub body_source: BodySource,
    pub log_file: Option<String>,
    pub file_loop: bool,
    pub file_shuffle: bool,
    /// 每秒消息数
    pub eps: f64,
    /// 单次 produce 的最大条数
    pub batch_size: usize,
    /// 消息值的输出编码
    #[serde(default)]
    pub encoding: crate::core::encoding::TextEncoding,
    /// Key 的输出编码（key 通常为 ASCII，默认与 value 一致）
    #[serde(default)]
    pub key_encoding: Option<crate::core::encoding::TextEncoding>,
    /// 导入日志文件的源编码；None = 自动探测
    #[serde(default)]
    pub file_encoding: Option<crate::core::encoding::TextEncoding>,
    /// 自定义字段：模板用 {{f:名称}}
    #[serde(default)]
    pub fields: Vec<crate::core::fields::FieldSpec>,

    // ---- Avro ----
    /// 消息体格式
    #[serde(default)]
    pub output: MsgFormat,
    /// Avro schema（JSON 文本）；output=Avro 时必填
    #[serde(default)]
    pub avro_schema: String,
    /// Confluent Schema Registry 的 schema ID
    #[serde(default)]
    pub avro_schema_id: u32,
    /// 是否在消息前加 Confluent 线格式头（0x00 + 4 字节 ID）
    #[serde(default)]
    pub avro_confluent: bool,

    pub compression: Compress,
    pub headers: Vec<(String, String)>,
    #[serde(default)]
    pub sasl: SaslAuth,
    pub total_limit: u64,
    pub duration_secs: u64,
    pub timeout_ms: u64,
}

impl Default for KafkaConfig {
    fn default() -> Self {
        Self {
            brokers: "127.0.0.1:9092".into(),
            client_id: "data-simulator".into(),
            topic: "security-events".into(),
            partition: 0,
            key_mode: KeyMode::Random,
            key_value: "{{uuid}}".into(),
            template: r#"{"event_id":"{{uuid}}","ts":"{{ts:rfc5424}}","host":"{{host}}","type":"{{pick:login|access|scan|malware}}","level":{{severity}},"seq":{{seq}},"msg":"{{body}}"}"#.into(),
            body_source: BodySource::Builtin,
            log_file: None,
            file_loop: true,
            file_shuffle: false,
            eps: 100.0,
            batch_size: 100,
            encoding: crate::core::encoding::TextEncoding::Utf8,
            key_encoding: None,
            file_encoding: None,
            fields: Vec::new(),
            output: MsgFormat::Text,
            avro_schema: String::new(),
            avro_schema_id: 1,
            avro_confluent: true,
            compression: Compress::None,
            headers: vec![("source".to_string(), "data-simulator".to_string())],
            sasl: SaslAuth::default(),
            total_limit: 0,
            duration_secs: 0,
            timeout_ms: 15000,
        }
    }
}

/// SASL 认证方式
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SaslMode {
    None,
    Plain,
    ScramSha256,
    ScramSha512,
}

impl SaslMode {
    pub const ALL: &'static [SaslMode] = &[
        SaslMode::None,
        SaslMode::Plain,
        SaslMode::ScramSha256,
        SaslMode::ScramSha512,
    ];
    pub fn label(&self) -> &'static str {
        match self {
            SaslMode::None => "无认证",
            SaslMode::Plain => "SASL/PLAIN",
            SaslMode::ScramSha256 => "SASL/SCRAM-SHA-256",
            SaslMode::ScramSha512 => "SASL/SCRAM-SHA-512",
        }
    }
    pub fn needs_credentials(&self) -> bool {
        !matches!(self, SaslMode::None)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SaslAuth {
    pub mode: SaslMode,
    pub username: String,
    /// 密码不落盘（保存配置时会被清空）
    pub password: String,
}

impl Default for SaslAuth {
    fn default() -> Self {
        Self {
            mode: SaslMode::None,
            username: String::new(),
            password: String::new(),
        }
    }
}

impl SaslAuth {
    fn to_config(&self) -> Option<SaslConfig> {
        if !self.mode.needs_credentials() {
            return None;
        }
        let creds = Credentials::new(self.username.clone(), self.password.clone());
        Some(match self.mode {
            SaslMode::Plain => SaslConfig::Plain(creds),
            SaslMode::ScramSha256 => SaslConfig::ScramSha256(creds),
            SaslMode::ScramSha512 => SaslConfig::ScramSha512(creds),
            SaslMode::None => return None,
        })
    }
}

/// 统一的客户端构建（生产与订阅共用，含 SASL 认证）
pub async fn build_client(
    brokers: &str,
    client_id: &str,
    auth: &SaslAuth,
    timeout_ms: u64,
) -> anyhow::Result<Client> {
    let list: Vec<String> = brokers
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if list.is_empty() {
        bail!("未配置 broker 地址");
    }
    if auth.mode.needs_credentials() && auth.username.trim().is_empty() {
        bail!("已选择 {}，但未填写用户名", auth.mode.label());
    }

    let mut builder = ClientBuilder::new(list.clone()).client_id(client_id);
    if let Some(cfg) = auth.to_config() {
        builder = builder.sasl_config(cfg);
    }

    let to = Duration::from_millis(timeout_ms.clamp(1000, 120_000));
    tokio::time::timeout(to, builder.build())
        .await
        .map_err(|_| {
            anyhow::anyhow!(
                "连接 broker 超时（{} 毫秒）：{}",
                to.as_millis(),
                list.join(",")
            )
        })?
        .map_err(|e| anyhow::anyhow!("连接 Kafka 失败：{e}"))
}

pub struct KafkaHandle {
    pub cancel: Arc<AtomicBool>,
    pub stats: Arc<Stats>,
    /// 任务是否还活着（发满条数 / 到时 / 异常退出时置 false）
    pub alive: Arc<AtomicBool>,
}

impl KafkaHandle {
    pub fn stop(&self) {
        self.cancel.store(true, std::sync::atomic::Ordering::Relaxed);
    }
    pub fn is_running(&self) -> bool {
        !self
            .cancel
            .load(std::sync::atomic::Ordering::Relaxed)
            && self.alive.load(std::sync::atomic::Ordering::Relaxed)
    }
}

pub fn start(
    cfg: KafkaConfig,
    stats: Arc<Stats>,
    body_lines: Option<Vec<String>>,
) -> KafkaHandle {
    let cancel = Arc::new(AtomicBool::new(false));
    let alive = Arc::new(AtomicBool::new(true));
    let c = cancel.clone();
    let st = stats.clone();
    crate::core::task::spawn_guarded("KAFKA", alive.clone(), async move {
        if let Err(e) = producer::run(cfg, st, c, body_lines).await {
            crate::core::logbus::bus().push(
                crate::core::logbus::Level::Error,
                "KAFKA",
                format!("发送任务终止: {e}"),
            );
        }
    });
    KafkaHandle {
        cancel,
        stats,
        alive,
    }
}
