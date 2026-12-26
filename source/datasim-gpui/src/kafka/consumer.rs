//! Kafka 订阅消费：按分区拉取消息并缓冲供界面查看。
//!
//! 采用手动 `fetch_records` 轮询而非消费组，避免改动服务端消费位点，
//! 适合"只看数据、不影响业务消费"的排障场景。

use std::collections::VecDeque;
/// 订阅缓冲字节预算上限（32 MB）
const MAX_BUF_BYTES: usize = 32 * 1024 * 1024;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use chrono::{Local, TimeZone};
use rskafka::client::partition::{OffsetAt, UnknownTopicHandling};

use crate::core::encoding::TextEncoding;
use crate::core::logbus::{log_err, log_info, log_ok, log_warn};
use crate::kafka::SaslAuth;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum StartPos {
    Earliest,
    Latest,
    Offset(i64),
}

impl StartPos {
    pub fn label(&self) -> String {
        match self {
            StartPos::Earliest => "最早".into(),
            StartPos::Latest => "最新".into(),
            StartPos::Offset(o) => format!("offset {o}"),
        }
    }
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct ConsumeConfig {
    pub brokers: String,
    pub client_id: String,
    pub topic: String,
    pub partition: i32,
    pub start: StartPos,
    /// 0 表示不限
    pub max_messages: u64,
    /// 持续跟随新消息
    pub follow: bool,
    pub max_bytes: i32,
    pub max_wait_ms: i32,
    /// 关键字过滤（对 key/value 做包含匹配，空则不过滤）
    pub keyword: String,
    pub sasl: SaslAuth,
    /// 消息显示编码；None 表示逐条自动探测（ASCII → UTF-8 → GB18030）
    pub display_encoding: Option<TextEncoding>,
    /// Avro schema（JSON 文本）。填了之后，带 Confluent 头的消息会按它解码成 JSON
    pub avro_schema: String,
}

impl Default for ConsumeConfig {
    fn default() -> Self {
        Self {
            brokers: "127.0.0.1:9092".into(),
            client_id: "datasim-viewer".into(),
            topic: "security-events".into(),
            partition: 0,
            start: StartPos::Earliest,
            max_messages: 200,
            follow: false,
            max_bytes: 1024 * 1024,
            max_wait_ms: 1000,
            keyword: String::new(),
            sasl: SaslAuth::default(),
            display_encoding: None,
            avro_schema: String::new(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct MsgView {
    pub partition: i32,
    pub offset: i64,
    pub ts: String,
    pub key: String,
    pub value: String,
    pub headers: Vec<(String, String)>,
    pub bytes: usize,
    pub value_is_text: bool,
    /// 实际用于解码的编码名（自动探测时为探测结果）
    pub encoding: String,
}

#[derive(Clone, Debug, Default)]
pub struct ConsumeStatus {
    pub running: bool,
    pub text: String,
    pub error: Option<String>,
    pub fetched: u64,
    pub started: Option<String>,
}

/// 订阅消息缓冲：同时按条数（5000）与字节数（32 MB）限额，
/// 元素用 `Arc<MsgView>` 保存，UI 快照只克隆指针，不再整份深拷贝消息正文。
#[derive(Default)]
pub struct MsgBuffer {
    pub items: VecDeque<Arc<MsgView>>,
    pub bytes: usize,
}

fn msg_mem_size(m: &MsgView) -> usize {
    m.key.len()
        + m.value.len()
        + m.ts.len()
        + m.encoding.len()
        + m.headers
            .iter()
            .map(|(k, v)| k.len() + v.len() + 4)
            .sum::<usize>()
        + 256
}

pub struct ConsumeHandle {
    pub cancel: Arc<AtomicBool>,
    pub buffer: Arc<Mutex<MsgBuffer>>,
    pub status: Arc<Mutex<ConsumeStatus>>,
    pub total: Arc<AtomicU64>,
}

impl ConsumeHandle {
    pub fn stop(&self) {
        self.cancel.store(true, Ordering::Relaxed);
    }
    pub fn is_running(&self) -> bool {
        !self.cancel.load(Ordering::Relaxed)
    }
    pub fn snapshot(&self) -> Vec<Arc<MsgView>> {
        self.buffer
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .items
            .iter()
            .cloned()
            .collect()
    }
    pub fn clear(&self) {
        let mut b = self.buffer.lock().unwrap_or_else(|e| e.into_inner());
        b.items.clear();
        b.bytes = 0;
        drop(b);
        self.total.store(0, Ordering::Relaxed);
    }
    pub fn status(&self) -> ConsumeStatus {
        self.status.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

pub fn start(cfg: ConsumeConfig) -> ConsumeHandle {
    let cancel = Arc::new(AtomicBool::new(false));
    let buffer = Arc::new(Mutex::new(MsgBuffer::default()));
    let status = Arc::new(Mutex::new(ConsumeStatus {
        running: true,
        text: "正在连接…".into(),
        ..Default::default()
    }));
    let total = Arc::new(AtomicU64::new(0));
    let cap = 5000usize;

    {
        let c = cancel.clone();
        let buf = buffer.clone();
        let st = status.clone();
        let tot = total.clone();
        let st_err = status.clone();
        crate::core::task::spawn_supervised(
            async move {
                let r = run(cfg, buf, st.clone(), tot, c.clone(), cap).await;
                let mut s = st.lock().unwrap_or_else(|e| e.into_inner());
                s.running = false;
                match r {
                    Ok(_) => {
                        s.text = "已结束".into();
                    }
                    Err(e) => {
                        s.error = Some(e.to_string());
                        s.text = "异常结束".into();
                        log_err!("KAFKA-消费", "{e}");
                    }
                }
            },
            move |msg| {
                log_err!("KAFKA-消费", "{msg}");
                let mut s = st_err.lock().unwrap_or_else(|e| e.into_inner());
                s.running = false;
                s.error = Some(msg);
                s.text = "异常结束".into();
            },
        );
    }

    ConsumeHandle {
        cancel,
        buffer,
        status,
        total,
    }
}

async fn run(
    cfg: ConsumeConfig,
    buffer: Arc<Mutex<MsgBuffer>>,
    status: Arc<Mutex<ConsumeStatus>>,
    total: Arc<AtomicU64>,
    cancel: Arc<AtomicBool>,
    cap: usize,
) -> Result<()> {
    // Avro：填了 schema 就编译一次，供逐条解码复用。
    // 解析失败不中断订阅（用户可能想先看原始字节），但必须明确告警。
    let avro: Option<crate::core::avro::Codec> = if cfg.avro_schema.trim().is_empty() {
        None
    } else {
        match crate::core::avro::Codec::new(&cfg.avro_schema, None) {
            Ok(c) => {
                let n = crate::core::avro::field_list(c.schema()).len();
                log_ok!("AVRO", "已加载解码 schema：{n} 个字段");
                Some(c)
            }
            Err(e) => {
                log_warn!(
                    "AVRO",
                    "schema 解析失败，本条订阅将只显示原始字节：{e}"
                );
                None
            }
        }
    };

    let brokers: Vec<String> = cfg
        .brokers
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if brokers.is_empty() {
        bail!("未配置 broker 地址");
    }
    if cfg.topic.trim().is_empty() {
        bail!("未配置 Topic");
    }

    {
        let mut s = status.lock().unwrap_or_else(|e| e.into_inner());
        s.text = format!("连接 {} …", brokers.join(","));
    }

    let client =
        super::build_client(&cfg.brokers, &cfg.client_id, &cfg.sasl, 20_000).await?;

    let pc = client
        .partition_client(
            cfg.topic.clone(),
            cfg.partition,
            UnknownTopicHandling::Retry,
        )
        .await
        .with_context(|| format!("打开 {}/{} 失败", cfg.topic, cfg.partition))?;

    let mut offset = match cfg.start {
        StartPos::Earliest => pc.get_offset(OffsetAt::Earliest).await.context("获取最早 offset 失败")?,
        StartPos::Latest => pc.get_offset(OffsetAt::Latest).await.context("获取最新 offset 失败")?,
        StartPos::Offset(o) => o.max(0),
    };

    log_ok!(
        "KAFKA-消费",
        "开始订阅 {}/{}，起始 offset={}，上限 {}，跟随={}",
        cfg.topic,
        cfg.partition,
        offset,
        if cfg.max_messages == 0 {
            "不限".to_string()
        } else {
            cfg.max_messages.to_string()
        },
        cfg.follow
    );
    {
        let mut s = status.lock().unwrap_or_else(|e| e.into_inner());
        s.text = format!("订阅中（offset {offset}）");
        s.started = Some(Local::now().format("%H:%M:%S").to_string());
    }

    let kw = cfg.keyword.trim().to_lowercase();
    let mut idle_rounds = 0u32;
    // 从"最新"位点起步且不跟随时，给 15 秒观察窗口，避免刚订阅就结束
    let latest_grace = matches!(cfg.start, StartPos::Latest) && !cfg.follow;
    let mut last_report = Instant::now();

    loop {
        if cancel.load(Ordering::Relaxed) {
            log_info!("KAFKA-消费", "已停止订阅");
            break;
        }
        if cfg.max_messages > 0 && total.load(Ordering::Relaxed) >= cfg.max_messages {
            log_info!("KAFKA-消费", "达到条数上限，结束");
            break;
        }

        let fetched = tokio::time::timeout(
            Duration::from_secs(30),
            pc.fetch_records(offset, 1..cfg.max_bytes.max(1024), cfg.max_wait_ms.max(1)),
        )
        .await;

        let (records, high_watermark) = match fetched {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => {
                log_warn!("KAFKA-消费", "拉取失败: {e}");
                tokio::time::sleep(Duration::from_millis(800)).await;
                continue;
            }
            Err(_) => {
                log_warn!("KAFKA-消费", "拉取超时");
                continue;
            }
        };

        if records.is_empty() {
            idle_rounds += 1;
            if !cfg.follow {
                if latest_grace {
                    if idle_rounds > 50 {
                        log_info!("KAFKA-消费", "处于最新位点，15 秒内无新消息，结束");
                        break;
                    }
                } else if offset >= high_watermark {
                    log_info!(
                        "KAFKA-消费",
                        "已到达末尾（offset {offset} / 高水位 {high_watermark}）"
                    );
                    break;
                } else if idle_rounds > 25 {
                    log_info!("KAFKA-消费", "连续空拉取，结束");
                    break;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
            continue;
        }

        idle_rounds = 0;

        for r in records {
            offset = r.offset + 1;
            let rec = &r.record;

            let key = rec
                .key
                .as_ref()
                .map(|k| decode_bytes(k, cfg.display_encoding).0)
                .unwrap_or_default();
            let (value, is_text, used_enc) = match &rec.value {
                Some(v) if avro.is_some() && crate::core::avro::Codec::peek_schema_id(v).is_some() => {
                    // Confluent 线格式：0x00 + 4 字节 schema ID + 裸 Avro
                    let codec = avro.as_ref().unwrap();
                    let sid = crate::core::avro::Codec::peek_schema_id(v).unwrap_or(0);
                    match codec.decode(v) {
                        Ok(json) => (
                            serde_json::to_string_pretty(&json).unwrap_or_default(),
                            true,
                            format!("Avro，schema {sid}"),
                        ),
                        Err(e) => {
                            let (enc, txt, ok) = decode_bytes_ex(v, cfg.display_encoding);
                            (
                                format!("{txt}\n\n[Avro 解码失败] {e}"),
                                ok,
                                enc.label().to_string(),
                            )
                        }
                    }
                }
                Some(v) => {
                    let (enc, s, ok) = decode_bytes_ex(v, cfg.display_encoding);
                    (s, ok, enc.label().to_string())
                }
                None => (String::new(), true, String::new()),
            };

            if !kw.is_empty() {
                let hit = key.to_lowercase().contains(&kw) || value.to_lowercase().contains(&kw);
                if !hit {
                    continue;
                }
            }

            let ts = Local
                .timestamp_millis_opt(rec.timestamp.timestamp_millis())
                .single()
                .map(|d| d.format("%Y-%m-%d %H:%M:%S%.3f").to_string())
                .unwrap_or_else(|| rec.timestamp.to_rfc3339());

            let headers: Vec<(String, String)> = rec
                .headers
                .iter()
                .map(|(k, v)| (k.clone(), String::from_utf8_lossy(v).to_string()))
                .collect();

            let msg = Arc::new(MsgView {
                partition: cfg.partition,
                offset: r.offset,
                ts,
                key,
                value,
                headers,
                bytes: rec.approximate_size(),
                value_is_text: is_text,
                encoding: used_enc,
            });

            {
                let mut b = buffer.lock().unwrap_or_else(|e| e.into_inner());
                let add = msg_mem_size(&msg);
                // 条数上限 + 字节预算（32 MB）双约束：防止大消息订阅把内存撑爆
                while !b.items.is_empty() && (b.items.len() >= cap || b.bytes + add > MAX_BUF_BYTES) {
                    if let Some(old) = b.items.pop_front() {
                        b.bytes = b.bytes.saturating_sub(msg_mem_size(&old));
                    }
                }
                b.items.push_back(msg);
                b.bytes += add;
            }
            let n = total.fetch_add(1, Ordering::Relaxed) + 1;
            if cfg.max_messages > 0 && n >= cfg.max_messages {
                break;
            }
        }

        {
            let mut s = status.lock().unwrap_or_else(|e| e.into_inner());
            s.fetched = total.load(Ordering::Relaxed);
            s.text = format!("订阅中（已拉取 {} 条，offset {offset}）", s.fetched);
        }

        if last_report.elapsed() >= Duration::from_secs(10) {
            log_info!(
                "KAFKA-消费",
                "已拉取 {} 条，当前 offset={offset}",
                total.load(Ordering::Relaxed)
            );
            last_report = Instant::now();
        }

        if !cfg.follow && !latest_grace && offset >= high_watermark {
            log_info!(
                "KAFKA-消费",
                "已读至末尾（offset {offset} / 高水位 {high_watermark}），结束"
            );
            break;
        }
    }

    Ok(())
}

fn hex_head(v: &[u8], n: usize) -> String {
    v.iter()
        .take(n)
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// 按指定编码解码；未指定时自动探测。第二个返回值表示是否"像文本"。
fn decode_bytes(b: &[u8], enc: Option<TextEncoding>) -> (String, bool) {
    let (e, s, ok) = decode_bytes_ex(b, enc);
    let _ = e;
    (s, ok)
}

/// 同上，但额外返回实际使用的编码，便于界面标注。
fn decode_bytes_ex(b: &[u8], enc: Option<TextEncoding>) -> (TextEncoding, String, bool) {
    let used = enc.unwrap_or_else(|| crate::core::encoding::detect(b));
    let (s, had_errors) = used.decode(b);
    // 自动探测且结果不像文本时，退回十六进制视图更可靠
    let looks_binary = enc.is_none()
        && std::str::from_utf8(b).is_err()
        && b.iter().filter(|c| **c == 0).count() * 5 > b.len();
    if looks_binary {
        return (
            used,
            format!("<二进制 {} 字节> {}", b.len(), hex_head(b, 32)),
            false,
        );
    }
    (used, s, !had_errors)
}
