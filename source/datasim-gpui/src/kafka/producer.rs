//! Kafka 发送实现（基于纯 Rust 的 rskafka 客户端，无 librdkafka 依赖）。

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Result};
use chrono::Utc;
use rand::SeedableRng;
use rskafka::client::partition::{Compression, PartitionClient, UnknownTopicHandling};
use rskafka::record::Record;

use crate::core::generator::{GenParams, Generator};
use crate::core::logbus::{log_err, log_info, log_ok, log_warn};
use crate::core::rate::TokenBucket;
use crate::core::stats::Stats;
use crate::core::template::{RenderCtx, Template};

use super::{Compress, KafkaConfig, KeyMode};

fn to_compression(c: Compress) -> Compression {
    match c {
        Compress::None => Compression::NoCompression,
        Compress::Gzip => Compression::Gzip,
        Compress::Snappy => Compression::Snappy,

    }
}

fn gen_params<'a>(
    cfg: &'a KafkaConfig,
    avro: Option<&'a crate::core::avro::Codec>,
    preloaded: Option<&'a [String]>,
) -> GenParams<'a> {
    GenParams {
        template: &cfg.template,
        hostname: "sim-host-01",
        app: "kafka-sim",
        proc_id: "",
        msgid: "",
        severity: 255,
        facility: 4,
        src_ip: "0.0.0.0",
        body_source: cfg.body_source,
        log_file: cfg.log_file.as_deref(),
        file_loop: cfg.file_loop,
        file_shuffle: cfg.file_shuffle,
        encoding: cfg.encoding,
        file_encoding: cfg.file_encoding,
        fields: &cfg.fields,
        avro,
        preloaded_lines: preloaded,
    }
}

fn render_aux(tpl: &Template, host: &str, ip: &str, seq: u64) -> String {
    let mut rng = rand::rngs::StdRng::from_entropy();
    tpl.render(
        &RenderCtx {
            hostname: host,
            ip,
            app: "kafka-sim",
            proc_id: "",
            msgid: "",
            seq,
            severity: 0,
            facility: 0,
            body: None,
            fields: &[],
        },
        &mut rng,
    )
}

pub async fn run(
    cfg: KafkaConfig,
    stats: Arc<Stats>,
    cancel: Arc<AtomicBool>,
    body_lines: Option<Vec<String>>,
) -> Result<()> {
    let brokers: Vec<String> = cfg
        .brokers
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if brokers.is_empty() {
        bail!("未配置 Kafka broker 地址");
    }
    if cfg.topic.trim().is_empty() {
        bail!("未配置 Topic 名称");
    }

    log_info!("KAFKA", "正在连接 broker: {}", brokers.join(", "));

    let timeout = Duration::from_millis(cfg.timeout_ms.clamp(1000, 120_000));
    let client = super::build_client(&cfg.brokers, &cfg.client_id, &cfg.sasl, cfg.timeout_ms).await?;

    log_ok!(
        "KAFKA",
        "已连接 Kafka 集群（认证：{}）",
        cfg.sasl.mode.label()
    );

    // 确定目标分区
    let partitions: Vec<i32> = if cfg.partition >= 0 {
        vec![cfg.partition]
    } else {
        match client.list_topics().await {
            Ok(topics) => {
                let p = topics
                    .iter()
                    .find(|t| t.name == cfg.topic)
                    .map(|t| t.partitions.iter().copied().collect::<Vec<i32>>())
                    .unwrap_or_default();
                if p.is_empty() {
                    log_warn!(
                        "KAFKA",
                        "Topic {} 未在集群中找到（可能尚未创建），将使用分区 0",
                        cfg.topic
                    );
                    vec![0]
                } else {
                    log_info!("KAFKA", "Topic {} 可用分区: {:?}", cfg.topic, p);
                    p
                }
            }
            Err(e) => {
                log_warn!("KAFKA", "获取 Topic 列表失败: {e}，使用分区 0");
                vec![0]
            }
        }
    };

    let mut pcs: Vec<PartitionClient> = Vec::new();
    for p in &partitions {
        match client
            .partition_client(cfg.topic.clone(), *p, UnknownTopicHandling::Retry)
            .await
        {
            Ok(pc) => pcs.push(pc),
            Err(e) => log_warn!("KAFKA", "分区 {p} 初始化失败: {e}"),
        }
    }
    if pcs.is_empty() {
        bail!("没有可用的分区客户端，请检查 Topic 是否存在");
    }

    // Avro：启动前把 schema 编译好，并预检一条，避免"发了几千条才发现模板对不上"
    let avro_codec = match cfg.output {
        super::MsgFormat::Text => None,
        super::MsgFormat::Avro => {
            if cfg.avro_schema.trim().is_empty() {
                bail!("消息格式选为 Avro，但没有填写 schema");
            }
            let id = if cfg.avro_confluent {
                Some(cfg.avro_schema_id)
            } else {
                None
            };
            let codec = crate::core::avro::Codec::new(&cfg.avro_schema, id)
                .map_err(|e| anyhow::anyhow!("Avro schema 解析失败：{e}"))?;
            Some(codec)
        }
    };

    let mut gen = Generator::new(&gen_params(
        &cfg,
        avro_codec.as_ref(),
        body_lines.as_deref(),
    ))?;

    // 预检：真正编一条，确认模板渲染出的 JSON 与 schema 匹配
    if let Some(codec) = &avro_codec {
        let mut rng = rand::rngs::StdRng::from_entropy();
        if gen.next_msg(&mut rng).is_none() {
            match gen.last_encode_error.take() {
                Some(e) => bail!("Avro 预检失败，模板与 schema 不匹配：{e}"),
                None => bail!("Avro 预检失败：数据源没有可用内容"),
            }
        }
        let fields = crate::core::avro::field_list(codec.schema());
        log_ok!(
            "AVRO",
            "预检通过：schema 含 {} 个字段，{}",
            fields.len(),
            if codec.schema_id().is_some() {
                format!("输出 Confluent 格式（schema ID = {}）", cfg.avro_schema_id)
            } else {
                "输出裸 Avro 二进制".to_string()
            }
        );
    }

    let host = crate::core::util::hostname();
    let ip = crate::core::util::primary_local_ip()
        .map(|i| i.to_string())
        .unwrap_or_else(|| "127.0.0.1".into());

    let key_tpl = Template::new(&cfg.key_value);
    let header_tpls: Vec<(String, Template)> = cfg
        .headers
        .iter()
        .map(|(k, v)| (k.clone(), Template::new(v)))
        .collect();

    log_ok!(
        "KAFKA",
        "开始发送 → topic={}，分区={}，速率 {:.0} 条/秒，批量 {}，压缩 {}",
        cfg.topic,
        if cfg.partition >= 0 {
            cfg.partition.to_string()
        } else {
            format!("轮询{:?}", partitions)
        },
        cfg.eps,
        cfg.batch_size,
        cfg.compression.label()
    );

    stats.begin();
    let mut bucket = TokenBucket::new(cfg.eps);
    let start = Instant::now();
    let mut rr = 0usize;
    let mut consecutive_fail = 0u32;
    let mut last_report = Instant::now();
    let mut seq: u64 = 0;

    loop {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        if cfg.duration_secs > 0 && start.elapsed().as_secs() >= cfg.duration_secs {
            log_info!("KAFKA", "达到设定持续时间，停止发送");
            break;
        }
        let current = stats.sent.load(Ordering::Relaxed);
        if cfg.total_limit > 0 && current >= cfg.total_limit {
            log_info!("KAFKA", "达到设定条数上限，停止发送");
            break;
        }

        let batch = cfg.batch_size.max(1) as u64;
        let want = if cfg.total_limit > 0 {
            // 先按 u64 取 min 再转 u32（原先先 as u32 截断，total_limit 为 2^32 倍数时 want=0 → 批量退化为逐条）
            (cfg.total_limit - current).min(batch).max(1) as u32
        } else {
            batch as u32
        };
        let n = bucket.take(want);
        if n == 0 {
            let d = bucket.wait_time();
            tokio::time::sleep(if d.is_zero() {
                Duration::from_millis(1)
            } else {
                d
            })
            .await;
            continue;
        }

        let mut records: Vec<Record> = Vec::with_capacity(n as usize);
        let mut exhausted = false;
        {
            let mut rng = rand::rngs::StdRng::from_entropy();
            for _ in 0..n {
                let errors_before = gen.encode_errors;
                let value = match gen.next_msg(&mut rng) {
                    Some(v) => v,
                    None => {
                        // 编码失败时 next_msg 也返回 None，但它不是"数据源耗尽"。
                        // 不区分会让发送在第 1 条坏数据处直接停住。
                        if gen.encode_errors > errors_before {
                            stats.add_failed();
                            continue;
                        }
                        exhausted = true;
                        break;
                    }
                };
                seq += 1;
                let key = match cfg.key_mode {
                    KeyMode::None => None,
                    KeyMode::Fixed => {
                        // Key 通常是纯 ASCII 的设备标识，下游常用它做分区哈希与匹配。
                        // 若跟随 value 的编码（尤其 UTF-16）会插入 NUL 字节、使 key 失效，
                        // 因此默认保持 UTF-8 直通，只有显式指定时才转换。
                        let enc = cfg
                            .key_encoding
                            .unwrap_or(crate::core::encoding::TextEncoding::Utf8);
                        Some(enc.encode(&cfg.key_value).0)
                    }
                    KeyMode::Random => Some(uuid::Uuid::new_v4().to_string().into_bytes()),
                    KeyMode::Template => {
                        let text = render_aux(&key_tpl, &host, &ip, seq);
                        let enc = cfg
                            .key_encoding
                            .unwrap_or(crate::core::encoding::TextEncoding::Utf8);
                        Some(enc.encode(&text).0)
                    }
                };
                let mut headers: BTreeMap<String, Vec<u8>> = BTreeMap::new();
                for (k, tpl) in &header_tpls {
                    if k.trim().is_empty() {
                        continue;
                    }
                    headers.insert(k.clone(), render_aux(tpl, &host, &ip, seq).into_bytes());
                }
                records.push(Record {
                    key,
                    value: Some(value),
                    headers,
                    timestamp: Utc::now(),
                });
            }
        }

        if records.is_empty() {
            log_info!("KAFKA", "数据源已耗尽，结束发送");
            break;
        }

        let cnt = records.len();
        let bytes: usize = records
            .iter()
            .map(|r| r.approximate_size())
            .sum::<usize>();

        let pc = &pcs[rr % pcs.len()];
        rr = rr.wrapping_add(1);

        let result = tokio::time::timeout(
            timeout,
            pc.produce(records, to_compression(cfg.compression)),
        )
        .await;

        match result {
            Ok(Ok(offsets)) => {
                for _ in 0..cnt {
                    stats.sent.fetch_add(1, Ordering::Relaxed);
                }
                stats.bytes.fetch_add(bytes as u64, Ordering::Relaxed);
                consecutive_fail = 0;
                if let Some(last) = offsets.last() {
                    if cnt as u64 % 500 == 0 || last % 100 == 0 {
                        log_info!(
                            "KAFKA",
                            "已发送 {cnt} 条，最新 offset={last}，分区={}",
                            pc.partition()
                        );
                    }
                }
            }
            Ok(Err(e)) => {
                stats.failed.fetch_add(cnt as u64, Ordering::Relaxed);
                consecutive_fail += 1;
                log_warn!("KAFKA", "produce 失败（{cnt} 条）: {e}");
                if consecutive_fail >= 10 {
                    log_err!("KAFKA", "连续失败 10 次，停止发送");
                    break;
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            Err(_) => {
                stats.failed.fetch_add(cnt as u64, Ordering::Relaxed);
                consecutive_fail += 1;
                log_warn!("KAFKA", "produce 超时（{cnt} 条），{} 毫秒", timeout.as_millis());
            }
        }

        if exhausted {
            log_info!("KAFKA", "数据源已耗尽，结束发送");
            break;
        }

        if last_report.elapsed() >= Duration::from_secs(5) {
            let snap = stats.snapshot();
            log_info!(
                "KAFKA",
                "已发送 {} 条，当前 {:.1} 条/秒，失败 {} 次，累计 {}",
                snap.sent,
                snap.instant_eps,
                snap.failed,
                crate::core::util::fmt_bytes(snap.bytes)
            );
            last_report = Instant::now();
        }
    }

    let snap = stats.snapshot();
    log_info!(
        "KAFKA",
        "发送结束：成功 {} 条，失败 {} 次，共 {}",
        snap.sent,
        snap.failed,
        crate::core::util::fmt_bytes(snap.bytes)
    );
    Ok(())
}
