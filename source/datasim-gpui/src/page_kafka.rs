//! Kafka 生产页与订阅页。

use crate::core::encoding::TextEncoding;
use crate::core::generator::{BodySource, GenParams, Generator};
use crate::core::template::{Preset, KAFKA_PRESETS};
use crate::core::util;
use crate::forms::{self, FieldOwner, Tone};
use crate::kafka::consumer::{ConsumeConfig, StartPos};
use crate::kafka::{Compress, KeyMode, MsgFormat, SaslMode};
use crate::state::num;
use crate::style::*;
use crate::App;
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use rand::SeedableRng;

/// 平台内置示例：安全事件 schema 与对应记录模板
const AVRO_SAMPLE_SCHEMA: &str = r#"{
  "type": "record",
  "name": "SecurityEvent",
  "namespace": "cn.sim",
  "fields": [
    {"name": "event_id", "type": "string"},
    {"name": "ts", "type": "long"},
    {"name": "host", "type": "string"},
    {"name": "src_ip", "type": "string"},
    {"name": "dst_ip", "type": "string"},
    {"name": "dport", "type": "int"},
    {"name": "action", "type": {"type": "enum", "name": "Action",
      "symbols": ["allow", "deny", "drop"]}},
    {"name": "severity", "type": "int"},
    {"name": "tags", "type": {"type": "array", "items": "string"}},
    {"name": "note", "type": ["null", "string"], "default": null}
  ]
}"#;

const AVRO_SAMPLE_RECORD: &str = r#"{"event_id":"{{uuid}}","ts":{{ts:unix_ms}},"host":"{{host}}","src_ip":"{{ip}}","dst_ip":"10.{{int:0-255}}.{{int:0-255}}.{{int:1-254}}","dport":{{pick:22|80|443|3389}},"action":"{{pick:allow|deny|drop}}","severity":{{int:1-5}},"tags":["{{pick:scan|brute|malware}}","{{pick:tcp|udp}}"],"note":null}"#;

/// 渲染两条示例消息，用于预览（每秒自动刷新；文件模式会重新读取文件最新内容）
pub fn make_preview(cfg: &crate::kafka::KafkaConfig) -> String {
    let p = GenParams {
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
        avro: None,
        preloaded_lines: None,
    };
    match Generator::new(&p) {
        Ok(mut g) => {
            let mut rng = rand::thread_rng();
            let mut out = Vec::new();
            for _ in 0..2 {
                if let Some(b) = g.next_msg(&mut rng) {
                    out.push(String::from_utf8_lossy(&b).to_string());
                }
            }
            out.join("\n")
        }
        Err(e) => format!("预览失败: {e}"),
    }
}

/// 用当前 schema 与记录模板试编一条，返回 (是否通过, 提示)
fn validate_avro(cfg: &crate::kafka::KafkaConfig) -> (bool, String) {
    if cfg.avro_schema.trim().is_empty() {
        return (false, "请先填写 Avro schema".into());
    }
    let id = if cfg.avro_confluent {
        Some(cfg.avro_schema_id)
    } else {
        None
    };
    let codec = match crate::core::avro::Codec::new(&cfg.avro_schema, id) {
        Ok(c) => c,
        Err(e) => return (false, format!("schema 解析失败：{e}")),
    };
    let tpl = crate::core::template::Template::new(&cfg.template);
    let mut rng = rand::rngs::StdRng::seed_from_u64(1);
    let ctx = crate::core::template::RenderCtx {
        hostname: "sim-host-01",
        ip: "10.0.0.1",
        app: "kafka-sim",
        proc_id: "",
        msgid: "",
        seq: 1,
        severity: 4,
        facility: 4,
        body: Some("sample"),
        fields: &[],
    };
    let json = tpl.render(&ctx, &mut rng);
    match codec.encode_json(&json) {
        Ok(bytes) => {
            let fields = crate::core::avro::field_list(codec.schema());
            let head = if codec.schema_id().is_some() {
                format!("含 Confluent 头（ID {}）", cfg.avro_schema_id)
            } else {
                "裸 Avro".to_string()
            };
            (
                true,
                format!(
                    "校验通过：{} 个字段，单条 {} 字节，{}",
                    fields.len(),
                    bytes.len(),
                    head
                ),
            )
        }
        Err(e) => (false, format!("编码失败：{e}")),
    }
}

fn apply_preset(app: &mut App, idx: usize) {
    if let Some(p) = KAFKA_PRESETS.get(idx) {
        app.kafka.cfg.template = p.template.to_string();
        app.kafka.preview.clear();
    }
}

fn flip_file_loop(app: &mut App) {
    app.kafka.cfg.file_loop = !app.kafka.cfg.file_loop;
}

fn flip_file_shuffle(app: &mut App) {
    app.kafka.cfg.file_shuffle = !app.kafka.cfg.file_shuffle;
}

fn flip_confluent(app: &mut App) {
    app.kafka.cfg.avro_confluent = !app.kafka.cfg.avro_confluent;
}

fn flip_follow(app: &mut App) {
    app.consume.cfg.follow = !app.consume.cfg.follow;
}

fn set_start(app: &mut App, v: u8) {
    app.consume.cfg.start = match v {
        0 => StartPos::Earliest,
        1 => StartPos::Latest,
        _ => {
            let cur = match app.consume.cfg.start {
                StartPos::Offset(o) => o,
                _ => 0,
            };
            StartPos::Offset(cur)
        }
    };
}

impl App {
    // -----------------------------------------------------------------------
    // Kafka 生产
    // -----------------------------------------------------------------------

    pub fn kafka_page(
        &mut self,
        s: &Look,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let snap = self.cache.kafka.clone();
        let cfg = self.kafka.cfg.clone();
        let preview = self.kafka.preview.clone();
        let avro_msg = self.kafka.avro_msg.clone();

        let metrics = forms::stat_row(
            s,
            vec![
                ("已生产", crate::fmt_num(snap.sent), "条", s.accent),
                ("实时速率", util::fmt_eps(snap.instant_eps), "条/秒", s.network),
                (
                    "失败",
                    snap.failed.to_string(),
                    "条",
                    if snap.failed > 0 { s.danger } else { s.ink3 },
                ),
                ("流量", util::fmt_bytes(snap.bytes), "", s.ink3),
                (
                    "运行时长",
                    format!("{:.0}", snap.elapsed_secs),
                    "秒",
                    s.ink3,
                ),
            ],
        );

        // —— 集群连接 ——
        let brokers = self.text_field(
            "kafka-brokers",
            cfg.brokers.clone(),
            false,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.kafka.cfg.brokers = v,
        );
        let client_id = self.text_field(
            "kafka-client",
            cfg.client_id.clone(),
            false,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.kafka.cfg.client_id = v,
        );
        let topic = self.text_field(
            "kafka-topic",
            cfg.topic.clone(),
            false,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.kafka.cfg.topic = v,
        );
        let partition = self.text_field(
            "kafka-part",
            cfg.partition.to_string(),
            true,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.kafka.cfg.partition = num(&v, app.kafka.cfg.partition),
        );
        let timeout = self.text_field(
            "kafka-timeout",
            cfg.timeout_ms.to_string(),
            true,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.kafka.cfg.timeout_ms = num(&v, app.kafka.cfg.timeout_ms),
        );
        let sasl_mode = forms::dropdown(
            "kafka-sasl",
            SaslMode::ALL
                .iter()
                .map(|m| (m.label().to_string(), *m))
                .collect(),
            cfg.sasl.mode.label().to_string(),
            200.0,
            s,
            cx,
            |app: &mut App, v: SaslMode| app.kafka.cfg.sasl.mode = v,
        );
        let sasl_user = self.text_field(
            "kafka-sasl-user",
            cfg.sasl.username.clone(),
            false,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.kafka.cfg.sasl.username = v,
        );
        let sasl_pass = self.text_field(
            "kafka-sasl-pass",
            cfg.sasl.password.clone(),
            false,
            true,
            window,
            cx,
            |app: &mut App, v: String| app.kafka.cfg.sasl.password = v,
        );
        let conn_card = forms::card(s)
            .flex()
            .flex_col()
            .gap(px(6.0))
            .child(forms::card_header(
                s,
                "database",
                "集群连接",
                "Bootstrap 可填多个 broker，逗号分隔",
            ))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .flex_wrap()
                    .gap(px(18.0))
                    .pl(px(4.0))
                    .child(forms::field_row(
                        s,
                        "Bootstrap",
                        forms::input_field(&brokers, s, 320.0, CONTROL_H, true, false),
                    ))
                    .child(forms::field_row(
                        s,
                        "Client ID",
                        forms::input_field(&client_id, s, 190.0, CONTROL_H, true, false),
                    ))
                    .child(forms::field_row(
                        s,
                        "Topic",
                        forms::input_field(&topic, s, 200.0, CONTROL_H, true, false),
                    ))
                    .child(forms::field_row(
                        s,
                        "分区",
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .child(forms::input_field(&partition, s, 70.0, CONTROL_H, true, false))
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(s.ink3)
                                    .child("-1 = 轮询"),
                            ),
                    ))
                    .child(forms::field_row(s, "认证方式", sasl_mode))
                    .child(forms::field_row(
                        s,
                        "用户名",
                        forms::input_field(&sasl_user, s, 170.0, CONTROL_H, true, false),
                    ))
                    .child(forms::field_row(
                        s,
                        "密码",
                        forms::input_field(&sasl_pass, s, 170.0, CONTROL_H, false, true),
                    ))
                    .child(forms::field_row(
                        s,
                        "超时",
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .child(forms::input_field(&timeout, s, 90.0, CONTROL_H, true, false))
                            .child(div().text_size(px(12.0)).text_color(s.ink3).child("ms")),
                    )),
            );

        // —— 消息模板 ——
        let preset_idx = KAFKA_PRESETS
            .iter()
            .position(|p: &Preset| p.template == cfg.template)
            .unwrap_or(KAFKA_PRESETS.len());
        let mut preset_options: Vec<(Option<&'static str>, String, usize)> = KAFKA_PRESETS
            .iter()
            .enumerate()
            .map(|(i, p)| (Some(p.category), p.name.to_string(), i))
            .collect();
        preset_options.push((Some("其他"), "自定义".to_string(), preset_idx));
        let matched = KAFKA_PRESETS.iter().find(|p| p.template == cfg.template);
        let preset_label = matched
            .map(|p| p.name.to_string())
            .unwrap_or_else(|| "自定义".to_string());
        let preset_desc: &'static str = matched
            .map(|p| p.desc)
            .unwrap_or("自定义模板：直接用下面的文本，不套用预设");
        let preset = forms::dropdown_grouped(
            "kafka-preset",
            preset_options,
            preset_label,
            260.0,
            s,
            cx,
            |app: &mut App, v: usize| apply_preset(app, v),
        );
        let format = forms::chips(
            "kafka-format",
            vec![
                (MsgFormat::Text.label().to_string(), MsgFormat::Text),
                (MsgFormat::Avro.label().to_string(), MsgFormat::Avro),
            ],
            cfg.output,
            s,
            cx,
            |app: &mut App, v: MsgFormat| app.kafka.cfg.output = v,
        );
        let template = self.text_area(
            "kafka-template",
            cfg.template.clone(),
            window,
            cx,
            |app: &mut App, v: String| {
                app.kafka.cfg.template = v;
            },
        );
        let mut avro_rows = div().flex().flex_col().gap(px(6.0));
        if cfg.output == MsgFormat::Avro {
            let schema = self.text_area(
                "kafka-avro-schema",
                cfg.avro_schema.clone(),
                window,
                cx,
                |app: &mut App, v: String| app.kafka.cfg.avro_schema = v,
            );
            let schema_id = self.text_field(
                "kafka-avro-id",
                cfg.avro_schema_id.to_string(),
                true,
                false,
                window,
                cx,
                |app: &mut App, v: String| {
                    app.kafka.cfg.avro_schema_id = num(&v, app.kafka.cfg.avro_schema_id)
                },
            );
            let confluent = forms::toggle(
                "kafka-confluent",
                cfg.avro_confluent,
                "Confluent 头",
                s,
                cx,
                flip_confluent,
            );
            let check = forms::btn("kafka-avro-check", "校验", Some("check"), Tone::Ghost, s)
                .on_click(cx.listener(|this, _, _, cx| {
                    this.kafka.avro_msg = Some(validate_avro(&this.kafka.cfg));
                    cx.notify();
                }));
            let sample = forms::btn("kafka-avro-sample", "填入示例", Some("sparkles"), Tone::Ghost, s)
                .on_click(cx.listener(|this, _, _, cx| {
                    this.kafka.cfg.avro_schema = AVRO_SAMPLE_SCHEMA.to_string();
                    this.kafka.cfg.template = AVRO_SAMPLE_RECORD.to_string();
                    this.kafka.avro_msg = Some(validate_avro(&this.kafka.cfg));
                    cx.notify();
                }));
            avro_rows = avro_rows
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.0))
                        .child(
                            div()
                                .flex_none()
                                .w(px(96.0))
                                .text_size(px(12.0))
                                .text_color(s.ink2)
                                .child("Avro Schema"),
                        )
                        .child(forms::hint(s, "JSON 文本；记录模板需与字段名一致")),
                )
                .child(div().pl(px(4.0)).child(forms::textarea_field(&schema, s, 132.0, true)))
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap(px(12.0))
                        .pl(px(4.0))
                        .child(confluent)
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(6.0))
                                .child(
                                    div()
                                        .text_size(px(12.0))
                                        .text_color(s.ink3)
                                        .child("Schema ID"),
                                )
                                .child(forms::input_field(&schema_id, s, 84.0, 28.0, true, false)),
                        )
                        .child(check)
                        .child(sample),
                )
                .children(
                    avro_msg
                        .clone()
                        .map(|(passed, msg)| forms::status_line(s, passed, &msg)),
                );
        }
        let template_card = forms::card(s)
            .flex()
            .flex_col()
            .gap(px(6.0))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(12.0))
                    .child(forms::card_header(
                        s,
                        "file-code",
                        "消息内容模板",
                        preset_desc,
                    ))
                    .child(div().flex_1())
                    .child(preset)
                    .child(format),
            )
            .child(div().pl(px(4.0)).child(forms::textarea_field(&template, s, 96.0, true)))
            .child(forms::hint(
                s,
                "变量：{{uuid}} {{ts:rfc5424}} {{host}} {{ip}} {{seq}} {{severity}} {{body}} {{rand:8}} {{int:1-100}} {{pick:a|b}} {{f:字段名}}",
            ))
            .child(avro_rows);

        // —— 数据来源与 Key ——
        let body_source = forms::chips(
            "kafka-source",
            vec![
                ("内置语料".to_string(), 0u8),
                ("导入文件".to_string(), 1u8),
            ],
            if cfg.body_source == BodySource::File { 1 } else { 0 },
            s,
            cx,
            |app: &mut App, v: u8| {
                app.kafka.cfg.body_source = if v == 1 {
                    BodySource::File
                } else {
                    BodySource::Builtin
                }
            },
        );
        let choose_file = forms::btn("kafka-file", "选择文件…", Some("folder-open"), Tone::Ghost, s)
            .on_click(cx.listener(|_this, _, _, cx| {
                // 同 syslog：对话框走后台线程，避免阻塞并重入 GPUI 消息循环
                cx.spawn(async move |this, cx| {
                    let picked = rfd::AsyncFileDialog::new()
                        .add_filter("数据文件", &["log", "txt", "csv", "json", "jsonl"])
                        .pick_file()
                        .await;
                    let Some(file) = picked else { return };
                    let path = file.path().display().to_string();
                    this.update(cx, |app, cx| {
                        app.kafka.cfg.log_file = Some(path);
                        app.kafka.preview.clear();
                        cx.notify();
                    })
                    .ok();
                })
                .detach();
            }));
        let file_label = cfg
            .log_file
            .clone()
            .unwrap_or_else(|| "（未选择）".to_string());
        let loop_toggle = forms::toggle("kafka-loop", cfg.file_loop, "循环", s, cx, flip_file_loop);
        let shuffle = forms::toggle(
            "kafka-shuffle",
            cfg.file_shuffle,
            "随机序",
            s,
            cx,
            flip_file_shuffle,
        );
        let key_mode = forms::dropdown(
            "kafka-keymode",
            KeyMode::ALL
                .iter()
                .map(|k| (k.label().to_string(), *k))
                .collect(),
            cfg.key_mode.label().to_string(),
            160.0,
            s,
            cx,
            |app: &mut App, v: KeyMode| app.kafka.cfg.key_mode = v,
        );
        let key_value = self.text_field(
            "kafka-keyval",
            cfg.key_value.clone(),
            false,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.kafka.cfg.key_value = v,
        );
        let source_card = forms::card(s)
            .flex()
            .flex_col()
            .gap(px(6.0))
            .child(forms::card_header(
                s,
                "layers",
                "数据来源与消息 Key",
                "内置语料随机取行；导入文件可循环回放",
            ))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .flex_wrap()
                    .items_center()
                    .gap(px(18.0))
                    .pl(px(4.0))
                    .child(forms::field_row(s, "数据来源", body_source))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .child(choose_file)
                            .child(
                                div()
                                    .max_w(px(320.0))
                                    .truncate()
                                    .text_size(px(12.0))
                                    .text_color(s.ink3)
                                    .child(file_label),
                            )
                            .child(loop_toggle)
                            .child(shuffle),
                    )
                    .child(forms::field_row(s, "Key 模式", key_mode))
                    .child(forms::field_row(
                        s,
                        "Key 值",
                        forms::input_field(&key_value, s, 220.0, CONTROL_H, true, false),
                    )),
            );

        // —— 发送控制 ——
        let eps = self.text_field(
            "kafka-eps",
            format!("{:.1}", cfg.eps),
            true,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.kafka.cfg.eps = num(&v, app.kafka.cfg.eps),
        );
        let batch = self.text_field(
            "kafka-batch",
            cfg.batch_size.to_string(),
            true,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.kafka.cfg.batch_size = num(&v, app.kafka.cfg.batch_size),
        );
        let compression = forms::dropdown(
            "kafka-comp",
            Compress::ALL
                .iter()
                .map(|c| (c.label().to_string(), *c))
                .collect(),
            cfg.compression.label().to_string(),
            150.0,
            s,
            cx,
            |app: &mut App, v: Compress| app.kafka.cfg.compression = v,
        );
        let total = self.text_field(
            "kafka-total",
            cfg.total_limit.to_string(),
            true,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.kafka.cfg.total_limit = num(&v, app.kafka.cfg.total_limit),
        );
        let duration = self.text_field(
            "kafka-duration",
            cfg.duration_secs.to_string(),
            true,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.kafka.cfg.duration_secs = num(&v, app.kafka.cfg.duration_secs),
        );
        let encoding = forms::dropdown(
            "kafka-enc",
            TextEncoding::ALL
                .iter()
                .filter(|e| e.can_encode())
                .map(|e| (e.label().to_string(), *e))
                .collect(),
            cfg.encoding.label().to_string(),
            150.0,
            s,
            cx,
            |app: &mut App, v: TextEncoding| app.kafka.cfg.encoding = v,
        );
        let send_card = forms::card(s)
            .flex()
            .flex_col()
            .gap(px(6.0))
            .child(forms::card_header(
                s,
                "gauge",
                "发送控制",
                "令牌桶限速；批量大小与压缩影响吞吐",
            ))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .flex_wrap()
                    .gap(px(18.0))
                    .pl(px(4.0))
                    .child(forms::field_row(
                        s,
                        "速率",
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .child(forms::input_field(&eps, s, 90.0, CONTROL_H, true, false))
                            .child(div().text_size(px(12.0)).text_color(s.ink3).child("条/秒")),
                    ))
                    .child(forms::field_row(
                        s,
                        "批量大小",
                        forms::input_field(&batch, s, 90.0, CONTROL_H, true, false),
                    ))
                    .child(forms::field_row(s, "压缩", compression))
                    .child(forms::field_row(
                        s,
                        "总条数上限",
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .child(forms::input_field(&total, s, 100.0, CONTROL_H, true, false))
                            .child(div().text_size(px(12.0)).text_color(s.ink3).child("0 = 不限")),
                    ))
                    .child(forms::field_row(
                        s,
                        "持续时间",
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .child(forms::input_field(&duration, s, 90.0, CONTROL_H, true, false))
                            .child(div().text_size(px(12.0)).text_color(s.ink3).child("秒，0 = 不限")),
                    ))
                    .child(forms::field_row(s, "消息编码", encoding)),
            );

        // —— Headers ——
        let mut headers = div().flex().flex_col().gap(px(4.0)).pl(px(4.0));
        for (i, (k, v)) in cfg.headers.iter().enumerate() {
            let key = self.text_field(
                &format!("kafka-h{i}-k"),
                k.clone(),
                false,
                false,
                window,
                cx,
                move |app: &mut App, v: String| {
                    if let Some(x) = app.kafka.cfg.headers.get_mut(i) {
                        x.0 = v;
                    }
                },
            );
            let val = self.text_field(
                &format!("kafka-h{i}-v"),
                v.clone(),
                false,
                false,
                window,
                cx,
                move |app: &mut App, v: String| {
                    if let Some(x) = app.kafka.cfg.headers.get_mut(i) {
                        x.1 = v;
                    }
                },
            );
            let del = forms::icon_btn(
                (SharedString::from(format!("kafka-h-del-{i}")), 0usize),
                "trash",
                s,
            )
            .on_click(cx.listener(move |this, _, _, cx| {
                if i < this.kafka.cfg.headers.len() {
                    this.kafka.cfg.headers.remove(i);
                    cx.notify();
                }
            }));
            headers = headers.child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(6.0))
                    .child(forms::input_field(&key, s, 130.0, 26.0, true, false))
                    .child(forms::input_field(&val, s, 220.0, 26.0, false, false))
                    .child(del),
            );
        }
        let add_header = forms::btn("kafka-h-add", "添加 Header", Some("plus"), Tone::Ghost, s)
            .on_click(cx.listener(|this, _, _, cx| {
                this.kafka
                    .cfg
                    .headers
                    .push(("key".into(), "value".into()));
                cx.notify();
            }));
        let header_card = forms::card(s)
            .flex()
            .flex_col()
            .gap(px(6.0))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(12.0))
                    .child(forms::card_header(s, "tags", "消息 Headers", ""))
                    .child(div().flex_1())
                    .child(add_header),
            )
            .child(headers);

        // —— 自定义字段 ——
        let fields_card = forms::card(s)
            .flex()
            .flex_col()
            .gap(px(6.0))
            .child(forms::card_header(
                s,
                "braces",
                "自定义字段",
                "模板里用 {{f:字段名}} 取值",
            ))
            .child(
                div().pl(px(4.0)).child(self.fields_editor(
                    s,
                    FieldOwner::Kafka,
                    window,
                    cx,
                )),
            );

        // —— 预览 ——
        let refresh_preview =
            forms::btn("kafka-preview", "刷新预览", Some("refresh-cw"), Tone::Ghost, s).on_click(
                cx.listener(|this, _, _, cx| {
                    this.kafka.preview = make_preview(&this.kafka.cfg);
                    cx.notify();
                }),
            );
        let preview_card = forms::card(s)
            .flex()
            .flex_col()
            .gap(px(6.0))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(12.0))
                    .child(forms::card_header(
                        s,
                        "eye",
                        "消息预览",
                        "每秒自动刷新；文件模式会重新读取文件最新内容",
                    ))
                    .child(div().flex_1())
                    .child(refresh_preview),
            )
            .child(
                div()
                    .pl(px(4.0))
                    .font_family(MONO)
                    .text_size(px(11.0))
                    .text_color(s.ink2)
                    .child(if preview.is_empty() {
                        "正在生成预览…".to_string()
                    } else {
                        preview
                    }),
            );

        let mut body = div()
            .id("kafka-scroll")
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(0.0))
            .gap(px(10.0))
            .pb(px(8.0))
            .overflow_y_scroll()
            .child(conn_card)
            .child(template_card)
            .child(source_card)
            .child(send_card)
            .child(fields_card)
            .child(header_card)
            .child(preview_card);
        if let Some((ok, msg)) = &self.kafka.msg {
            let (ok, msg) = (*ok, msg.clone());
            body = body.child(forms::status_line(s, ok, &msg));
        }

        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(0.0))
            .px(px(PAGE_PX))
            .gap(px(VITALS_GAP))
            .child(metrics)
            .child(body)
            .into_any_element()
    }

    // -----------------------------------------------------------------------
    // Kafka 订阅
    // -----------------------------------------------------------------------

    pub fn consume_page(
        &mut self,
        s: &Look,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let cfg: ConsumeConfig = self.consume.cfg.clone();
        let cache = self.consume.cache.clone();
        let selected = self.consume.selected;
        let status = self
            .consume
            .handle
            .as_ref()
            .map(|h| h.status())
            .unwrap_or_default();

        let metrics = forms::stat_row(
            s,
            vec![
                ("已拉取", crate::fmt_num(cache.len() as u64), "条", s.accent),
                (
                    "状态",
                    if status.running {
                        "订阅中".to_string()
                    } else if self.consume.handle.is_some() {
                        "已结束".to_string()
                    } else {
                        "空闲".to_string()
                    },
                    "",
                    if status.running { s.network } else { s.ink3 },
                ),
                ("Topic", cfg.topic.clone(), "", s.ink3),
                ("分区", cfg.partition.to_string(), "", s.ink3),
                (
                    "显示编码",
                    cfg.display_encoding
                        .map(|e| e.label().to_string())
                        .unwrap_or_else(|| "自动探测".into()),
                    "",
                    s.ink3,
                ),
            ],
        );

        // —— 连接参数 ——
        let brokers = self.text_field(
            "cons-brokers",
            cfg.brokers.clone(),
            false,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.consume.cfg.brokers = v,
        );
        let topic = self.text_field(
            "cons-topic",
            cfg.topic.clone(),
            false,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.consume.cfg.topic = v,
        );
        let partition = self.text_field(
            "cons-part",
            cfg.partition.to_string(),
            true,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.consume.cfg.partition = num(&v, app.consume.cfg.partition),
        );
        let max_msgs = self.text_field(
            "cons-max",
            cfg.max_messages.to_string(),
            true,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.consume.cfg.max_messages = num(&v, app.consume.cfg.max_messages),
        );
        let keyword = self.text_field(
            "cons-keyword",
            cfg.keyword.clone(),
            false,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.consume.cfg.keyword = v,
        );
        let offset_value = match cfg.start {
            StartPos::Offset(o) => o.to_string(),
            _ => "0".to_string(),
        };
        let offset_field = self.text_field(
            "cons-offset",
            offset_value,
            true,
            false,
            window,
            cx,
            |app: &mut App, v: String| {
                app.consume.cfg.start = StartPos::Offset(num(&v, 0i64));
            },
        );
        let start_mode = match cfg.start {
            StartPos::Earliest => 0u8,
            StartPos::Latest => 1u8,
            StartPos::Offset(_) => 2u8,
        };
        let start_chips = forms::chips(
            "cons-start",
            vec![
                ("最早".to_string(), 0u8),
                ("最新".to_string(), 1u8),
                ("指定 offset".to_string(), 2u8),
            ],
            start_mode,
            s,
            cx,
            set_start,
        );
        let follow = forms::toggle("cons-follow", cfg.follow, "持续跟随", s, cx, flip_follow);
        let encoding = forms::dropdown(
            "cons-enc",
            std::iter::once(("自动探测".to_string(), None))
                .chain(TextEncoding::ALL.iter().map(|e| (e.label().to_string(), Some(*e))))
                .collect(),
            cfg.display_encoding
                .map(|e| e.label().to_string())
                .unwrap_or_else(|| "自动探测".to_string()),
            160.0,
            s,
            cx,
            |app: &mut App, v: Option<TextEncoding>| app.consume.cfg.display_encoding = v,
        );
        let sasl_mode = forms::dropdown(
            "cons-sasl",
            SaslMode::ALL
                .iter()
                .map(|m| (m.label().to_string(), *m))
                .collect(),
            cfg.sasl.mode.label().to_string(),
            200.0,
            s,
            cx,
            |app: &mut App, v: SaslMode| app.consume.cfg.sasl.mode = v,
        );
        let sasl_user = self.text_field(
            "cons-sasl-user",
            cfg.sasl.username.clone(),
            false,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.consume.cfg.sasl.username = v,
        );
        let sasl_pass = self.text_field(
            "cons-sasl-pass",
            cfg.sasl.password.clone(),
            false,
            true,
            window,
            cx,
            |app: &mut App, v: String| app.consume.cfg.sasl.password = v,
        );
        let avro = self.text_area(
            "cons-avro",
            cfg.avro_schema.clone(),
            window,
            cx,
            |app: &mut App, v: String| app.consume.cfg.avro_schema = v,
        );
        let conn_card = forms::card(s)
            .flex()
            .flex_col()
            .gap(px(6.0))
            .child(forms::card_header(
                s,
                "inbox",
                "订阅参数",
                "手动拉取，不改动服务端消费位点",
            ))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .flex_wrap()
                    .gap(px(18.0))
                    .pl(px(4.0))
                    .child(forms::field_row(
                        s,
                        "Bootstrap",
                        forms::input_field(&brokers, s, 300.0, CONTROL_H, true, false),
                    ))
                    .child(forms::field_row(
                        s,
                        "Topic",
                        forms::input_field(&topic, s, 200.0, CONTROL_H, true, false),
                    ))
                    .child(forms::field_row(
                        s,
                        "分区",
                        forms::input_field(&partition, s, 70.0, CONTROL_H, true, false),
                    ))
                    .child(forms::field_row(
                        s,
                        "起始位点",
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .child(start_chips)
                            .child(forms::input_field(&offset_field, s, 100.0, CONTROL_H, true, false)),
                    ))
                    .child(forms::field_row(
                        s,
                        "条数上限",
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .child(forms::input_field(&max_msgs, s, 90.0, CONTROL_H, true, false))
                            .child(div().text_size(px(12.0)).text_color(s.ink3).child("0 = 不限")),
                    ))
                    .child(forms::field_row(s, "跟随", follow))
                    .child(forms::field_row(
                        s,
                        "关键字",
                        forms::input_field(&keyword, s, 170.0, CONTROL_H, true, false),
                    ))
                    .child(forms::field_row(s, "显示编码", encoding))
                    .child(forms::field_row(s, "认证方式", sasl_mode))
                    .child(forms::field_row(
                        s,
                        "用户名",
                        forms::input_field(&sasl_user, s, 170.0, CONTROL_H, true, false),
                    ))
                    .child(forms::field_row(
                        s,
                        "密码",
                        forms::input_field(&sasl_pass, s, 170.0, CONTROL_H, false, true),
                    )),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.0))
                    .child(
                        div()
                            .flex_none()
                            .w(px(96.0))
                            .text_size(px(12.0))
                            .text_color(s.ink2)
                            .child("Avro Schema"),
                    )
                    .child(forms::hint(
                        s,
                        "填了之后，带 Confluent 头的消息会按 schema 解码为 JSON",
                    )),
            )
            .child(div().pl(px(4.0)).child(forms::textarea_field(&avro, s, 66.0, true)));

        // —— 消息列表 ——
        let mut table = div().flex().flex_col();
        table = table.child(forms::table_head(
            s,
            vec![
                ("Offset", 90.0),
                ("时间", 160.0),
                ("Key", 150.0),
                ("字节", 70.0),
            ],
            div().child(
                div()
                    .text_size(px(12.0))
                    .text_color(s.ink2)
                    .child("消息体（点击展开）"),
            ),
        ));
        if cache.is_empty() {
            let empty_text = if status.running {
                status.text.clone()
            } else {
                "尚无消息。配置参数后点击「开始订阅」。".to_string()
            };
            table = table.child(
                div()
                    .px(px(12.0))
                    .py(px(14.0))
                    .child(forms::hint(s, &empty_text)),
            );
        }
        let total = cache.len();
        let start = total.saturating_sub(200);
        for (i, m) in cache.iter().enumerate().skip(start) {
            let expanded = selected == Some(m.offset);
            let offset = m.offset;
            let mut row = div()
                .id(("cons-row", i))
                .flex()
                .flex_col()
                .border_b_1()
                .border_color(s.stroke)
                .when(expanded, |d| d.bg(s.hover))
                .child(
                    div()
                        .id((SharedString::from(format!("cons-head-{i}")), 0usize))
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap(px(8.0))
                        .h(px(ROW_HEIGHT))
                        .px(px(12.0))
                        .cursor_pointer()
                        .hover(move |d| d.bg(s.hover))
                        .child(
                            div()
                                .w(px(90.0))
                                .flex_none()
                                .font_family(MONO)
                                .text_size(px(11.0))
                                .text_color(s.accent)
                                .child(m.offset.to_string()),
                        )
                        .child(
                            div()
                                .w(px(160.0))
                                .flex_none()
                                .truncate()
                                .font_family(MONO)
                                .text_size(px(11.0))
                                .text_color(s.ink3)
                                .child(m.ts.clone()),
                        )
                        .child(
                            div()
                                .w(px(150.0))
                                .flex_none()
                                .truncate()
                                .font_family(MONO)
                                .text_size(px(11.0))
                                .text_color(s.ink2)
                                .child(m.key.clone()),
                        )
                        .child(
                            div()
                                .w(px(70.0))
                                .flex_none()
                                .text_size(px(11.0))
                                .font_features(tabular())
                                .text_color(s.ink3)
                                .child(format!("{} B", m.bytes)),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(0.0))
                                .truncate()
                                .font_family(MONO)
                                .text_size(px(11.0))
                                .text_color(if m.value_is_text { s.ink } else { s.io })
                                .child(m.value.replace('\n', " ")),
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.consume.selected = if this.consume.selected == Some(offset) {
                                None
                            } else {
                                Some(offset)
                            };
                            cx.notify();
                        })),
                );
            if expanded {
                let mut detail = div()
                    .flex()
                    .flex_col()
                    .gap(px(6.0))
                    .px(px(12.0))
                    .pb(px(10.0))
                    .pl(px(102.0))
                    .child(
                        div()
                            .text_size(px(11.0))
                            .text_color(s.ink3)
                            .child(format!(
                                "分区 {} · 编码 {} · {} 字节",
                                m.partition, m.encoding, m.bytes
                            )),
                    );
                if !m.headers.is_empty() {
                    let mut hs = String::new();
                    for (k, v) in &m.headers {
                        hs.push_str(&format!("{k}={v}  "));
                    }
                    detail = detail.child(
                        div()
                            .font_family(MONO)
                            .text_size(px(11.0))
                            .text_color(s.accent)
                            .child(hs),
                    );
                }
                detail = detail.child(
                    div()
                        .font_family(MONO)
                        .text_size(px(11.0))
                        .text_color(s.ink)
                        .child(m.value.clone()),
                );
                row = row.child(detail);
            }
            table = table.child(row);
        }
        if total > 200 {
            table = table.child(
                div()
                    .px(px(12.0))
                    .py(px(6.0))
                    .child(forms::hint(
                        s,
                        &format!("共 {} 条，仅显示最近 200 条。", total),
                    )),
            );
        }
        let clear = forms::btn("cons-clear", "清空", Some("eraser"), Tone::Ghost, s)
            .on_click(cx.listener(|this, _, _, cx| this.clear_consume(cx)));
        let list_card = forms::card(s)
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(200.0))
            .gap(px(6.0))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(12.0))
                    .child(forms::card_header(s, "scroll-text", "消息", ""))
                    .child(
                        div()
                            .text_size(px(12.0))
                            .text_color(s.ink3)
                            .child(format!("{} 条", total)),
                    )
                    .child(div().flex_1())
                    .child(clear),
            )
            .children(if status.text.is_empty() {
                None
            } else {
                Some(forms::status_line(
                    s,
                    status.error.is_none(),
                    &status.text,
                ))
            })
            .child(
                div()
                    .id("cons-table-scroll")
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_h(px(0.0))
                    .overflow_y_scroll()
                    .child(table),
            );

        let mut body = div()
            .id("cons-scroll")
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(0.0))
            .gap(px(10.0))
            .pb(px(8.0))
            .child(conn_card);
        if let Some((ok, msg)) = &self.consume.msg {
            let (ok, msg) = (*ok, msg.clone());
            body = body.child(forms::status_line(s, ok, &msg));
        }
        body = body.child(list_card);

        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(0.0))
            .px(px(PAGE_PX))
            .gap(px(VITALS_GAP))
            .child(metrics)
            .child(body)
            .into_any_element()
    }
}
