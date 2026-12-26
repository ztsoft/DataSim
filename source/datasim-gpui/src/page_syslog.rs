//! Syslog 发送页：连接、TLS/TLCP、发送控制、报文模板、数据来源、自定义字段与预览。

use crate::core::config;
use crate::core::encoding::TextEncoding;
use crate::core::generator::{BodySource, GenParams, Generator};
use crate::core::logbus::{bus, Level};
use crate::core::template::SYSLOG_PRESETS;
use crate::core::util;
use crate::certs::CertStore;
use crate::forms::{self, FieldOwner, Tone};
use crate::state::num;
use crate::style::*;
use crate::syslog::{Framing, SyslogConfig, Transport};
use crate::App;
use gpui_kit::*;

/// 渲染三条示例报文（每秒自动刷新；文件模式会重新读取文件最新内容）
pub fn make_preview(cfg: &SyslogConfig) -> String {
    let p = GenParams {
        template: &cfg.template,
        hostname: &cfg.hostname,
        app: &cfg.app,
        proc_id: &cfg.proc_id,
        msgid: &cfg.msgid,
        severity: cfg.severity,
        facility: cfg.facility,
        src_ip: &cfg.source_ip,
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
            let mut lines = Vec::new();
            for _ in 0..3 {
                if let Some(b) = g.next_msg(&mut rng) {
                    lines.push(String::from_utf8_lossy(&b).to_string());
                }
            }
            lines.join("\n")
        }
        Err(e) => format!("预览失败: {e}"),
    }
}

impl App {
    fn load_cert_choices(&mut self) {
        let store = CertStore::load();
        self.syslog.cert_choices = store
            .entries
            .iter()
            .map(|e| {
                let subject = if e.info.subject.is_empty() {
                    e.error.clone().unwrap_or_default()
                } else {
                    e.info.subject.clone()
                };
                (e.id.clone(), format!("{}（{}）", e.name, subject))
            })
            .collect();
        self.syslog.cert_loaded = true;
    }

    pub fn save_syslog(&mut self, cx: &mut Context<Self>) {
        if let Err(e) = self.validate_syslog() {
            bus().push(Level::Error, "配置", format!("Syslog 配置未保存：{e}"));
            self.syslog.msg = Some((false, e.clone()));
            self.toast_custom(false, "参数有误", e, 5000, cx);
            cx.notify();
            return;
        }
        match config::save("syslog", &self.syslog.cfg) {
            Ok(_) => {
                bus().push(
                    Level::Ok,
                    "配置",
                    format!(
                        "Syslog 配置已保存：{} 条/秒 → {}:{}（{}）",
                        self.syslog.cfg.eps as u64,
                        self.syslog.cfg.target_ip,
                        self.syslog.cfg.target_port,
                        self.syslog.cfg.transport.label()
                    ),
                );
                // 正在发送时保存也要生效：按新配置重启发送任务（累计计数保留）
                let restarted = self.reapply_syslog_if_running(cx);
                let detail = if restarted {
                    "Syslog 配置已保存，发送已按新配置重启"
                } else {
                    "Syslog 配置已保存"
                };
                self.syslog.msg = Some((true, detail.into()));
                self.toast_save(true, detail, cx);
            }
            Err(e) => {
                bus().push(Level::Error, "配置", format!("保存失败: {e}"));
                self.syslog.msg = Some((false, format!("保存失败：{e}")));
                self.toast_save(false, format!("{e}"), cx);
            }
        }
        cx.notify();
    }

    pub fn syslog_page(
        &mut self,
        s: &Look,
        page_width: f32,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        if !self.syslog.cert_loaded {
            self.load_cert_choices();
        }
        let cfg = self.syslog.cfg.clone();
        let local_ips = self.syslog.local_ips.clone();
        let cert_choices = self.syslog.cert_choices.clone();
        let preview = self.syslog.preview.clone();
        let tls_like = matches!(cfg.transport, Transport::Tls | Transport::Tlcp);

        // —— 连接设置 ——
        let transport = forms::chips(
            "sys-transport",
            vec![
                ("UDP".to_string(), Transport::Udp),
                ("TCP".to_string(), Transport::Tcp),
                ("TLS".to_string(), Transport::Tls),
                ("TLCP 国密".to_string(), Transport::Tlcp),
            ],
            cfg.transport,
            s,
            cx,
            |app: &mut App, v: Transport| app.syslog.cfg.transport = v,
        );
        let target = self.text_field(
            "sys-target",
            cfg.target_ip.clone(),
            false,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.syslog.cfg.target_ip = v,
        );
        let port = self.text_field(
            "sys-port",
            cfg.target_port.to_string(),
            true,
            false,
            window,
            cx,
            |app: &mut App, v: String| {
                app.syslog.cfg.target_port = num(&v, app.syslog.cfg.target_port)
            },
        );
        let mut src_options: Vec<(String, String)> =
            vec![("0.0.0.0（系统选择）".into(), "0.0.0.0".into())];
        for ip in &local_ips {
            src_options.push((ip.clone(), ip.clone()));
        }
        let src_label = if cfg.source_ip.trim().is_empty() {
            "0.0.0.0（系统选择）".to_string()
        } else {
            cfg.source_ip.clone()
        };
        let source = forms::dropdown(
            "sys-source",
            src_options,
            src_label,
            180.0,
            s,
            cx,
            |app: &mut App, v: String| app.syslog.cfg.source_ip = v,
        );
        let refresh = forms::btn("sys-refresh", "刷新", Some("refresh-cw"), Tone::Ghost, s)
            .on_click(cx.listener(|this, _, _, cx| {
                this.syslog.local_ips = util::local_ipv4_list_refresh();
                cx.notify();
            }));
        let conns = self.text_field(
            "sys-conns",
            cfg.connections.to_string(),
            true,
            false,
            window,
            cx,
            |app: &mut App, v: String| {
                app.syslog.cfg.connections = num(&v, app.syslog.cfg.connections)
            },
        );
        let framing = forms::dropdown(
            "sys-framing",
            vec![
                (Framing::Newline.label().to_string(), Framing::Newline),
                (
                    Framing::OctetCounting.label().to_string(),
                    Framing::OctetCounting,
                ),
            ],
            cfg.framing.label().to_string(),
            220.0,
            s,
            cx,
            |app: &mut App, v: Framing| app.syslog.cfg.framing = v,
        );
        let conn_card = forms::card(s)
            .flex()
            .flex_col()
            .gap(px(6.0))
            .child(forms::card_header(
                s,
                "radio-tower",
                "连接设置",
                "传输协议、目标地址与源地址绑定",
            ))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .flex_wrap()
                    .gap(px(18.0))
                    .pl(px(4.0))
                    .child(forms::field_row(s, "传输协议", transport))
                    .child(forms::field_row(
                        s,
                        "目标地址",
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .child(forms::input_field(&target, s, 170.0, CONTROL_H, true, false))
                            .child(div().text_size(px(12.0)).text_color(s.ink3).child(":"))
                            .child(forms::input_field(&port, s, 84.0, CONTROL_H, true, false)),
                    ))
                    .child(forms::field_row(
                        s,
                        "源 IP",
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .child(source)
                            .child(refresh),
                    ))
                    .child(forms::field_row(
                        s,
                        "并发连接",
                        forms::input_field(&conns, s, 84.0, CONTROL_H, true, false),
                    ))
                    .child(forms::field_row(s, "报文分帧", framing)),
            )
            .child(forms::hint(
                s,
                "源 IP 只能绑定本机已配置的地址；如需伪造任意源地址需要原始套接字与管理员权限。",
            ));

        // —— TLS / TLCP ——
        let mut tls_card = div();
        if tls_like {
            let mut cert_options: Vec<(String, Option<String>)> =
                vec![("（不使用）".to_string(), None)];
            for (id, label) in &cert_choices {
                cert_options.push((label.clone(), Some(id.clone())));
            }
            let cert_label = cfg
                .tls
                .cert_id
                .as_ref()
                .and_then(|id| cert_choices.iter().find(|(i, _)| i == id))
                .map(|(_, l)| l.clone())
                .unwrap_or_else(|| "（不使用）".to_string());
            let cert = forms::dropdown(
                "sys-tls-cert",
                cert_options.clone(),
                cert_label,
                340.0,
                s,
                cx,
                |app: &mut App, v: Option<String>| app.syslog.cfg.tls.cert_id = v,
            );
            let reload = forms::btn("sys-tls-reload", "刷新证书", Some("refresh-cw"), Tone::Ghost, s)
                .on_click(cx.listener(|this, _, _, cx| {
                    this.syslog.cert_loaded = false;
                    this.load_cert_choices();
                    cx.notify();
                }));
            let verify = forms::toggle(
                "sys-tls-verify",
                cfg.tls.verify_server,
                "校验服务端证书",
                s,
                cx,
                |app: &mut App| app.syslog.cfg.tls.verify_server = !app.syslog.cfg.tls.verify_server,
            );
            let mts = forms::toggle(
                "sys-tls-mtls",
                cfg.tls.client_auth,
                "双向认证（mTLS）",
                s,
                cx,
                |app: &mut App| app.syslog.cfg.tls.client_auth = !app.syslog.cfg.tls.client_auth,
            );
            let sni = self.text_field(
                "sys-tls-sni",
                cfg.tls.server_name.clone(),
                false,
                false,
                window,
                cx,
                |app: &mut App, v: String| app.syslog.cfg.tls.server_name = v,
            );
            let version = forms::chips(
                "sys-tls-ver",
                vec![("TLS 1.2".to_string(), 0u8), ("TLS 1.3".to_string(), 1u8)],
                if cfg.tls.min_version == "1.3" { 1 } else { 0 },
                s,
                cx,
                |app: &mut App, v: u8| {
                    app.syslog.cfg.tls.min_version = if v == 1 { "1.3" } else { "1.2" }.into()
                },
            );
            let rows = div()
                .flex()
                .flex_row()
                .flex_wrap()
                .gap(px(18.0))
                .pl(px(4.0))
                .child(forms::field_row(
                    s,
                    "证书条目",
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.0))
                        .child(cert)
                        .child(reload),
                ))
                .child(forms::field_row(s, "SNI 名称", forms::input_field(&sni, s, 200.0, CONTROL_H, true, false)))
                .child(forms::field_row(s, "最低版本", version))
                .child(verify)
                .child(mts);
            // 未开启证书校验时给出常驻提示（默认 verify_server=false，仅建议测试环境使用）
            let rows = if cfg.transport == Transport::Tls && !cfg.tls.verify_server {
                rows.child(
                    div()
                        .pl(px(4.0))
                        .text_size(px(12.0))
                        .text_color(s.danger)
                        .child("注意：未开启「校验服务端证书」，TLS 连接不会校验服务端证书与主机名，仅建议用于测试环境。"),
                )
            } else {
                rows
            };
            let mut tlcp_rows = div();
            if cfg.transport == Transport::Tlcp {
                let enc_options = {
                    let mut v: Vec<(String, Option<String>)> =
                        vec![("（自动用 -enc 条目）".to_string(), None)];
                    for (id, label) in &cert_choices {
                        v.push((label.clone(), Some(id.clone())));
                    }
                    v
                };
                let enc_label = cfg
                    .tls
                    .enc_cert_id
                    .as_ref()
                    .and_then(|id| cert_choices.iter().find(|(i, _)| i == id))
                    .map(|(_, l)| l.clone())
                    .unwrap_or_else(|| "（自动）".to_string());
                let enc = forms::dropdown(
                    "sys-tlcp-enc",
                    enc_options,
                    enc_label,
                    340.0,
                    s,
                    cx,
                    |app: &mut App, v: Option<String>| app.syslog.cfg.tls.enc_cert_id = v,
                );
                let distid = self.text_field(
                    "sys-tlcp-distid",
                    cfg.tls.distid.clone(),
                    false,
                    false,
                    window,
                    cx,
                    |app: &mut App, v: String| app.syslog.cfg.tls.distid = v,
                );
                let pubkey = self.text_area(
                    "sys-tlcp-pubkey",
                    cfg.tls.tlcp_server_pubkey.clone(),
                    window,
                    cx,
                    |app: &mut App, v: String| app.syslog.cfg.tls.tlcp_server_pubkey = v,
                );
                tlcp_rows = div()
                    .flex()
                    .flex_col()
                    .gap(px(6.0))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .flex_wrap()
                            .gap(px(18.0))
                            .pl(px(4.0))
                            .child(forms::field_row(s, "加密证书", enc))
                            .child(forms::field_row(
                                s,
                                "SM2 标识",
                                forms::input_field(&distid, s, 220.0, CONTROL_H, true, false),
                            )),
                    )
                    .child(forms::hint(s, "服务端签名证书（PEM 或十六进制 DER，用于提取 SM2 公钥验签）"))
                    .child(div().pl(px(4.0)).child(forms::textarea_field(&pubkey, s, 64.0, true)));
            }
            tls_card = forms::card(s)
                .flex()
                .flex_col()
                .gap(px(6.0))
                .child(forms::card_header(
                    s,
                    "lock",
                    "TLS / TLCP 设置",
                    "证书来自「证书管理」里的条目",
                ))
                .child(rows)
                .child(tlcp_rows);
        }

        // —— 发送控制 ——
        let eps = self.text_field(
            "sys-eps",
            format!("{:.1}", cfg.eps),
            true,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.syslog.cfg.eps = num(&v, app.syslog.cfg.eps),
        );
        let total = self.text_field(
            "sys-total",
            cfg.total_limit.to_string(),
            true,
            false,
            window,
            cx,
            |app: &mut App, v: String| {
                app.syslog.cfg.total_limit = num(&v, app.syslog.cfg.total_limit)
            },
        );
        let duration = self.text_field(
            "sys-duration",
            cfg.duration_secs.to_string(),
            true,
            false,
            window,
            cx,
            |app: &mut App, v: String| {
                app.syslog.cfg.duration_secs = num(&v, app.syslog.cfg.duration_secs)
            },
        );
        let pad = self.text_field(
            "sys-pad",
            cfg.pad_to.to_string(),
            true,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.syslog.cfg.pad_to = num(&v, app.syslog.cfg.pad_to),
        );
        let rate_card = forms::card(s)
            .flex()
            .flex_col()
            .gap(px(6.0))
            .child(forms::card_header(
                s,
                "gauge",
                "发送控制",
                "令牌桶限速，可设条数上限或持续时间",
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
                            .child(forms::input_field(&eps, s, 92.0, CONTROL_H, true, false))
                            .child(div().text_size(px(12.0)).text_color(s.ink3).child("条/秒")),
                    ))
                    .child(forms::field_row(
                        s,
                        "总条数上限",
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .child(forms::input_field(&total, s, 96.0, CONTROL_H, true, false))
                            .child(div().text_size(px(12.0)).text_color(s.ink3).child("0 = 不限")),
                    ))
                    .child(forms::field_row(
                        s,
                        "持续时间",
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .child(forms::input_field(&duration, s, 96.0, CONTROL_H, true, false))
                            .child(div().text_size(px(12.0)).text_color(s.ink3).child("秒，0 = 不限")),
                    ))
                    .child(forms::field_row(
                        s,
                        "报文填充",
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .child(forms::input_field(&pad, s, 96.0, CONTROL_H, true, false))
                            .child(div().text_size(px(12.0)).text_color(s.ink3).child("字节，0 = 不填充")),
                    )),
            );

        // —— 报文模板 ——
        let preset_idx = SYSLOG_PRESETS
            .iter()
            .position(|p| p.template == cfg.template)
            .unwrap_or(SYSLOG_PRESETS.len());
        let mut preset_options: Vec<(Option<&'static str>, String, usize)> = SYSLOG_PRESETS
            .iter()
            .enumerate()
            .map(|(i, p)| (Some(p.category), p.name.to_string(), i))
            .collect();
        preset_options.push((Some("其他"), "自定义".to_string(), preset_idx));
        let matched = SYSLOG_PRESETS.iter().find(|p| p.template == cfg.template);
        let preset_label = matched
            .map(|p| p.name.to_string())
            .unwrap_or_else(|| "自定义".to_string());
        // 当前预设的用途说明：直接显示在卡片标题下，不用悬停
        let preset_desc: &'static str = matched
            .map(|p| p.desc)
            .unwrap_or("自定义模板：直接用下面的文本，不套用预设");
        let preset = forms::dropdown_grouped(
            "sys-preset",
            preset_options,
            preset_label,
            260.0,
            s,
            cx,
            |app: &mut App, v: usize| {
                if let Some(p) = SYSLOG_PRESETS.get(v) {
                    app.syslog.cfg.template = p.template.to_string();
                    app.syslog.preview.clear();
                }
            },
        );
        let template = self.text_area(
            "sys-template",
            cfg.template.clone(),
            window,
            cx,
            |app: &mut App, v: String| app.syslog.cfg.template = v,
        );
        let hostname = self.text_field(
            "sys-host",
            cfg.hostname.clone(),
            false,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.syslog.cfg.hostname = v,
        );
        let app_name = self.text_field(
            "sys-app",
            cfg.app.clone(),
            false,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.syslog.cfg.app = v,
        );
        let proc_id = self.text_field(
            "sys-proc",
            cfg.proc_id.clone(),
            false,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.syslog.cfg.proc_id = v,
        );
        let msgid = self.text_field(
            "sys-msgid",
            cfg.msgid.clone(),
            false,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.syslog.cfg.msgid = v,
        );
        let facility = self.text_field(
            "sys-facility",
            cfg.facility.to_string(),
            true,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.syslog.cfg.facility = num(&v, app.syslog.cfg.facility),
        );
        let severity = self.text_field(
            "sys-severity",
            cfg.severity.to_string(),
            true,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.syslog.cfg.severity = num(&v, app.syslog.cfg.severity),
        );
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
                        "报文模板",
                        preset_desc,
                    ))
                    .child(div().flex_1())
                    .child(preset),
            )
            .child(div().pl(px(4.0)).child(forms::textarea_field(&template, s, 84.0, true)))
            .child(forms::hint(
                s,
                "变量：{{pri}} {{ts:rfc5424}} {{ts:rfc3164}} {{ts:cef}} {{ts:huawei}} {{host}} {{ip}} {{app}} {{proc}} {{msgid}} {{seq}} {{severity}} {{facility}} {{body}} {{uuid}} {{rand:6}} {{hex:8}} {{int:1-100}} {{pick:a|b}} {{f:字段名}}",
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
                        "主机名",
                        forms::input_field(&hostname, s, 150.0, CONTROL_H, true, false),
                    ))
                    .child(forms::field_row(
                        s,
                        "应用名",
                        forms::input_field(&app_name, s, 130.0, CONTROL_H, true, false),
                    ))
                    .child(forms::field_row(
                        s,
                        "进程号",
                        forms::input_field(&proc_id, s, 130.0, CONTROL_H, true, false),
                    ))
                    .child(forms::field_row(
                        s,
                        "MsgID",
                        forms::input_field(&msgid, s, 110.0, CONTROL_H, true, false),
                    ))
                    .child(forms::field_row(
                        s,
                        "Facility",
                        forms::input_field(&facility, s, 70.0, CONTROL_H, true, false),
                    ))
                    .child(forms::field_row(
                        s,
                        "Severity",
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .child(forms::input_field(&severity, s, 70.0, CONTROL_H, true, false))
                            .child(div().text_size(px(12.0)).text_color(s.ink3).child("255 = 随机")),
                    )),
            );

        // —— 数据来源与编码 ——
        let source_chips = forms::chips(
            "sys-source-kind",
            vec![
                ("内置样例语料".to_string(), 0u8),
                ("导入日志文件".to_string(), 1u8),
            ],
            if cfg.body_source == BodySource::File { 1 } else { 0 },
            s,
            cx,
            |app: &mut App, v: u8| {
                app.syslog.cfg.body_source = if v == 1 {
                    BodySource::File
                } else {
                    BodySource::Builtin
                }
            },
        );
        let choose = forms::btn("sys-file", "选择文件…", Some("folder-open"), Tone::Ghost, s)
            .on_click(cx.listener(|_this, _, _, cx| {
                // 系统对话框必须放到后台线程弹：rfd 的同步 API 会在当前线程跑模态
                // 消息泵，消息重入 GPUI 时撞上已持有的 App 借用（RefCell already
                // borrowed）→ panic；panic=abort 下直接杀进程。AsyncFileDialog 内部
                // 用 std::thread::spawn，不碰主线程消息循环。
                cx.spawn(async move |this, cx| {
                    let picked = rfd::AsyncFileDialog::new()
                        .add_filter("日志文件", &["log", "txt", "csv", "json"])
                        .pick_file()
                        .await;
                    let Some(file) = picked else { return };
                    let path = file.path().display().to_string();
                    this.update(cx, |app, cx| {
                        app.syslog.cfg.log_file = Some(path);
                        app.syslog.preview.clear();
                        cx.notify();
                    })
                    .ok();
                })
                .detach();
            }));
        let file_label = cfg
            .log_file
            .clone()
            .unwrap_or_else(|| "（未选择文件）".to_string());
        let file_loop = forms::toggle(
            "sys-file-loop",
            cfg.file_loop,
            "循环",
            s,
            cx,
            |app: &mut App| app.syslog.cfg.file_loop = !app.syslog.cfg.file_loop,
        );
        let file_shuffle = forms::toggle(
            "sys-file-shuffle",
            cfg.file_shuffle,
            "随机顺序",
            s,
            cx,
            |app: &mut App| app.syslog.cfg.file_shuffle = !app.syslog.cfg.file_shuffle,
        );
        let file_enc = forms::dropdown(
            "sys-file-enc",
            std::iter::once(("自动探测".to_string(), None))
                .chain(TextEncoding::ALL.iter().map(|e| (e.label().to_string(), Some(*e))))
                .collect(),
            cfg.file_encoding
                .map(|e| e.label().to_string())
                .unwrap_or_else(|| "自动探测".to_string()),
            150.0,
            s,
            cx,
            |app: &mut App, v: Option<TextEncoding>| app.syslog.cfg.file_encoding = v,
        );
        let encoding = forms::dropdown(
            "sys-encoding",
            TextEncoding::ALL
                .iter()
                .filter(|e| e.can_encode())
                .map(|e| (e.label().to_string(), *e))
                .collect(),
            cfg.encoding.label().to_string(),
            150.0,
            s,
            cx,
            |app: &mut App, v: TextEncoding| app.syslog.cfg.encoding = v,
        );
        let mut source_body = div()
            .flex()
            .flex_col()
            .gap(px(6.0))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .flex_wrap()
                    .items_center()
                    .gap(px(18.0))
                    .pl(px(4.0))
                    .child(forms::field_row(s, "数据来源", source_chips))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .child(choose)
                            .child(
                                div()
                                    .max_w(px(320.0))
                                    .truncate()
                                    .text_size(px(12.0))
                                    .text_color(s.ink3)
                                    .child(file_label),
                            )
                            .child(file_loop)
                            .child(file_shuffle),
                    )
                    .child(forms::field_row(s, "文件编码", file_enc))
                    .child(forms::field_row(s, "报文编码", encoding)),
            );
        if cfg.body_source == BodySource::File {
            source_body = source_body.child(forms::hint(
                s,
                "文件每一行作为一条日志正文，用模板里的 {{body}} 引用；同名字段会被自定义字段就地替换。",
            ));
        }
        let source_card = forms::card(s)
            .flex()
            .flex_col()
            .gap(px(6.0))
            .child(forms::card_header(
                s,
                "layers",
                "数据来源与编码",
                "内置语料随机取行；导入文件可循环回放",
            ))
            .child(source_body);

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
            .child(div().pl(px(4.0)).child(self.fields_editor(
                s,
                FieldOwner::Syslog,
                window,
                cx,
            )));

        // —— 预览 ——
        let refresh_preview =
            forms::btn("sys-preview", "刷新预览", Some("refresh-cw"), Tone::Ghost, s).on_click(
                cx.listener(|this, _, _, cx| {
                    this.syslog.preview = make_preview(&this.syslog.cfg);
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
                        "实时预览",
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
            .id("syslog-scroll")
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(0.0))
            .gap(px(10.0))
            .pb(px(8.0))
            .overflow_y_scroll()
            .child(conn_card);
        if tls_like {
            body = body.child(tls_card);
        }
        body = body
            .child(rate_card)
            .child(template_card)
            .child(source_card)
            .child(fields_card)
            .child(preview_card);
        if let Some((ok, msg)) = &self.syslog.msg {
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
            .child(self.vitals_band(s, page_width - 2.0 * PAGE_PX))
            .child(body)
            .into_any_element()
    }
}
