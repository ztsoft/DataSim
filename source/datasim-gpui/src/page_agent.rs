//! SNMP Agent 页面：监听设置、SNMPv3 用户表、OID 数据表与随机 OID 批量生成。

use crate::core::logbus::{bus, Level};
use crate::core::util;
use crate::forms::{self, Tone};
use crate::snmp::agent::V3User;
use crate::snmp::oidgen::{default_mib, OidEntry, ValueKind, ValueMode};
use crate::snmp::usm::{AuthProto, PrivProto};
use crate::state::num;
use crate::style::*;
use crate::App;
use gpui_kit::*;

/// 单页最多渲染的表格行数（生成上万条时不至于卡死）
const MAX_ROWS: usize = 400;

impl App {
    pub fn agent_page(
        &mut self,
        s: &Look,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let snap = self.cache.agent.clone();
        let cfg = self.agent.cfg.clone();
        let local_ips = self.agent.local_ips.clone();
        let mib_count = cfg.entries.len();

        let metrics = forms::stat_row(
            s,
            vec![
                ("已响应请求", crate::fmt_num(snap.sent), "次", s.accent),
                (
                    "实时速率",
                    util::fmt_eps(snap.instant_eps),
                    "次/秒",
                    s.network,
                ),
                (
                    "发送失败",
                    snap.failed.to_string(),
                    "次",
                    if snap.failed > 0 { s.danger } else { s.ink3 },
                ),
                ("流量", util::fmt_bytes(snap.bytes), "", s.ink3),
                ("MIB 条目", mib_count.to_string(), "条", s.ink3),
            ],
        );

        // —— 监听设置 ——
        let mut bind_options: Vec<(String, String)> =
            vec![("0.0.0.0（全部）".into(), "0.0.0.0".into())];
        for ip in &local_ips {
            bind_options.push((ip.clone(), ip.clone()));
        }
        let bind_label = if cfg.bind_ip.trim().is_empty() {
            "0.0.0.0（全部）".to_string()
        } else {
            cfg.bind_ip.clone()
        };
        let bind = forms::dropdown(
            "agent-bind",
            bind_options,
            bind_label,
            170.0,
            s,
            cx,
            |app: &mut App, v: String| app.agent.cfg.bind_ip = v,
        );
        let refresh = forms::btn("agent-refresh", "刷新", Some("refresh-cw"), Tone::Ghost, s)
            .on_click(cx.listener(|this, _, _, cx| {
                this.agent.local_ips = util::local_ipv4_list_refresh();
                cx.notify();
            }));
        let port = self.text_field(
            "agent-port",
            cfg.port.to_string(),
            true,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.agent.cfg.port = num(&v, app.agent.cfg.port),
        );
        let community = self.text_field(
            "agent-community",
            cfg.community.clone(),
            false,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.agent.cfg.community = v,
        );
        let version = forms::chips(
            "agent-ver",
            vec![("v1".into(), 1u8), ("v2c".into(), 2u8), ("v3".into(), 3u8)],
            cfg.version,
            s,
            cx,
            |app: &mut App, v: u8| app.agent.cfg.version = v,
        );
        let listen_card = forms::card(s)
            .flex()
            .flex_col()
            .gap(px(6.0))
            .child(forms::card_header(
                s,
                "server",
                "监听设置",
                "被管设备的地址、团体名与协议版本",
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
                        "监听地址",
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .child(bind)
                            .child(refresh),
                    ))
                    .child(forms::field_row(
                        s,
                        "端口",
                        forms::input_field(&port, s, 110.0, CONTROL_H, true, false),
                    ))
                    .child(forms::field_row(
                        s,
                        "Community",
                        forms::input_field(&community, s, 170.0, CONTROL_H, true, false),
                    ))
                    .child(forms::field_row(s, "协议版本", version)),
            )
            .child(forms::hint(
                s,
                "标准 SNMP 端口为 161。若被本机其他服务占用，可先用非标端口验证，再用 snmpwalk 指向该端口。",
            ));

        // —— SNMPv3 用户 ——
        let mut v3_card = div();
        if cfg.version == 3 {
            let engine = self.text_field(
                "agent-engine",
                cfg.engine_id.clone(),
                false,
                false,
                window,
                cx,
                |app: &mut App, v: String| app.agent.cfg.engine_id = v,
            );
            let mut users = div().flex().flex_col().gap(px(6.0));
            let users_snapshot = cfg.v3_users.clone();
            for (i, u) in users_snapshot.iter().enumerate() {
                let name = self.text_field(
                    &format!("agent-u{i}-name"),
                    u.name.clone(),
                    false,
                    false,
                    window,
                    cx,
                    move |app: &mut App, v: String| {
                        if let Some(x) = app.agent.cfg.v3_users.get_mut(i) {
                            x.name = v;
                        }
                    },
                );
                let apass = self.text_field(
                    &format!("agent-u{i}-apass"),
                    u.auth_pass.clone(),
                    false,
                    true,
                    window,
                    cx,
                    move |app: &mut App, v: String| {
                        if let Some(x) = app.agent.cfg.v3_users.get_mut(i) {
                            x.auth_pass = v;
                        }
                    },
                );
                let ppass = self.text_field(
                    &format!("agent-u{i}-ppass"),
                    u.priv_pass.clone(),
                    false,
                    true,
                    window,
                    cx,
                    move |app: &mut App, v: String| {
                        if let Some(x) = app.agent.cfg.v3_users.get_mut(i) {
                            x.priv_pass = v;
                        }
                    },
                );
                let auth = forms::dropdown(
                    format!("agent-u{i}-auth"),
                    AuthProto::ALL
                        .iter()
                        .map(|a| (a.label().to_string(), *a))
                        .collect(),
                    u.auth_proto.label().to_string(),
                    170.0,
                    s,
                    cx,
                    move |app: &mut App, v: AuthProto| {
                        if let Some(x) = app.agent.cfg.v3_users.get_mut(i) {
                            x.auth_proto = v;
                        }
                    },
                );
                let privd = forms::dropdown(
                    format!("agent-u{i}-priv"),
                    PrivProto::ALL
                        .iter()
                        .map(|p| (p.label().to_string(), *p))
                        .collect(),
                    u.priv_proto.label().to_string(),
                    150.0,
                    s,
                    cx,
                    move |app: &mut App, v: PrivProto| {
                        if let Some(x) = app.agent.cfg.v3_users.get_mut(i) {
                            x.priv_proto = v;
                        }
                    },
                );
                let del = forms::icon_btn(
                    (SharedString::from(format!("agent-u-del-{i}")), 0usize),
                    "trash",
                    s,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    if i < this.agent.cfg.v3_users.len() {
                        this.agent.cfg.v3_users.remove(i);
                        cx.notify();
                    }
                }));
                users = users.child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap(px(6.0))
                        .child(forms::input_field(&name, s, 110.0, 28.0, false, false))
                        .child(auth)
                        .child(forms::input_field(&apass, s, 120.0, 28.0, false, true))
                        .child(privd)
                        .child(forms::input_field(&ppass, s, 120.0, 28.0, false, true))
                        .child(del),
                );
            }
            let add = forms::btn("agent-u-add", "添加用户", Some("plus"), Tone::Ghost, s)
                .on_click(cx.listener(|this, _, _, cx| {
                    this.agent.cfg.v3_users.push(V3User::new(
                        "user1",
                        AuthProto::Sha256,
                        "authpass123",
                        PrivProto::Aes128,
                        "privpass123",
                    ));
                    cx.notify();
                }));
            v3_card = forms::card(s)
                .flex()
                .flex_col()
                .gap(px(6.0))
                .child(forms::card_header(
                    s,
                    "key-round",
                    "SNMPv3 用户（USM）",
                    "认证与加密口令需与查询端一致",
                ))
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap(px(12.0))
                        .pl(px(4.0))
                        .child(forms::field_row(
                            s,
                            "引擎 ID",
                            forms::input_field(&engine, s, 330.0, CONTROL_H, true, false),
                        ))
                        .child(forms::hint(s, "十六进制，留空则按端口自动生成")),
                )
                .child(div().pl(px(4.0)).child(users))
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap(px(12.0))
                        .pl(px(4.0))
                        .child(add)
                        .child(forms::hint(
                            s,
                            "认证口令至少 8 字节；加密口令与认证口令可不同。",
                        )),
                );
        }

        // —— OID 数据表 ——
        let mut table = div().flex().flex_col().pl(px(4.0));
        table = table.child(forms::table_head(
            s,
            vec![
                ("OID", 240.0),
                ("类型", 150.0),
                ("方式", 84.0),
                ("固定值 / 最小值", 120.0),
                ("最大值", 96.0),
                ("预览", 120.0),
            ],
            div(),
        ));
        // 只克隆要显示的 MAX_ROWS 条（条目数可被导入/随机生成撑到很大，整份 clone 会造成每帧巨量分配）
        let entries: Vec<_> = cfg.entries.iter().take(MAX_ROWS).cloned().collect();
        for (i, e) in entries.iter().enumerate() {
            let oid = self.text_field(
                &format!("agent-oid{i}-oid"),
                e.oid.clone(),
                false,
                false,
                window,
                cx,
                move |app: &mut App, v: String| {
                    if let Some(x) = app.agent.cfg.entries.get_mut(i) {
                        x.oid = v;
                    }
                },
            );
            let min = self.text_field(
                &format!("agent-oid{i}-min"),
                e.min.clone(),
                false,
                false,
                window,
                cx,
                move |app: &mut App, v: String| {
                    if let Some(x) = app.agent.cfg.entries.get_mut(i) {
                        x.min = v;
                    }
                },
            );
            let max = self.text_field(
                &format!("agent-oid{i}-max"),
                e.max.clone(),
                false,
                false,
                window,
                cx,
                move |app: &mut App, v: String| {
                    if let Some(x) = app.agent.cfg.entries.get_mut(i) {
                        x.max = v;
                    }
                },
            );
            let kind = forms::dropdown(
                format!("agent-oid{i}-kind"),
                ValueKind::ALL
                    .iter()
                    .map(|k| (k.label().to_string(), *k))
                    .collect(),
                match e.kind {
                    ValueKind::Integer => "Integer",
                    ValueKind::OctetString => "String",
                    ValueKind::Counter32 => "Counter32",
                    ValueKind::Gauge32 => "Gauge32",
                    ValueKind::TimeTicks => "TimeTicks",
                    ValueKind::IpAddress => "IpAddress",
                    ValueKind::Oid => "OID",
                    ValueKind::Counter64 => "Counter64",
                }
                .to_string(),
                150.0,
                s,
                cx,
                move |app: &mut App, v: ValueKind| {
                    if let Some(x) = app.agent.cfg.entries.get_mut(i) {
                        x.kind = v;
                    }
                },
            );
            let mode = forms::dropdown(
                format!("agent-oid{i}-mode"),
                vec![
                    ("固定".to_string(), ValueMode::Fixed),
                    ("随机".to_string(), ValueMode::Random),
                ],
                if e.mode == ValueMode::Fixed {
                    "固定"
                } else {
                    "随机"
                }
                .to_string(),
                84.0,
                s,
                cx,
                move |app: &mut App, v: ValueMode| {
                    if let Some(x) = app.agent.cfg.entries.get_mut(i) {
                        x.mode = v;
                    }
                },
            );
            let del = forms::icon_btn(
                (SharedString::from(format!("agent-oid-del-{i}")), 0usize),
                "trash",
                s,
            )
            .on_click(cx.listener(move |this, _, _, cx| {
                if i < this.agent.cfg.entries.len() {
                    this.agent.cfg.entries.remove(i);
                    cx.notify();
                }
            }));
            table = table.child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(8.0))
                    .h(px(34.0))
                    .px(px(12.0))
                    .border_b_1()
                    .border_color(s.stroke)
                    .child(forms::input_field(&oid, s, 240.0, 26.0, true, false))
                    .child(kind)
                    .child(mode)
                    .child(forms::input_field(&min, s, 120.0, 26.0, false, false))
                    .child(forms::input_field(&max, s, 96.0, 26.0, false, false))
                    .child(
                        div()
                            .w(px(120.0))
                            .flex_none()
                            .truncate()
                            .font_family(MONO)
                            .text_size(px(11.0))
                            .text_color(s.ink3)
                            .child(e.preview()),
                    )
                    .child(del),
            );
        }
        if cfg.entries.len() > MAX_ROWS {
            table = table.child(
                div()
                    .px(px(12.0))
                    .py(px(6.0))
                    .child(forms::hint(
                        s,
                        &format!(
                            "共 {} 条，仅显示前 {} 条；可用随机生成器重建列表。",
                            entries.len(),
                            MAX_ROWS
                        ),
                    )),
            );
        }

        let add_entry = forms::btn("agent-oid-add", "添加条目", Some("plus"), Tone::Ghost, s)
            .on_click(cx.listener(|this, _, _, cx| {
                this.agent.cfg.entries.push(OidEntry::new(
                    "1.3.6.1.4.1.99999.1.1.0",
                    ValueKind::Integer,
                    ValueMode::Random,
                    "0",
                    "100",
                ));
                cx.notify();
            }));
        let load_mib = forms::btn(
            "agent-oid-mib",
            "载入标准 MIB",
            Some("list-plus"),
            Tone::Ghost,
            s,
        )
        .on_click(cx.listener(|this, _, _, cx| {
            this.agent.cfg.entries = default_mib();
            cx.notify();
        }));
        let clear_mib = forms::btn("agent-oid-clear", "清空", Some("eraser"), Tone::Ghost, s)
            .on_click(cx.listener(|this, _, _, cx| {
                this.agent.cfg.entries.clear();
                cx.notify();
            }));
        let export = forms::btn(
            "agent-oid-export",
            "导出 JSON",
            Some("download"),
            Tone::Ghost,
            s,
        )
        .on_click(cx.listener(|_this, _, _, cx| {
            // 对话框走后台线程，避免模态消息泵重入 GPUI（见 page_syslog 同处注释）
            cx.spawn(async move |this, cx| {
                let picked = rfd::AsyncFileDialog::new()
                    .set_file_name("mib.json")
                    .save_file()
                    .await;
                let Some(file) = picked else { return };
                let path = file.path().to_path_buf();
                this.update(cx, |app, cx| {
                    if let Ok(text) = serde_json::to_string_pretty(&app.agent.cfg.entries) {
                        let ok = std::fs::write(&path, text).is_ok();
                        app.agent.msg = Some((
                            ok,
                            if ok {
                                format!("已导出到 {}", path.display())
                            } else {
                                format!("写入失败：{}", path.display())
                            },
                        ));
                        cx.notify();
                    }
                })
                .ok();
            })
            .detach();
        }));
        let import = forms::btn("agent-oid-import", "导入 JSON", Some("upload"), Tone::Ghost, s)
            .on_click(cx.listener(|_this, _, _, cx| {
                // 对话框走后台线程，避免模态消息泵重入 GPUI（见 page_syslog 同处注释）
                cx.spawn(async move |this, cx| {
                    let picked = rfd::AsyncFileDialog::new()
                        .add_filter("JSON", &["json"])
                        .pick_file()
                        .await;
                    let Some(file) = picked else { return };
                    let path = file.path().to_path_buf();
                    this.update(cx, |app, cx| {
                        let parsed = std::fs::read_to_string(&path)
                            .ok()
                            .and_then(|t| serde_json::from_str::<Vec<OidEntry>>(&t).ok());
                        match parsed {
                            Some(v) => {
                                let n = v.len();
                                app.agent.cfg.entries = v;
                                app.agent.msg = Some((true, format!("已导入 {n} 条 OID 条目")));
                            }
                            None => {
                                app.agent.msg = Some((false, "导入失败：不是有效的 OID 列表".into()))
                            }
                        }
                        cx.notify();
                    })
                    .ok();
                })
                .detach();
            }));
        let oid_card = forms::card(s)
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
                        "table-2",
                        "OID 数据表",
                        "被查询时按规则重新生成取值",
                    ))
                    .child(div().flex_1())
                    .child(add_entry)
                    .child(load_mib)
                    .child(clear_mib)
                    .child(export)
                    .child(import),
            )
            .child(table);

        // —— 随机 OID 批量生成 ——
        let rand = self.agent.rand.clone();
        let prefix = self.text_field(
            "agent-rand-prefix",
            rand.prefix.clone(),
            false,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.agent.rand.prefix = v,
        );
        let count = self.text_field(
            "agent-rand-count",
            rand.count.to_string(),
            true,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.agent.rand.count = num(&v, app.agent.rand.count),
        );
        let dmin = self.text_field(
            "agent-rand-dmin",
            rand.depth_min.to_string(),
            true,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.agent.rand.depth_min = num(&v, app.agent.rand.depth_min),
        );
        let dmax = self.text_field(
            "agent-rand-dmax",
            rand.depth_max.to_string(),
            true,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.agent.rand.depth_max = num(&v, app.agent.rand.depth_max),
        );
        let rmin = self.text_field(
            "agent-rand-min",
            rand.min.clone(),
            false,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.agent.rand.min = v,
        );
        let rmax = self.text_field(
            "agent-rand-max",
            rand.max.clone(),
            false,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.agent.rand.max = v,
        );
        let rkind = forms::dropdown(
            "agent-rand-kind",
            ValueKind::ALL
                .iter()
                .map(|k| (k.label().to_string(), *k))
                .collect(),
            rand.kind.label().to_string(),
            200.0,
            s,
            cx,
            |app: &mut App, v: ValueKind| app.agent.rand.kind = v,
        );
        let rmode = forms::dropdown(
            "agent-rand-mode",
            vec![
                ("固定".to_string(), ValueMode::Fixed),
                ("随机".to_string(), ValueMode::Random),
            ],
            if rand.mode == ValueMode::Fixed {
                "固定"
            } else {
                "随机"
            }
            .to_string(),
            120.0,
            s,
            cx,
            |app: &mut App, v: ValueMode| app.agent.rand.mode = v,
        );
        let seq = forms::toggle(
            "agent-rand-seq",
            rand.sequential_index,
            "末段连续索引",
            s,
            cx,
            |app: &mut App| app.agent.rand.sequential_index = !app.agent.rand.sequential_index,
        );
        let gen_append = forms::btn(
            "agent-rand-append",
            "生成并追加",
            Some("wand-sparkles"),
            Tone::Primary,
            s,
        )
        .on_click(cx.listener(|this, _, _, cx| {
            let gen = this.agent.rand.generate();
            let n = gen.len();
            this.agent.cfg.entries.extend(gen);
            bus().push(
                Level::Ok,
                "SNMP",
                format!("已随机生成 {n} 条 OID 条目"),
            );
            this.agent.msg = Some((true, format!("已追加 {n} 条随机 OID 条目")));
            cx.notify();
        }));
        let gen_replace = forms::btn(
            "agent-rand-replace",
            "生成并替换",
            Some("shuffle"),
            Tone::Ghost,
            s,
        )
        .on_click(cx.listener(|this, _, _, cx| {
            let gen = this.agent.rand.generate();
            let n = gen.len();
            this.agent.cfg.entries = gen;
            bus().push(
                Level::Ok,
                "SNMP",
                format!("已用 {n} 条随机 OID 替换当前列表"),
            );
            this.agent.msg = Some((true, format!("已用 {n} 条随机 OID 替换列表")));
            cx.notify();
        }));
        let rand_card = forms::card(s)
            .flex()
            .flex_col()
            .gap(px(6.0))
            .child(forms::card_header(
                s,
                "dices",
                "随机 OID 批量生成",
                "按前缀与深度造出一棵像真实设备的 OID 树",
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
                        "OID 前缀",
                        forms::input_field(&prefix, s, 220.0, CONTROL_H, true, false),
                    ))
                    .child(forms::field_row(
                        s,
                        "生成数量",
                        forms::input_field(&count, s, 90.0, CONTROL_H, true, false),
                    ))
                    .child(forms::field_row(
                        s,
                        "层级深度",
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .child(forms::input_field(&dmin, s, 56.0, CONTROL_H, true, false))
                            .child(div().text_size(px(12.0)).text_color(s.ink3).child("~"))
                            .child(forms::input_field(&dmax, s, 56.0, CONTROL_H, true, false)),
                    ))
                    .child(forms::field_row(s, "值类型", rkind))
                    .child(forms::field_row(s, "取值方式", rmode))
                    .child(forms::field_row(
                        s,
                        "最小值",
                        forms::input_field(&rmin, s, 110.0, CONTROL_H, false, false),
                    ))
                    .child(forms::field_row(
                        s,
                        "最大值",
                        forms::input_field(&rmax, s, 110.0, CONTROL_H, false, false),
                    ))
                    .child(forms::field_row(s, "索引", seq)),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(12.0))
                    .pl(px(4.0))
                    .child(gen_append)
                    .child(gen_replace)
                    .child(forms::hint(
                        s,
                        "被 NMS 轮询时随机值每次都会变化，更接近真实设备。",
                    )),
            );

        let mut body = div()
            .id("agent-scroll")
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(0.0))
            .gap(px(10.0))
            .pb(px(8.0))
            .overflow_y_scroll()
            .child(listen_card);
        if cfg.version == 3 {
            body = body.child(v3_card);
        }
        body = body.child(oid_card).child(rand_card);
        if let Some((ok, msg)) = &self.agent.msg {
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
}
