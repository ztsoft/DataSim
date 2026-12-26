//! SNMP 查询页与 SNMP Trap 页。

use crate::core::util;
use crate::forms::{self, Tone};
use crate::snmp::client::{QueryOp, V3Auth};
use crate::snmp::oidgen::{OidEntry, ValueKind, ValueMode, TRAP_PRESETS};
use crate::snmp::usm::{AuthProto, PrivProto};
use crate::state::num;
use crate::style::*;
use crate::App;
use gpui_kit::*;

/// 查询页最多渲染的结果行
const MAX_ROWS: usize = 500;

fn apply_trap_preset(app: &mut App, idx: usize) {
    if let Some(p) = TRAP_PRESETS.get(idx) {
        app.trap.cfg.trap_oid = p.trap_oid.to_string();
        if !p.extra.is_empty() {
            app.trap.cfg.varbinds = p
                .extra
                .iter()
                .map(|(oid, val, kind)| OidEntry::new(oid, *kind, ValueMode::Fixed, val, ""))
                .collect();
        }
    }
}

impl App {
    // -----------------------------------------------------------------------
    // SNMP 查询
    // -----------------------------------------------------------------------

    pub fn snmp_get_page(
        &mut self,
        s: &Look,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        // 选了 v3 但还没填用户：先补一份默认值，表单才有东西可改
        if self.snmp_get.cfg.version == 3 && self.snmp_get.cfg.v3.is_none() {
            self.snmp_get.cfg.v3 = Some(V3Auth::default());
        }
        let cfg = self.snmp_get.cfg.clone();
        let op = self.snmp_get.op;
        let rows = self.snmp_get.rows.clone();
        let summary = self.snmp_get.summary.clone();
        let ok = self.snmp_get.ok;
        let requests = self.snmp_get.requests;
        let elapsed = self.snmp_get.elapsed_ms;

        let metrics = forms::stat_row(
            s,
            vec![
                ("结果行", rows.len().to_string(), "行", s.accent),
                ("请求次数", requests.to_string(), "次", s.network),
                ("总耗时", elapsed.to_string(), "ms", s.ink3),
                (
                    "目标",
                    format!("{}:{}", cfg.target_ip, cfg.target_port),
                    "",
                    s.ink3,
                ),
            ],
        );

        // —— 查询参数 ——
        let target = self.text_field(
            "get-target",
            cfg.target_ip.clone(),
            false,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.snmp_get.cfg.target_ip = v,
        );
        let port = self.text_field(
            "get-port",
            cfg.target_port.to_string(),
            true,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.snmp_get.cfg.target_port = num(&v, app.snmp_get.cfg.target_port),
        );
        let community = self.text_field(
            "get-community",
            cfg.community.clone(),
            false,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.snmp_get.cfg.community = v,
        );
        let version = forms::chips(
            "get-ver",
            vec![("v1".into(), 1u8), ("v2c".into(), 2u8), ("v3".into(), 3u8)],
            cfg.version,
            s,
            cx,
            |app: &mut App, v: u8| app.snmp_get.cfg.version = v,
        );
        let operation = forms::dropdown(
            "get-op",
            QueryOp::ALL
                .iter()
                .map(|o| (o.label().to_string(), *o))
                .collect(),
            op.label().to_string(),
            190.0,
            s,
            cx,
            |app: &mut App, v: QueryOp| app.snmp_get.op = v,
        );
        let timeout = self.text_field(
            "get-timeout",
            cfg.timeout_ms.to_string(),
            true,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.snmp_get.cfg.timeout_ms = num(&v, app.snmp_get.cfg.timeout_ms),
        );
        let retries = self.text_field(
            "get-retries",
            cfg.retries.to_string(),
            true,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.snmp_get.cfg.retries = num(&v, app.snmp_get.cfg.retries),
        );
        let max_rows = self.text_field(
            "get-maxrows",
            cfg.max_rows.to_string(),
            true,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.snmp_get.cfg.max_rows = num(&v, app.snmp_get.cfg.max_rows),
        );
        let query_card = forms::card(s)
            .flex()
            .flex_col()
            .gap(px(6.0))
            .child(forms::card_header(
                s,
                "radar",
                "查询参数",
                "主动向设备发起 GET / GETNEXT / WALK",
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
                        "目标地址",
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .child(forms::input_field(&target, s, 160.0, CONTROL_H, true, false))
                            .child(div().text_size(px(12.0)).text_color(s.ink3).child(":"))
                            .child(forms::input_field(&port, s, 84.0, CONTROL_H, true, false)),
                    ))
                    .child(forms::field_row(
                        s,
                        "Community",
                        forms::input_field(&community, s, 150.0, CONTROL_H, true, false),
                    ))
                    .child(forms::field_row(s, "版本", version))
                    .child(forms::field_row(s, "操作", operation))
                    .child(forms::field_row(
                        s,
                        "超时 / 重试",
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .child(forms::input_field(&timeout, s, 78.0, CONTROL_H, true, false))
                            .child(div().text_size(px(12.0)).text_color(s.ink3).child("ms /"))
                            .child(forms::input_field(&retries, s, 54.0, CONTROL_H, true, false)),
                    ))
                    .child(forms::field_row(
                        s,
                        "WALK 上限",
                        forms::input_field(&max_rows, s, 92.0, CONTROL_H, true, false),
                    )),
            );

        // —— v3 用户 ——
        let mut v3_card = div();
        if cfg.version == 3 {
            let v3 = cfg.v3.clone().unwrap_or_default();
            let user = self.text_field(
                "get-v3-user",
                v3.user.clone(),
                false,
                false,
                window,
                cx,
                |app: &mut App, v: String| {
                    if let Some(x) = app.snmp_get.cfg.v3.as_mut() {
                        x.user = v;
                    }
                },
            );
            let apass = self.text_field(
                "get-v3-apass",
                v3.auth_pass.clone(),
                false,
                true,
                window,
                cx,
                |app: &mut App, v: String| {
                    if let Some(x) = app.snmp_get.cfg.v3.as_mut() {
                        x.auth_pass = v;
                    }
                },
            );
            let ppass = self.text_field(
                "get-v3-ppass",
                v3.priv_pass.clone(),
                false,
                true,
                window,
                cx,
                |app: &mut App, v: String| {
                    if let Some(x) = app.snmp_get.cfg.v3.as_mut() {
                        x.priv_pass = v;
                    }
                },
            );
            let context = self.text_field(
                "get-v3-ctx",
                v3.context_name.clone(),
                false,
                false,
                window,
                cx,
                |app: &mut App, v: String| {
                    if let Some(x) = app.snmp_get.cfg.v3.as_mut() {
                        x.context_name = v;
                    }
                },
            );
            let auth = forms::dropdown(
                "get-v3-auth",
                AuthProto::ALL
                    .iter()
                    .map(|a| (a.label().to_string(), *a))
                    .collect(),
                v3.auth_proto.label().to_string(),
                190.0,
                s,
                cx,
                |app: &mut App, v: AuthProto| {
                    if let Some(x) = app.snmp_get.cfg.v3.as_mut() {
                        x.auth_proto = v;
                    }
                },
            );
            let privd = forms::dropdown(
                "get-v3-priv",
                PrivProto::ALL
                    .iter()
                    .map(|p| (p.label().to_string(), *p))
                    .collect(),
                v3.priv_proto.label().to_string(),
                170.0,
                s,
                cx,
                |app: &mut App, v: PrivProto| {
                    if let Some(x) = app.snmp_get.cfg.v3.as_mut() {
                        x.priv_proto = v;
                    }
                },
            );
            v3_card = forms::card(s)
                .flex()
                .flex_col()
                .gap(px(6.0))
                .child(forms::card_header(
                    s,
                    "key-round",
                    "SNMPv3 用户（USM）",
                    "查询前会先做引擎发现，再发起认证请求",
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
                            "用户名",
                            forms::input_field(&user, s, 150.0, CONTROL_H, true, false),
                        ))
                        .child(forms::field_row(
                            s,
                            "认证协议",
                            auth,
                        ))
                        .child(forms::field_row(
                            s,
                            "认证口令",
                            forms::input_field(&apass, s, 160.0, CONTROL_H, false, true),
                        ))
                        .child(forms::field_row(s, "加密协议", privd))
                        .child(forms::field_row(
                            s,
                            "加密口令",
                            forms::input_field(&ppass, s, 160.0, CONTROL_H, false, true),
                        ))
                        .child(forms::field_row(
                            s,
                            "Context",
                            forms::input_field(&context, s, 140.0, CONTROL_H, true, false),
                        )),
                );
        }

        // —— OID 列表 ——
        let oid_text = self.text_area(
            "get-oids",
            self.snmp_get.oid_text.clone(),
            window,
            cx,
            |app: &mut App, v: String| app.snmp_get.oid_text = v,
        );
        let mut quick = div().flex().flex_row().flex_wrap().items_center().gap(px(6.0));
        quick = quick.child(forms::hint(s, "常用："));
        for (name, oid) in [
            ("sysDescr", "1.3.6.1.2.1.1.1.0"),
            ("sysName", "1.3.6.1.2.1.1.5.0"),
            ("sysUpTime", "1.3.6.1.2.1.1.3.0"),
            ("system 组", "1.3.6.1.2.1.1"),
            ("interfaces", "1.3.6.1.2.1.2"),
            ("ifDescr", "1.3.6.1.2.1.2.2.1.2"),
        ] {
            let label = name.to_string();
            let value = oid.to_string();
            quick = quick.child(
                div()
                    .id(SharedString::from(format!("get-oid-{name}")))
                    .flex()
                    .items_center()
                    .h(px(24.0))
                    .px(px(8.0))
                    .rounded(px(RADIUS_SM))
                    .border_1()
                    .border_color(s.stroke)
                    .text_size(px(11.0))
                    .text_color(s.ink2)
                    .cursor_pointer()
                    .hover(move |d| d.bg(s.hover).text_color(s.ink))
                    .child(label)
                    .on_click(cx.listener(move |this, _, _, cx| {
                        let text = this.snmp_get.oid_text.trim_end().to_string();
                        this.snmp_get.oid_text = if text.is_empty() {
                            value.clone()
                        } else {
                            format!("{text}\n{value}")
                        };
                        cx.notify();
                    })),
            );
        }
        let oid_card = forms::card(s)
            .flex()
            .flex_col()
            .gap(px(6.0))
            .child(forms::card_header(
                s,
                "list",
                "OID 列表",
                "每行一个，支持逗号或空格分隔；WALK 取该子树",
            ))
            .child(div().pl(px(4.0)).child(forms::textarea_field(&oid_text, s, 88.0, true)))
            .child(div().pl(px(4.0)).child(quick))
            .child(forms::hint(
                s,
                "GET 需要叶子节点（如 1.3.6.1.2.1.1.1.0）；WALK 填子树前缀（如 1.3.6.1.2.1.1）会逐项取到结尾。",
            ));

        // —— 查询结果 ——
        let mut table = div().flex().flex_col();
        table = table.child(forms::table_head(
            s,
            vec![("OID", 250.0), ("类型", 110.0), ("耗时", 70.0)],
            div().child(
                div()
                    .text_size(px(12.0))
                    .text_color(s.ink2)
                    .child("值"),
            ),
        ));
        if rows.is_empty() {
            table = table.child(
                div()
                    .px(px(12.0))
                    .py(px(14.0))
                    .child(forms::hint(s, "尚无结果。填写参数与 OID 后点击「执行查询」。")),
            );
        }
        for (i, r) in rows.iter().take(MAX_ROWS).enumerate() {
            table = table.child(
                div()
                    .id(("get-row", i))
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(8.0))
                    .h(px(ROW_HEIGHT))
                    .px(px(12.0))
                    .border_b_1()
                    .border_color(s.stroke)
                    .hover(move |d| d.bg(s.hover))
                    .child(
                        div()
                            .w(px(250.0))
                            .flex_none()
                            .truncate()
                            .font_family(MONO)
                            .text_size(px(11.0))
                            .text_color(s.ink)
                            .child(r.oid.clone()),
                    )
                    .child(
                        div()
                            .w(px(110.0))
                            .flex_none()
                            .truncate()
                            .text_size(px(11.0))
                            .text_color(s.accent)
                            .child(r.type_name.clone()),
                    )
                    .child(
                        div()
                            .w(px(70.0))
                            .flex_none()
                            .text_size(px(11.0))
                            .font_features(tabular())
                            .text_color(s.ink3)
                            .child(format!("{} ms", r.elapsed_ms)),
                    )
                    .child(if r.ok() {
                        div()
                            .flex_1()
                            .min_w(px(0.0))
                            .truncate()
                            .font_family(MONO)
                            .text_size(px(11.0))
                            .text_color(s.ink2)
                            .child(r.value.clone())
                    } else {
                        div()
                            .flex_1()
                            .min_w(px(0.0))
                            .truncate()
                            .text_size(px(11.0))
                            .text_color(s.danger)
                            .child(format!("— {}", r.note))
                    }),
            );
        }
        if rows.len() > MAX_ROWS {
            table = table.child(
                div()
                    .px(px(12.0))
                    .py(px(6.0))
                    .child(forms::hint(
                        s,
                        &format!("共 {} 行，仅显示前 {} 行。", rows.len(), MAX_ROWS),
                    )),
            );
        }
        let copy = forms::btn("get-copy", "复制", Some("copy"), Tone::Ghost, s).on_click(
            cx.listener(|this, _, _, cx| {
                let mut text = String::new();
                for r in &this.snmp_get.rows {
                    text.push_str(&format!(
                        "{}\t{}\t{}\t{}ms\t{}\n",
                        r.oid, r.type_name, r.value, r.elapsed_ms, r.note
                    ));
                }
                if !text.is_empty() {
                    cx.write_to_clipboard(ClipboardItem::new_string(text));
                    this.snmp_get.summary = "结果已复制到剪贴板".into();
                    cx.notify();
                }
            }),
        );
        let export = forms::btn("get-export", "导出 CSV", Some("download"), Tone::Ghost, s)
            .on_click(cx.listener(|this, _, _, cx| {
                if this.snmp_get.rows.is_empty() {
                    return;
                }
                // 对话框走后台线程，避免模态消息泵重入 GPUI（见 page_syslog 同处注释）
                cx.spawn(async move |this, cx| {
                    let picked = rfd::AsyncFileDialog::new()
                        .set_file_name("snmp-query.csv")
                        .save_file()
                        .await;
                    let Some(file) = picked else { return };
                    let path = file.path().to_path_buf();
                    this.update(cx, |app, cx| {
                        let mut text = String::from("OID,类型,值,耗时(ms),备注\n");
                        for r in &app.snmp_get.rows {
                            text.push_str(&format!(
                                "\"{}\",\"{}\",\"{}\",{},\"{}\"\n",
                                crate::core::util::csv_escape(&r.oid),
                                crate::core::util::csv_escape(&r.type_name),
                                crate::core::util::csv_escape(&r.value),
                                r.elapsed_ms,
                                crate::core::util::csv_escape(&r.note)
                            ));
                        }
                        let wrote = std::fs::write(&path, text).is_ok();
                        app.snmp_get.summary = if wrote {
                            format!("已导出到 {}", path.display())
                        } else {
                            format!("写入失败：{}", path.display())
                        };
                        app.snmp_get.ok = wrote;
                        cx.notify();
                    })
                    .ok();
                })
                .detach();
            }));
        let result_card = forms::card(s)
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(230.0))
            .gap(px(6.0))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(12.0))
                    .child(forms::card_header(
                        s,
                        "scroll-text",
                        "查询结果",
                        "",
                    ))
                    .child(
                        div()
                            .text_size(px(12.0))
                            .text_color(s.ink3)
                            .child(format!("{} 行", rows.len())),
                    )
                    .child(div().flex_1())
                    .child(copy)
                    .child(export),
            )
            .children((!summary.is_empty()).then(|| forms::status_line(s, ok, &summary)))
            .child(
                div()
                    .id("get-table-scroll")
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_h(px(0.0))
                    .overflow_y_scroll()
                    .child(table),
            );

        let mut body = div()
            .id("get-scroll")
            .flex()
            .flex_col()
            .flex_none()
            .max_h(px(430.0))
            .gap(px(10.0))
            .pb(px(8.0))
            .overflow_y_scroll()
            .child(query_card);
        if cfg.version == 3 {
            body = body.child(v3_card);
        }
        body = body.child(oid_card);

        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(0.0))
            .px(px(PAGE_PX))
            .gap(px(VITALS_GAP))
            .child(metrics)
            .child(body)
            .child(result_card)
            .into_any_element()
    }

    // -----------------------------------------------------------------------
    // SNMP Trap
    // -----------------------------------------------------------------------

    pub fn trap_page(
        &mut self,
        s: &Look,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let snap = self.cache.trap.clone();
        let cfg = self.trap.cfg.clone();
        let local_ips = self.trap.local_ips.clone();

        let metrics = forms::stat_row(
            s,
            vec![
                ("已发送", crate::fmt_num(snap.sent), "条", s.accent),
                ("实时速率", util::fmt_eps(snap.instant_eps), "条/秒", s.network),
                (
                    "失败",
                    snap.failed.to_string(),
                    "条",
                    if snap.failed > 0 { s.danger } else { s.ink3 },
                ),
                ("流量", util::fmt_bytes(snap.bytes), "", s.ink3),
                (
                    "目标",
                    format!("{}:{}", cfg.target_ip, cfg.target_port),
                    "",
                    s.ink3,
                ),
            ],
        );

        // —— 发送目标 ——
        let mut src_options: Vec<(String, String)> =
            vec![("0.0.0.0（自动）".into(), "0.0.0.0".into())];
        for ip in &local_ips {
            src_options.push((ip.clone(), ip.clone()));
        }
        let src_label = if cfg.source_ip.trim().is_empty() {
            "0.0.0.0（自动）".to_string()
        } else {
            cfg.source_ip.clone()
        };
        let source = forms::dropdown(
            "trap-src",
            src_options,
            src_label,
            170.0,
            s,
            cx,
            |app: &mut App, v: String| app.trap.cfg.source_ip = v,
        );
        let refresh = forms::btn("trap-refresh", "刷新", Some("refresh-cw"), Tone::Ghost, s)
            .on_click(cx.listener(|this, _, _, cx| {
                this.trap.local_ips = util::local_ipv4_list_refresh();
                cx.notify();
            }));
        let target = self.text_field(
            "trap-target",
            cfg.target_ip.clone(),
            false,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.trap.cfg.target_ip = v,
        );
        let port = self.text_field(
            "trap-port",
            cfg.target_port.to_string(),
            true,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.trap.cfg.target_port = num(&v, app.trap.cfg.target_port),
        );
        let community = self.text_field(
            "trap-community",
            cfg.community.clone(),
            false,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.trap.cfg.community = v,
        );
        let version = forms::chips(
            "trap-ver",
            vec![("v1".into(), 1u8), ("v2c".into(), 2u8)],
            cfg.version,
            s,
            cx,
            |app: &mut App, v: u8| app.trap.cfg.version = v,
        );
        let target_card = forms::card(s)
            .flex()
            .flex_col()
            .gap(px(6.0))
            .child(forms::card_header(
                s,
                "bell-ring",
                "发送目标",
                "Trap 接收端（NMS）的地址与团体名",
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
                        "源地址",
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .child(source)
                            .child(refresh),
                    ))
                    .child(forms::field_row(
                        s,
                        "目标地址",
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .child(forms::input_field(&target, s, 160.0, CONTROL_H, true, false))
                            .child(div().text_size(px(12.0)).text_color(s.ink3).child(":"))
                            .child(forms::input_field(&port, s, 84.0, CONTROL_H, true, false)),
                    ))
                    .child(forms::field_row(
                        s,
                        "Community",
                        forms::input_field(&community, s, 150.0, CONTROL_H, true, false),
                    ))
                    .child(forms::field_row(s, "版本", version)),
            )
            .child(forms::hint(
                s,
                "标准 Trap 端口为 162。源地址决定报文里的 agent-addr 与发送网卡。",
            ));

        // —— Trap 内容 ——
        let preset_idx = TRAP_PRESETS
            .iter()
            .position(|p| p.trap_oid == cfg.trap_oid)
            .map(|i| i as isize)
            .unwrap_or(TRAP_PRESETS.len() as isize);
        let mut preset_options: Vec<(String, isize)> = TRAP_PRESETS
            .iter()
            .enumerate()
            .map(|(i, p)| (p.name.to_string(), i as isize))
            .collect();
        preset_options.push(("自定义".to_string(), preset_idx));
        let preset_label = TRAP_PRESETS
            .iter()
            .find(|p| p.trap_oid == cfg.trap_oid)
            .map(|p| p.name.to_string())
            .unwrap_or_else(|| "自定义".to_string());
        let preset = forms::dropdown(
            "trap-preset",
            preset_options,
            preset_label,
            260.0,
            s,
            cx,
            |app: &mut App, v: isize| {
                if v >= 0 && (v as usize) < TRAP_PRESETS.len() {
                    apply_trap_preset(app, v as usize);
                }
            },
        );
        let trap_oid = self.text_field(
            "trap-oid",
            cfg.trap_oid.clone(),
            false,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.trap.cfg.trap_oid = v,
        );
        let interval = self.text_field(
            "trap-interval",
            cfg.interval_ms.to_string(),
            true,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.trap.cfg.interval_ms = num(&v, app.trap.cfg.interval_ms),
        );
        let count = self.text_field(
            "trap-count",
            cfg.count.to_string(),
            true,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.trap.cfg.count = num(&v, app.trap.cfg.count),
        );
        let inform = forms::toggle(
            "trap-inform",
            cfg.send_inform,
            "Inform（等待应答）",
            s,
            cx,
            |app: &mut App| app.trap.cfg.send_inform = !app.trap.cfg.send_inform,
        );
        let content_card = forms::card(s)
            .flex()
            .flex_col()
            .gap(px(6.0))
            .child(forms::card_header(
                s,
                "file-braces",
                "Trap 内容与节奏",
                "预设覆盖常见标准 Trap，也可写企业私有 OID",
            ))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .flex_wrap()
                    .gap(px(18.0))
                    .pl(px(4.0))
                    .child(forms::field_row(s, "预设", preset))
                    .child(forms::field_row(
                        s,
                        "Trap OID",
                        forms::input_field(&trap_oid, s, 260.0, CONTROL_H, true, false),
                    ))
                    .child(forms::field_row(
                        s,
                        "间隔",
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .child(forms::input_field(&interval, s, 90.0, CONTROL_H, true, false))
                            .child(div().text_size(px(12.0)).text_color(s.ink3).child("ms")),
                    ))
                    .child(forms::field_row(
                        s,
                        "条数",
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .child(forms::input_field(&count, s, 90.0, CONTROL_H, true, false))
                            .child(div().text_size(px(12.0)).text_color(s.ink3).child("0 = 不限")),
                    ))
                    .child(forms::field_row(s, "应答", inform)),
            );

        // —— 附加 Varbind ——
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
        let varbinds = cfg.varbinds.clone();
        for (i, e) in varbinds.iter().enumerate() {
            let oid = self.text_field(
                &format!("trap-vb{i}-oid"),
                e.oid.clone(),
                false,
                false,
                window,
                cx,
                move |app: &mut App, v: String| {
                    if let Some(x) = app.trap.cfg.varbinds.get_mut(i) {
                        x.oid = v;
                    }
                },
            );
            let min = self.text_field(
                &format!("trap-vb{i}-min"),
                e.min.clone(),
                false,
                false,
                window,
                cx,
                move |app: &mut App, v: String| {
                    if let Some(x) = app.trap.cfg.varbinds.get_mut(i) {
                        x.min = v;
                    }
                },
            );
            let max = self.text_field(
                &format!("trap-vb{i}-max"),
                e.max.clone(),
                false,
                false,
                window,
                cx,
                move |app: &mut App, v: String| {
                    if let Some(x) = app.trap.cfg.varbinds.get_mut(i) {
                        x.max = v;
                    }
                },
            );
            let kind = forms::dropdown(
                format!("trap-vb{i}-kind"),
                ValueKind::ALL
                    .iter()
                    .map(|k| (k.label().to_string(), *k))
                    .collect(),
                e.kind.label().to_string(),
                150.0,
                s,
                cx,
                move |app: &mut App, v: ValueKind| {
                    if let Some(x) = app.trap.cfg.varbinds.get_mut(i) {
                        x.kind = v;
                    }
                },
            );
            let mode = forms::dropdown(
                format!("trap-vb{i}-mode"),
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
                    if let Some(x) = app.trap.cfg.varbinds.get_mut(i) {
                        x.mode = v;
                    }
                },
            );
            let del = forms::icon_btn(
                (SharedString::from(format!("trap-vb-del-{i}")), 0usize),
                "trash",
                s,
            )
            .on_click(cx.listener(move |this, _, _, cx| {
                if i < this.trap.cfg.varbinds.len() {
                    this.trap.cfg.varbinds.remove(i);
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
        let add = forms::btn("trap-vb-add", "添加 Varbind", Some("plus"), Tone::Ghost, s)
            .on_click(cx.listener(|this, _, _, cx| {
                this.trap.cfg.varbinds.push(OidEntry::new(
                    "1.3.6.1.4.1.99999.1.1.0",
                    ValueKind::Integer,
                    ValueMode::Fixed,
                    "1",
                    "",
                ));
                cx.notify();
            }));
        let vb_card = forms::card(s)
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
                        "list-tree",
                        "附加 Varbind",
                        "v2c 会自动带上 sysUpTime 与 snmpTrapOID",
                    ))
                    .child(div().flex_1())
                    .child(add),
            )
            .child(table);

        let mut body = div()
            .id("trap-scroll")
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(0.0))
            .gap(px(10.0))
            .pb(px(8.0))
            .overflow_y_scroll()
            .child(target_card)
            .child(content_card)
            .child(vb_card);
        if let Some((ok, msg)) = &self.trap.msg {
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
