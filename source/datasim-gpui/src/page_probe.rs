//! 算法探测页：对端 HTTPS/TLS/TLCP 与 SSH 的加密算法/套件枚举与合规判定。

use crate::forms::{self, Tone};
use crate::icons::icon;
use crate::probe::{
    pqc_kind_label, CheckItem, LegacyAlarm, PqcHit, ProbeMode, ProbeReport, SshGroup, TlsReport,
    ALARM_SCOPE_NOTE_SSH, ALARM_SCOPE_NOTE_TLS, DISCLAIMER, MAX_CONCURRENCY,
};
use crate::state::num;
use crate::style::*;
use crate::App;
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

fn pill(_s: &Look, text: impl Into<String>, color: Rgba) -> Div {
    div()
        .flex()
        .items_center()
        .h(px(18.0))
        .px(px(6.0))
        .rounded_full()
        .border_1()
        .border_color(color.opacity(0.5))
        .text_size(px(11.0))
        .text_color(color)
        .flex_none()
        .child(text.into())
}

fn status_color(s: &Look, status: &str) -> Rgba {
    match status {
        "符合" => s.network,
        "部分符合" => s.accent,
        "不符合" => s.danger,
        _ => s.ink3,
    }
}

fn verdict_card(s: &Look, rep: &ProbeReport, actions: AnyElement) -> AnyElement {
    let conclusion = if !rep.ok {
        "无法判定"
    } else {
        rep.verdict.conclusion
    };
    let color = if !rep.ok {
        s.danger
    } else {
        status_color(s, conclusion)
    };
    let (glyph, verdict_text) = if !rep.ok {
        ("circle-x", "探测失败".to_string())
    } else if rep.verdict.compliant {
        ("circle-check", conclusion.to_string())
    } else {
        (
            "circle-x",
            format!("{}（{} 项差距）", conclusion, rep.verdict.gaps.len()),
        )
    };
    let mut col = div()
        .flex()
        .flex_col()
        .gap(px(6.0))
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap(px(10.0))
                .child(icon(glyph, color, 20.0))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(2.0))
                        .child(
                            div()
                                .text_size(px(FONT_SIZE))
                                .font_weight(LABEL_WEIGHT)
                                .text_color(s.ink)
                                .child(format!("合规判定 · {}", rep.verdict.standard)),
                        )
                        .child(
                            div()
                                .text_size(px(12.0))
                                .text_color(s.ink2)
                                .child(format!("目标 {} · 耗时 {} ms", rep.target, rep.elapsed_ms)),
                        ),
                )
                .child(div().flex_1())
                .child(
                    div()
                        .flex()
                        .items_center()
                        .h(px(26.0))
                        .px(px(10.0))
                        .rounded_full()
                        .border_1()
                        .border_color(color.opacity(0.55))
                        .bg(color.opacity(0.10))
                        .text_size(px(12.0))
                        .font_weight(LABEL_WEIGHT)
                        .text_color(color)
                        .child(verdict_text),
                )
                .child(actions),
        );
    if let Some(err) = &rep.error {
        col = col.child(forms::status_line(s, false, &format!("探测失败：{err}")));
    }
    for gap in &rep.verdict.gaps {
        col = col.child(
            div()
                .flex()
                .flex_row()
                .items_start()
                .gap(px(8.0))
                .child(div().mt(px(2.0)).flex_none().child(icon("circle-x", s.danger, 14.0)))
                .child(
                    div()
                        .flex_1()
                        .min_w(px(0.0))
                        .text_size(px(12.0))
                        .text_color(s.ink)
                        .child(gap.clone()),
                ),
        );
    }
    for pass in &rep.verdict.passes {
        col = col.child(
            div()
                .flex()
                .flex_row()
                .items_start()
                .gap(px(8.0))
                .child(div().mt(px(2.0)).flex_none().child(icon("circle-check", s.network, 14.0)))
                .child(
                    div()
                        .flex_1()
                        .min_w(px(0.0))
                        .text_size(px(12.0))
                        .text_color(s.ink2)
                        .child(pass.clone()),
                ),
        );
    }
    forms::card(s)
        .flex()
        .flex_col()
        .gap(px(6.0))
        .child(col)
        .into_any_element()
}

fn assess_row(s: &Look, it: &CheckItem) -> AnyElement {
    let c = status_color(s, it.status);
    div()
        .flex()
        .flex_row()
        .items_start()
        .gap(px(8.0))
        .py(px(6.0))
        .px(px(6.0))
        .border_b_1()
        .border_color(s.stroke.opacity(0.6))
        .child(
            div()
                .w(px(230.0))
                .flex_none()
                .text_size(px(11.0))
                .text_color(s.ink2)
                .child(it.basis.to_string()),
        )
        .child(
            div()
                .w(px(232.0))
                .flex_none()
                .text_size(px(12.0))
                .text_color(s.ink)
                .child(it.title.to_string()),
        )
        .child(div().w(px(74.0)).flex_none().child(pill(s, it.status, c)))
        .child(
            div()
                .flex_1()
                .min_w(px(0.0))
                .text_size(px(11.0))
                .text_color(s.ink2)
                .child(it.detail.clone()),
        )
        .into_any_element()
}

fn assess_card(s: &Look, rep: &ProbeReport) -> AnyElement {
    let mut body = div().flex().flex_col().gap(px(2.0));
    body = body.child(
        div()
            .flex()
            .flex_row()
            .items_center()
            .gap(px(8.0))
            .h(px(24.0))
            .px(px(6.0))
            .border_b_1()
            .border_color(s.stroke)
            .child(div().w(px(230.0)).flex_none().text_size(px(11.0)).text_color(s.ink2).child("依据条款"))
            .child(div().w(px(232.0)).flex_none().text_size(px(11.0)).text_color(s.ink2).child("测评项"))
            .child(div().w(px(74.0)).flex_none().text_size(px(11.0)).text_color(s.ink2).child("结论"))
            .child(div().flex_1().min_w(px(0.0)).text_size(px(11.0)).text_color(s.ink2).child("实测证据")),
    );
    if rep.verdict.items.is_empty() {
        body = body.child(forms::hint(s, "本次探测未生成测评项对照（探测未完成或目标不可达）。"));
    } else {
        for it in &rep.verdict.items {
            body = body.child(assess_row(s, it));
        }
    }
    forms::card(s)
        .flex()
        .flex_col()
        .gap(px(6.0))
        .child(forms::card_header(
            s,
            "list",
            "等保 / 密评测评项分析",
            "对照等保 2.0 三级（GB/T 22239-2019 8.1.2.2 通信传输）与密评三级（GB/T 39786-2021 8.2 网络和通信安全）逐条给出「符合 / 部分符合 / 不符合 / 不适用」与实测证据",
        ))
        .child(body)
        .child(forms::hint(s, DISCLAIMER))
        .into_any_element()
}

fn pqc_card(s: &Look, rep: &ProbeReport) -> AnyElement {
    let items: &[PqcHit] = if let Some(t) = &rep.tls {
        &t.pqc
    } else if let Some(sh) = &rep.ssh {
        &sh.pqc
    } else {
        &[]
    };
    let desc = if rep.ssh.is_some() {
        "识别 KEXINIT 中的 mlkem / sntrup / ml-dsa 等抗量子算法；PQC 为能力加分项，不改变合规判定"
    } else {
        "TLS 1.3 逐组探测 ML-KEM / Kyber 混合密钥交换与 ML-DSA 抗量子证书；PQC 为能力加分项，不改变合规判定"
    };
    let mut body = div().flex().flex_col().gap(px(2.0));
    if items.is_empty() {
        body = body.child(forms::hint(
            s,
            "未检测到 PQC 抗量子算法（ML-KEM / Kyber / ML-DSA / SLH-DSA）。当前密评/等保口径不强制要求 PQC，仅作抗量子迁移能力参考。",
        ));
    } else {
        let mut wrap = div().flex().flex_row().flex_wrap().gap(px(8.0));
        for p in items {
            let id_txt = p.id.map(|i| format!(" 0x{i:04X}")).unwrap_or_default();
            wrap = wrap.child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(3.0))
                    .w(px(272.0))
                    .px(px(10.0))
                    .py(px(7.0))
                    .rounded(px(RADIUS_SM))
                    .border_1()
                    .border_color(s.accent.opacity(0.45))
                    .bg(s.accent.opacity(0.06))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap(px(6.0))
                            .child(pill(s, pqc_kind_label(p.kind), s.accent))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(0.0))
                                    .truncate()
                                    .font_family(MONO)
                                    .text_size(px(12.0))
                                    .text_color(s.ink)
                                    .child(p.name.clone()),
                            )
                            .child(
                                div()
                                    .flex_none()
                                    .font_family(MONO)
                                    .text_size(px(10.0))
                                    .text_color(s.ink3)
                                    .child(id_txt),
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(11.0))
                            .text_color(s.ink3)
                            .child(p.note.to_string()),
                    ),
            );
        }
        body = body.child(wrap);
    }
    forms::card(s)
        .flex()
        .flex_col()
        .gap(px(6.0))
        .child(forms::card_header(s, "cpu", "PQC 抗量子能力", desc))
        .child(body)
        .into_any_element()
}

/// 「淘汰算法」告警卡片（附加信息）：DSA / 已弃用 DH 群 / 非 P-384/P-521 的 ECC；不改判定。
fn alarms_card(s: &Look, rep: &ProbeReport) -> AnyElement {
    let (alarms, scope): (&[LegacyAlarm], &str) = if let Some(t) = &rep.tls {
        (&t.alarms, ALARM_SCOPE_NOTE_TLS)
    } else if let Some(sh) = &rep.ssh {
        (&sh.alarms, ALARM_SCOPE_NOTE_SSH)
    } else {
        (&[], "")
    };
    let mut body = div().flex().flex_col().gap(px(6.0));
    if alarms.is_empty() {
        body = body.child(forms::hint(
            s,
            "未发现淘汰算法（按本口径覆盖的 DSA / 已弃用 DH 群 / 非 P-384/P-521 的 ECC）。",
        ));
    } else {
        for a in alarms {
            body = body.child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(2.0))
                    .px(px(8.0))
                    .py(px(5.0))
                    .rounded(px(RADIUS_SM))
                    .border_1()
                    .border_color(s.danger.opacity(0.4))
                    .bg(s.danger.opacity(0.05))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap(px(6.0))
                            .child(pill(s, a.category, s.danger))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(0.0))
                                    .truncate()
                                    .font_family(MONO)
                                    .text_size(px(12.0))
                                    .text_color(s.ink)
                                    .child(a.item.clone()),
                            )
                            .child(
                                div()
                                    .flex_none()
                                    .text_size(px(11.0))
                                    .text_color(s.ink3)
                                    .child(a.source),
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(11.0))
                            .text_color(s.ink2)
                            .child(a.detail.clone()),
                    ),
            );
        }
    }
    body = body.child(forms::hint(s, &format!("告警范围说明：{scope}")));
    forms::card(s)
        .flex()
        .flex_col()
        .gap(px(6.0))
        .child(forms::card_header(
            s,
            "shield-check",
            "淘汰算法告警（附加信息）",
            "只加告警，不改密评/等保结论与得分：DSA、已弃用 DH 群、非 P-384/P-521 的 ECC（P-256 / Ed25519 / X25519 等）；配对密码 ECC（SM9 等）无法从对端探测，不在告警范围",
        ))
        .child(body)
        .into_any_element()
}

fn versions_card(s: &Look, t: &TlsReport) -> AnyElement {
    let mut wrap = div().flex().flex_row().flex_wrap().gap(px(8.0));
    for v in &t.versions {
        let color = if v.supported { s.network } else { s.ink3 };
        wrap = wrap.child(
            div()
                .flex()
                .flex_col()
                .gap(px(2.0))
                .w(px(206.0))
                .px(px(10.0))
                .py(px(7.0))
                .rounded(px(RADIUS_SM))
                .border_1()
                .border_color(if v.supported {
                    s.network.opacity(0.45)
                } else {
                    s.stroke
                })
                .bg(if v.supported {
                    s.network.opacity(0.07)
                } else {
                    s.layer
                })
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap(px(6.0))
                        .child(
                            div()
                                .text_size(px(FONT_SIZE))
                                .font_weight(LABEL_WEIGHT)
                                .text_color(if v.supported { s.ink } else { s.ink2 })
                                .child(v.label),
                        )
                        .child(div().flex_1())
                        .child(pill(s, if v.supported { "支持" } else { "不支持" }, color)),
                )
                .child(
                    div()
                        .text_size(px(11.0))
                        .text_color(s.ink3)
                        .truncate()
                        .child(v.detail.clone()),
                ),
        );
    }
    forms::card(s)
        .flex()
        .flex_col()
        .gap(px(6.0))
        .child(forms::card_header(
            s,
            "layers",
            "协议版本",
            "每个版本单独发起握手；SSL 3.0 / TLS 1.0 / 1.1 属于老旧协议，TLCP 为国密传输协议",
        ))
        .child(wrap)
        .into_any_element()
}

fn suites_card(s: &Look, t: &TlsReport) -> AnyElement {
    let gm_n = t.suites.iter().filter(|x| x.gm).count();
    let weak_n = t.suites.iter().filter(|x| !x.weak.is_empty()).count();
    let desc = format!(
        "共 {} 个（国密 {} · 弱套件 {}）· 主动探测 {} 次 · 命中 {}（套件 {} · PQC {}）",
        t.suites.len(),
        gm_n,
        weak_n,
        t.probes_total,
        t.probes_hit,
        t.suites.len(),
        t.pqc.len()
    );
    let mut body = div().flex().flex_col().gap(px(2.0));
    if t.suites.is_empty() {
        body = body.child(forms::hint(s, "未枚举到任何 TLS 套件：目标可能不是 HTTPS/TLS 服务，或拒绝了全部握手。"));
    } else {
        // 表头
        body = body.child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap(px(8.0))
                .h(px(24.0))
                .px(px(6.0))
                .border_b_1()
                .border_color(s.stroke)
                .child(div().w(px(62.0)).flex_none().text_size(px(11.0)).text_color(s.ink2).child("协议"))
                .child(div().w(px(232.0)).flex_none().text_size(px(11.0)).text_color(s.ink2).child("套件"))
                .child(div().w(px(104.0)).flex_none().text_size(px(11.0)).text_color(s.ink2).child("属性"))
                .child(div().flex_1().min_w(px(0.0)).text_size(px(11.0)).text_color(s.ink2).child("构成（密钥交换 / 认证 / 加密 / 摘要）")),
        );
        for (i, x) in t.suites.iter().enumerate() {
            let name_color = if !x.weak.is_empty() {
                s.danger
            } else if x.gm {
                s.accent
            } else {
                s.ink
            };
            let mut tags = div().flex().flex_row().items_center().gap(px(4.0));
            if x.gm {
                tags = tags.child(pill(s, "国密", s.accent));
            }
            if !x.weak.is_empty() {
                tags = tags.child(pill(s, x.weak, s.danger));
            } else if !x.note.is_empty() {
                tags = tags.child(pill(s, x.note, s.ink3));
            }
            body = body.child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(8.0))
                    .h(px(26.0))
                    .px(px(6.0))
                    .rounded(px(RADIUS_SM))
                    .when(i % 2 == 1, |d| d.bg(s.raised.opacity(0.6)))
                    .child(
                        div()
                            .w(px(62.0))
                            .flex_none()
                            .text_size(px(11.0))
                            .text_color(s.ink2)
                            .child(x.protocol.to_string()),
                    )
                    .child(
                        div()
                            .w(px(232.0))
                            .flex_none()
                            .truncate()
                            .font_family(MONO)
                            .text_size(px(12.0))
                            .text_color(name_color)
                            .child(format!("{} 0x{:04X}", x.name, x.id)),
                    )
                    .child(div().w(px(104.0)).flex_none().child(tags))
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.0))
                            .truncate()
                            .font_family(MONO)
                            .text_size(px(11.0))
                            .text_color(s.ink3)
                            .child(format!("{} / {} / {} / {}", x.kx, x.au, x.enc, x.mac)),
                    ),
            );
        }
    }
    forms::card(s)
        .flex()
        .flex_col()
        .gap(px(4.0))
        .child(forms::card_header(s, "braces", "支持的套件", &desc))
        .child(body)
        .into_any_element()
}

fn cert_card(s: &Look, t: &TlsReport) -> AnyElement {
    let mut col = div().flex().flex_col().gap(px(4.0));
    match &t.cert {
        Some(c) => {
            let row = |label: &'static str, value: String| {
                div()
                    .flex()
                    .flex_row()
                    .items_start()
                    .gap(px(12.0))
                    .py(px(4.0))
                    .child(div().w(px(84.0)).flex_none().text_size(px(12.0)).text_color(s.ink2).child(label))
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.0))
                            .text_size(px(12.0))
                            .text_color(s.ink)
                            .child(value),
                    )
            };
            col = col
                .child(row("主题", c.subject.clone()))
                .child(row("签发者", c.issuer.clone()))
                .child(row(
                    "公钥",
                    format!(
                        "{} {} {}",
                        c.pk_alg,
                        if c.pk_curve.is_empty() { String::new() } else { format!("({})", c.pk_curve) },
                        c.pk_bits
                    ),
                ))
                .child(row("签名算法", c.sig_alg.clone()))
                .child(row(
                    "有效期",
                    format!(
                        "{} ~ {}（剩余 {} 天{}）",
                        c.not_before,
                        c.not_after,
                        c.days_left,
                        if c.expired { "，已过期" } else { "" }
                    ),
                ))
                .child(row(
                    "SAN",
                    if c.san.is_empty() {
                        "（无）".to_string()
                    } else {
                        c.san.join("、")
                    },
                ))
                .child(row("来源", t.cert_source.clone()));
            if let Some(e) = &t.cert_error {
                col = col.child(forms::hint(s, &format!("证书告警：{e}")));
            }
        }
        None => {
            let msg = t
                .cert_error
                .clone()
                .unwrap_or_else(|| "未获取到服务端证书（可能仅支持 TLS 1.3 或要求客户端证书）".to_string());
            col = col.child(forms::hint(s, &msg));
        }
    }
    forms::card(s)
        .flex()
        .flex_col()
        .gap(px(4.0))
        .child(forms::card_header(s, "shield-check", "服务端证书", "展示叶子证书；TLCP 下为签名证书"))
        .child(col)
        .into_any_element()
}

fn ssh_group_block(s: &Look, g: &SshGroup) -> AnyElement {
    let mut wrap = div().flex().flex_row().flex_wrap().gap(px(6.0));
    for a in &g.items {
        let (color, border) = if !a.weak.is_empty() {
            (s.danger, s.danger.opacity(0.55))
        } else if a.gm || a.pqc {
            (s.accent, s.accent.opacity(0.55))
        } else {
            (s.ink, s.stroke)
        };
        let mut tag = String::new();
        if a.gm {
            tag.push_str(" · 国密");
        }
        if a.pqc {
            tag.push_str(" · PQC");
        }
        if !a.weak.is_empty() {
            tag.push_str(&format!(" · 弱:{}", a.weak));
        } else if !a.note.is_empty() {
            tag.push_str(&format!(" · {}", a.note));
        }
        wrap = wrap.child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap(px(4.0))
                .h(px(24.0))
                .px(px(8.0))
                .rounded(px(RADIUS_SM))
                .border_1()
                .border_color(border)
                .when(a.gm || a.pqc, |d| d.bg(s.accent.opacity(0.08)))
                .when(!a.weak.is_empty(), |d| d.bg(s.danger.opacity(0.07)))
                .child(
                    div()
                        .font_family(MONO)
                        .text_size(px(12.0))
                        .text_color(color)
                        .child(a.name.clone()),
                )
                .when(!tag.is_empty(), |d| {
                    d.child(
                        div()
                            .text_size(px(11.0))
                            .text_color(if !a.weak.is_empty() {
                                s.danger
                            } else if a.gm || a.pqc {
                                s.accent
                            } else {
                                s.ink3
                            })
                            .child(tag),
                    )
                }),
        );
    }
    div()
        .flex()
        .flex_col()
        .gap(px(5.0))
        .child(
            div()
                .text_size(px(12.0))
                .font_weight(LABEL_WEIGHT)
                .text_color(s.ink2)
                .child(format!("{}（{} 项）", g.label, g.items.len())),
        )
        .child(wrap)
        .into_any_element()
}

fn ssh_cards(s: &Look, rep: &ProbeReport) -> Vec<AnyElement> {
    let Some(sh) = &rep.ssh else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let banner = forms::card(s)
        .flex()
        .flex_col()
        .gap(px(4.0))
        .child(forms::card_header(
            s,
            "server",
            "SSH Banner",
            "仅读取 banner 与 KEXINIT，不登录、不认证、不尝试密钥交换",
        ))
        .child(
            div()
                .font_family(MONO)
                .text_size(px(13.0))
                .text_color(s.ink)
                .child(sh.banner.clone()),
        );
    out.push(banner.into_any_element());

    let mut groups = div().flex().flex_col().gap(px(10.0));
    for g in &sh.groups {
        groups = groups.child(ssh_group_block(s, g));
    }
    out.push(
        forms::card(s)
            .flex()
            .flex_col()
            .gap(px(6.0))
            .child(forms::card_header(
                s,
                "braces",
                "服务端算法清单",
                "来自服务端 SSH_MSG_KEXINIT 全量列表；标注国密（SM2/SM3/SM4）、PQC 抗量子算法与弱算法",
            ))
            .child(groups)
            .into_any_element(),
    );

    out.push(pqc_card(s, rep));
    out.push(alarms_card(s, rep));

    out.push(
        forms::card(s)
            .flex()
            .flex_col()
            .gap(px(4.0))
            .child(forms::card_header(s, "circle-question-mark", "关于 TLCP", "结论口径说明"))
            .child(forms::hint(
                s,
                "TLCP（GB/T 38636-2020）属于 TLS 层的国密传输协议，SSH 协议栈不使用 TLS/TLCP，因此 SSH 无 TLCP 项；SSH 的国产密码合规看 SM2 密钥交换/主机密钥、SM4 加密、SM3 消息认证算法的支持情况。",
            ))
            .into_any_element(),
    );
    out
}

impl App {
    /// 保存算法探测页配置到 data/config/probe.json（tab / host / port / sni / timeout_ms）
    pub fn save_probe(&mut self, cx: &mut Context<Self>) {
        let host = self.probe.host.trim().to_string();
        if host.is_empty() {
            crate::core::logbus::bus().push(
                crate::core::logbus::Level::Error,
                "配置",
                "算法探测配置未保存：目标主机不能为空".to_string(),
            );
            self.toast_custom(false, "参数有误", "目标主机不能为空", 3000, cx);
            cx.notify();
            return;
        }
        if self.probe.port == 0 {
            crate::core::logbus::bus().push(
                crate::core::logbus::Level::Error,
                "配置",
                "算法探测配置未保存：端口范围 1-65535".to_string(),
            );
            self.toast_custom(false, "参数有误", "端口范围 1-65535", 3000, cx);
            cx.notify();
            return;
        }
        self.probe.host = host.clone();
        self.probe.tab = if self.probe.tab == 1 { 1 } else { 0 };
        self.probe.timeout_ms = self.probe.timeout_ms.clamp(200, 30000);
        self.probe.concurrency = crate::probe::normalize_concurrency(self.probe.concurrency);
        let file = crate::engine::ProbeFile::from_state(&self.probe);
        match crate::core::config::save("probe", &file) {
            Ok(_) => {
                let kind = if file.tab == 1 { "SSH" } else { "HTTPS" };
                crate::core::logbus::bus().push(
                    crate::core::logbus::Level::Ok,
                    "配置",
                    format!(
                        "算法探测配置已保存：{} · {}:{} · 超时 {} ms · 模式 {} · 并发 {}",
                        kind, file.host, file.port, file.timeout_ms, file.mode, file.concurrency
                    ),
                );
                self.toast_save(true, "算法探测配置已保存", cx);
            }
            Err(e) => {
                crate::core::logbus::bus().push(
                    crate::core::logbus::Level::Error,
                    "配置",
                    format!("保存失败：{e}"),
                );
                self.toast_save(false, format!("{e}"), cx);
            }
        }
        cx.notify();
    }


    pub fn copy_probe_text(&mut self, cx: &mut Context<Self>) {
        let Some(rep) = self.probe.report.as_ref() else {
            self.toast_custom(false, "没有可复制的结果", "请先执行一次探测", 2500, cx);
            return;
        };
        let text = crate::probe::report_text(rep);
        cx.write_to_clipboard(ClipboardItem::new_string(text));
        self.toast_custom(true, "已复制", "探测结果已复制到剪贴板", 2000, cx);
    }

    pub fn export_probe_csv(&mut self, cx: &mut Context<Self>) {
        let Some(rep) = self.probe.report.clone() else {
            self.toast_custom(false, "没有可导出的结果", "请先执行一次探测", 2500, cx);
            return;
        };
        let default_name = crate::probe::csv_default_name(&rep);
        cx.spawn(async move |this, cx| {
            let picked = rfd::AsyncFileDialog::new()
                .set_file_name(&default_name)
                .add_filter("CSV 文件", &["csv"])
                .save_file()
                .await;
            let Some(file) = picked else { return };
            let path = file.path().to_path_buf();
            let text = crate::probe::report_csv(&rep);
            this.update(cx, |app, cx| {
                let wrote = std::fs::write(&path, text).is_ok();
                if wrote {
                    app.toast_custom(
                        true,
                        "导出成功",
                        format!("探测结果已导出到 {}", path.display()),
                        3000,
                        cx,
                    );
                } else {
                    app.toast_custom(
                        false,
                        "导出失败",
                        format!("写入失败：{}", path.display()),
                        4000,
                        cx,
                    );
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    pub fn probe_page(
        &mut self,
        s: &Look,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let tab = self.probe.tab;
        let host = self.probe.host.clone();
        let port = self.probe.port;
        let sni = self.probe.sni.clone();
        let timeout = self.probe.timeout_ms;
        let mode = self.probe.mode;
        let concurrency = self.probe.concurrency;
        let summary = self.probe.summary.clone();
        let running = self.probe.running;
        let report = self.probe.report.clone();

        // —— 指标带 ——
        let metrics = if let Some(rep) = &report {
            let verdict = if !rep.ok {
                ("无法判定", s.danger)
            } else {
                (
                    rep.verdict.conclusion,
                    status_color(s, rep.verdict.conclusion),
                )
            };
            if let Some(t) = &rep.tls {
                let gm = t.suites.iter().filter(|x| x.gm).count();
                let weak = t.suites.iter().filter(|x| !x.weak.is_empty()).count();
                let supported_versions = t.versions.iter().filter(|v| v.supported).count();
                let pqc_n = t.pqc.len();
                forms::stat_row(
                    s,
                    vec![
                        ("判定", verdict.0.to_string(), "", verdict.1),
                        ("支持版本", format!("{}/6", supported_versions), "个", s.accent),
                        ("支持套件", t.suites.len().to_string(), "个", s.ink3),
                        ("国密套件", gm.to_string(), "个", s.accent),
                        ("PQC", pqc_n.to_string(), "项", if pqc_n > 0 { s.accent } else { s.ink3 }),
                        ("弱套件", weak.to_string(), "个", if weak > 0 { s.danger } else { s.ink3 }),
                        ("耗时", rep.elapsed_ms.to_string(), "ms", s.ink3),
                    ],
                )
                .into_any_element()
            } else if let Some(sh) = &rep.ssh {
                let gm = sh.groups.iter().flat_map(|g| g.items.iter()).filter(|a| a.gm).count();
                let weak = sh.groups.iter().flat_map(|g| g.items.iter()).filter(|a| !a.weak.is_empty()).count();
                let total = sh.groups.iter().map(|g| g.items.len()).sum::<usize>();
                let pqc_n = sh.pqc.len();
                forms::stat_row(
                    s,
                    vec![
                        ("判定", verdict.0.to_string(), "", verdict.1),
                        ("算法总数", total.to_string(), "项", s.ink3),
                        ("国密算法", gm.to_string(), "项", s.accent),
                        ("PQC", pqc_n.to_string(), "项", if pqc_n > 0 { s.accent } else { s.ink3 }),
                        ("弱算法", weak.to_string(), "项", if weak > 0 { s.danger } else { s.ink3 }),
                        ("耗时", rep.elapsed_ms.to_string(), "ms", s.ink3),
                    ],
                )
                .into_any_element()
            } else {
                forms::stat_row(
                    s,
                    vec![
                        ("判定", verdict.0.to_string(), "", verdict.1),
                        ("耗时", rep.elapsed_ms.to_string(), "ms", s.ink3),
                    ],
                )
                .into_any_element()
            }
        } else {
            forms::stat_row(
                s,
                vec![
                    ("判定口径", "密评/等保".to_string(), "国密必选", s.accent),
                    ("状态", if running { "探测中…".into() } else { "待探测".into() }, "", s.ink3),
                    ("目标类型", if tab == 1 { "SSH".into() } else { "HTTPS / TLS / TLCP".into() }, "", s.ink3),
                    ("目标", format!("{}:{}", host, port), "", s.ink3),
                ],
            )
            .into_any_element()
        };

        // —— 参数卡 ——
        let host_input = self.text_field(
            "probe-host",
            host.clone(),
            false,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.probe.host = v,
        );
        let port_input = self.text_field(
            "probe-port",
            port.to_string(),
            true,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.probe.port = num(&v, app.probe.port),
        );
        let timeout_input = self.text_field(
            "probe-timeout",
            timeout.to_string(),
            true,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.probe.timeout_ms = num(&v, app.probe.timeout_ms),
        );
        let sni_input = self.text_field(
            "probe-sni",
            sni.clone(),
            false,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.probe.sni = v,
        );
        let kind = forms::chips(
            "probe-kind",
            vec![("HTTPS / TLS".to_string(), 0u8), ("SSH".to_string(), 1u8)],
            tab,
            s,
            cx,
            |app: &mut App, v: u8| {
                if app.probe.tab != v {
                    let old_default = if app.probe.tab == 1 { 22 } else { 443 };
                    if app.probe.port == old_default {
                        app.probe.port = if v == 1 { 22 } else { 443 };
                    }
                    app.probe.tab = v;
                }
            },
        );
        let mode_chips = forms::chips(
            "probe-mode",
            vec![("完整（full）".to_string(), 0u8), ("标准（standard）".to_string(), 1u8)],
            if mode == ProbeMode::Standard { 1 } else { 0 },
            s,
            cx,
            |app: &mut App, v: u8| {
                app.probe.mode = if v == 1 {
                    ProbeMode::Standard
                } else {
                    ProbeMode::Full
                };
            },
        );
        let concurrency_input = self.text_field(
            "probe-concurrency",
            concurrency.to_string(),
            true,
            false,
            window,
            cx,
            |app: &mut App, v: String| {
                let n = num(&v, app.probe.concurrency);
                app.probe.concurrency = n.clamp(1, MAX_CONCURRENCY);
            },
        );

        let mut fields_row = div()
            .flex()
            .flex_row()
            .flex_wrap()
            .gap(px(18.0))
            .pl(px(4.0))
            .child(forms::field_row(s, "目标类型", kind))
            .child(forms::field_row(
                s,
                "主机地址",
                div()
                    .flex()
                    .items_center()
                    .gap(px(6.0))
                    .child(forms::input_field(&host_input, s, 190.0, CONTROL_H, true, false))
                    .child(div().text_size(px(12.0)).text_color(s.ink3).child(":"))
                    .child(forms::input_field(&port_input, s, 76.0, CONTROL_H, true, false)),
            ))
            .child(forms::field_row(
                s,
                "超时",
                div()
                    .flex()
                    .items_center()
                    .gap(px(6.0))
                    .child(forms::input_field(&timeout_input, s, 78.0, CONTROL_H, true, false))
                    .child(div().text_size(px(12.0)).text_color(s.ink3).child("ms")),
            ));
        if tab == 0 {
            fields_row = fields_row.child(forms::field_row(
                s,
                "SNI 名称",
                forms::input_field(&sni_input, s, 190.0, CONTROL_H, true, false),
            ));
        }
        fields_row = fields_row
            .child(forms::field_row(s, "探测模式", mode_chips))
            .child(forms::field_row(
                s,
                "并发上限",
                div()
                    .flex()
                    .items_center()
                    .gap(px(6.0))
                    .child(forms::input_field(&concurrency_input, s, 78.0, CONTROL_H, true, false))
                    .child(div().text_size(px(12.0)).text_color(s.ink3).child("1–64（默认 32）")),
            ));
        let params_card = forms::card(s)
            .flex()
            .flex_col()
            .gap(px(6.0))
            .child(forms::card_header(
                s,
                "shield-check",
                "对端加密算法探测",
                "HTTPS/TLS：完整档逐版本逐套件主动握手，标准档每版本精选代表套件（含国密 TLCP、TLS 1.3 国密套件与 PQC 抗量子算法），并发上限 1–64 默认 32；SSH：单连接读取 banner 与 KEXINIT 全量算法清单（不登录），模式与并发仅对 TLS 生效",
            ))
            .child(fields_row)
            .when(tab == 1, |d| {
                d.child(forms::hint(s, "SSH 为单连接探测（只读 banner 与 KEXINIT），探测模式与并发上限仅对 HTTPS/TLS 生效。"))
            })
            .when(!summary.is_empty(), |d| {
                d.child(forms::status_line(
                    s,
                    running || report.as_ref().map(|r| r.ok).unwrap_or(false),
                    &summary,
                ))
            });

        // —— 结果区 ——
        let mut result_col = div()
            .id("probe-scroll")
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(0.0))
            .gap(px(8.0))
            .overflow_y_scroll()
            .pb(px(8.0));
        match &report {
            Some(rep) => {
                let actions = div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(6.0))
                    .child(
                        forms::btn("probe-copy", "复制", Some("copy"), Tone::Ghost, s)
                            .on_click(cx.listener(|this, _, _, cx| this.copy_probe_text(cx))),
                    )
                    .child(
                        forms::btn("probe-export", "导出 CSV", Some("download"), Tone::Ghost, s)
                            .on_click(cx.listener(|this, _, _, cx| this.export_probe_csv(cx))),
                    )
                    .into_any_element();
                result_col = result_col
                    .child(verdict_card(s, rep, actions))
                    .child(assess_card(s, rep));
                if let Some(t) = &rep.tls {
                    let mut notes = String::new();
                    for n in &t.notes {
                        if !notes.is_empty() {
                            notes.push_str("；");
                        }
                        notes.push_str(n);
                    }
                    result_col = result_col
                        .child(versions_card(s, t))
                        .child(suites_card(s, t))
                        .child(cert_card(s, t))
                        .child(pqc_card(s, rep))
                        .child(alarms_card(s, rep));
                    if !notes.is_empty() {
                        result_col = result_col.child(forms::hint(s, &format!("说明：{notes}")));
                    }
                }
                if rep.ssh.is_some() {
                    for card in ssh_cards(s, rep) {
                        result_col = result_col.child(card);
                    }
                }
            }
            None => {
                let tip = if running {
                    "正在探测，请稍候……"
                } else {
                    "输入主机与端口后点击右上角「开始探测」。HTTPS/TLS 完整档逐协议版本、逐套件并附加 PQC 组与签名探测（共约 164 次握手），标准档每个协议版本精选代表套件（明显更少握手，保留证书抓取与 PQC 探测）；并发上限 1–64 默认 32。SSH 只读取 banner 与 KEXINIT 清单（单连接）。"
                };
                result_col = result_col.child(
                    forms::card(s)
                        .flex()
                        .flex_col()
                        .gap(px(6.0))
                        .child(forms::card_header(
                            s,
                            "circle-question-mark",
                            "判定口径：密评 / 等保（国密必选）",
                            "对照等保 2.0 三级 8.1.2.2 通信传输与密评 GB/T 39786-2021 三级 8.2 网络和通信安全，逐条给出 符合 / 部分符合 / 不符合 / 不适用",
                        ))
                        .child(forms::hint(s, "HTTPS/TLS：对照等保通信传输完整性/保密性，密评身份鉴别（SM2 证书）、通信数据完整性（SM3）、重要数据机密性（TLCP / TLS 1.3 国密套件）、密码算法合规（禁用弱套件与 SSL 3.0 / TLS 1.0 / 1.1）。"))
                        .child(forms::hint(s, "SSH：对照等保通信传输完整性/保密性（安全 MAC 与加密算法），密评身份鉴别（SM2 主机密钥）、完整性（HMAC-SM3）、机密性（SM4）、密钥交换（SM2 KEX）与算法合规（禁用弱算法）。SSH 协议不使用 TLS/TLCP。"))
                        .child(forms::hint(s, "PQC 抗量子：TLS 1.3 逐组探测 ML-KEM / Kyber 混合密钥交换与 ML-DSA 签名证书；SSH 识别 KEXINIT 中的 mlkem / sntrup / ml-dsa 等算法。PQC 为能力加分项，不改变合规结论。"))
                        .child(forms::hint(s, tip)),
                );
            }
        }

        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(0.0))
            .px(px(PAGE_PX))
            .gap(px(VITALS_GAP))
            .child(metrics)
            .child(params_card)
            .child(result_col)
            .into_any_element()
    }
}
