//! 证书管理页：引擎探测、自签证书生成（RSA / EC / Ed25519 / SM2 / ML-DSA / SLH-DSA）与证书库。

use crate::certs::gen::{Digest, EcCurve, P12Cipher, SlhVariant, SymAlgo};
use crate::certs::kem::KemAlgo;
use crate::forms::{self, Tone};
use crate::engine::GenKind;
use crate::state::num;
use crate::style::*;
use crate::App;
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

fn set_digest(app: &mut App, v: Digest) {
    app.certs.digest = v;
}

fn set_curve(app: &mut App, v: EcCurve) {
    app.certs.curve = v;
}

fn set_sym(app: &mut App, v: Option<SymAlgo>) {
    app.certs.gen.sym_algo = v;
}

fn set_p12_cipher(app: &mut App, v: P12Cipher) {
    app.certs.gen.p12_cipher = v;
}

impl App {
    /// 保存证书管理页配置到 data/config/certs.json（引擎选择、表单默认值、KEM 参数；PKCS#12 密码不落盘）
    pub fn save_certs_config(&mut self, cx: &mut Context<Self>) {
        self.certs.sync_request();
        let file = crate::engine::CertFile::from_state(&self.certs);
        match crate::core::config::save("certs", &file) {
            Ok(_) => {
                let eng = if file.engine_path.is_empty() {
                    "自动".to_string()
                } else {
                    self.certs.engine_label()
                };
                crate::core::logbus::bus().push(
                    crate::core::logbus::Level::Ok,
                    "配置",
                    format!(
                        "证书配置已保存：引擎 {} · 算法 {} · 名称 {}（PKCS#12 密码不落盘）",
                        eng,
                        self.certs.gen.algo.label(),
                        file.name
                    ),
                );
                self.certs.status = Some((true, "证书配置已保存".into()));
                self.toast_save(true, "证书配置已保存（PKCS#12 密码不落盘）", cx);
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

    pub fn certs_page(
        &mut self,
        s: &Look,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        // 首次进入只派发后台探测，不阻塞渲染（结果由轮询收回）
        self.certs.ensure_engines_async();
        let gen = self.certs.gen.clone();
        let kind = self.certs.kind;
        let entries = self.certs.store.entries.clone();
        let selected = self.certs.selected.clone();
        let status = self.certs.status.clone();
        let engine_label = self.certs.engine_label();
        let engine_detail = self.certs.engine_detail();
        let supports_sm = self.certs.engine_supports_sm();
        let supports_pqc = self.certs.engine_supports_pqc();
        let capability_hint = {
            let mut caps: Vec<&str> = Vec::new();
            if supports_sm {
                caps.push("国密 SM2/SM3/SM4");
            }
            if supports_pqc {
                caps.push("后量子 ML-DSA/SLH-DSA");
            }
            if caps.is_empty() {
                "当前引擎仅支持经典算法（RSA / EC / Ed25519）。".to_string()
            } else {
                format!("当前引擎支持 {}。", caps.join("、"))
            }
        };

        let metrics = forms::stat_row(
            s,
            vec![
                ("证书", entries.len().to_string(), "张", s.accent),
                (
                    "生成引擎",
                    if self.certs.engines.is_empty() {
                        "未找到".to_string()
                    } else {
                        self.certs.engines.len().to_string()
                    },
                    "个",
                    s.ink3,
                ),
                ("算法", gen.algo.label(), "", s.ink3),
                (
                    "状态",
                    if self.certs.busy {
                        "生成中".to_string()
                    } else {
                        "空闲".to_string()
                    },
                    "",
                    if self.certs.busy { s.io } else { s.ink3 },
                ),
            ],
        );

        // —— 引擎 ——
        let mut engine_options: Vec<(String, usize)> = vec![(format!("自动 · {engine_label}"), 0)];
        for (i, e) in self.certs.engines.iter().enumerate() {
            // 版本串太长（OpenSSL 会带编译日期与库路径），只取前两段；
            // 铜锁输出 "Tongsuo: Tongsuo 8.5.0"，首段带冒号要跳过
            let short = e
                .version
                .split_whitespace()
                .filter(|w| !w.ends_with(':'))
                .take(2)
                .collect::<Vec<_>>()
                .join(" ");
            let caps = if crate::certs::engine::supports_pqc(e) {
                " · PQC"
            } else {
                ""
            };
            engine_options.push((format!("{} · {short}{caps}", e.kind.label()), i + 1));
        }
        let engine = forms::dropdown(
            "cert-engine",
            engine_options,
            engine_label.clone(),
            360.0,
            s,
            cx,
            |app: &mut App, v: usize| app.certs.engine_idx = v,
        );
        let redetect = forms::btn("cert-redetect", "重新探测", Some("refresh-cw"), Tone::Ghost, s)
            .on_click(cx.listener(|this, _, _, cx| {
                this.certs.redetect();
                cx.notify();
            }));
        let manual_path = self.text_field(
            "cert-engine-path",
            self.certs.manual.clone(),
            false,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.certs.manual = v,
        );
        let adopt = forms::btn("cert-engine-adopt", "使用此路径", Some("check"), Tone::Ghost, s)
            .on_click(cx.listener(|this, _, _, cx| {
                this.certs.adopt_manual();
                cx.notify();
            }));
        let engine_card = forms::card(s)
            .flex()
            .flex_col()
            .gap(px(6.0))
            .child(forms::card_header(
                s,
                "cpu",
                "生成引擎",
                "优先铜锁 Tongsuo（国密），其次 OpenSSL 3.x",
            ))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(12.0))
                    .pl(px(4.0))
                    .child(engine)
                    .child(redetect)
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.0))
                            .truncate()
                            .font_family(MONO)
                            .text_size(px(11.0))
                            .text_color(s.ink3)
                            .child(engine_detail),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(12.0))
                    .pl(px(4.0))
                    .child(
                        div()
                            .w(px(96.0))
                            .flex_none()
                            .text_size(px(12.0))
                            .text_color(s.ink2)
                            .child("手动路径"),
                    )
                    .child(forms::input_field(&manual_path, s, 520.0, CONTROL_H, true, false))
                    .child(adopt),
            )
            .child(forms::hint(s, &capability_hint));

        // —— 生成 ——
        let name = self.text_field(
            "cert-name",
            gen.name.clone(),
            false,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.certs.gen.name = v,
        );
        let cn = self.text_field(
            "cert-cn",
            gen.cn.clone(),
            false,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.certs.gen.cn = v,
        );
        let org = self.text_field(
            "cert-org",
            gen.org.clone(),
            false,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.certs.gen.org = v,
        );
        let ou = self.text_field(
            "cert-ou",
            gen.ou.clone(),
            false,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.certs.gen.ou = v,
        );
        let country = self.text_field(
            "cert-country",
            gen.country.clone(),
            false,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.certs.gen.country = v,
        );
        let state_field = self.text_field(
            "cert-state",
            gen.state.clone(),
            false,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.certs.gen.state = v,
        );
        let locality = self.text_field(
            "cert-locality",
            gen.locality.clone(),
            false,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.certs.gen.locality = v,
        );
        let san_dns = self.text_field(
            "cert-san-dns",
            gen.san_dns.clone(),
            false,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.certs.gen.san_dns = v,
        );
        let san_ip = self.text_field(
            "cert-san-ip",
            gen.san_ip.clone(),
            false,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.certs.gen.san_ip = v,
        );
        let days = self.text_field(
            "cert-days",
            gen.days.to_string(),
            true,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.certs.gen.days = num(&v, app.certs.gen.days),
        );
        let bits = self.text_field(
            "cert-bits",
            self.certs.bits.to_string(),
            true,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.certs.bits = num(&v, app.certs.bits),
        );
        let p12_pass = self.text_field(
            "cert-p12-pass",
            gen.p12_password.clone(),
            false,
            true,
            window,
            cx,
            |app: &mut App, v: String| app.certs.gen.p12_password = v,
        );

        let kind_chips = forms::chips(
            "cert-kind",
            GenKind::ALL
                .iter()
                .map(|k| (k.label().to_string(), *k))
                .collect(),
            kind,
            s,
            cx,
            |app: &mut App, v: GenKind| {
                app.certs.kind = v;
                // 后量子算法只有 OpenSSL 3.5+ 支持，铜锁会失败；
                // 选中时自动切到具备该能力的引擎，避免点了生成才报错
                if v.is_pqc() && !app.certs.engine_supports_pqc() {
                    if let Some(i) = app
                        .certs
                        .engines
                        .iter()
                        .position(crate::certs::engine::supports_pqc)
                    {
                        app.certs.engine_idx = i + 1;
                        let name = app.certs.engines[i].version.clone();
                        app.certs.status = Some((
                            true,
                            format!("后量子算法需要 OpenSSL 3.5+，已自动切换到 {name}"),
                        ));
                    }
                }
            },
        );
        let digest = forms::dropdown(
            "cert-digest",
            Digest::ALL
                .iter()
                .map(|d| (d.label().to_string(), *d))
                .collect(),
            self.certs.digest.label().to_string(),
            130.0,
            s,
            cx,
            set_digest,
        );
        let curve = forms::dropdown(
            "cert-curve",
            EcCurve::ALL
                .iter()
                .map(|c| (c.label().to_string(), *c))
                .collect(),
            self.certs.curve.label().to_string(),
            190.0,
            s,
            cx,
            set_curve,
        );
        let sym = forms::dropdown(
            "cert-sym",
            std::iter::once(("不生成对称密钥".to_string(), None))
                .chain(SymAlgo::ALL.iter().map(|a| (a.label().to_string(), Some(*a))))
                .collect(),
            gen.sym_algo
                .map(|a| a.label().to_string())
                .unwrap_or_else(|| "不生成对称密钥".into()),
            190.0,
            s,
            cx,
            set_sym,
        );
        let p12_cipher = forms::dropdown(
            "cert-p12-cipher",
            P12Cipher::ALL
                .iter()
                .map(|c| (c.label().to_string(), *c))
                .collect(),
            gen.p12_cipher.label().to_string(),
            170.0,
            s,
            cx,
            set_p12_cipher,
        );
        let is_ca = forms::toggle(
            "cert-ca",
            gen.is_ca,
            "作为 CA 证书",
            s,
            cx,
            |app: &mut App| app.certs.gen.is_ca = !app.certs.gen.is_ca,
        );
        let embed = forms::toggle(
            "cert-embed",
            gen.embed_sym,
            "内嵌到证书扩展",
            s,
            cx,
            |app: &mut App| app.certs.gen.embed_sym = !app.certs.gen.embed_sym,
        );
        let p12 = forms::toggle(
            "cert-p12",
            gen.export_p12,
            "导出 PKCS#12",
            s,
            cx,
            |app: &mut App| app.certs.gen.export_p12 = !app.certs.gen.export_p12,
        );
        let dual = forms::toggle(
            "cert-dual",
            gen.dual_cert,
            "国密双证书（签名 + 加密）",
            s,
            cx,
            |app: &mut App| app.certs.gen.dual_cert = !app.certs.gen.dual_cert,
        );

        let mut algo_fields = div()
            .flex()
            .flex_row()
            .flex_wrap()
            .items_center()
            .gap(px(18.0))
            .pl(px(4.0))
            .child(forms::field_row(s, "算法", kind_chips));
        match kind {
            GenKind::Rsa => {
                algo_fields = algo_fields
                    .child(forms::field_row(
                        s,
                        "密钥长度",
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .child(forms::input_field(&bits, s, 90.0, CONTROL_H, true, false))
                            .child(div().text_size(px(12.0)).text_color(s.ink3).child("bit")),
                    ))
                    .child(forms::field_row(s, "摘要", digest));
            }
            GenKind::Ec => {
                algo_fields = algo_fields
                    .child(forms::field_row(s, "曲线", curve))
                    .child(forms::field_row(s, "摘要", digest));
            }
            GenKind::Ed25519 => {
                algo_fields = algo_fields.child(forms::hint(s, "Ed25519 摘要固定为 SHA-512，无需选择"));
            }
            GenKind::Sm2 => {
                algo_fields = algo_fields.child(forms::hint(s, "SM2 签名摘要固定为 SM3"));
            }
            GenKind::MlDsa => {
                let level = forms::dropdown(
                    "cert-pqc-level",
                    vec![
                        ("ML-DSA-44（NIST 2 级）".to_string(), 44u8),
                        ("ML-DSA-65（NIST 3 级，推荐）".to_string(), 65u8),
                        ("ML-DSA-87（NIST 5 级）".to_string(), 87u8),
                    ],
                    format!("ML-DSA-{}", self.certs.pqc_level),
                    210.0,
                    s,
                    cx,
                    |app: &mut App, v: u8| app.certs.pqc_level = v,
                );
                let sig = match self.certs.pqc_level {
                    44 => "签名 2,420 字节",
                    87 => "签名 4,627 字节",
                    _ => "签名 3,309 字节",
                };
                algo_fields = algo_fields
                    .child(forms::field_row(s, "安全级别", level))
                    .child(forms::hint(
                        s,
                        &format!(
                            "ML-DSA（FIPS 204，格基），{sig}；公钥与私钥各约 1.3~2.6 KB，\
                             生成的证书无法被 Windows SChannel 校验，仅用于对端为 OpenSSL 3.5+ 的联调"
                        ),
                    ));
            }
            GenKind::SlhDsa => {
                let variant = forms::dropdown_grouped(
                    "cert-slh-variant",
                    SlhVariant::ALL
                        .iter()
                        .map(|v| {
                            let cat: Option<&'static str> = if v.label().contains("SHA2") {
                                Some("SHA-2")
                            } else {
                                Some("SHAKE")
                            };
                            (cat, v.label().to_string(), *v)
                        })
                        .collect(),
                    self.certs.slh_variant.label().to_string(),
                    240.0,
                    s,
                    cx,
                    |app: &mut App, v: SlhVariant| app.certs.slh_variant = v,
                );
                algo_fields = algo_fields
                    .child(forms::field_row(s, "参数集", variant))
                    .child(forms::hint(
                        s,
                        &format!(
                            "SLH-DSA（FIPS 205，哈希签名），{}；\
                             s = 签名短但慢，f = 签名长但快；签名越长证书越大（最大约 50 KB）",
                            {
                                let b = self.certs.slh_variant.sig_bytes();
                                format!("签名 {b} 字节")
                            }
                        ),
                    ));
            }
        }
        // 引擎能力不足时先把话说明白，别让用户点了生成才看到报错
        if kind.is_pqc() && !self.certs.engine_supports_pqc() {
            algo_fields = algo_fields.child(
                div()
                    .text_size(px(12.0))
                    .text_color(s.danger)
                    .child(
                        "当前引擎不支持后量子算法（需 OpenSSL 3.5 及以上，铜锁暂不支持）；\
                         请在上方「生成引擎」里换一个 3.5+ 的 openssl.exe",
                    ),
            );
        }
        let gen_card = forms::card(s)
            .flex()
            .flex_col()
            .gap(px(6.0))
            .child(forms::card_header(
                s,
                "shield-check",
                "生成自签证书",
                "私钥为 PKCS#8 PEM，可直接用于本工具的 mTLS 双向认证",
            ))
            .child(algo_fields)
            .child(
                div()
                    .flex()
                    .flex_row()
                    .flex_wrap()
                    .gap(px(18.0))
                    .pl(px(4.0))
                    .child(forms::field_row(
                        s,
                        "库内名称",
                        forms::input_field(&name, s, 180.0, CONTROL_H, true, false),
                    ))
                    .child(forms::field_row(
                        s,
                        "CN",
                        forms::input_field(&cn, s, 180.0, CONTROL_H, true, false),
                    ))
                    .child(forms::field_row(
                        s,
                        "O",
                        forms::input_field(&org, s, 150.0, CONTROL_H, true, false),
                    ))
                    .child(forms::field_row(
                        s,
                        "OU",
                        forms::input_field(&ou, s, 150.0, CONTROL_H, true, false),
                    ))
                    .child(forms::field_row(
                        s,
                        "C",
                        forms::input_field(&country, s, 70.0, CONTROL_H, true, false),
                    ))
                    .child(forms::field_row(
                        s,
                        "ST",
                        forms::input_field(&state_field, s, 120.0, CONTROL_H, true, false),
                    ))
                    .child(forms::field_row(
                        s,
                        "L",
                        forms::input_field(&locality, s, 120.0, CONTROL_H, true, false),
                    ))
                    .child(forms::field_row(
                        s,
                        "SAN DNS",
                        forms::input_field(&san_dns, s, 200.0, CONTROL_H, true, false),
                    ))
                    .child(forms::field_row(
                        s,
                        "SAN IP",
                        forms::input_field(&san_ip, s, 160.0, CONTROL_H, true, false),
                    ))
                    .child(forms::field_row(
                        s,
                        "有效期",
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .child(forms::input_field(&days, s, 90.0, CONTROL_H, true, false))
                            .child(div().text_size(px(12.0)).text_color(s.ink3).child("天")),
                    ))
                    .child(forms::field_row(s, "用途", is_ca)),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .flex_wrap()
                    .items_center()
                    .gap(px(18.0))
                    .pl(px(4.0))
                    .child(forms::field_row(
                        s,
                        "对称密钥",
                        div()
                            .flex()
                            .items_center()
                            .gap(px(12.0))
                            .child(sym)
                            .child(embed),
                    ))
                    .child(p12)
                    .children(gen.export_p12.then(|| {
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .child(forms::field_row(
                                s,
                                "P12 算法",
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(8.0))
                                    .child(p12_cipher)
                                    .child(
                                        div()
                                            .text_size(px(12.0))
                                            .text_color(s.ink3)
                                            .child("口令"),
                                    )
                                    .child(forms::input_field(
                                        &p12_pass,
                                        s,
                                        140.0,
                                        CONTROL_H,
                                        false,
                                        true,
                                    )),
                            ))
                    }))
                    .children((kind == GenKind::Sm2).then(|| dual)),
            )
            .children(
                status
                    .clone()
                    .map(|(ok, msg)| forms::status_line(s, ok, &msg)),
            );

        // —— PQC 密钥交换（ML-KEM）——
        // KEM 没有签名原语，签不了证书；它的用途是密钥交换，所以单独一张卡片
        let kem_algo = forms::dropdown(
            "cert-kem-algo",
            KemAlgo::ALL
                .iter()
                .map(|a| (a.label().to_string(), *a))
                .collect(),
            self.certs.kem_algo.label().to_string(),
            230.0,
            s,
            cx,
            |app: &mut App, v: KemAlgo| app.certs.kem_algo = v,
        );
        let kem_name = self.text_field(
            "cert-kem-name",
            self.certs.kem_name.clone(),
            false,
            false,
            window,
            cx,
            |app: &mut App, v: String| app.certs.kem_name = v,
        );
        let kem_run = forms::btn("cert-kem-run", "生成并自检", Some("activity"), Tone::Ghost, s)
            .on_click(cx.listener(|this, _, _, cx| this.generate_kem(cx)));
        let kem_status = self.certs.kem_status.clone();
        let kem_card = forms::card(s)
            .flex()
            .flex_col()
            .gap(px(6.0))
            .child(forms::card_header(
                s,
                "key-round",
                "PQC 密钥交换（ML-KEM）",
                "KEM 不能签发证书，用于验证对端的后量子密钥交换",
            ))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .flex_wrap()
                    .items_center()
                    .gap(px(18.0))
                    .pl(px(4.0))
                    .child(forms::field_row(s, "参数", kem_algo))
                    .child(forms::field_row(
                        s,
                        "名称",
                        forms::input_field(&kem_name, s, 180.0, CONTROL_H, false, false),
                    ))
                    .child(kem_run),
            )
            .child(forms::hint(
                s,
                "生成一对 ML-KEM 密钥并现场跑一遍封装/解封装，产物落在 data\\keys\\<名称>\\（私钥、公钥、密文）；\
                 私钥与密文可带走给对端设备做 encaps/decaps 联调",
            ))
            .children(
                kem_status
                    .map(|(ok, msg)| forms::status_line(s, ok, &msg)),
            );

        // —— 证书库 ——
        let mut list = div().flex().flex_col();
        list = list.child(forms::table_head(
            s,
            vec![
                ("名称", 170.0),
                ("主体", 300.0),
                ("算法", 170.0),
                ("到期", 160.0),
                ("状态", 80.0),
            ],
            div(),
        ));
        if entries.is_empty() {
            list = list.child(
                div()
                    .px(px(12.0))
                    .py(px(14.0))
                    .child(forms::hint(s, "证书库为空。填写上面的表单后点击「生成并入库」。")),
            );
        }
        for (i, e) in entries.iter().enumerate() {
            let (state_text, healthy) = e.status_text();
            let chosen = selected.as_deref() == Some(e.id.as_str());
            let id = e.id.clone();
            let subject = if e.info.subject.is_empty() {
                format!("{}", e.error.clone().unwrap_or_else(|| "—".into()))
            } else {
                e.info.subject.clone()
            };
            let algo = if e.info.pk_alg.is_empty() {
                "—".to_string()
            } else if e.info.pk_bits.is_empty() {
                e.info.pk_alg.clone()
            } else {
                format!("{} / {}", e.info.pk_alg, e.info.pk_bits)
            };
            // 导出一组：证书按用户选的路径落地，私钥与 PKCS#12 落在同目录同名文件。
            // 默认文件名用「算法-位数_时间戳」，避免多次导出时互相覆盖，
            // 也便于在一堆测试证书里认出是哪张。
            let export_stem = {
                let alg = e.info.pk_alg.trim();
                // 只有 RSA / EC 的 pk_bits 形如 "2048 bit"，PQC 是 "1952 B"（公钥字节数），不往名字里塞
                let bits: String = if e.info.pk_bits.ends_with("bit") {
                    e.info.pk_bits.chars().filter(|c| c.is_ascii_digit()).collect()
                } else {
                    String::new()
                };
                let mut base = String::new();
                if !alg.is_empty() {
                    base.push_str(&alg.replace(' ', ""));
                }
                if !bits.is_empty() {
                    if !base.is_empty() {
                        base.push('-');
                    }
                    base.push_str(&bits);
                }
                let sanitized: String = base
                    .chars()
                    .map(|c| {
                        if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                            c
                        } else {
                            '-'
                        }
                    })
                    .collect();
                let sanitized = sanitized.trim_matches('-').to_string();
                let prefix = if sanitized.is_empty() {
                    "cert".to_string()
                } else {
                    sanitized
                };
                format!(
                    "{}_{}",
                    prefix,
                    chrono::Local::now().format("%Y%m%d-%H%M%S")
                )
            };
            let id_exp = id.clone();
            let export = forms::icon_btn(
                (SharedString::from(format!("cert-exp-{i}")), 0usize),
                "download",
                s,
            )
            .on_click(cx.listener(move |_this, _, _, cx| {
                let id = id_exp.clone();
                let stem = export_stem.clone();
                // 对话框走后台线程，避免模态消息泵重入 GPUI（见 page_agent 同处注释）
                cx.spawn(async move |this, cx| {
                    let picked = rfd::AsyncFileDialog::new()
                        .set_file_name(format!("{stem}.crt"))
                        .add_filter("PEM 证书", &["crt", "pem"])
                        .save_file()
                        .await;
                    let Some(file) = picked else { return };
                    let dst = file.path().to_path_buf();
                    this.update(cx, |app, cx| {
                        let dir = crate::core::util::certs_dir();
                        let mut done: Vec<String> = Vec::new();
                        let src_crt = dir.join(format!("{id}.crt"));
                        if src_crt.is_file() && std::fs::copy(&src_crt, &dst).is_ok() {
                            done.push(dst.display().to_string());
                        }
                        let src_key = dir.join(format!("{id}.key"));
                        if src_key.is_file() {
                            let p = dst.with_extension("key");
                            if std::fs::copy(&src_key, &p).is_ok() {
                                done.push(p.display().to_string());
                            }
                        }
                        let src_p12 = dir.join(format!("{id}.p12"));
                        if src_p12.is_file() {
                            let p = dst.with_extension("p12");
                            if std::fs::copy(&src_p12, &p).is_ok() {
                                done.push(p.display().to_string());
                            }
                        }
                        let ok = !done.is_empty();
                        app.certs.status = Some((
                            ok,
                            if ok {
                                format!("已导出 {} 个文件：{}", done.len(), done.join("、"))
                            } else {
                                format!("导出失败：找不到 {id} 的证书文件")
                            },
                        ));
                        cx.notify();
                    })
                    .ok();
                })
                .detach();
            }));
            let del = forms::icon_btn(
                (SharedString::from(format!("cert-del-{i}")), 0usize),
                "trash",
                s,
            )
            .on_click(cx.listener(move |this, _, _, cx| {
                this.certs.store.remove(&id);
                this.certs.store = crate::certs::CertStore::load();
                this.certs.selected = None;
                this.certs.status = Some((true, format!("已删除证书 {id}（含私钥与关联文件）")));
                cx.notify();
            }));
            let row = div()
                .id(("cert-row", i))
                .flex()
                .flex_col()
                .border_b_1()
                .border_color(s.stroke)
                .when(chosen, |d| d.bg(s.hover))
                .child(
                    div()
                        .id((SharedString::from(format!("cert-row-head-{i}")), 0usize))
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
                                .w(px(170.0))
                                .flex_none()
                                .truncate()
                                .text_size(px(FONT_SIZE))
                                .text_color(s.ink)
                                .child(e.name.clone()),
                        )
                        .child(
                            div()
                                .w(px(300.0))
                                .flex_none()
                                .truncate()
                                .text_size(px(11.0))
                                .font_family(MONO)
                                .text_color(s.ink2)
                                .child(subject),
                        )
                        .child(
                            div()
                                .w(px(170.0))
                                .flex_none()
                                .truncate()
                                .text_size(px(11.0))
                                .text_color(s.accent)
                                .child(algo),
                        )
                        .child(
                            div()
                                .w(px(160.0))
                                .flex_none()
                                .text_size(px(11.0))
                                .font_family(MONO)
                                .text_color(if e.info.days_left < 30 { s.io } else { s.ink3 })
                                .child(e.info.not_after.clone()),
                        )
                        .child(
                            div()
                                .w(px(80.0))
                                .flex_none()
                                .text_size(px(11.0))
                                .text_color(if healthy { s.network } else { s.danger })
                                .child(state_text),
                        )
                        .child(div().flex_1())
                        .child(export)
                        .child(del)
                        .on_click(cx.listener(move |this, _, _, cx| {
                            let id = this
                                .certs
                                .store
                                .entries
                                .get(i)
                                .map(|e| e.id.clone())
                                .unwrap_or_default();
                            this.certs.selected = if this.certs.selected.as_deref() == Some(id.as_str())
                            {
                                None
                            } else {
                                Some(id)
                            };
                            cx.notify();
                        })),
                );
            let mut row = row;
            if chosen {
                let mut detail = div().flex().flex_col().gap(px(4.0)).px(px(12.0)).pb(px(10.0));
                let kv_items = [
                    ("主题", e.info.subject.clone()),
                    ("颁发者", e.info.issuer.clone()),
                    ("序列号", e.info.serial.clone()),
                    (
                        "有效期",
                        format!("{} → {}", e.info.not_before, e.info.not_after),
                    ),
                    (
                        "状态",
                        if e.info.expired {
                            format!("已过期 {} 天", -e.info.days_left)
                        } else {
                            format!("剩余 {} 天", e.info.days_left)
                        },
                    ),
                    ("签名算法", e.info.sig_alg.clone()),
                    (
                        "公钥",
                        format!("{} {} {}", e.info.pk_alg, e.info.pk_curve, e.info.pk_bits),
                    ),
                    ("SAN", e.info.san.join("，")),
                    ("密钥用法", e.info.key_usage.clone()),
                    ("SHA-256", e.info.sha256_fp.clone()),
                    (
                        "私钥",
                        format!(
                            "{} · {} · {}",
                            if e.key.present { "已提供" } else { "缺失" },
                            e.key.alg,
                            e.key.enc_hint
                        ),
                    ),
                    ("证书路径", e.cert_path.display().to_string()),
                ];
                for (k, v) in kv_items {
                    if v.trim().is_empty() {
                        continue;
                    }
                    detail = detail.child(
                        div()
                            .flex()
                            .flex_row()
                            .items_start()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .w(px(84.0))
                                    .flex_none()
                                    .text_size(px(11.0))
                                    .text_color(s.ink2)
                                    .child(k),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(0.0))
                                    .font_family(MONO)
                                    .text_size(px(11.0))
                                    .text_color(s.ink)
                                    .child(v),
                            ),
                    );
                }
                row = row.child(detail);
            }
            list = list.child(row);
        }
        let list_card = forms::card(s)
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(180.0))
            .gap(px(6.0))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(12.0))
                    .child(forms::card_header(
                        s,
                        "archive",
                        "证书库",
                        "点击某一行展开完整信息",
                    ))
                    .child(div().flex_1())
                    .child(
                        div()
                            .text_size(px(12.0))
                            .text_color(s.ink3)
                            .child(format!("{} 张", entries.len())),
                    ),
            )
            .child(list);

        div()
            .id("certs-scroll")
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(0.0))
            .px(px(PAGE_PX))
            .gap(px(10.0))
            .pb(px(8.0))
            .overflow_y_scroll()
            .child(metrics)
            .child(engine_card)
            .child(gen_card)
            .child(kem_card)
            .child(list_card)
            .into_any_element()
    }
}
