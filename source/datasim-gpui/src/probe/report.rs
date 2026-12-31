use super::alarms::*;
use super::model::*;
use serde_json::{json, Value};

// ---------------------------------------------------------------------------
// JSON / 文本导出（MCP 返回与复制/导出共用）
// ---------------------------------------------------------------------------

pub fn cert_json(c: &crate::certs::CertInfo) -> Value {
    json!({
        "subject": c.subject,
        "issuer": c.issuer,
        "serial": c.serial,
        "sigAlg": c.sig_alg,
        "pkAlg": c.pk_alg,
        "pkCurve": c.pk_curve,
        "pkBits": c.pk_bits,
        "notBefore": c.not_before,
        "notAfter": c.not_after,
        "daysLeft": c.days_left,
        "expired": c.expired,
        "isCa": c.is_ca,
        "selfSigned": c.self_signed,
        "san": c.san,
    })
}

pub(super) fn pqc_json(items: &[PqcHit]) -> Value {
    json!({
        "supported": !items.is_empty(),
        "items": items
            .iter()
            .map(|p| {
                json!({
                    "kind": p.kind,
                    "kindLabel": pqc_kind_label(p.kind),
                    "name": p.name,
                    "id": p.id.map(|i| format!("0x{i:04X}")),
                    "note": p.note,
                })
            })
            .collect::<Vec<_>>(),
    })
}

pub fn report_json(r: &ProbeReport) -> Value {
    let items: Vec<Value> = r
        .verdict
        .items
        .iter()
        .map(|i| {
            json!({
                "basis": i.basis,
                "title": i.title,
                "status": i.status,
                "detail": i.detail,
            })
        })
        .collect();
    let mut v = json!({
        "kind": r.kind,
        "target": r.target,
        "elapsedMs": r.elapsed_ms,
        "ok": r.ok,
        "error": r.error,
        "verdict": {
            "standard": r.verdict.standard,
            "conclusion": r.verdict.conclusion,
            "compliant": r.verdict.compliant,
            "gaps": r.verdict.gaps,
            "passes": r.verdict.passes,
            "items": items,
            "disclaimer": DISCLAIMER,
        }
    });
    if let Some(t) = &r.tls {
        let versions: Vec<Value> = t
            .versions
            .iter()
            .map(|x| json!({ "key": x.key, "label": x.label, "supported": x.supported, "detail": x.detail }))
            .collect();
        let suites: Vec<Value> = t
            .suites
            .iter()
            .map(|s| {
                json!({
                    "protocol": s.protocol,
                    "id": format!("0x{:04X}", s.id),
                    "name": s.name,
                    "kx": s.kx, "au": s.au, "enc": s.enc, "mac": s.mac,
                    "gm": s.gm, "weak": s.weak, "note": s.note,
                })
            })
            .collect();
        v["tls"] = json!({
            "sni": t.sni,
            "mode": t.mode.as_str(),
            "modeLabel": t.mode.label(),
            "versions": versions,
            "supportedSuites": suites,
            "certificate": t.cert.as_ref().map(cert_json),
            "certSource": t.cert_source,
            "certError": t.cert_error,
            "probesTotal": t.probes_total,
            "probesHit": t.probes_hit,
            "notes": t.notes,
            "pqc": pqc_json(&t.pqc),
            "alarms": alarms_json(&t.alarms),
            "alarmScopeNote": ALARM_SCOPE_NOTE_TLS,
        });
    }
    if let Some(s) = &r.ssh {
        let groups: Vec<Value> = s
            .groups
            .iter()
            .map(|g| {
                json!({
                    "role": g.role,
                    "label": g.label,
                    "algorithms": g.items.iter().map(|i| json!({
                        "name": i.name, "gm": i.gm, "weak": i.weak, "note": i.note, "pqc": i.pqc
                    })).collect::<Vec<_>>(),
                })
            })
            .collect();
        v["ssh"] = json!({
            "banner": s.banner,
            "groups": groups,
            "tlcp": "不适用（SSH 协议不使用 TLS/TLCP）",
            "pqc": pqc_json(&s.pqc),
            "alarms": alarms_json(&s.alarms),
            "alarmScopeNote": ALARM_SCOPE_NOTE_SSH,
            "optionsNote": "SSH 为单连接探测，mode / concurrency 仅对 TLS 探测生效，对本报告无影响",
        });
    }
    v
}

/// 结果文本（复制用）
pub(super) fn push_alarms_text(out: &mut String, alarms: &[LegacyAlarm], scope_note: &str) {
    out.push_str("\n淘汰算法告警（附加信息，不影响密评/等保结论）：\n");
    if alarms.is_empty() {
        out.push_str("  未发现（按本口径覆盖的 DSA / 已弃用 DH 群 / 淘汰 ECC）\n");
    } else {
        for a in alarms {
            out.push_str(&format!(
                "  [{}] {}（{}）— {}\n",
                a.category, a.item, a.source, a.detail
            ));
        }
    }
    out.push_str(&format!("  告警范围说明：{scope_note}\n"));
}

pub fn report_text(r: &ProbeReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "目标：{}（{}）  耗时 {} ms\n判定口径：{}\n结论：{}\n",
        r.target,
        r.kind,
        r.elapsed_ms,
        r.verdict.standard,
        if !r.ok { "探测失败" } else { r.verdict.conclusion }
    ));
    if let Some(e) = &r.error {
        out.push_str(&format!("错误：{e}\n"));
    }
    for g in &r.verdict.gaps {
        out.push_str(&format!("[差距] {g}\n"));
    }
    for p in &r.verdict.passes {
        out.push_str(&format!("[通过] {p}\n"));
    }
    if !r.verdict.items.is_empty() {
        out.push_str("\n等保 / 密评测评项对照：\n");
        for i in &r.verdict.items {
            out.push_str(&format!(
                "  [{}] {} {}：{}\n",
                i.status, i.basis, i.title, i.detail
            ));
        }
        out.push_str(&format!("\n说明：{}\n", DISCLAIMER));
    }
    if let Some(t) = &r.tls {
        out.push_str(&format!(
            "\n探测模式：{}（{}）— {}\n",
            t.mode.label(),
            t.mode.as_str(),
            t.mode.describe()
        ));
        out.push_str("\n协议版本：\n");
        for v in &t.versions {
            out.push_str(&format!(
                "  {} {}（{}）\n",
                v.label,
                if v.supported { "支持" } else { "不支持" },
                v.detail
            ));
        }
        out.push_str("\nPQC 抗量子能力：\n");
        if t.pqc.is_empty() {
            out.push_str("  未检测到（不支持 ML-KEM / Kyber 混合密钥交换与 ML-DSA / SLH-DSA 签名）\n");
        } else {
            for p in &t.pqc {
                out.push_str(&format!(
                    "  [{}] {}{}{}{}\n",
                    pqc_kind_label(p.kind),
                    p.name,
                    p.id.map(|i| format!(" 0x{i:04X}")).unwrap_or_default(),
                    if p.note.is_empty() { "" } else { " — " },
                    p.note
                ));
            }
        }
        out.push_str("\n支持套件：\n");
        for s in &t.suites {
            out.push_str(&format!(
                "  [{}] {} 0x{:04X} {} — {}/{}/{} 摘要={} {}{}\n",
                s.protocol,
                s.name,
                s.id,
                if s.gm { "国密" } else { "国际" },
                s.kx,
                s.au,
                s.enc,
                s.mac,
                if !s.weak.is_empty() {
                    format!("[弱:{}] ", s.weak)
                } else {
                    String::new()
                },
                if !s.note.is_empty() {
                    format!("[{}]", s.note)
                } else {
                    String::new()
                }
            ));
        }
        if let Some(c) = &t.cert {
            out.push_str(&format!(
                "\n服务端证书（{}）：\n  主题：{}\n  签发者：{}\n  公钥：{} {} {}\n  签名：{}\n  有效期：{} ~ {}（剩余 {} 天）\n  SAN：{}\n",
                t.cert_source,
                c.subject,
                c.issuer,
                c.pk_alg,
                c.pk_curve,
                c.pk_bits,
                c.sig_alg,
                c.not_before,
                c.not_after,
                c.days_left,
                c.san.join(", ")
            ));
        }
        push_alarms_text(&mut out, &t.alarms, ALARM_SCOPE_NOTE_TLS);
    }
    if let Some(s) = &r.ssh {
        out.push_str(&format!("\nSSH Banner：{}\n", s.banner));
        for g in &s.groups {
            out.push_str(&format!("\n{}：\n", g.label));
            for a in &g.items {
                out.push_str(&format!(
                    "  {}{}{}{}\n",
                    a.name,
                    if a.gm { " [国密]" } else { "" },
                    if a.pqc { " [PQC]" } else { "" },
                    if !a.weak.is_empty() {
                        format!(" [弱:{}]", a.weak)
                    } else {
                        String::new()
                    }
                ));
            }
        }
        out.push_str("\nPQC 抗量子能力：\n");
        if s.pqc.is_empty() {
            out.push_str("  未检测到（不支持 mlkem / sntrup / ml-dsa 等抗量子算法）\n");
        } else {
            for p in &s.pqc {
                out.push_str(&format!(
                    "  [{}] {} — {}\n",
                    pqc_kind_label(p.kind),
                    p.name,
                    p.note
                ));
            }
        }
        push_alarms_text(&mut out, &s.alarms, ALARM_SCOPE_NOTE_SSH);
        out.push_str("\nTLCP：不适用（SSH 协议不使用 TLS/TLCP）\n");
    }
    out
}

/// CSV（每条记录一行；不同 kind 列不同，用统一列集合）
/// 导出 CSV 的默认文件名：被探测对象 + 本地时间戳（如 `127.0.0.1_8547_20261216-111545.csv`）
///
/// 目标里的 `:` 等文件系统非法字符统一替换为 `_` 并合并连续下划线。
pub fn csv_default_name(r: &ProbeReport) -> String {
    let mut stem = String::new();
    let mut last_us = false;
    for ch in r.target.chars() {
        let bad = matches!(ch, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*' | ' ')
            || ch.is_control();
        if bad {
            if !stem.is_empty() && !last_us {
                stem.push('_');
                last_us = true;
            }
        } else {
            stem.push(ch);
            last_us = false;
        }
    }
    let stem = stem.trim_matches('_');
    let prefix = if stem.is_empty() { "probe" } else { stem };
    format!(
        "{}_{}.csv",
        prefix,
        chrono::Local::now().format("%Y%m%d-%H%M%S")
    )
}

pub fn report_csv(r: &ProbeReport) -> String {
    let mut out = String::from("\u{feff}目标,类型,判定,项目,值,备注\n");
    let q = |s: &str| crate::core::util::csv_escape(s);
    let verdict = if !r.ok { "探测失败" } else { r.verdict.conclusion };
    if let Some(t) = &r.tls {
        out.push_str(&format!(
            "\"{}\",TLS,{},探测模式,{},{}\n",
            q(&r.target),
            verdict,
            q(t.mode.label()),
            q(t.mode.as_str())
        ));
        for v in &t.versions {
            out.push_str(&format!(
                "\"{}\",TLS,{},协议版本,{},{}\n",
                q(&r.target),
                verdict,
                v.label,
                q(&format!(
                    "{} {}({})",
                    if v.supported { "支持" } else { "不支持" },
                    "",
                    v.detail
                ))
            ));
        }
        for s in &t.suites {
            let tags = [
                if s.gm { "国密" } else { "" },
                s.weak,
                s.note,
            ]
            .iter()
            .filter(|x| !x.is_empty())
            .cloned()
            .collect::<Vec<_>>()
            .join("/");
            out.push_str(&format!(
                "\"{}\",TLS,{},{},0x{:04X} {},{}\n",
                q(&r.target),
                verdict,
                q(s.protocol),
                s.id,
                q(s.name),
                q(&format!("{}/{}/{} MAC={} {}", s.kx, s.au, s.enc, s.mac, tags))
            ));
        }
        if let Some(c) = &t.cert {
            out.push_str(&format!(
                "\"{}\",TLS,{},证书,{},{}\n",
                q(&r.target),
                verdict,
                q(&c.subject),
                q(&format!(
                    "{} {} {} / {} / {}~{} / 剩余{}天",
                    c.pk_alg, c.pk_curve, c.pk_bits, c.sig_alg, c.not_before, c.not_after, c.days_left
                ))
            ));
        }
        if t.pqc.is_empty() {
            out.push_str(&format!("\"{}\",TLS,{},PQC,\"未检测到\",\n", q(&r.target), verdict));
        } else {
            for p in &t.pqc {
                out.push_str(&format!(
                    "\"{}\",TLS,{},PQC,{},{}\n",
                    q(&r.target),
                    verdict,
                    q(&format!(
                        "[{}] {}{}",
                        pqc_kind_label(p.kind),
                        p.name,
                        p.id.map(|i| format!(" 0x{i:04X}")).unwrap_or_default()
                    )),
                    q(p.note)
                ));
            }
        }
        if t.alarms.is_empty() {
            out.push_str(&format!(
                "\"{}\",TLS,{},淘汰算法告警,\"未发现\",{}\n",
                q(&r.target),
                verdict,
                q(ALARM_SCOPE_NOTE_TLS)
            ));
        } else {
            for a in &t.alarms {
                out.push_str(&format!(
                    "\"{}\",TLS,{},淘汰算法告警,{},{}\n",
                    q(&r.target),
                    verdict,
                    q(&format!("[{}] {}", a.category, a.item)),
                    q(&format!("{}：{} ｜ {}", a.source, a.detail, ALARM_SCOPE_NOTE_TLS))
                ));
            }
        }
    }
    if let Some(s) = &r.ssh {
        out.push_str(&format!(
            "\"{}\",SSH,{},Banner,{},\n",
            q(&r.target),
            verdict,
            q(&s.banner)
        ));
        for g in &s.groups {
            for a in &g.items {
                let tags = [
                    if a.gm { "国密" } else { "" },
                    if a.pqc { "PQC" } else { "" },
                    a.weak,
                    a.note,
                ]
                .iter()
                .filter(|x| !x.is_empty())
                .cloned()
                .collect::<Vec<_>>()
                .join("/");
                out.push_str(&format!(
                    "\"{}\",SSH,{},{},{},{}\n",
                    q(&r.target),
                    verdict,
                    q(g.label),
                    q(&a.name),
                    q(&tags)
                ));
            }
        }
        if s.pqc.is_empty() {
            out.push_str(&format!("\"{}\",SSH,{},PQC,\"未检测到\",\n", q(&r.target), verdict));
        } else {
            for p in &s.pqc {
                out.push_str(&format!(
                    "\"{}\",SSH,{},PQC,{},{}\n",
                    q(&r.target),
                    verdict,
                    q(&format!("[{}] {}", pqc_kind_label(p.kind), p.name)),
                    q(p.note)
                ));
            }
        }
        if s.alarms.is_empty() {
            out.push_str(&format!(
                "\"{}\",SSH,{},淘汰算法告警,\"未发现\",{}\n",
                q(&r.target),
                verdict,
                q(ALARM_SCOPE_NOTE_SSH)
            ));
        } else {
            for a in &s.alarms {
                out.push_str(&format!(
                    "\"{}\",SSH,{},淘汰算法告警,{},{}\n",
                    q(&r.target),
                    verdict,
                    q(&format!("[{}] {}", a.category, a.item)),
                    q(&format!("{}：{} ｜ {}", a.source, a.detail, ALARM_SCOPE_NOTE_SSH))
                ));
            }
        }
    }
    for i in &r.verdict.items {
        out.push_str(&format!(
            "\"{}\",{},{},\"测评项\",{},{}\n",
            q(&r.target),
            r.kind.to_uppercase(),
            verdict,
            q(&format!("[{}] {} {}", i.status, i.basis, i.title)),
            q(&i.detail)
        ));
    }
    for g in &r.verdict.gaps {
        out.push_str(&format!(
            "\"{}\",{},{},\"差距项\",\"{}\",\n",
            q(&r.target),
            r.kind.to_uppercase(),
            verdict,
            q(g)
        ));
    }
    for p in &r.verdict.passes {
        out.push_str(&format!(
            "\"{}\",{},{},\"通过项\",\"{}\",\n",
            q(&r.target),
            r.kind.to_uppercase(),
            verdict,
            q(p)
        ));
    }
    out
}
