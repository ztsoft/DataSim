use super::model::*;
use serde_json::{json, Value};

/// 「淘汰算法」告警类别（附加信息，不参与密评/等保判定，不改动结论与得分）
pub const ALARM_CAT_DSA: &str = "DSA";
pub const ALARM_CAT_DH: &str = "已弃用 DH 群";
pub const ALARM_CAT_ECC: &str = "淘汰 ECC（非 P-384/P-521）";
pub const ALARM_CAT_PAIRING: &str = "配对密码 ECC（SM9 等）";

/// 告警范围说明（TLS）：明确指出无法从对端探测的类别不在告警范围
pub const ALARM_SCOPE_NOTE_TLS: &str = "淘汰算法告警为附加提示，不改变结论、等保/密评测评项或得分。配对密码 ECC（SM9 等）属于应用层标识密码/配对密码体系，无法从 TLS 握手或证书探测，且 DataSim 自身不调用，不在本告警范围内。TLS DHE 套件无法从握手报文确认 DH 群位长与具体群，仅按套件名（DHE/EDH）提示；TLS 1.2 及以下 ECC 套件名不绑定曲线，证书中的曲线按证书实际解析结果告警。";
/// 告警范围说明（SSH）
pub const ALARM_SCOPE_NOTE_SSH: &str = "淘汰算法告警为附加提示，不改变结论、等保/密评测评项或得分。配对密码 ECC（SM9 等）属于应用层标识密码/配对密码体系，无法从 SSH KEXINIT 握手探测，且 DataSim 自身不调用，不在本告警范围内。";

/// 一条「淘汰算法」告警（附加信息）
#[derive(Clone, Debug)]
pub struct LegacyAlarm {
    /// 类别：DSA / 已弃用 DH 群 / 淘汰 ECC（非 P-384/P-521）
    pub category: &'static str,
    /// 命中的对象（套件名 / 证书算法 / SSH 算法名）
    pub item: String,
    /// 来源：TLS 套件 / TLS 证书 / SSH 密钥交换（KEX）/ SSH 主机密钥
    pub source: &'static str,
    /// 依据 / 提示（不臆造未实测数据）
    pub detail: String,
}

pub(super) fn push_alarm(
    out: &mut Vec<LegacyAlarm>,
    category: &'static str,
    item: String,
    source: &'static str,
    detail: impl Into<String>,
) {
    if item.is_empty() {
        return;
    }
    let detail = detail.into();
    if out
        .iter()
        .any(|a| a.category == category && a.item == item && a.source == source)
    {
        return;
    }
    out.push(LegacyAlarm {
        category,
        item,
        source,
        detail,
    });
}

// ---------------------------------------------------------------------------
// 「淘汰算法」告警（用户口径：只加告警，不改密评/等保结论、得分与判定逻辑）
// ---------------------------------------------------------------------------

pub(super) fn is_dsa_alg(s: &str) -> bool {
    let up = s.to_ascii_uppercase();
    if up.contains("ECDSA")
        || up.contains("ML-DSA")
        || up.contains("MLDSA")
        || up.contains("SLH-DSA")
        || up.contains("SLHDSA")
    {
        return false;
    }
    // DSA 签名 OID（oid_name 未映射时保留原始 OID）：1.2.840.10040.4.3 / 2.16.840.1.101.3.4.3.1 / .2
    up.contains("DSA")
        || up.contains("1.2.840.10040.4.3")
        || up.contains("2.16.840.1.101.3.4.3.1")
        || up.contains("2.16.840.1.101.3.4.3.2")
}

pub(super) fn is_allowed_curve(s: &str) -> bool {
    let low = s.to_ascii_lowercase();
    low.contains("p-384")
        || low.contains("secp384r1")
        || low.contains("1.3.132.0.34")
        || low.contains("p-521")
        || low.contains("secp521r1")
        || low.contains("1.3.132.0.35")
        || low.contains("sm2")
}

pub(super) fn is_retired_curve(s: &str) -> Option<String> {
    let low = s.to_ascii_lowercase();
    if low.is_empty() || is_allowed_curve(&low) {
        return None;
    }
    if low.contains("p-256")
        || low.contains("secp256r1")
        || low.contains("prime256v1")
        || low.contains("1.2.840.10045.3.1.7")
    {
        return Some("P-256（nistp256 / secp256r1）".into());
    }
    if low.contains("secp256k1") || low.contains("1.3.132.0.10") {
        return Some("secp256k1".into());
    }
    if low.contains("ed25519") {
        return Some("Ed25519".into());
    }
    if low.contains("ed448") {
        return Some("Ed448".into());
    }
    if low.contains("x25519") {
        return Some("X25519".into());
    }
    if low.contains("x448") {
        return Some("X448".into());
    }
    None
}

/// TLS「淘汰算法」告警：DSA、已弃用/旧 DH 群（按 DHE 套件名提示）、非 P-384/P-521 的 ECC。
/// 纯函数：只读已协商命中的套件与已解析证书；不修改判定。无法确认的内容明确写「未从握手确认」，不臆造。
pub fn evaluate_tls_alarms(
    suites: &[SuiteHit],
    cert: Option<&crate::certs::CertInfo>,
) -> Vec<LegacyAlarm> {
    let mut out: Vec<LegacyAlarm> = Vec::new();
    for s in suites {
        let name = s.name;
        // 1) DSA：DHE-DSS / EDH-DSS 套件或认证算法 DSS
        let has_dss = s.au.eq_ignore_ascii_case("DSS")
            || name.split('-').any(|t| t.eq_ignore_ascii_case("DSS"));
        if has_dss {
            push_alarm(
                &mut out,
                ALARM_CAT_DSA,
                format!("{}（{} 0x{:04X}）", name, s.protocol, s.id),
                "TLS 套件",
                "套件使用 DSA 签名认证（DHE-DSS / EDH-DSS），DSA 已被 NIST SP 800-131A 等口径列为淘汰算法，建议迁移到 ECDSA / RSA / 国密 SM2 或抗量子签名。",
            );
        }
        // 2) 已弃用 DH 群：按 DHE / EDH 套件名提示（套件名不能确认 DH 位长，明确说明）
        let has_dhe = name
            .split('-')
            .any(|t| t.eq_ignore_ascii_case("DHE") || t.eq_ignore_ascii_case("EDH"));
        if has_dhe {
            push_alarm(
                &mut out,
                ALARM_CAT_DH,
                format!("{}（{} 0x{:04X}）", name, s.protocol, s.id),
                "TLS 套件",
                "DHE 套件无法从握手报文解析 DH 群位长，按套件名提示：若实际使用 ≤1024 位或 SHA1 等旧 DH 群属已弃用；建议使用 ECDHE 或 ≥3072 位 DH 群（RFC 7919 ffdhe3072+）。",
            );
        }
        // 3) 非 P-384/P-521 的 ECC：ECDHE / ECDSA / AECDH 套件（国密 SM2 套件不计入）
        let has_ecc = s.kx.eq_ignore_ascii_case("ECDH")
            || name.split('-').any(|t| {
                t.eq_ignore_ascii_case("ECDHE")
                    || t.eq_ignore_ascii_case("ECDSA")
                    || t.eq_ignore_ascii_case("AECDH")
            });
        if has_ecc && !s.gm {
            push_alarm(
                &mut out,
                ALARM_CAT_ECC,
                format!("{}（{} 0x{:04X}）", name, s.protocol, s.id),
                "TLS 套件",
                "ECC 套件（ECDHE/ECDSA）；TLS 1.2 及以下套件名不绑定曲线（常见为 nistp256），未从握手确认具体曲线。按淘汰口径：除 P-384/P-521（及国密 SM2）外的素域 ECC（如 P-256）、Ed25519、X25519 均列入淘汰告警。",
            );
        }
    }
    if let Some(c) = cert {
        // 证书公钥 / 签名算法
        if is_dsa_alg(&c.pk_alg) {
            push_alarm(
                &mut out,
                ALARM_CAT_DSA,
                format!("证书公钥：{}", c.pk_alg),
                "TLS 证书",
                "服务端证书公钥使用 DSA，属淘汰算法。",
            );
        }
        if is_dsa_alg(&c.sig_alg) {
            push_alarm(
                &mut out,
                ALARM_CAT_DSA,
                format!("证书签名：{}", c.sig_alg),
                "TLS 证书",
                "服务端证书签名算法使用 DSA，属淘汰算法。",
            );
        }
        if let Some(curve) = is_retired_curve(&c.pk_alg) {
            push_alarm(
                &mut out,
                ALARM_CAT_ECC,
                format!("证书公钥算法：{}", c.pk_alg),
                "TLS 证书",
                format!("证书公钥使用 {curve}，不属于保留的 P-384/P-521（或国密 SM2），按淘汰口径告警。"),
            );
        }
        if let Some(curve) = is_retired_curve(&c.sig_alg) {
            push_alarm(
                &mut out,
                ALARM_CAT_ECC,
                format!("证书签名算法：{}", c.sig_alg),
                "TLS 证书",
                format!("证书签名使用 {curve}，不属于保留的 P-384/P-521（或国密 SM2），按淘汰口径告警。"),
            );
        }
        if let Some(curve) = is_retired_curve(&c.pk_curve) {
            push_alarm(
                &mut out,
                ALARM_CAT_ECC,
                format!("证书公钥曲线：{}", c.pk_curve),
                "TLS 证书",
                format!("证书公钥曲线为 {curve}，不属于保留的 P-384/P-521（或国密 SM2），按淘汰口径告警。"),
            );
        }
    }
    out
}

/// SSH「淘汰算法」告警：DSA hostkey、已弃用/旧 DH 群（group1 / group14-sha1 / group14-sha256 / group16 等）、
/// 非 P-384/P-521 的 ECC（curve25519 / X25519 / nistp256 / ssh-ed25519 等）。纯函数，不改判定。
pub fn evaluate_ssh_alarms(groups: &[SshGroup]) -> Vec<LegacyAlarm> {
    let mut out: Vec<LegacyAlarm> = Vec::new();
    for g in groups {
        for a in &g.items {
            let low = a.name.to_ascii_lowercase();
            match g.role {
                "kex" => {
                    // DSA：无（SSH KEX 不使用 DSA 签名；hostkey 另行检查）
                    if low.contains("group1-sha1") || low.starts_with("diffie-hellman-group1") {
                        push_alarm(
                            &mut out,
                            ALARM_CAT_DH,
                            a.name.clone(),
                            "SSH 密钥交换（KEX）",
                            "group1（1024 位 Oakley Group 2 + SHA1）已弃用（RFC 4432 / RFC 9142 列为 SHOULD NOT），建议禁用。",
                        );
                    } else if low.contains("group-exchange-sha1") || low.contains("group14-sha1") {
                        push_alarm(
                            &mut out,
                            ALARM_CAT_DH,
                            a.name.clone(),
                            "SSH 密钥交换（KEX）",
                            "使用 SHA1 摘要的旧 DH 群（group-exchange-sha1 / group14-sha1），SHA1 已淘汰（RFC 9142），建议禁用。",
                        );
                    } else if low.contains("group14-sha256")
                        || low.contains("group-exchange-sha256")
                        || low.contains("group15-sha512")
                        || low.contains("group16-sha512")
                        || low.contains("group17-sha512")
                        || low.contains("group18-sha512")
                    {
                        push_alarm(
                            &mut out,
                            ALARM_CAT_DH,
                            a.name.clone(),
                            "SSH 密钥交换（KEX）",
                            "传统有限域 DH 群（group14/group15/group16/group17/group18 或 group-exchange），非现代口径提示：未采用椭圆曲线/PQC 混合；建议优先 ECDHE（P-384/P-521）或抗量子混合密钥交换。",
                        );
                    } else if !a.pqc
                        && (low.contains("curve25519")
                            || low.contains("x25519")
                            || low.contains("ecdh-sha2-nistp256")
                            || low.contains("nistp256")
                            || low.contains("secp256k1")
                            || low.contains("curve448")
                            || low.contains("x448"))
                    {
                        push_alarm(
                            &mut out,
                            ALARM_CAT_ECC,
                            a.name.clone(),
                            "SSH 密钥交换（KEX）",
                            "ECC 密钥交换（curve25519/X25519/nistp256 等），不属于保留的 P-384/P-521（ecdh-sha2-nistp384/nistp521），按淘汰口径告警。",
                        );
                    }
                }
                "hostkey" => {
                    if low == "ssh-dss" || low.starts_with("ssh-dss") || low.contains("ssh-dss-cert") {
                        push_alarm(
                            &mut out,
                            ALARM_CAT_DSA,
                            a.name.clone(),
                            "SSH 主机密钥",
                            "主机密钥算法 ssh-dss（DSA）已淘汰，OpenSSH 默认禁用，建议迁移到 ssh-ed25519 / ecdsa-sha2-nistp384|nistp521 / rsa-sha2-*。",
                        );
                    } else if low.contains("ssh-ed25519") || low.contains("ed25519") {
                        push_alarm(
                            &mut out,
                            ALARM_CAT_ECC,
                            a.name.clone(),
                            "SSH 主机密钥",
                            "主机密钥使用 Ed25519（ssh-ed25519），不属于保留的 P-384/P-521，按淘汰口径告警。",
                        );
                    } else if low.contains("nistp256")
                        || low.contains("nistp192")
                        || low.contains("secp256k1")
                    {
                        push_alarm(
                            &mut out,
                            ALARM_CAT_ECC,
                            a.name.clone(),
                            "SSH 主机密钥",
                            "主机密钥使用 ECDSA nistp256（P-256）等曲线，不属于保留的 P-384/P-521，按淘汰口径告警。",
                        );
                    }
                }
                _ => {}
            }
        }
    }
    out
}

pub(super) fn alarms_json(items: &[LegacyAlarm]) -> Value {
    json!({
        "count": items.len(),
        "items": items
            .iter()
            .map(|a| json!({
                "category": a.category,
                "item": a.item,
                "source": a.source,
                "detail": a.detail,
            }))
            .collect::<Vec<_>>(),
    })
}

