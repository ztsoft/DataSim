//! 对端服务器加密算法/协议探测。
//!
//! - HTTPS/TLS：主动逐协议版本、逐套件握手枚举（含国密 TLCP/NTLS 与 TLS 1.3 国密套件），
//!   抓取服务端证书并按「密评/等保口径（国密必选）」给出结论与差距项。
//! - SSH：读取 banner 与服务端 `SSH_MSG_KEXINIT` 全量算法清单（KEX/主机密钥/加密/MAC），
//!   识别国密算法（SM2/SM3/SM4）与弱算法。SSH 协议本身不使用 TLS/TLCP。
//!
//! 所有探测都是原始 socket 握手，不依赖外部命令行工具。

pub mod ssh;
pub mod tls;
mod suites_data;

pub use suites_data::SUITES;

use serde_json::{json, Value};

/// 合规判定口径名称（密评/等保口径）
pub const STANDARD: &str = "密评/等保口径（国密必选）";

#[derive(Clone, Copy, Debug)]
pub struct SuiteDef {
    pub id: u16,
    pub name: &'static str,
    /// OpenSSL 口径的最低协议版本：SSLv3 / TLSv1 / TLSv1.2 / TLSv1.3 / NTLSv1.1
    pub ver: &'static str,
    pub kx: &'static str,
    pub au: &'static str,
    pub enc: &'static str,
    pub mac: &'static str,
    /// 非空表示不安全弱套件及原因（RC4/3DES/DES/EXPORT/NULL/匿名/MD5/IDEA/RC2）
    pub weak: &'static str,
    /// 提示标签（CBC / SHA1）
    pub note: &'static str,
    /// 是否国密套件（SM2/SM4/SM3）
    pub gm: bool,
}

impl SuiteDef {
    pub fn is_tls13(&self) -> bool {
        self.ver == "TLSv1.3"
    }
    pub fn is_ntls(&self) -> bool {
        self.ver == "NTLSv1.1"
    }
    /// TLS 1.2 及以下（非 TLS1.3 / 非 NTLS）的候选套件
    pub fn is_tls12_family(&self) -> bool {
        matches!(self.ver, "SSLv3" | "TLSv1" | "TLSv1.2")
    }
    /// 可在 TLS 1.0 / 1.1 下探测的旧套件
    pub fn is_legacy(&self) -> bool {
        matches!(self.ver, "SSLv3" | "TLSv1")
    }
}

/// 一次探测的完整结果
#[derive(Clone, Debug)]
pub struct ProbeReport {
    /// "tls" 或 "ssh"
    pub kind: &'static str,
    pub target: String,
    pub elapsed_ms: u64,
    pub ok: bool,
    pub error: Option<String>,
    pub tls: Option<TlsReport>,
    pub ssh: Option<SshReport>,
    pub verdict: Verdict,
}

#[derive(Clone, Debug, Default)]
pub struct Verdict {
    pub standard: String,
    /// 密评式总体结论：符合 / 基本符合 / 不符合 / 无法判定
    pub conclusion: &'static str,
    pub compliant: bool,
    pub gaps: Vec<String>,
    pub passes: Vec<String>,
    /// 等保 2.0 / 密评 GB/T 39786-2021 测评项逐条对照
    pub items: Vec<CheckItem>,
}

/// 一条等保/密评测评项对照
#[derive(Clone, Debug)]
pub struct CheckItem {
    /// 依据条款（如「等保 2.0 三级 8.1.2.2 b)」「密评 GB/T 39786-2021 三级 8.2.3」）
    pub basis: &'static str,
    /// 测评项
    pub title: &'static str,
    /// 符合 / 部分符合 / 不符合 / 不适用
    pub status: &'static str,
    /// 实测证据
    pub detail: String,
}

/// 结论适用范围说明（避免把对端探测当成正式测评结论）
pub const DISCLAIMER: &str = "以上为对端服务器密码算法与协议的初步对照分析（对照 GB/T 22239-2019 等保 2.0 三级「安全通信网络-通信传输」与 GB/T 39786-2021 密评三级「网络和通信安全」要求）；正式等保测评/密评还需结合系统定级、密码应用方案、密码产品认证与物理/设备/应用/管理等其他层面测评项综合判定。";

#[derive(Clone, Debug)]
pub struct VersionProbe {
    pub key: &'static str,
    pub label: &'static str,
    pub supported: bool,
    pub detail: String,
}

#[derive(Clone, Debug)]
pub struct SuiteHit {
    pub protocol: &'static str,
    pub id: u16,
    pub name: &'static str,
    pub kx: &'static str,
    pub au: &'static str,
    pub enc: &'static str,
    pub mac: &'static str,
    pub gm: bool,
    pub weak: &'static str,
    pub note: &'static str,
}

/// 一条 PQC（后量子/抗量子）能力命中
#[derive(Clone, Debug)]
pub struct PqcHit {
    /// kex（TLS 密钥交换）/ sig（TLS 签名算法）/ cert（TLS 证书公钥）/ hostkey（SSH 主机密钥）
    pub kind: &'static str,
    pub name: String,
    /// TLS 组的 wire id / 签名方案 code point（SSH 算法为 None）
    pub id: Option<u16>,
    pub note: &'static str,
}

pub fn pqc_kind_label(kind: &str) -> &'static str {
    match kind {
        "kex" => "密钥交换",
        "sig" => "签名算法",
        "cert" => "证书公钥",
        "hostkey" => "主机密钥",
        _ => "PQC",
    }
}

#[derive(Clone, Debug, Default)]
pub struct TlsReport {
    pub sni: String,
    pub versions: Vec<VersionProbe>,
    pub suites: Vec<SuiteHit>,
    pub cert: Option<crate::certs::CertInfo>,
    pub cert_source: String,
    pub cert_error: Option<String>,
    pub probes_total: usize,
    pub probes_hit: usize,
    pub notes: Vec<String>,
    /// 探测到的 PQC 抗量子能力（ML-KEM / Kyber 混合组、ML-DSA 签名、PQC 证书）
    pub pqc: Vec<PqcHit>,
}

#[derive(Clone, Debug)]
pub struct SshAlgo {
    pub name: String,
    pub gm: bool,
    pub weak: &'static str,
    pub note: &'static str,
    /// 是否 PQC 抗量子算法（mlkem / sntrup / ml-dsa 等）
    pub pqc: bool,
}

#[derive(Clone, Debug)]
pub struct SshGroup {
    /// kex / hostkey / cipher / mac / comp
    pub role: &'static str,
    pub label: &'static str,
    pub items: Vec<SshAlgo>,
}

#[derive(Clone, Debug, Default)]
pub struct SshReport {
    pub banner: String,
    pub groups: Vec<SshGroup>,
    /// 由 KEXINIT 清单识别出的 PQC 抗量子算法（kex / hostkey）
    pub pqc: Vec<PqcHit>,
}

impl TlsReport {
    pub fn supported(&self, key: &str) -> bool {
        self.versions.iter().any(|v| v.key == key && v.supported)
    }
    pub fn hits(&self) -> impl Iterator<Item = &SuiteHit> {
        self.suites.iter()
    }
}

// ---------------------------------------------------------------------------
// 合规判定（密评/等保口径：国密为必须项，弱算法/老旧协议为不合规项）
// ---------------------------------------------------------------------------

fn cert_checks(c: &crate::certs::CertInfo, passes: &mut Vec<String>, gaps: &mut Vec<String>) {
    if c.expired {
        gaps.push(format!("服务端证书已过期（到期时间 {}）", c.not_after));
    } else {
        passes.push(format!(
            "服务端证书在有效期内（{}，剩余 {} 天）",
            c.pk_alg, c.days_left
        ));
    }
    if c.not_yet_valid {
        gaps.push(format!("服务端证书尚未生效（生效时间 {}）", c.not_before));
    }
    let sig = c.sig_alg.to_ascii_lowercase();
    if sig.contains("md5") || sig.contains("sha1") || sig.contains("sha-1") {
        gaps.push(format!("证书签名算法使用弱摘要：{}", c.sig_alg));
    }
    let pk = c.pk_alg.to_ascii_lowercase();
    let bits: u32 = c
        .pk_bits
        .chars()
        .filter(|ch| ch.is_ascii_digit())
        .collect::<String>()
        .parse()
        .unwrap_or(0);
    if (pk.contains("rsa") && bits > 0 && bits < 2048) || (pk.contains("ec") && bits > 0 && bits < 256) {
        gaps.push(format!("证书密钥强度不足：{} {} 位", c.pk_alg, c.pk_bits));
    }
    if pk.contains("sm2") || c.sig_alg.contains("sm3") || c.sig_alg.to_ascii_lowercase().contains("sm3") {
        passes.push(format!("服务端证书为国密算法（{} / {}）", c.pk_alg, c.sig_alg));
    }
}

/// 证书是否满足密评身份鉴别的 SM2 国密要求（SM2 公钥或 SM2/SM3 签名）
fn cert_is_sm2(c: &crate::certs::CertInfo) -> bool {
    let pk = c.pk_alg.to_ascii_lowercase();
    let sig = c.sig_alg.to_ascii_lowercase();
    pk.contains("sm2") || sig.contains("sm2") || sig.contains("sm3")
}

pub fn eval_tls(r: &TlsReport) -> Verdict {
    let mut passes = Vec::new();
    let mut gaps = Vec::new();

    // 1) 国密传输加密（TLCP 或 TLS 1.3 国密套件）
    let tlcp: Vec<&SuiteHit> = r.suites.iter().filter(|s| s.protocol == "TLCP").collect();
    let tls13_gm: Vec<&SuiteHit> = r
        .suites
        .iter()
        .filter(|s| s.protocol == "TLS 1.3" && s.gm)
        .collect();
    if !tlcp.is_empty() || !tls13_gm.is_empty() {
        let mut parts = Vec::new();
        if !tlcp.is_empty() {
            parts.push(format!(
                "TLCP（GB/T 38636，{} 个套件：{}）",
                tlcp.len(),
                tlcp.iter().map(|s| s.name).collect::<Vec<_>>().join("、")
            ));
        }
        if !tls13_gm.is_empty() {
            parts.push(format!(
                "TLS 1.3 国密套件（{}）",
                tls13_gm.iter().map(|s| s.name).collect::<Vec<_>>().join("、")
            ));
        }
        passes.push(format!("国密传输加密：{}", parts.join("；")));
    } else {
        gaps.push("未检测到国密传输加密：服务端不支持 TLCP（国密双证书）与 TLS 1.3 国密套件（TLS_SM4_GCM_SM3 / TLS_SM4_CCM_SM3）".into());
    }

    // 2) 安全协议版本（TLS 1.2 / TLS 1.3 或国密 TLCP 任一即可；老旧协议另计差距）
    let safe_versions: Vec<&str> = ["tls12", "tls13", "tlcp"]
        .iter()
        .filter(|k| r.supported(k))
        .map(|k| match *k {
            "tls12" => "TLS 1.2",
            "tls13" => "TLS 1.3",
            _ => "TLCP（GB/T 38636）",
        })
        .collect();
    if safe_versions.is_empty() {
        gaps.push("未支持 TLS 1.2 / TLS 1.3 / TLCP 等安全传输协议".into());
    } else {
        passes.push(format!("支持安全传输协议：{}", safe_versions.join("、")));
    }

    // 3) 老旧协议
    let old: Vec<&str> = ["sslv3", "tls10", "tls11"]
        .iter()
        .filter(|k| r.supported(k))
        .map(|k| match *k {
            "sslv3" => "SSL 3.0",
            "tls10" => "TLS 1.0",
            _ => "TLS 1.1",
        })
        .collect();
    if old.is_empty() {
        passes.push("未启用 SSL 3.0 / TLS 1.0 / TLS 1.1 等老旧协议".into());
    } else {
        gaps.push(format!("仍启用老旧协议：{}", old.join("、")));
    }

    // 4) 弱套件
    let weak: Vec<&SuiteHit> = r.suites.iter().filter(|s| !s.weak.is_empty()).collect();
    if weak.is_empty() {
        passes.push("未检测到弱套件（RC4 / 3DES / DES / 导出 / NULL / 匿名 / MD5 / IDEA / RC2）".into());
    } else {
        let names: Vec<String> = weak
            .iter()
            .take(12)
            .map(|s| format!("{}（{}）", s.name, s.weak))
            .collect();
        let more = if weak.len() > 12 {
            format!(" 等 {} 个", weak.len())
        } else {
            String::new()
        };
        gaps.push(format!("启用不安全的弱套件：{}{}", names.join("、"), more));
    }

    // 5) 证书
    let pqc_sig = r.pqc.iter().any(|p| p.kind == "sig");
    match &r.cert {
        Some(c) => cert_checks(c, &mut passes, &mut gaps),
        None => {
            if let Some(e) = &r.cert_error {
                if pqc_sig {
                    passes.push("服务端证书为 PQC 抗量子证书（TLS 1.3 加密传输，系统 TLS 栈无法读取明文证书）".into());
                } else {
                    gaps.push(format!("未能解析服务端证书：{e}"));
                }
            } else {
                passes.push("未获取到服务端证书（可能仅支持 TLS 1.3 或要求客户端证书）".into());
            }
        }
    }

    // 5.5) 密评身份鉴别：服务端证书须为 SM2 国密证书（TLCP 双证书天然满足）
    let cert_sm2 = r.cert.as_ref().map(cert_is_sm2).unwrap_or(false);
    if !cert_sm2 && tlcp.is_empty() {
        match &r.cert {
            Some(c) => gaps.push(format!(
                "服务端证书未采用 SM2 国密证书（当前 {} / {}），不满足密评通信实体身份鉴别要求",
                c.pk_alg, c.sig_alg
            )),
            None => gaps.push("未获取到 SM2 国密证书，不满足密评通信实体身份鉴别要求".into()),
        }
    }

    // 6) PQC 抗量子能力（能力加分项：不改变密评/等保合规判定，仅在支持时记通过项）
    if !r.pqc.is_empty() {
        passes.push(format!("支持抗量子（PQC）能力：{}", pqc_summary(&r.pqc)));
    }

    let items = assess_tls(r);
    let conclusion = conclusion_of(&gaps, &items);
    Verdict {
        standard: STANDARD.to_string(),
        conclusion,
        compliant: conclusion != "不符合",
        gaps,
        passes,
        items,
    }
}

/// 依据差距项与测评项状态得出密评式总体结论
fn conclusion_of(gaps: &[String], items: &[CheckItem]) -> &'static str {
    if !gaps.is_empty() || items.iter().any(|i| i.status == "不符合") {
        "不符合"
    } else if items.iter().any(|i| i.status == "部分符合") {
        "基本符合"
    } else {
        "符合"
    }
}

/// 等保 2.0 三级 / 密评 GB/T 39786-2021 三级 测评项对照（TLS/TLCP）
fn assess_tls(r: &TlsReport) -> Vec<CheckItem> {
    let tlcp: Vec<&SuiteHit> = r.suites.iter().filter(|s| s.protocol == "TLCP").collect();
    let tls13_gm: Vec<&SuiteHit> = r
        .suites
        .iter()
        .filter(|s| s.protocol == "TLS 1.3" && s.gm)
        .collect();
    let gm_suites: Vec<&SuiteHit> = r.suites.iter().filter(|s| s.gm).collect();
    let weak: Vec<&SuiteHit> = r.suites.iter().filter(|s| !s.weak.is_empty()).collect();
    let safe_versions: Vec<&str> = ["tls12", "tls13", "tlcp"]
        .iter()
        .filter(|k| r.supported(k))
        .map(|k| match *k {
            "tls12" => "TLS 1.2",
            "tls13" => "TLS 1.3",
            _ => "TLCP",
        })
        .collect();
    let old: Vec<&str> = ["sslv3", "tls10", "tls11"]
        .iter()
        .filter(|k| r.supported(k))
        .map(|k| match *k {
            "sslv3" => "SSL 3.0",
            "tls10" => "TLS 1.0",
            _ => "TLS 1.1",
        })
        .collect();
    let safe_dirty = !old.is_empty() || !weak.is_empty();

    let mut items = Vec::new();

    // 等保 2.0 三级 8.1.2.2 a) 通信传输完整性
    let (st, detail) = if safe_versions.is_empty() {
        ("不符合", "未支持 TLS 1.2 / TLS 1.3 / TLCP 等具备完整性保护的传输协议".to_string())
    } else if safe_dirty {
        let mut d = format!("支持 {}，但", safe_versions.join(" / "));
        let mut bad = Vec::new();
        if !old.is_empty() {
            bad.push(format!("仍启用老旧协议 {}", old.join("、")));
        }
        if !weak.is_empty() {
            bad.push(format!("检出 {} 个弱套件", weak.len()));
        }
        d.push_str(&bad.join("，"));
        ("部分符合", d)
    } else {
        (
            "符合",
            format!(
                "支持 {}；套件 MAC/AEAD 使用 SHA-2 / SM3 等安全摘要，未检出弱套件与老旧协议（共 {} 个安全套件）",
                safe_versions.join(" / "),
                r.suites.len()
            ),
        )
    };
    items.push(CheckItem {
        basis: "等保 2.0 三级 8.1.2.2 a)",
        title: "通信传输完整性（密码技术）",
        status: st,
        detail,
    });

    // 等保 2.0 三级 8.1.2.2 b) 通信传输保密性
    let (st, detail) = if safe_versions.is_empty() {
        ("不符合", "未支持 TLS 1.2 / TLS 1.3 / TLCP 等具备加密保护的传输协议".to_string())
    } else if safe_dirty {
        let mut bad = Vec::new();
        if !old.is_empty() {
            bad.push(format!("老旧协议 {}", old.join("、")));
        }
        if !weak.is_empty() {
            bad.push(format!("弱套件 {} 个", weak.len()));
        }
        ("部分符合", format!("支持 {}，但检出 {}", safe_versions.join(" / "), bad.join("，")))
    } else {
        (
            "符合",
            format!(
                "通过 {} 协商加密套件（{} 个安全套件，未检出 RC4 / 3DES / DES / NULL / 导出等弱加密）",
                safe_versions.join(" / "),
                r.suites.len()
            ),
        )
    };
    items.push(CheckItem {
        basis: "等保 2.0 三级 8.1.2.2 b)",
        title: "通信传输保密性（密码技术）",
        status: st,
        detail,
    });

    // 密评 三级 8.2.1 身份鉴别（国密 SM2 证书）
    let cert_sm2 = r.cert.as_ref().map(cert_is_sm2).unwrap_or(false);
    let (st, detail) = if cert_sm2 || !tlcp.is_empty() {
        let c = r.cert.as_ref();
        let ev = match c {
            Some(c) => format!("服务端证书：{} / 公钥 {} {} / 签名 {}", c.subject, c.pk_alg, c.pk_bits, c.sig_alg),
            None => "TLCP 国密双证书握手成功（SM2 签名/加密双证书）".to_string(),
        };
        ("符合", ev)
    } else {
        match &r.cert {
            Some(c) => (
                "不符合",
                format!("服务端证书为 {} / {}，未采用 SM2 国密证书（密评要求使用国产密码算法）", c.pk_alg, c.sig_alg),
            ),
            None => ("不符合", "未获取到 SM2 国密证书，且未检测到 TLCP（SM2 双证书）身份鉴别".to_string()),
        }
    };
    items.push(CheckItem {
        basis: "密评 GB/T 39786-2021 三级 8.2.1",
        title: "通信实体身份鉴别（SM2 国密证书）",
        status: st,
        detail,
    });

    // 密评 三级 8.2.2 通信数据完整性（SM3）
    let gm_names: Vec<&str> = gm_suites.iter().map(|s| s.name).collect();
    let (st, detail) = if gm_suites.is_empty() {
        ("不符合", "未检测到国密套件，通信完整性未使用 SM3 等国产密码算法".to_string())
    } else {
        ("符合", format!("国密套件使用 SM3 完整性保护：{}", gm_names.join("、")))
    };
    items.push(CheckItem {
        basis: "密评 GB/T 39786-2021 三级 8.2.2",
        title: "通信数据完整性（SM3）",
        status: st,
        detail,
    });

    // 密评 三级 8.2.3 通信过程中重要数据的机密性（TLCP 或 TLS 1.3 国密套件）
    let (st, detail) = if tlcp.is_empty() && tls13_gm.is_empty() {
        (
            "不符合",
            "未检测到 TLCP 或 TLS 1.3 国密套件（TLS_SM4_GCM_SM3 / TLS_SM4_CCM_SM3），通信数据未使用 SM4 等国密算法加密"
                .to_string(),
        )
    } else {
        let mut parts = Vec::new();
        if !tlcp.is_empty() {
            parts.push(format!(
                "TLCP 套件 {}",
                tlcp.iter().map(|s| s.name).collect::<Vec<_>>().join("、")
            ));
        }
        if !tls13_gm.is_empty() {
            parts.push(format!(
                "TLS 1.3 国密套件 {}",
                tls13_gm.iter().map(|s| s.name).collect::<Vec<_>>().join("、")
            ));
        }
        ("符合", format!("使用国密传输加密：{}", parts.join("；")))
    };
    items.push(CheckItem {
        basis: "密评 GB/T 39786-2021 三级 8.2.3",
        title: "通信过程中重要数据的机密性（SM4 / TLCP）",
        status: st,
        detail,
    });

    // 密评 三级 8.2.4 网络边界访问控制信息完整性（对端探测不适用）
    items.push(CheckItem {
        basis: "密评 GB/T 39786-2021 三级 8.2.4",
        title: "网络边界访问控制信息完整性",
        status: "不适用",
        detail: "属网络边界设备/本系统侧测评项，对端服务器算法探测无法覆盖".to_string(),
    });

    // 密评 总体要求（密码算法）：禁用弱算法与老旧协议
    let (st, detail) = if weak.is_empty() && old.is_empty() {
        ("符合", "未检出弱套件（RC4 / 3DES / DES / 导出 / NULL / 匿名 / MD5 / IDEA / RC2）与 SSL 3.0 / TLS 1.0 / TLS 1.1".to_string())
    } else {
        let mut bad = Vec::new();
        if !weak.is_empty() {
            bad.push(format!("弱套件 {} 个", weak.len()));
        }
        if !old.is_empty() {
            bad.push(format!("老旧协议 {}", old.join("、")));
        }
        ("不符合", format!("违反密码算法合规要求：检出{}", bad.join("，")))
    };
    items.push(CheckItem {
        basis: "密评 GB/T 39786-2021 总体要求（密码算法）",
        title: "密码算法合规性（禁用弱算法 / 老旧协议）",
        status: st,
        detail,
    });

    items
}

fn pqc_summary(items: &[PqcHit]) -> String {
    items
        .iter()
        .map(|p| match p.kind {
            "kex" => format!("密钥交换 {}", p.name),
            "sig" => format!("签名 {}", p.name),
            "cert" => format!("证书 {}", p.name),
            "hostkey" => format!("主机密钥 {}", p.name),
            _ => p.name.clone(),
        })
        .collect::<Vec<_>>()
        .join("、")
}

fn ssh_weak_reason(role: &str, name: &str) -> &'static str {
    let n = name.to_ascii_lowercase();
    match role {
        "kex" => {
            if n == "diffie-hellman-group1-sha1" {
                "1024 位 DH + SHA1"
            } else if n == "diffie-hellman-group-exchange-sha1"
                || n == "diffie-hellman-group14-sha1"
                || n.ends_with("-sha1")
                || n.contains("-sha1-")
            {
                "SHA1"
            } else if n == "diffie-hellman-group1-sha256" || n == "diffie-hellman-group1" {
                "1024 位 DH"
            } else {
                ""
            }
        }
        "hostkey" => {
            if n.starts_with("ssh-dss") || n.contains("dss") {
                "DSA"
            } else if n == "ssh-rsa" {
                "SHA1 签名（ssh-rsa）"
            } else if n.contains("x509v3-sign-rsa") || n == "x509v3-ssh-rsa" {
                "SHA1 签名（x509v3-ssh-rsa）"
            } else {
                ""
            }
        }
        "cipher" => {
            if n == "none" {
                "空加密"
            } else if n.contains("3des") {
                "3DES"
            } else if n.starts_with("arcfour") || n.contains("rc4") {
                "RC4"
            } else if n.contains("blowfish") {
                "Blowfish"
            } else if n.contains("cast128") {
                "CAST-128"
            } else if n.contains("idea") {
                "IDEA"
            } else if n == "des-cbc" || n.starts_with("des-") {
                "DES"
            } else if n.contains("rijndael") {
                "Rijndael（非标准命名）"
            } else {
                ""
            }
        }
        "mac" => {
            if n == "none" {
                "无 MAC"
            } else if n.contains("md5") {
                "MD5"
            } else if n.contains("sha1") || n.contains("sha-1") {
                "SHA1"
            } else {
                ""
            }
        }
        _ => "",
    }
}

fn ssh_note(role: &str, name: &str) -> &'static str {
    let n = name.to_ascii_lowercase();
    if role == "cipher" && n.contains("-cbc") {
        "CBC"
    } else {
        ""
    }
}

pub fn ssh_is_gm(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.contains("sm2") || n.contains("sm3") || n.contains("sm4")
}

/// 算法名是否属于 PQC（后量子/抗量子）算法：mlkem / kyber / sntrup / ml-dsa / slh-dsa 等
pub fn ssh_is_pqc(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    [
        "mlkem", "ml-kem", "kyber", "sntrup", "mceliece", "frodo", "hqc", "bike", "ml-dsa",
        "mldsa", "dilithium", "slh-dsa", "slhdsa", "sphincs", "falcon",
    ]
    .iter()
    .any(|k| n.contains(k))
}

fn ssh_pqc_note(name: &str) -> &'static str {
    let n = name.to_ascii_lowercase();
    if n.contains("sntrup") {
        "NTRU Prime + X25519 混合密钥交换"
    } else if n.contains("mlkem") || n.contains("ml-kem") || n.contains("kyber") {
        "ML-KEM / Kyber 抗量子密钥交换（或与经典算法混合）"
    } else if n.contains("ml-dsa") || n.contains("mldsa") || n.contains("dilithium") {
        "ML-DSA 抗量子签名"
    } else if n.contains("slh-dsa") || n.contains("slhdsa") || n.contains("sphincs") {
        "SLH-DSA 抗量子签名"
    } else if n.contains("falcon") {
        "Falcon 抗量子签名"
    } else if n.contains("mceliece") {
        "Classic McEliece 抗量子密钥交换"
    } else if n.contains("frodo") {
        "FrodoKEM 抗量子密钥交换"
    } else if n.contains("hqc") {
        "HQC 抗量子密钥交换"
    } else if n.contains("bike") {
        "BIKE 抗量子密钥交换"
    } else {
        "抗量子算法"
    }
}

/// 从 SSH 分组清单提取 PQC 能力项（仅 kex 与 hostkey 角色可能命中）
pub fn ssh_pqc_hits(groups: &[SshGroup]) -> Vec<PqcHit> {
    let mut out = Vec::new();
    for g in groups {
        let kind = match g.role {
            "kex" => "kex",
            "hostkey" => "hostkey",
            _ => continue,
        };
        for a in &g.items {
            if a.pqc {
                out.push(PqcHit {
                    kind,
                    name: a.name.clone(),
                    id: None,
                    note: ssh_pqc_note(&a.name),
                });
            }
        }
    }
    out
}

/// 由 KEXINIT 各名称列表构造展示分组（加密/MAC 双向相同时合并为一组）
pub fn build_ssh_groups(
    kex: &[String],
    hostkey: &[String],
    enc_c2s: &[String],
    enc_s2c: &[String],
    mac_c2s: &[String],
    mac_s2c: &[String],
) -> Vec<SshGroup> {
    fn mk(role: &'static str, label: &'static str, names: &[String]) -> SshGroup {
        SshGroup {
            role,
            label,
            items: names
                .iter()
                .map(|n| SshAlgo {
                    name: n.clone(),
                    gm: ssh_is_gm(n),
                    weak: ssh_weak_reason(role, n),
                    note: ssh_note(role, n),
                    pqc: ssh_is_pqc(n),
                })
                .collect(),
        }
    }
    let mut groups = vec![
        mk("kex", "密钥交换（KEX）", kex),
        mk("hostkey", "主机密钥", hostkey),
    ];
    if enc_c2s == enc_s2c {
        groups.push(mk("cipher", "加密算法", enc_c2s));
    } else {
        groups.push(mk("cipher", "加密算法（客户端→服务端）", enc_c2s));
        groups.push(mk("cipher", "加密算法（服务端→客户端）", enc_s2c));
    }
    if mac_c2s == mac_s2c {
        groups.push(mk("mac", "消息认证（MAC）", mac_c2s));
    } else {
        groups.push(mk("mac", "消息认证（客户端→服务端）", mac_c2s));
        groups.push(mk("mac", "消息认证（服务端→客户端）", mac_s2c));
    }
    groups
}

pub fn eval_ssh(r: &SshReport) -> Verdict {
    let mut passes = Vec::new();
    let mut gaps = Vec::new();

    let collect = |role: &str| -> Vec<&SshAlgo> {
        r.groups
            .iter()
            .filter(|g| g.role == role)
            .flat_map(|g| g.items.iter())
            .collect()
    };

    let kex = collect("kex");
    let hostkey = collect("hostkey");
    let cipher = collect("cipher");
    let mac = collect("mac");

    // 国密四要素（SM2 KEX / SM2 主机密钥 / SM4 加密 / SM3 MAC）
    let gm_kex: Vec<&str> = kex.iter().filter(|a| a.gm).map(|a| a.name.as_str()).collect();
    if gm_kex.is_empty() {
        gaps.push("未启用国密密钥交换算法（SM2 KEX，算法名含 sm2）".into());
    } else {
        passes.push(format!("国密密钥交换：{}", gm_kex.join("、")));
    }
    let gm_hk: Vec<&str> = hostkey.iter().filter(|a| a.gm).map(|a| a.name.as_str()).collect();
    if gm_hk.is_empty() {
        gaps.push("未启用国密主机密钥算法（SM2 主机密钥）".into());
    } else {
        passes.push(format!("国密主机密钥：{}", gm_hk.join("、")));
    }
    let gm_cipher: Vec<&str> = cipher.iter().filter(|a| a.gm).map(|a| a.name.as_str()).collect();
    if gm_cipher.is_empty() {
        gaps.push("未启用国密数据加密算法（SM4）".into());
    } else {
        passes.push(format!("国密数据加密：{}", gm_cipher.join("、")));
    }
    let gm_mac: Vec<&str> = mac.iter().filter(|a| a.gm).map(|a| a.name.as_str()).collect();
    if gm_mac.is_empty() {
        gaps.push("未启用国密消息认证算法（SM3 MAC）".into());
    } else {
        passes.push(format!("国密消息认证：{}", gm_mac.join("、")));
    }

    // 弱算法
    let mut weak_list: Vec<String> = Vec::new();
    for g in &r.groups {
        for it in &g.items {
            if !it.weak.is_empty() {
                weak_list.push(format!("{}（{}）", it.name, it.weak));
            }
        }
    }
    if weak_list.is_empty() {
        passes.push("未检测到弱算法（ssh-dss / ssh-rsa / DH-group1-sha1 / SHA1 / 3DES / RC4 / MD5 / 空加密）".into());
    } else {
        weak_list.truncate(16);
        gaps.push(format!("启用不安全的弱算法：{}", weak_list.join("、")));
    }

    // PQC 抗量子算法（能力加分项：不改变密评/等保合规判定）
    if !r.pqc.is_empty() {
        passes.push(format!("支持抗量子（PQC）能力：{}", pqc_summary(&r.pqc)));
    }

    let items = assess_ssh(r);
    let conclusion = conclusion_of(&gaps, &items);
    Verdict {
        standard: STANDARD.to_string(),
        conclusion,
        compliant: conclusion != "不符合",
        gaps,
        passes,
        items,
    }
}

/// 等保 2.0 三级 / 密评 GB/T 39786-2021 三级 测评项对照（SSH）
fn assess_ssh(r: &SshReport) -> Vec<CheckItem> {
    let collect = |role: &str| -> Vec<&SshAlgo> {
        r.groups
            .iter()
            .filter(|g| g.role == role)
            .flat_map(|g| g.items.iter())
            .collect()
    };
    let hostkey = collect("hostkey");
    let cipher = collect("cipher");
    let mac = collect("mac");

    let strong_mac: Vec<&str> = mac.iter().filter(|a| a.weak.is_empty()).map(|a| a.name.as_str()).collect();
    let weak_mac: Vec<String> = mac
        .iter()
        .filter(|a| !a.weak.is_empty())
        .map(|a| format!("{}（{}）", a.name, a.weak))
        .collect();
    let strong_cipher: Vec<&str> = cipher.iter().filter(|a| a.weak.is_empty()).map(|a| a.name.as_str()).collect();
    let weak_cipher: Vec<String> = cipher
        .iter()
        .filter(|a| !a.weak.is_empty())
        .map(|a| format!("{}（{}）", a.name, a.weak))
        .collect();
    let mut weak_all: Vec<String> = Vec::new();
    for g in &r.groups {
        for it in &g.items {
            if !it.weak.is_empty() {
                weak_all.push(format!("{}（{}）", it.name, it.weak));
            }
        }
    }
    let gm_names = |role: &str| -> Vec<String> {
        collect(role)
            .iter()
            .filter(|a| a.gm)
            .map(|a| a.name.clone())
            .collect()
    };
    let gm_kex = gm_names("kex");
    let gm_hk = gm_names("hostkey");
    let gm_cipher = gm_names("cipher");
    let gm_mac = gm_names("mac");

    let mut items = Vec::new();

    // 等保 2.0 三级 8.1.2.2 a) 通信传输完整性（MAC）
    let (st, detail) = if strong_mac.is_empty() {
        ("不符合", "服务端未提供安全的 MAC 算法（hmac-sha2 / hmac-sm3 / AEAD 等）".to_string())
    } else if !weak_mac.is_empty() {
        (
            "部分符合",
            format!(
                "提供安全 MAC（{}），但同时启用弱 MAC：{}",
                strong_mac.join("、"),
                weak_mac.join("、")
            ),
        )
    } else {
        ("符合", format!("MAC 算法：{}（未检出 MD5 / SHA1 / 空 MAC）", strong_mac.join("、")))
    };
    items.push(CheckItem {
        basis: "等保 2.0 三级 8.1.2.2 a)",
        title: "通信传输完整性（密码技术）",
        status: st,
        detail,
    });

    // 等保 2.0 三级 8.1.2.2 b) 通信传输保密性（加密算法）
    let (st, detail) = if strong_cipher.is_empty() {
        ("不符合", "服务端未提供安全的加密算法（AES / ChaCha20 / SM4 等）".to_string())
    } else if !weak_cipher.is_empty() {
        (
            "部分符合",
            format!(
                "提供安全加密（{}），但同时启用弱加密：{}",
                strong_cipher.join("、"),
                weak_cipher.join("、")
            ),
        )
    } else {
        ("符合", format!("加密算法：{}（未检出 3DES / RC4 / DES / 空加密）", strong_cipher.join("、")))
    };
    items.push(CheckItem {
        basis: "等保 2.0 三级 8.1.2.2 b)",
        title: "通信传输保密性（密码技术）",
        status: st,
        detail,
    });

    // 密评 三级 8.2.1 身份鉴别（SM2 主机密钥）
    let (st, detail) = if gm_hk.is_empty() {
        (
            "不符合",
            format!(
                "主机密钥算法：{}，未提供 SM2 国密主机密钥（密评要求使用国产密码算法鉴别通信实体）",
                hostkey.iter().map(|a| a.name.as_str()).collect::<Vec<_>>().join("、")
            ),
        )
    } else {
        ("符合", format!("SM2 国密主机密钥：{}", gm_hk.join("、")))
    };
    items.push(CheckItem {
        basis: "密评 GB/T 39786-2021 三级 8.2.1",
        title: "通信实体身份鉴别（SM2 主机密钥）",
        status: st,
        detail,
    });

    // 密评 三级 8.2.2 通信数据完整性（SM3 MAC）
    let (st, detail) = if gm_mac.is_empty() {
        ("不符合", "MAC 算法未提供 SM3（hmac-sm3），未使用国产密码算法保证通信完整性".to_string())
    } else {
        ("符合", format!("SM3 消息认证：{}", gm_mac.join("、")))
    };
    items.push(CheckItem {
        basis: "密评 GB/T 39786-2021 三级 8.2.2",
        title: "通信数据完整性（SM3）",
        status: st,
        detail,
    });

    // 密评 三级 8.2.3 通信过程中重要数据的机密性（SM4）
    let (st, detail) = if gm_cipher.is_empty() {
        ("不符合", "加密算法未提供 SM4，通信数据未使用国产密码算法加密".to_string())
    } else {
        ("符合", format!("SM4 数据加密：{}", gm_cipher.join("、")))
    };
    items.push(CheckItem {
        basis: "密评 GB/T 39786-2021 三级 8.2.3",
        title: "通信过程中重要数据的机密性（SM4）",
        status: st,
        detail,
    });

    // 密评 三级 8.2.3 / 密码算法：密钥交换 SM2
    let (st, detail) = if gm_kex.is_empty() {
        ("不符合", "密钥交换算法未提供 SM2（sm2kep 等），密钥协商未国密化".to_string())
    } else {
        ("符合", format!("SM2 密钥交换：{}", gm_kex.join("、")))
    };
    items.push(CheckItem {
        basis: "密评 GB/T 39786-2021 三级 8.2.3（密钥协商）",
        title: "密钥交换算法国密化（SM2 KEX）",
        status: st,
        detail,
    });

    // 密评 三级 8.2.4 网络边界访问控制信息完整性（不适用）
    items.push(CheckItem {
        basis: "密评 GB/T 39786-2021 三级 8.2.4",
        title: "网络边界访问控制信息完整性",
        status: "不适用",
        detail: "属网络边界设备/本系统侧测评项，对端服务器算法探测无法覆盖".to_string(),
    });

    // 密评 总体要求（密码算法）：禁用弱算法
    let (st, detail) = if weak_all.is_empty() {
        ("符合", "未检出弱算法（ssh-dss / ssh-rsa / DH-group1-sha1 / SHA1 / 3DES / RC4 / MD5 / 空加密）".to_string())
    } else {
        weak_all.truncate(12);
        ("不符合", format!("违反密码算法合规要求：启用弱算法 {}", weak_all.join("、")))
    };
    items.push(CheckItem {
        basis: "密评 GB/T 39786-2021 总体要求（密码算法）",
        title: "密码算法合规性（禁用弱算法）",
        status: st,
        detail,
    });

    items
}

// ---------------------------------------------------------------------------
// 入口
// ---------------------------------------------------------------------------

fn fail_report(kind: &'static str, target: String, error: String, elapsed_ms: u64) -> ProbeReport {
    ProbeReport {
        kind,
        target,
        elapsed_ms,
        ok: false,
        error: Some(error),
        tls: None,
        ssh: None,
        verdict: Verdict {
            standard: STANDARD.to_string(),
            conclusion: "无法判定",
            compliant: false,
            gaps: vec!["探测未完成，无法给出合规结论".into()],
            passes: Vec::new(),
            items: Vec::new(),
        },
    }
}

/// 构造一条探测失败结果（供后台任务异常等场景复用）
pub fn failed_report(kind: &'static str, target: String, error: String, elapsed_ms: u64) -> ProbeReport {
    fail_report(kind, target, error, elapsed_ms)
}

/// 探测 HTTPS/TLS/TLCP 服务端。`sni` 为空时用 host（IP 字面量不发送 SNI）。
pub fn probe_tls(host: &str, port: u16, sni: &str, timeout_ms: u64) -> ProbeReport {
    let host = host.trim();
    let target = format!("{host}:{port}");
    let t0 = std::time::Instant::now();
    if host.is_empty() {
        return fail_report("tls", target, "目标主机不能为空".into(), 0);
    }
    let timeout = std::time::Duration::from_millis(timeout_ms.clamp(200, 30000));
    let sni = if sni.trim().is_empty() { host } else { sni.trim() };
    // RFC 6066：主机名上限 253 字节；超长会导致 ClientHello 里的 16 位长度字段截断
    if sni.len() > 253 {
        return fail_report(
            "tls",
            target,
            "SNI / 主机名过长（最多 253 字节）".into(),
            t0.elapsed().as_millis() as u64,
        );
    }
    match tls::probe_all(host, port, sni, timeout) {
        Ok((mut report, verdict)) => {
            report.probes_total = report.probes_total.max(1);
            let _ = &mut report;
            ProbeReport {
                kind: "tls",
                target,
                elapsed_ms: t0.elapsed().as_millis() as u64,
                ok: true,
                error: None,
                tls: Some(report),
                ssh: None,
                verdict,
            }
        }
        Err(e) => fail_report("tls", target, e, t0.elapsed().as_millis() as u64),
    }
}

/// 探测 SSH 服务端（仅读取 banner 与 KEXINIT，不登录）。
pub fn probe_ssh(host: &str, port: u16, timeout_ms: u64) -> ProbeReport {
    let host = host.trim();
    let target = format!("{host}:{port}");
    let t0 = std::time::Instant::now();
    if host.is_empty() {
        return fail_report("ssh", target, "目标主机不能为空".into(), 0);
    }
    let timeout = std::time::Duration::from_millis(timeout_ms.clamp(200, 30000));
    match ssh::probe(host, port, timeout) {
        Ok((mut report, verdict)) => {
            let _ = &mut report;
            ProbeReport {
                kind: "ssh",
                target,
                elapsed_ms: t0.elapsed().as_millis() as u64,
                ok: true,
                error: None,
                tls: None,
                ssh: Some(report),
                verdict,
            }
        }
        Err(e) => fail_report("ssh", target, e, t0.elapsed().as_millis() as u64),
    }
}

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

fn pqc_json(items: &[PqcHit]) -> Value {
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
            "versions": versions,
            "supportedSuites": suites,
            "certificate": t.cert.as_ref().map(cert_json),
            "certSource": t.cert_source,
            "certError": t.cert_error,
            "probesTotal": t.probes_total,
            "probesHit": t.probes_hit,
            "notes": t.notes,
            "pqc": pqc_json(&t.pqc),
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
        });
    }
    v
}

/// 结果文本（复制用）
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
