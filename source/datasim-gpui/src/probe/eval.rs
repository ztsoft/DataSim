use super::model::*;

// ---------------------------------------------------------------------------
// 合规判定（密评/等保口径：国密为必须项，弱算法/老旧协议为不合规项）
// ---------------------------------------------------------------------------

pub(super) fn cert_checks(c: &crate::certs::CertInfo, passes: &mut Vec<String>, gaps: &mut Vec<String>) {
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
pub(super) fn cert_is_sm2(c: &crate::certs::CertInfo) -> bool {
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
pub(super) fn conclusion_of(gaps: &[String], items: &[CheckItem]) -> &'static str {
    if !gaps.is_empty() || items.iter().any(|i| i.status == "不符合") {
        "不符合"
    } else if items.iter().any(|i| i.status == "部分符合") {
        "基本符合"
    } else {
        "符合"
    }
}

/// 等保 2.0 三级 / 密评 GB/T 39786-2021 三级 测评项对照（TLS/TLCP）
pub(super) fn assess_tls(r: &TlsReport) -> Vec<CheckItem> {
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

pub(super) fn pqc_summary(items: &[PqcHit]) -> String {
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

pub(super) fn ssh_weak_reason(role: &str, name: &str) -> &'static str {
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

pub(super) fn ssh_note(role: &str, name: &str) -> &'static str {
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

pub(super) fn ssh_pqc_note(name: &str) -> &'static str {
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
pub(super) fn assess_ssh(r: &SshReport) -> Vec<CheckItem> {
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

