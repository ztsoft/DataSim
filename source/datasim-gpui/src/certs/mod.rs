//! 证书库：PEM 证书/私钥/CA 的导入、解析、展示与持久化。

pub mod engine;
pub mod gen;
pub mod kem;

use rustls_pki_types::pem::PemObject;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, Context, Result};
use chrono::{Local, TimeZone};
use sha2::{Digest, Sha256};

use crate::core::util;

#[derive(Clone, Debug, Default)]
pub struct CertInfo {
    pub subject: String,
    pub issuer: String,
    pub serial: String,
    pub not_before: String,
    pub not_after: String,
    pub days_left: i64,
    pub sig_alg: String,
    pub pk_alg: String,
    pub pk_curve: String,
    pub pk_bits: String,
    pub san: Vec<String>,
    pub is_ca: bool,
    pub key_usage: String,
    pub sha256_fp: String,
    pub self_signed: bool,
    /// 自定义扩展中内嵌的对称密钥（十六进制），仅测试用途
    pub embedded_sym: Option<String>,
    pub expired: bool,
    pub not_yet_valid: bool,
}

#[derive(Clone, Debug)]
pub struct KeyInfo {
    pub present: bool,
    pub alg: String,
    pub path: Option<PathBuf>,
    pub enc_hint: String,
}

#[derive(Clone, Debug)]
pub struct CertEntry {
    pub id: String,
    pub name: String,
    pub cert_path: PathBuf,
    pub ca_path: Option<PathBuf>,
    pub info: CertInfo,
    pub key: KeyInfo,
    pub error: Option<String>,
}

impl CertEntry {
    pub fn status_text(&self) -> (&'static str, bool) {
        if self.info.expired {
            ("已过期", false)
        } else if self.info.not_yet_valid {
            ("未生效", false)
        } else if self.error.is_some() {
            ("解析异常", false)
        } else {
            ("有效", true)
        }
    }
}

/// 读取 PEM 文件中的第一段证书的 DER。
pub fn load_cert_der(path: &Path) -> Result<Vec<u8>> {
    let data = std::fs::read(path).with_context(|| format!("无法读取 {}", path.display()))?;
    if data.starts_with(b"-----BEGIN") {
        let certs: Vec<_> = rustls_pki_types::CertificateDer::pem_slice_iter(&data)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| anyhow::anyhow!("PEM 证书解析失败：{e}"))?;
        certs
            .into_iter()
            .next()
            .map(|c| c.as_ref().to_vec())
            .ok_or_else(|| anyhow!("PEM 中未找到 CERTIFICATE 段"))
    } else {
        Ok(data)
    }
}

/// 解析证书为可展示信息。
pub fn parse_cert(der: &[u8]) -> Result<CertInfo> {
    use x509_parser::prelude::*;
    use x509_parser::public_key::PublicKey;

    let (_, cert) = X509Certificate::from_der(der).map_err(|e| anyhow!("X.509 解析失败: {e}"))?;

    let subject = cert.subject().to_string();
    let issuer = cert.issuer().to_string();

    let nb = cert.validity().not_before.timestamp();
    let na = cert.validity().not_after.timestamp();
    let to_local = |ts: i64| {
        Local
            .timestamp_opt(ts, 0)
            .single()
            .map(|d| d.format("%Y-%m-%d %H:%M:%S").to_string())
            .unwrap_or_else(|| ts.to_string())
    };
    let now = Local::now().timestamp();
    let days_left = (na - now) / 86400;

    let serial_bytes = cert.raw_serial();
    let serial = serial_bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":");

    let sig_alg = cert.signature_algorithm.algorithm.to_id_string();
    let sig_alg_name = oid_name(&sig_alg).unwrap_or(&sig_alg).to_string();

    let spki = cert.public_key();
    let pk_alg_oid = spki.algorithm.algorithm.to_id_string();
    let pk_alg = oid_name(&pk_alg_oid).unwrap_or(&pk_alg_oid).to_string();

    // 曲线参数（EC / SM2）
    let curve_oid = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|p| p.as_oid().ok())
        .map(|o| o.to_id_string());
    let pk_curve = curve_oid
        .as_deref()
        .and_then(oid_name)
        .map(|s| s.to_string())
        .unwrap_or_default();

    // 位长：优先按曲线推断（SM2 等非 NIST 曲线 x509-parser 无法直接给出位长）
    let bits_from_curve = match curve_oid.as_deref() {
        Some("1.2.156.10197.1.301") => Some(256),
        Some("1.2.840.10045.3.1.7") => Some(256),
        Some("1.3.132.0.34") => Some(384),
        Some("1.3.132.0.35") => Some(521),
        _ => None,
    };
    let pk_bits = if let Some(b) = bits_from_curve {
        format!("{b} bit")
    } else {
        match spki.parsed() {
            Ok(PublicKey::RSA(r)) => format!("{} bit", r.key_size()),
            Ok(PublicKey::EC(e)) => format!("{} bit", e.key_size()),
            Ok(PublicKey::DSA(d)) => format!("{} B", d.len()),
            _ => format!("{} B", spki.subject_public_key.data.len()),
        }
    };

    let mut san = Vec::new();
    if let Ok(Some(ext)) = cert.subject_alternative_name() {
        for gn in &ext.value.general_names {
            san.push(format!("{gn}"));
        }
    }

    let is_ca = cert
        .basic_constraints()
        .ok()
        .flatten()
        .map(|bc| bc.value.ca)
        .unwrap_or(false);

    let key_usage = cert
        .key_usage()
        .ok()
        .flatten()
        .map(|ku| {
            let mut v = Vec::new();
            if ku.value.digital_signature() {
                v.push("数字签名");
            }
            if ku.value.non_repudiation() {
                v.push("不可否认");
            }
            if ku.value.key_encipherment() {
                v.push("密钥加密");
            }
            if ku.value.data_encipherment() {
                v.push("数据加密");
            }
            if ku.value.key_agreement() {
                v.push("密钥协商");
            }
            if ku.value.key_cert_sign() {
                v.push("证书签名");
            }
            if ku.value.crl_sign() {
                v.push("CRL签名");
            }
            if v.is_empty() {
                "—".to_string()
            } else {
                v.join("/")
            }
        })
        .unwrap_or_else(|| "—".to_string());

    // 识别私有扩展：内嵌对称密钥
    let mut embedded_sym = None;
    for ext in cert.extensions() {
        if ext.oid.to_id_string() == "1.3.6.1.4.1.99999.1.100" {
            // 扩展值形如 OCTET STRING { 04 <len> <key> }，剥掉内层 DER 头
            let raw = ext.value;
            let body: &[u8] = if raw.len() >= 2 && raw[0] == 0x04 {
                let len = raw[1] as usize;
                if raw.len() == 2 + len {
                    &raw[2..]
                } else {
                    raw
                }
            } else {
                raw
            };
            embedded_sym = Some(
                body.iter()
                    .map(|b| format!("{b:02X}"))
                    .collect::<Vec<_>>()
                    .join(":"),
            );
        }
    }

    let mut hasher = Sha256::new();
    hasher.update(der);
    let digest = hasher.finalize();
    let sha256_fp = digest
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":");

    Ok(CertInfo {
        subject,
        issuer,
        serial,
        not_before: to_local(nb),
        not_after: to_local(na),
        days_left,
        sig_alg: sig_alg_name,
        pk_alg,
        pk_curve,
        pk_bits,
        san,
        is_ca,
        key_usage,
        sha256_fp,
        self_signed: cert.subject().to_string() == cert.issuer().to_string(),
        embedded_sym,
        expired: now > na,
        not_yet_valid: now < nb,
    })
}

fn oid_name(oid: &str) -> Option<&'static str> {
    Some(match oid {
        "1.2.840.113549.1.1.11" => "RSA-SHA256",
        "1.2.840.113549.1.1.12" => "RSA-SHA384",
        "1.2.840.113549.1.1.13" => "RSA-SHA512",
        "1.2.840.113549.1.1.5" => "RSA-SHA1",
        "1.2.840.113549.1.1.1" => "RSA",
        "1.2.840.10045.4.3.2" => "ECDSA-SHA256",
        "1.2.840.10045.4.3.3" => "ECDSA-SHA384",
        "1.2.840.10045.4.3.4" => "ECDSA-SHA512",
        "1.2.840.10045.2.1" => "EC",
        "1.2.840.10040.4.1" => "DSA",
        "1.3.101.112" => "Ed25519",
        "1.3.101.113" => "Ed448",
        "1.2.840.113549.1.1.10" => "RSASSA-PSS",
        // 国密算法
        "1.2.156.10197.1.301" => "SM2（国密椭圆曲线）",
        "1.2.156.10197.1.501" => "SM2-with-SM3（国密）",
        "1.2.156.10197.1.401" => "SM3（国密摘要）",
        "1.2.156.10197.1.104" => "SM4（国密分组密码）",
        "1.2.156.10197.1.102" => "SM1（国密）",
        // 椭圆曲线
        "1.2.840.10045.3.1.7" => "P-256 (secp256r1)",
        "1.3.132.0.34" => "P-384 (secp384r1)",
        "1.3.132.0.35" => "P-521 (secp521r1)",
        "1.3.132.0.10" => "secp256k1",
        "1.3.101.110" => "X25519",
        "1.3.101.111" => "X448",
        // 后量子签名（FIPS 204 / FIPS 205）
        "2.16.840.1.101.3.4.3.17" => "ML-DSA-44",
        "2.16.840.1.101.3.4.3.18" => "ML-DSA-65",
        "2.16.840.1.101.3.4.3.19" => "ML-DSA-87",
        "2.16.840.1.101.3.4.3.20" => "SLH-DSA-SHA2-128s",
        "2.16.840.1.101.3.4.3.21" => "SLH-DSA-SHA2-128f",
        "2.16.840.1.101.3.4.3.22" => "SLH-DSA-SHA2-192s",
        "2.16.840.1.101.3.4.3.23" => "SLH-DSA-SHA2-192f",
        "2.16.840.1.101.3.4.3.24" => "SLH-DSA-SHA2-256s",
        "2.16.840.1.101.3.4.3.25" => "SLH-DSA-SHA2-256f",
        "2.16.840.1.101.3.4.3.26" => "SLH-DSA-SHAKE-128s",
        "2.16.840.1.101.3.4.3.27" => "SLH-DSA-SHAKE-128f",
        "2.16.840.1.101.3.4.3.28" => "SLH-DSA-SHAKE-192s",
        "2.16.840.1.101.3.4.3.29" => "SLH-DSA-SHAKE-192f",
        "2.16.840.1.101.3.4.3.30" => "SLH-DSA-SHAKE-256s",
        "2.16.840.1.101.3.4.3.31" => "SLH-DSA-SHAKE-256f",
        // 后量子 KEM（FIPS 203，本身不能签证书，列在这里便于识别密钥文件）
        "2.16.840.1.101.3.4.4.1" => "ML-KEM-512（后量子 KEM）",
        "2.16.840.1.101.3.4.4.2" => "ML-KEM-768（后量子 KEM）",
        "2.16.840.1.101.3.4.4.3" => "ML-KEM-1024（后量子 KEM）",
        _ => return None,
    })
}

/// 私钥信息探测（只做算法识别与可用性判断，不导出密钥材料）。
pub fn inspect_key(path: &Path) -> KeyInfo {
    let data = match std::fs::read(path) {
        Ok(d) => d,
        Err(_) => {
            return KeyInfo {
                present: false,
                alg: "—".into(),
                path: None,
                enc_hint: "无法读取".into(),
            }
        }
    };
    let text = String::from_utf8_lossy(&data);
    let encrypted = text.contains("ENCRYPTED PRIVATE KEY")
        || text.contains("Proc-Type: 4,ENCRYPTED")
        || text.contains("DEK-Info");
    let alg = if text.contains("BEGIN RSA PRIVATE KEY") {
        "RSA (PKCS#1)"
    } else if text.contains("BEGIN EC PRIVATE KEY") {
        "EC (SEC1)"
    } else if text.contains("BEGIN PRIVATE KEY") {
        "PKCS#8"
    } else if text.contains("ENCRYPTED PRIVATE KEY") {
        "PKCS#8 (加密)"
    } else if data.starts_with(b"0") {
        "DER"
    } else {
        "未知"
    };
    KeyInfo {
        present: true,
        alg: alg.to_string(),
        path: Some(path.to_path_buf()),
        enc_hint: if encrypted {
            "已加密（本工具不支持带口令私钥，请提供解密后的 PEM）".into()
        } else {
            "未加密".into()
        },
    }
}

pub struct CertStore {
    pub entries: Vec<CertEntry>,
}

impl CertStore {
    pub fn load() -> Self {
        let mut entries = Vec::new();
        let dir = util::certs_dir();
        if let Ok(rd) = std::fs::read_dir(&dir) {
            for e in rd.flatten() {
                let p = e.path();
                if p.extension().and_then(|s| s.to_str()) == Some("crt")
                    || p.extension().and_then(|s| s.to_str()) == Some("cer")
                    || p.extension().and_then(|s| s.to_str()) == Some("pem")
                {
                    let name = p
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("cert")
                        .to_string();
                    let key_path = dir.join(format!("{name}.key"));
                    let ca_path = dir.join(format!("{name}.ca"));
                    entries.push(Self::build_entry(
                        name,
                        p,
                        if key_path.exists() { Some(key_path) } else { None },
                        if ca_path.exists() { Some(ca_path) } else { None },
                    ));
                }
            }
        }
        Self { entries }
    }

    pub fn build_entry(
        name: String,
        cert_path: PathBuf,
        key_path: Option<PathBuf>,
        ca_path: Option<PathBuf>,
    ) -> CertEntry {
        match load_cert_der(&cert_path).and_then(|der| parse_cert(&der)) {
            Ok(info) => {
                let key = match &key_path {
                    Some(k) => inspect_key(k),
                    None => KeyInfo {
                        present: false,
                        alg: "—".into(),
                        path: None,
                        enc_hint: "未提供私钥".into(),
                    },
                };
                CertEntry {
                    id: name.clone(),
                    name,
                    cert_path,
                    ca_path,
                    info,
                    key,
                    error: None,
                }
            }
            Err(e) => CertEntry {
                id: name.clone(),
                name,
                cert_path,
                ca_path,
                info: CertInfo::default(),
                key: KeyInfo {
                    present: false,
                    alg: "—".into(),
                    path: None,
                    enc_hint: "—".into(),
                },
                error: Some(e.to_string()),
            },
        }
    }

    /// 导入一组证书文件：复制进证书库并解析。
    pub fn import(
        &mut self,
        name: &str,
        cert_src: &Path,
        key_src: Option<&Path>,
        ca_src: Option<&Path>,
    ) -> Result<String> {
        let dir = util::certs_dir();
        let safe: String = name
            .chars()
            .map(|c| {
                if c.is_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let safe = if safe.trim().is_empty() {
            "cert".to_string()
        } else {
            safe
        };

        let cert_dst = dir.join(format!("{safe}.crt"));
        std::fs::copy(cert_src, &cert_dst).context("复制证书失败")?;

        let key_dst = match key_src {
            Some(k) => {
                let dst = dir.join(format!("{safe}.key"));
                std::fs::copy(k, &dst).context("复制私钥失败")?;
                // Linux：私钥文件仅属主可读写（0600），不依赖进程 umask
                #[cfg(unix)]
                crate::core::util::restrict_file_0600(&dst);
                Some(dst)
            }
            None => None,
        };

        let ca_dst = match ca_src {
            Some(c) => {
                let dst = dir.join(format!("{safe}.ca"));
                std::fs::copy(c, &dst).context("复制 CA 失败")?;
                Some(dst)
            }
            None => None,
        };

        let entry = Self::build_entry(safe.clone(), cert_dst, key_dst, ca_dst);
        if let Some(err) = &entry.error {
            return Err(anyhow!("证书已复制但解析失败：{err}"));
        }
        self.entries.retain(|e| e.id != safe);
        self.entries.push(entry);
        self.entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(safe)
    }

    pub fn remove(&mut self, id: &str) {
        let dir = util::certs_dir();
        let _ = std::fs::remove_file(dir.join(format!("{id}.crt")));
        let _ = std::fs::remove_file(dir.join(format!("{id}.key")));
        let _ = std::fs::remove_file(dir.join(format!("{id}.ca")));
        let _ = std::fs::remove_file(dir.join(format!("{id}.symkey")));
        let _ = std::fs::remove_file(dir.join(format!("{id}.p12")));
        self.entries.retain(|e| e.id != id);
    }

    pub fn get(&self, id: &str) -> Option<&CertEntry> {
        self.entries.iter().find(|e| e.id == id)
    }
}
