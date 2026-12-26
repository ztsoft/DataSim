//! TLS 客户端配置（基于 Windows SChannel / 系统 TLS 栈）。
//!
//! 支持：跳过证书校验、CA 校验、双向认证(mTLS)、最低协议版本、
//! 以及 PKCS#1 私钥自动转换为 PKCS#8。

use anyhow::{anyhow, Context, Result};
use native_tls::{Certificate, Identity, Protocol, TlsConnector};
use rustls_pki_types::pem::PemObject;

use super::TlsConfig;
use crate::certs;

/// 构建同步 TlsConnector（实际连接时由 tokio-native-tls 包装）
pub fn build(cfg: &TlsConfig) -> Result<TlsConnector> {
    let mut b = TlsConnector::builder();

    if cfg.verify_server {
        let mut loaded = 0usize;
        if let Some(id) = &cfg.cert_id {
            if let Some(entry) = certs::CertStore::load().get(id) {
                if let Some(ca) = &entry.ca_path {
                    let pem = std::fs::read(ca).with_context(|| format!("读取 CA 失败: {}", ca.display()))?;
                    let certs_pem = normalize_pem_chain(&pem)?;
                    for c in certs_pem {
                        b.add_root_certificate(Certificate::from_pem(&c).context("CA 证书格式无效")?);
                        loaded += 1;
                    }
                }
            }
        }
        if loaded == 0 {
            anyhow::bail!("已启用服务端证书校验，但所选证书条目未提供 CA 证书");
        }
    } else {
        b.danger_accept_invalid_certs(true);
        b.danger_accept_invalid_hostnames(true);
    }

    if cfg.client_auth {
        let id = cfg
            .cert_id
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("已启用双向认证，但未选择证书条目"))?;
        let store = certs::CertStore::load();
        let entry = store
            .get(id)
            .ok_or_else(|| anyhow::anyhow!("证书条目 {id} 不存在"))?;
        let key_path = entry
            .key
            .path
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("证书 {id} 未关联私钥"))?;

        let cert_pem = std::fs::read(&entry.cert_path).context("读取客户端证书失败")?;
        let key_raw = std::fs::read(key_path).context("读取客户端私钥失败")?;
        let key_pem = to_pkcs8_pem(&key_raw)?;
        let identity = Identity::from_pkcs8(&cert_pem, &key_pem)
            .map_err(|e| anyhow::anyhow!("客户端证书与私钥无法加载: {e}"))?;
        b.identity(identity);
    }

    if cfg.min_version.trim() == "1.3" {
        b.min_protocol_version(Some(Protocol::Tlsv13));
    } else {
        b.min_protocol_version(Some(Protocol::Tlsv12));
    }

    b.build().map_err(|e| anyhow::anyhow!("创建 TLS 连接器失败: {e}"))
}

/// 把 PEM 文件中可能存在的多段证书拆出来
fn normalize_pem_chain(pem: &[u8]) -> Result<Vec<Vec<u8>>> {
    if pem.starts_with(b"-----BEGIN") {
        let items: Vec<_> = rustls_pki_types::CertificateDer::pem_slice_iter(pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| anyhow::anyhow!("CA PEM 解析失败：{e}"))?;
        if items.is_empty() {
            anyhow::bail!("CA 文件中没有证书");
        }
        // 重新组装成单段 PEM（native-tls 接受 PEM 字节）
        Ok(items
            .into_iter()
            .map(|der| pem_encode("CERTIFICATE", der.as_ref()))
            .collect())
    } else {
        Ok(vec![pem_encode("CERTIFICATE", pem)])
    }
}

fn pem_encode(label: &str, der: &[u8]) -> Vec<u8> {
    let b64 = base64_encode(der);
    let mut out = String::new();
    out.push_str(&format!("-----BEGIN {label}-----\n"));
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out.into_bytes()
}

#[allow(dead_code)]
fn base64_encode(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    for c in data.chunks(3) {
        let b = [c[0], *c.get(1).unwrap_or(&0), *c.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if c.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if c.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    out
}

/// 将私钥统一转成 PKCS#8 **PEM**（Windows SChannel 要求 PEM + PKCS#8）
pub fn to_pkcs8_pem(key_raw: &[u8]) -> Result<Vec<u8>> {
    let head = String::from_utf8_lossy(&key_raw[..key_raw.len().min(300)]).to_string();
    if head.contains("ENCRYPTED PRIVATE KEY") || head.contains("DEK-Info") {
        anyhow::bail!("私钥已加密，请先解密（openssl pkcs8 -topk8 -nocrypt）");
    }
    if head.contains("BEGIN PRIVATE KEY") {
        return Ok(key_raw.to_vec());
    }
    if head.contains("BEGIN RSA PRIVATE KEY") {
        let key = rustls_pki_types::PrivateKeyDer::from_pem_slice(key_raw)
            .map_err(|e| anyhow::anyhow!("解析 RSA 私钥失败：{e}"))?;
        return match key {
            rustls_pki_types::PrivateKeyDer::Pkcs1(k) => {
                let der = wrap_pkcs1_as_pkcs8(k.secret_pkcs1_der());
                Ok(pem_encode("PRIVATE KEY", &der))
            }
            rustls_pki_types::PrivateKeyDer::Pkcs8(k) => {
                Ok(pem_encode("PRIVATE KEY", k.secret_pkcs8_der()))
            }
            _ => anyhow::bail!(
                "EC 私钥为 SEC1 格式，请先转换：openssl pkcs8 -topk8 -nocrypt -in key.pem -out key8.pem"
            ),
        };
    }
    anyhow::bail!("未识别的私钥格式（需 PEM：BEGIN PRIVATE KEY 或 BEGIN RSA PRIVATE KEY）")
}

/// PKCS#1 RSAPrivateKey → PKCS#8 PrivateKeyInfo 的 DER 包装
fn wrap_pkcs1_as_pkcs8(pkcs1: &[u8]) -> Vec<u8> {
    // AlgorithmIdentifier: SEQUENCE { OID 1.2.840.113549.1.1.1, NULL }
    let alg_id = vec![
        0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00,
    ];
    let mut body = Vec::new();
    body.extend(der_tlv(0x02, &[0x00])); // version 0
    body.extend(alg_id);
    body.extend(der_tlv(0x04, pkcs1)); // OCTET STRING
    der_tlv(0x30, &body)
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let mut bytes = Vec::new();
        let mut n = len;
        while n > 0 {
            bytes.insert(0, (n & 0xff) as u8);
            n >>= 8;
        }
        out.push(0x80 | bytes.len() as u8);
        out.extend(bytes);
    }
    out.extend_from_slice(content);
    out
}

// ---------------- TLCP（国密，GB/T 38636-2020） ----------------

/// TLCP 信任模式
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TlcpTrust {
    /// 预置服务端签名公钥（connect 路径）
    #[allow(dead_code)]
    Pinned,
    /// 走 CA 链完整 PKI 校验（connect_with_certs 路径）
    Pki,
}

/// TLCP 客户端封装：按信任模式选择正确的握手入口
pub struct TlcpClient {
    conn: gm_tlcp::TlcpConnector,
    trust: TlcpTrust,
}

impl TlcpClient {
    #[allow(dead_code)]
    pub fn trust(&self) -> TlcpTrust {
        self.trust
    }

    pub async fn connect<S>(&self, transport: S) -> Result<gm_tlcp::TlcpStream<S>>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        match self.trust {
            TlcpTrust::Pinned => self
                .conn
                .connect(transport)
                .await
                .map_err(|e| anyhow!("TLCP 握手失败（pinned）：{e}")),
            TlcpTrust::Pki => self
                .conn
                .connect_with_certs(transport)
                .await
                .map_err(|e| anyhow!("TLCP 握手失败（PKI 校验）：{e}")),
        }
    }
}

/// 构建 TLCP 客户端连接器
///
/// 信任方式二选一：
/// - `verify_server` + 证书条目中的 CA → 用 CA 链校验
/// - `tlcp_server_pubkey` 非空 → 预置服务端签名公钥（适合自签联调）
pub fn build_tlcp(cfg: &TlsConfig) -> Result<TlcpClient> {
    let mut conn = gm_tlcp::TlcpConnector::new()
        // 默认 Strict 要求证书内嵌 SM2 用户标识；openssl 生成的证书不带该扩展，
        // 因此 Permissive（仍校验链与签名，仅放宽 distid 归属判定）
        .with_distid_policy(gm_crypto::x509::verify::DistidPolicy::Permissive {
            fallback_distids: vec![String::new()],
            audit_on_fallback: None,
        });

    // 套件固定为 ECDHE-SM2-SM4-CBC-SM3（0xE011）：3.5.8 实测确认
    // - gm-tlcp 0.8.1 的 GCM 记录层与 Tongsuo 8.5 NTLS 不互通（e051 读服务端 Finished 时 SM4-GCM 认证失败）；
    // - 静态 ECC 套件（e013/e053）的 ClientKeyExchange 与 Tongsuo 长度约定不一致（length mismatch）；
    // - e011 与 Tongsuo NTLS 双向认证互通，且同样被 gm-tlcp TlcpAcceptor / 本产品 e2e 接收端支持。
    conn = conn.with_cipher_suites(vec![[0xE0, 0x11]]);

    // —— 信任锚与 SKE 验签公钥 ——
    // gm-tlcp 的 connect_with_certs() 要求显式提供服务端签名公钥（65 字节未压缩 SM2 点），
    // 因此需要用户提供"服务端签名证书"，我们从中提取公钥并把它加入信任锚。
    let text = cfg.tlcp_server_pubkey.trim();
    if text.is_empty() {
        anyhow::bail!(
            "TLCP 需要服务端签名证书：请把服务端签名证书（PEM 或十六进制 DER）填入「服务端签名证书」，\
             程序将从中提取 SM2 公钥并作为信任锚。"
        );
    }

    let der = if text.contains("-----BEGIN") {
        load_cert_der_from_str(text)?
    } else {
        hex_to_bytes(text)?
    };
    let pub65 = sm2_pubkey_from_cert(&der)?;

    let mut anchors: Vec<Vec<u8>> = Vec::new();

    // 额外 CA（正式 PKI 时服务端证书由 CA 签发）
    if cfg.verify_server {
        if let Some(id) = &cfg.cert_id {
            let store = crate::certs::CertStore::load();
            if let Some(entry) = store.get(id) {
                if let Some(ca_path) = &entry.ca_path {
                    let raw = std::fs::read(ca_path).context("读取 CA 证书失败")?;
                    if raw.starts_with(b"-----BEGIN") {
                        let certs: Vec<_> = rustls_pki_types::CertificateDer::pem_slice_iter(&raw)
                            .collect::<Result<Vec<_>, _>>()
                            .map_err(|e| anyhow::anyhow!("CA PEM 解析失败：{e}"))?;
                        anchors.extend(certs.into_iter().map(|c| c.as_ref().to_vec()));
                    } else {
                        anchors.push(raw);
                    }
                }
            }
        }
    }
    // 服务端证书本身作为锚（自签联调场景）
    if !anchors.iter().any(|a| a == &der) {
        anchors.push(der.clone());
    }

    conn = conn.with_server_sign_key(pub65, cfg.distid.clone());
    conn = conn.with_server_ca_chain(anchors);

    // —— 客户端双证书（双向认证） ——
    if cfg.client_auth {
        let id = cfg
            .cert_id
            .as_ref()
            .ok_or_else(|| anyhow!("TLCP 双向认证需要选择签名证书条目"))?;
        let store = crate::certs::CertStore::load();
        let sign_entry = store
            .get(id)
            .ok_or_else(|| anyhow!("证书条目 {id} 不存在"))?;
        let sign_der = crate::certs::load_cert_der(&sign_entry.cert_path)?;
        let sign_key_pem = read_key_pem(sign_entry)?;

        let enc_id = cfg
            .enc_cert_id
            .clone()
            .unwrap_or_else(|| format!("{id}-enc"));
        let mut chain = vec![sign_der];
        let mut enc_key_pem = None;
        if let Some(enc_entry) = store.get(&enc_id) {
            chain.push(crate::certs::load_cert_der(&enc_entry.cert_path)?);
            enc_key_pem = Some(read_key_pem(enc_entry)?);
        }

        conn = conn.with_client_certs(chain, sign_key_pem, enc_key_pem, None);
    }

    Ok(TlcpClient {
        conn,
        trust: TlcpTrust::Pki,
    })
}

/// 把 SM2 私钥 PEM 规整成 `gm_crypto::sm2::Sm2KeyPair::from_private_key_pem` 能解析的文本。
///
/// OpenSSL 3.x `genpkey -algorithm SM2` 写出的 PKCS#8 外层算法标识是
/// `SEQUENCE { OID sm2, OID sm2 }`，而 gm-crypto 底层的 RustCrypto `sm2` 要求
/// `SEQUENCE { OID id-ecPublicKey, OID sm2 }`（`elliptic-curve` 的 `ALGORITHM_OID` + 曲线 OID）；
/// 直接喂给 gm-crypto 会报 `unknown/unsupported algorithm OID: 1.2.840.10045.2.1`。
/// 这里只重写外层 `AlgorithmIdentifier`，`privateKey` OCTET STRING（SEC1 ECPrivateKey）原样保留。
/// 原文本已能被 gm-crypto 解析时原样返回；不是 SM2 PKCS#8 时也原样返回（由调用方报错）。
pub fn sm2_key_pem_normalized(raw: &str) -> Result<String, String> {
    if gm_crypto::sm2::Sm2KeyPair::from_private_key_pem(raw).is_ok() {
        return Ok(raw.to_string());
    }
    if !raw.contains("BEGIN PRIVATE KEY") {
        // SEC1 / 加密 PKCS#8：不做重写，原样交回
        return Ok(raw.to_string());
    }
    let key = rustls_pki_types::PrivateKeyDer::from_pem_slice(raw.as_bytes())
        .map_err(|e| format!("私钥 PEM 解析失败：{e}"))?;
    let der = match &key {
        rustls_pki_types::PrivateKeyDer::Pkcs8(k) => k.secret_pkcs8_der().to_vec(),
        _ => return Ok(raw.to_string()),
    };
    let ec_priv = pkcs8_ec_private_key_der(&der)?;
    // AlgorithmIdentifier: SEQUENCE { OID 1.2.840.10045.2.1 (id-ecPublicKey), OID 1.2.156.10197.1.301 (SM2) }
    let mut alg_body = Vec::new();
    alg_body.extend(der_wrap(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]));
    alg_body.extend(der_wrap(0x06, &[0x2A, 0x81, 0x1C, 0xCF, 0x55, 0x01, 0x82, 0x2D]));
    let mut body = Vec::new();
    body.extend(der_wrap(0x02, &[0x00]));
    body.extend(der_wrap(0x30, &alg_body));
    body.extend(der_wrap(0x04, ec_priv));
    let new_der = der_wrap(0x30, &body);
    let pem = pem_encode("PRIVATE KEY", &new_der);
    let text = String::from_utf8(pem).map_err(|_| "重写后的私钥 PEM 不是 UTF-8".to_string())?;
    gm_crypto::sm2::Sm2KeyPair::from_private_key_pem(&text)
        .map_err(|e| format!("SM2 私钥解析失败：{e}"))?;
    Ok(text)
}

/// 解析 PKCS#8 `PrivateKeyInfo`，校验外层算法为 SM2（`OID sm2, OID sm2`），返回 privateKey OCTET STRING 内容
fn pkcs8_ec_private_key_der(der: &[u8]) -> Result<&[u8], String> {
    let (tag, content, _) = der_split(der)?;
    if tag != 0x30 {
        return Err("PKCS#8 不是 SEQUENCE".to_string());
    }
    let (vtag, _v, rest) = der_split(content)?;
    if vtag != 0x02 {
        return Err("PKCS#8 缺少 version".to_string());
    }
    let (atag, alg, rest) = der_split(rest)?;
    if atag != 0x30 {
        return Err("PKCS#8 缺少 AlgorithmIdentifier".to_string());
    }
    // 外层算法：OID sm2（1.2.156.10197.1.301）+ 参数 OID sm2
    const SM2_OID_DER: &[u8] = &[0x06, 0x08, 0x2A, 0x81, 0x1C, 0xCF, 0x55, 0x01, 0x82, 0x2D];
    let (otag, oid, _alg_rest) = der_split(alg)?;
    if otag != 0x06 {
        return Err("PKCS#8 AlgorithmIdentifier 缺少 OID".to_string());
    }
    // 短长度形式：TLV = 2 字节头 + OID 内容
    if oid.len() != SM2_OID_DER.len() - 2 || &alg[..2 + oid.len()] != SM2_OID_DER {
        return Err("私钥不是 SM2（PKCS#8 算法 OID 不匹配）".to_string());
    }
    let (ktag, key, _) = der_split(rest)?;
    if ktag != 0x04 {
        return Err("PKCS#8 缺少 privateKey OCTET STRING".to_string());
    }
    Ok(key)
}

/// 读一个 DER TLV：返回 (tag, content, 剩余字节)
fn der_split(input: &[u8]) -> Result<(u8, &[u8], &[u8]), String> {
    if input.len() < 2 {
        return Err("DER 截断".to_string());
    }
    let tag = input[0];
    let (len, hdr) = if input[1] & 0x80 == 0 {
        (input[1] as usize, 2usize)
    } else {
        let n = (input[1] & 0x7f) as usize;
        if n == 0 || n > 4 || input.len() < 2 + n {
            return Err("DER 长度字段不可用".to_string());
        }
        let mut l = 0usize;
        for b in &input[2..2 + n] {
            l = (l << 8) | *b as usize;
        }
        (l, 2 + n)
    };
    if input.len() < hdr + len {
        return Err("DER 内容截断".to_string());
    }
    Ok((tag, &input[hdr..hdr + len], &input[hdr + len..]))
}

/// 写一个 DER TLV（短/长长度形式）
fn der_wrap(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let mut bytes = Vec::new();
        let mut n = len;
        while n > 0 {
            bytes.insert(0, (n & 0xff) as u8);
            n >>= 8;
        }
        out.push(0x80 | bytes.len() as u8);
        out.extend(bytes);
    }
    out.extend_from_slice(content);
    out
}

/// 从 SM2 证书提取 65 字节未压缩公钥（04 || X || Y）
pub fn sm2_pubkey_from_cert(der: &[u8]) -> Result<Vec<u8>> {
    use x509_parser::prelude::*;
    let (_, cert) = X509Certificate::from_der(der).map_err(|e| anyhow!("服务端证书解析失败：{e}"))?;
    let spki = cert.public_key();
    let data = spki.subject_public_key.data.to_vec();
    if data.len() == 65 && data[0] == 0x04 {
        Ok(data)
    } else if data.len() == 64 {
        let mut v = Vec::with_capacity(65);
        v.push(0x04);
        v.extend_from_slice(&data);
        Ok(v)
    } else {
        anyhow::bail!(
            "服务端证书公钥不是 SM2 未压缩格式（{} 字节）。请使用 SM2 证书。",
            data.len()
        );
    }
}

fn read_key_pem(entry: &crate::certs::CertEntry) -> Result<String> {
    let path = entry
        .key
        .path
        .as_ref()
        .ok_or_else(|| anyhow!("证书 {} 未关联私钥", entry.name))?;
    let raw = std::fs::read(path).context("读取私钥失败")?;
    let pem = to_pkcs8_pem(&raw)?;
    String::from_utf8(pem).context("私钥不是合法 UTF-8")
}

fn load_cert_der_from_str(pem_text: &str) -> Result<Vec<u8>> {
    let items: Vec<_> = rustls_pki_types::CertificateDer::pem_slice_iter(pem_text.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| anyhow::anyhow!("公钥 PEM 解析失败：{e}"))?;
    // 若为公钥而非证书，退化为按原文 DER 读取
    if let Some(c) = items.into_iter().next() {
        return Ok(c.as_ref().to_vec());
    }
    anyhow::bail!("未解析出证书/公钥")
}

fn hex_to_bytes(s: &str) -> Result<Vec<u8>> {
    let clean: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if clean.len() < 2 || clean.len() % 2 != 0 {
        anyhow::bail!("十六进制公钥格式非法");
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    let b = clean.as_bytes();
    let mut i = 0;
    while i + 1 < b.len() {
        out.push(u8::from_str_radix(&clean[i..i + 2], 16).context("十六进制解析失败")?);
        i += 2;
    }
    Ok(out)
}
