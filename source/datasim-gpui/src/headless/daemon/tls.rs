//! daemon 的 TLS 材料：自签证书 / 证书库 / 指定文件 → native-tls / OpenSSL mTLS / TLCP acceptor + spkiSha256。

use std::path::{Path, PathBuf};
use std::sync::Arc;

use sha2::{Digest, Sha256};

use crate::api::config::{resolve_cert_files, tlcp_enc_cert_id, ApiConfig};
use crate::certs::gen::{Digest as GenDigest, EcCurve, GenAlgo, GenRequest, KeyPurpose};
use crate::core::logbus::{bus, Level};
use super::{hex_lower, pki_dir, set_mode, HANDSHAKE_TIMEOUT};

/// API 监听用的 TLS 接受器（SIGHUP 热重载时整体替换）
#[derive(Clone)]
pub(super) enum ApiAcceptor {
    /// `tls_mode=off`：明文 HTTP
    Off,
    /// `tls_mode=tls` 且 `client_auth=none`（或非 unix 平台降级）：native-tls
    Native(tokio_native_tls::TlsAcceptor),
    /// `tls_mode=tls` 且 `client_auth=optional|require`（仅 unix）：OpenSSL，真正校验客户端证书
    #[cfg(unix)]
    OpenSsl(Arc<openssl::ssl::SslAcceptor>),
    /// `tls_mode=tlcp`：国密 TLCP（gm-tlcp，SM2 双证书）
    Tlcp(Arc<gm_tlcp::TlcpAcceptor>),
}

pub(super) struct TlsSetup {
    pub(super) acceptor: ApiAcceptor,
    pub(super) mode: String,
    pub(super) cert_file: String,
    /// `tlcp` 时的加密证书路径（其它模式为空串；仅用于启动日志）
    pub(super) enc_cert_file: String,
    pub(super) spki_sha256: String,
}

fn first_cert_der(cert_pem: &[u8]) -> Result<Vec<u8>, String> {
    use rustls_pki_types::pem::PemObject;
    if cert_pem.windows(10).any(|w| w == b"-----BEGIN") {
        let first = rustls_pki_types::CertificateDer::pem_slice_iter(cert_pem)
            .next()
            .ok_or_else(|| "证书 PEM 中未找到 CERTIFICATE 段".to_string())?
            .map_err(|e| format!("证书 PEM 解析失败：{e}"))?;
        Ok(first.as_ref().to_vec())
    } else {
        Ok(cert_pem.to_vec())
    }
}

pub(super) fn spki_sha256_of_der(der: &[u8]) -> Result<String, String> {
    use x509_parser::prelude::*;
    let (_, cert) = X509Certificate::from_der(der).map_err(|e| format!("证书解析失败：{e}"))?;
    let mut h = Sha256::new();
    h.update(cert.public_key().raw);
    let digest = h.finalize();
    Ok(hex_lower(digest.as_slice()))
}

fn spki_sha256_of_pem(pem: &[u8]) -> Result<String, String> {
    let der = first_cert_der(pem)?;
    spki_sha256_of_der(&der)
}

/// SAN 项是否可用作证书里的 DNS / IP 条目（不含分隔符与控制字符）
fn san_clean(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| !c.is_whitespace() && c != ',' && c != ';' && c != '/' && !c.is_control())
}

fn push_unique(v: &mut Vec<String>, s: String) {
    if !v.iter().any(|x| x == &s) {
        v.push(s);
    }
}

/// 把配置里的证书/私钥落到 `$HOME/pki/api-server.{crt,key}`（不存在时）并返回
/// `(证书路径, 私钥路径, spkiSha256)`。
///
/// 已存在则直接复用（daemon 重启 / `api tls self-signed` 不带 `--force`）；
/// 生成时若找不到 openssl / 铜锁引擎则直接报错（不静默降级）。
pub fn ensure_self_signed(cfg: &ApiConfig) -> Result<(PathBuf, PathBuf, String), String> {
    let pki = pki_dir();
    std::fs::create_dir_all(&pki).map_err(|e| format!("无法创建 {}：{e}", pki.display()))?;
    set_mode(&pki, 0o700);
    let crt = pki.join("api-server.crt");
    let key = pki.join("api-server.key");
    let mut reuse = crt.is_file() && key.is_file();
    if reuse {
        // TLCP ↔ TLS 互切：`pki/api-server.key` 若还是 TLCP 的 SM2 私钥，而当前 tls_mode=tls
        // 且配置的自签算法不是 sm2（native-tls 不支持 SM2 私钥）→ 按当前配置重建
        let is_sm2_key = std::fs::read_to_string(&key)
            .ok()
            .and_then(|raw| {
                crate::syslog::tlsutil::sm2_key_pem_normalized(&raw)
                    .ok()
                    .and_then(|p| gm_crypto::sm2::Sm2KeyPair::from_private_key_pem(&p).ok())
            })
            .is_some();
        if is_sm2_key && cfg.self_signed.algo.trim() != "sm2" {
            reuse = false;
        }
    }
    if !reuse {
        generate_self_signed(cfg, &crt, &key)?;
    }
    let pem = std::fs::read(&crt).map_err(|e| format!("读取证书失败（{}）：{e}", crt.display()))?;
    let spki = spki_sha256_of_pem(&pem)?;
    Ok((crt, key, spki))
}

fn generate_self_signed(cfg: &ApiConfig, crt: &Path, key: &Path) -> Result<(), String> {
    if crate::certs::engine::detect_all().is_empty() {
        return Err(
            "未找到可用的 OpenSSL/Tongsuo 引擎：请安装 openssl，或用 `datasim api tls set --cert FILE --key FILE` 指定已有证书，或在回环下改用 `--tls off`"
                .to_string(),
        );
    }
    let ss = &cfg.self_signed;
    let algo = match ss.algo.trim() {
        "ec-p256" => GenAlgo::Ec {
            curve: EcCurve::P256,
            digest: GenDigest::Sha256,
        },
        "rsa2048" => GenAlgo::Rsa {
            bits: 2048,
            digest: GenDigest::Sha256,
        },
        "sm2" => GenAlgo::Sm2,
        other => {
            return Err(format!(
                "不支持的自签算法：{other}（可选 ec-p256 / rsa2048 / sm2）"
            ))
        }
    };
    let (san_dns, san_ip) = self_signed_sans(cfg);
    let req = GenRequest {
        name: "api-server".to_string(),
        algo,
        cn: "DataSim API".to_string(),
        org: "DataSim".to_string(),
        country: "CN".to_string(),
        san_dns,
        san_ip,
        days: ss.days,
        ..GenRequest::default()
    };
    let out = crate::certs::gen::generate(&req).map_err(|e| format!("生成自签证书失败：{e}"))?;
    let copied: Result<(), String> = (|| {
        let cert = std::fs::read(&out.cert_path)
            .map_err(|e| format!("读取生成的证书失败（{}）：{e}", out.cert_path.display()))?;
        let priv_key = std::fs::read(&out.key_path)
            .map_err(|e| format!("读取生成的私钥失败（{}）：{e}", out.key_path.display()))?;
        std::fs::write(crt, &cert).map_err(|e| format!("写入 {} 失败：{e}", crt.display()))?;
        set_mode(crt, 0o644);
        std::fs::write(key, &priv_key).map_err(|e| format!("写入 {} 失败：{e}", key.display()))?;
        set_mode(key, 0o600);
        Ok(())
    })();
    // 清理生成临时目录（含未加密私钥，失败也要清）
    if let Some(d) = out.cert_path.parent() {
        let _ = std::fs::remove_dir_all(d);
    }
    for d in &out.extra_cleanup {
        if !d.as_os_str().is_empty() {
            let _ = std::fs::remove_dir_all(d);
        }
    }
    copied
}

/// 自签证书 SAN：localhost + 主机名 + 配置里的非 IP 项 → DNS；127.0.0.1 + ::1 + 本机 IPv4 + 配置里的 IP → IP
fn self_signed_sans(cfg: &ApiConfig) -> (String, String) {
    let mut dns: Vec<String> = Vec::new();
    let mut ips: Vec<String> = Vec::new();
    push_unique(&mut dns, "localhost".to_string());
    let host = crate::core::util::hostname();
    if host.parse::<std::net::IpAddr>().is_ok() {
        if san_clean(&host) {
            push_unique(&mut ips, host);
        }
    } else if san_clean(&host) {
        push_unique(&mut dns, host);
    }
    push_unique(&mut ips, "127.0.0.1".to_string());
    push_unique(&mut ips, "::1".to_string());
    for ip in crate::core::util::local_ipv4_list() {
        if san_clean(&ip) {
            push_unique(&mut ips, ip);
        }
    }
    for s in &cfg.self_signed.san {
        let s = s.trim();
        if s.is_empty() || !san_clean(s) {
            continue;
        }
        if s.parse::<std::net::IpAddr>().is_ok() {
            push_unique(&mut ips, s.to_string());
        } else {
            push_unique(&mut dns, s.to_string());
        }
    }
    (dns.join(","), ips.join(","))
}

/// 把 TLCP 自签 SM2 双证书落到 `$HOME/pki`：`api-server.crt/.key`（签名）+
/// `api-server-enc.crt/.key`（加密）。4 个文件都在则复用；否则用 `certs::gen::generate`
/// （`GenAlgo::Sm2` + `dual_cert: true`）生成后复制落盘并清理临时目录。
/// 返回 `(sign_crt, sign_key, enc_crt, enc_key, spkiSha256(sign cert))`。
pub fn ensure_self_signed_tlcp(
    cfg: &ApiConfig,
) -> Result<(PathBuf, PathBuf, PathBuf, PathBuf, String), String> {
    let pki = pki_dir();
    std::fs::create_dir_all(&pki).map_err(|e| format!("无法创建 {}：{e}", pki.display()))?;
    set_mode(&pki, 0o700);
    let sign_crt = pki.join("api-server.crt");
    let sign_key = pki.join("api-server.key");
    let enc_crt = pki.join("api-server-enc.crt");
    let enc_key = pki.join("api-server-enc.key");
    // 4 个文件都在且两把私钥都是 SM2 才复用（TLS ↔ TLCP 互切后 pki 里可能是 non-SM2 单证书）
    let reuse = sign_crt.is_file()
        && sign_key.is_file()
        && enc_crt.is_file()
        && enc_key.is_file()
        && load_sm2_key(&sign_key).is_ok()
        && load_sm2_key(&enc_key).is_ok();
    if !reuse {
        generate_self_signed_tlcp(cfg, &sign_crt, &sign_key, &enc_crt, &enc_key)?;
    }
    let pem = std::fs::read(&sign_crt)
        .map_err(|e| format!("读取证书失败（{}）：{e}", sign_crt.display()))?;
    let spki = spki_sha256_of_pem(&pem)?;
    Ok((sign_crt, sign_key, enc_crt, enc_key, spki))
}

fn generate_self_signed_tlcp(
    cfg: &ApiConfig,
    sign_crt: &Path,
    sign_key: &Path,
    enc_crt: &Path,
    enc_key: &Path,
) -> Result<(), String> {
    if crate::certs::engine::detect_all().is_empty() {
        return Err(
            "未找到可用的 OpenSSL/Tongsuo 引擎：请安装 openssl，或用 `datasim api tls use <cert-id>` 选择证书库里的 SM2 双证书，或在回环下改用 `--tls off`"
                .to_string(),
        );
    }
    let (san_dns, san_ip) = self_signed_sans(cfg);
    let req = GenRequest {
        name: "api-server".to_string(),
        algo: GenAlgo::Sm2,
        cn: "DataSim API".to_string(),
        org: "DataSim".to_string(),
        country: "CN".to_string(),
        san_dns,
        san_ip,
        days: cfg.self_signed.days,
        dual_cert: true,
        ..GenRequest::default()
    };
    let out = crate::certs::gen::generate(&req)
        .map_err(|e| format!("生成自签 SM2 双证书失败：{e}"))?;
    let copied: Result<(), String> = (|| {
        let copy = |src: &Path, dst: &Path, mode: u32| -> Result<(), String> {
            let data = std::fs::read(src)
                .map_err(|e| format!("读取生成的证书/私钥失败（{}）：{e}", src.display()))?;
            std::fs::write(dst, &data).map_err(|e| format!("写入 {} 失败：{e}", dst.display()))?;
            set_mode(dst, mode);
            Ok(())
        };
        copy(&out.cert_path, sign_crt, 0o644)?;
        copy(&out.key_path, sign_key, 0o600)?;
        let enc = out
            .extra_certs
            .iter()
            .find(|(p, _, _)| *p == KeyPurpose::Encipher)
            .ok_or_else(|| "SM2 双证书生成结果缺少加密证书".to_string())?;
        copy(&enc.1, enc_crt, 0o644)?;
        copy(&enc.2, enc_key, 0o600)?;
        Ok(())
    })();
    // 清理生成临时目录（含未加密私钥，失败也要清）
    if let Some(d) = out.cert_path.parent() {
        let _ = std::fs::remove_dir_all(d);
    }
    for d in &out.extra_cleanup {
        if !d.as_os_str().is_empty() {
            let _ = std::fs::remove_dir_all(d);
        }
    }
    copied
}

/// 读取 `client_ca_file`：PEM（可含多张，如 sign+enc 双证书各一张）或 DER → 全部证书 DER 列表
/// （gm-tlcp 的客户端双证书校验要求 sign 与 enc 两张叶子都能对上锚点）
fn load_ca_anchor_ders(path: &Path) -> Result<Vec<Vec<u8>>, String> {
    use rustls_pki_types::pem::PemObject;
    let raw = std::fs::read(path)
        .map_err(|e| format!("读取 client_ca_file 失败（{}）：{e}", path.display()))?;
    if raw.windows(10).any(|w| w == b"-----BEGIN") {
        let mut out = Vec::new();
        for c in rustls_pki_types::CertificateDer::pem_slice_iter(&raw) {
            let c = c
                .map_err(|e| format!("client_ca_file PEM 解析失败（{}）：{e}", path.display()))?;
            out.push(c.as_ref().to_vec());
        }
        if out.is_empty() {
            return Err(format!(
                "client_ca_file 中没有 CERTIFICATE 段（{}）",
                path.display()
            ));
        }
        Ok(out)
    } else {
        Ok(vec![raw])
    }
}

/// 读取 SM2 私钥 PEM（无口令）；失败给出明确原因。
/// OpenSSL 3.x 写出的 PKCS#8 外层算法 OID 与 gm-crypto 的预期不同，先经 `sm2_key_pem_normalized` 规整。
fn load_sm2_key(path: &Path) -> Result<gm_crypto::sm2::Sm2KeyPair, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("读取 TLCP 私钥失败（{}）：{e}", path.display()))?;
    let pem = crate::syslog::tlsutil::sm2_key_pem_normalized(&raw)
        .map_err(|e| format!("TLCP 私钥不是 SM2 私钥或格式不支持（{}）：{e}", path.display()))?;
    gm_crypto::sm2::Sm2KeyPair::from_private_key_pem(&pem)
        .map_err(|e| format!("TLCP 私钥不是 SM2 私钥或格式不支持（{}）：{e}", path.display()))
}

/// 读取服务端证书与私钥 PEM，返回 `(证书 PEM（含可选链）, 私钥 PEM, 证书文件路径)`
fn load_server_cert_pem(cfg: &ApiConfig) -> Result<(Vec<u8>, Vec<u8>, String), String> {
    match cfg.cert_source.trim() {
        "auto" => {
            let (crt, key, _spki) = ensure_self_signed(cfg)?;
            let cert = std::fs::read(&crt)
                .map_err(|e| format!("读取证书失败（{}）：{e}", crt.display()))?;
            let priv_key =
                std::fs::read(&key).map_err(|e| format!("读取私钥失败（{}）：{e}", key.display()))?;
            Ok((cert, priv_key, crt.display().to_string()))
        }
        _ => {
            let (crt, key, chain) = resolve_cert_files(cfg)?
                .ok_or_else(|| format!("未知的证书来源：{}", cfg.cert_source))?;
            let mut cert = std::fs::read(&crt)
                .map_err(|e| format!("读取证书失败（{}）：{e}", crt.display()))?;
            if let Some(ch) = chain {
                let chb = std::fs::read(&ch)
                    .map_err(|e| format!("读取证书链失败（{}）：{e}", ch.display()))?;
                if !cert.ends_with(b"\n") {
                    cert.push(b'\n');
                }
                cert.extend_from_slice(&chb);
            }
            let priv_key =
                std::fs::read(&key).map_err(|e| format!("读取私钥失败（{}）：{e}", key.display()))?;
            Ok((cert, priv_key, crt.display().to_string()))
        }
    }
}

/// 构建 TLS 材料；`tls_mode=off` 时无 acceptor；
/// unix 上 `client_auth=optional|require` 用 OpenSSL 做真正的服务端客户端证书校验；
/// 非 unix 平台保留 native-tls 路径（无服务端客户端证书校验接口）→ 告警并按 none 处理
pub(super) fn build_tls_setup(cfg: &ApiConfig) -> Result<TlsSetup, String> {
    let mode = cfg.tls_mode.trim().to_string();
    match mode.as_str() {
        "off" => {
            if cfg.client_auth.trim() != "none" {
                let msg = format!(
                    "tls_mode=off 时 client_auth={} 不生效（API 为明文 HTTP）",
                    cfg.client_auth.trim()
                );
                bus().push(Level::Warn, "daemon", msg.clone());
                eprintln!("{msg}");
            }
            Ok(TlsSetup {
                acceptor: ApiAcceptor::Off,
                mode,
                cert_file: String::new(),
                enc_cert_file: String::new(),
                spki_sha256: String::new(),
            })
        }
        "tls" => {
            if !cfg.key_password.trim().is_empty() {
                return Err(
                    "带口令的私钥暂不支持，请改用无口令 PEM（openssl pkey -in k -out k2 去掉口令）"
                        .to_string(),
                );
            }
            let (cert_pem, key_pem, cert_file) = load_server_cert_pem(cfg)?;
            let spki_sha256 = spki_sha256_of_pem(&cert_pem)?;
            let client_auth = cfg.client_auth.trim();
            let acceptor = if client_auth == "none" {
                ApiAcceptor::Native(make_acceptor(&cert_pem, &key_pem)?)
            } else {
                build_client_auth_acceptor(cfg, &cert_pem, &key_pem, client_auth)?
            };
            Ok(TlsSetup {
                acceptor,
                mode,
                cert_file,
                enc_cert_file: String::new(),
                spki_sha256,
            })
        }
        "tlcp" => build_tlcp_setup(cfg, mode),
        other => Err(format!(
            "tls_mode 只能是 tls / off / tlcp（当前 {other:?}）"
        )),
    }
}

/// `tls_mode=tlcp`：构建 gm-tlcp 双证书接受器（SM2 签名证书 + 加密证书）。
///
/// - `cert_source=auto` → `$HOME/pki/api-server{,-enc}.{crt,key}`（缺失则自签生成）；
/// - `cert_source=store` → `data/certs/<cert_id>.{crt,key}` + `data/certs/<enc_cert_id 或 cert_id-enc>.{crt,key}`；
/// - `file` → 拒绝（TLCP 必须是双证书，不能只给一组文件）。
///
/// `tls_mode=tls` 的客户端证书校验（mTLS）在 TLCP 下由 `client_auth != none` + `client_ca_file`
/// → `with_client_ca_chain` 承担（gm-tlcp 配置信任锚后即要求客户端出示可链到锚点的双证书）。
fn build_tlcp_setup(cfg: &ApiConfig, mode: String) -> Result<TlsSetup, String> {
    if !cfg.key_password.trim().is_empty() {
        return Err(
            "TLCP 私钥不支持口令：请改用无口令 SM2 PEM（openssl pkey -in k -out k2 去掉口令）"
                .to_string(),
        );
    }
    let (sign_crt, sign_key, enc_crt, enc_key, spki_sha256) = match cfg.cert_source.trim() {
        "auto" => ensure_self_signed_tlcp(cfg)?,
        "store" => {
            let (sc, sk, _chain) = resolve_cert_files(cfg)?
                .ok_or_else(|| format!("未知的证书来源：{}", cfg.cert_source))?;
            let dir = crate::core::util::data_root().join("certs");
            let enc_id = tlcp_enc_cert_id(cfg);
            let ec = dir.join(format!("{enc_id}.crt"));
            let ek = dir.join(format!("{enc_id}.key"));
            for p in [&sc, &sk, &ec, &ek] {
                if !p.is_file() {
                    return Err(format!(
                        "TLCP 双证书文件不存在：{}（请先用 `datasim cert generate --algo sm2 --dual-cert` 生成，或 `datasim api tls self-signed`）",
                        p.display()
                    ));
                }
            }
            let der = crate::certs::load_cert_der(&sc).map_err(|e| format!("{e}"))?;
            let spki = spki_sha256_of_der(&der)?;
            (sc, sk, ec, ek, spki)
        }
        other => {
            return Err(format!(
                "TLCP 需 SM2 双证书：cert_source 只能是 auto（自签双证书）或 store（cert_id + enc_cert_id，缺省 <cert_id>-enc），当前 {other:?}"
            ))
        }
    };
    let sign_der = crate::certs::load_cert_der(&sign_crt).map_err(|e| format!("{e}"))?;
    let enc_der = crate::certs::load_cert_der(&enc_crt).map_err(|e| format!("{e}"))?;
    let sign_kp = load_sm2_key(&sign_key)?;
    let enc_kp = load_sm2_key(&enc_key)?;
    // openssl 生成的 SM2 证书不带 distid 扩展 → Permissive。
    // 套件协商由服务端按客户端 ClientHello 选择（本产品客户端固定 ECDHE-SM2-SM4-CBC-SM3 e011）
    let mut acc = gm_tlcp::TlcpAcceptor::new()
        .with_distid_policy(gm_crypto::x509::verify::DistidPolicy::Permissive {
            fallback_distids: vec![String::new()],
            audit_on_fallback: None,
        })
        .with_dual_certs(sign_der, enc_der, sign_kp, enc_kp)
        .with_handshake_timeout(HANDSHAKE_TIMEOUT);
    let client_auth = cfg.client_auth.trim();
    if client_auth != "none" && !cfg.client_ca_file.trim().is_empty() {
        let ca_path = Path::new(cfg.client_ca_file.trim());
        let ca_ders = load_ca_anchor_ders(ca_path)?;
        acc = acc.with_client_ca_chain(ca_ders);
        let msg = format!(
            "TLCP mTLS 已启用：client_auth={client_auth}（client_ca_file={}；配置信任锚后要求客户端出示可链到该锚点的 SM2 双证书）",
            ca_path.display()
        );
        bus().push(Level::Ok, "daemon", msg.clone());
        eprintln!("{msg}");
    }
    let cert_file = sign_crt.display().to_string();
    let enc_cert_file = enc_crt.display().to_string();
    let msg = format!("TLCP 双证书已就绪：sign={cert_file} enc={enc_cert_file}");
    bus().push(Level::Ok, "daemon", msg.clone());
    eprintln!("{msg}");
    Ok(TlsSetup {
        acceptor: ApiAcceptor::Tlcp(Arc::new(acc)),
        mode,
        cert_file,
        enc_cert_file,
        spki_sha256,
    })
}

/// `client_auth=optional|require`：Linux 用 OpenSSL 做真正的客户端证书校验
#[cfg(unix)]
fn build_client_auth_acceptor(
    cfg: &ApiConfig,
    cert_pem: &[u8],
    key_pem: &[u8],
    client_auth: &str,
) -> Result<ApiAcceptor, String> {
    let ca = cfg.client_ca_file.trim();
    let acc = build_openssl_acceptor(cert_pem, key_pem, client_auth, ca)?;
    let msg = format!("mTLS 已启用：client_auth={client_auth}（client_ca_file={ca}）");
    bus().push(Level::Ok, "daemon", msg.clone());
    eprintln!("{msg}");
    Ok(ApiAcceptor::OpenSsl(Arc::new(acc)))
}

/// 非 unix：native-tls 没有服务端客户端证书校验接口 → 告警并按 none 处理
#[cfg(not(unix))]
fn build_client_auth_acceptor(
    _cfg: &ApiConfig,
    cert_pem: &[u8],
    key_pem: &[u8],
    client_auth: &str,
) -> Result<ApiAcceptor, String> {
    let msg = format!(
        "client_auth={client_auth} 仅 Linux 支持（当前平台 native-tls 无服务端客户端证书校验接口），按 none 处理"
    );
    bus().push(Level::Warn, "daemon", msg.clone());
    eprintln!("{msg}");
    Ok(ApiAcceptor::Native(make_acceptor(cert_pem, key_pem)?))
}

/// OpenSSL mTLS 服务端：与服务端证书同源的证书/私钥材料 + `client_ca_file` 作为客户端证书信任锚
#[cfg(unix)]
fn build_openssl_acceptor(
    cert_pem: &[u8],
    key_pem: &[u8],
    client_auth: &str,
    client_ca_file: &str,
) -> Result<openssl::ssl::SslAcceptor, String> {
    use openssl::pkey::PKey;
    use openssl::ssl::{SslAcceptor, SslMethod, SslVerifyMode};
    use openssl::x509::X509;

    let mut b = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server())
        .map_err(|e| format!("创建 OpenSSL 服务端上下文失败：{e}"))?;
    // 服务端证书（cert_pem 已含可选证书链，叶子在前）
    let mut certs =
        X509::stack_from_pem(cert_pem).map_err(|e| format!("证书 PEM 解析失败：{e}"))?;
    if certs.is_empty() {
        return Err("证书 PEM 中没有 CERTIFICATE 段".to_string());
    }
    let leaf = certs.remove(0);
    b.set_certificate(&leaf)
        .map_err(|e| format!("设置服务端证书失败：{e}"))?;
    for chain_cert in certs {
        b.add_extra_chain_cert(chain_cert)
            .map_err(|e| format!("设置服务端证书链失败：{e}"))?;
    }
    let key = PKey::private_key_from_pem(key_pem)
        .map_err(|e| format!("私钥不可用：{e}（证书/私钥需为无口令 PEM）"))?;
    b.set_private_key(&key)
        .map_err(|e| format!("设置服务端私钥失败：{e}"))?;
    b.check_private_key()
        .map_err(|e| format!("证书与私钥不匹配：{e}"))?;
    // 客户端证书校验：client_ca_file 为信任锚
    b.set_ca_file(client_ca_file)
        .map_err(|e| format!("加载 client_ca_file 失败（{client_ca_file}）：{e}"))?;
    let verify = match client_auth {
        "require" => SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT,
        _ => SslVerifyMode::PEER, // optional：请求客户端证书但允许不带
    };
    b.set_verify(verify);
    b.set_verify_depth(4);
    Ok(b.build())
}

/// 客户端证书 subject 的 CN 属性（没有 CN 时返回 None）
#[cfg(unix)]
pub(super) fn peer_cert_cn(cert: &openssl::x509::X509) -> Option<String> {
    use openssl::nid::Nid;
    cert.subject_name()
        .entries()
        .find(|e| e.object().nid() == Nid::COMMONNAME)
        .and_then(|e| e.data().to_string().ok())
        .filter(|s| !s.is_empty())
}

fn make_acceptor(cert_pem: &[u8], key_pem: &[u8]) -> Result<tokio_native_tls::TlsAcceptor, String> {
    // 私钥统一成 PKCS#8 PEM（PKCS#1 → PKCS#8；带口令的直接拒绝并给出提示）
    let key8 = crate::syslog::tlsutil::to_pkcs8_pem(key_pem)
        .map_err(|e| format!("私钥不可用：{e}（证书/私钥需为无口令 PEM）"))?;
    let identity = native_tls::Identity::from_pkcs8(cert_pem, &key8)
        .map_err(|e| format!("证书/私钥无法加载（不匹配或不是 PEM 格式）：{e}"))?;
    let acceptor =
        native_tls::TlsAcceptor::new(identity).map_err(|e| format!("创建 TLS 服务端失败：{e}"))?;
    Ok(tokio_native_tls::TlsAcceptor::from(acceptor))
}

pub(super) fn warn_plaintext_if_needed(mode: &str, allow_remote: bool) {
    if mode == "off" && allow_remote {
        let msg = "tls_mode=off 且 --allow-remote 生效：API 以明文对外提供，请确认网络可信";
        bus().push(Level::Warn, "daemon", msg);
        eprintln!("{msg}");
    }
}
