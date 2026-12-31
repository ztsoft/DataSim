//! 敏感配置字段加解密（跨平台）：
//!
//! - Windows：沿用 DPAPI（`enc:v1:<hex>`，`core::dpapi`，当前用户作用域）；
//! - Linux/Unix：keyfile + AES-256-GCM（`enc:kf:v1:<hex(nonce[12] || 密文 || tag[16])>`），
//!   密钥 `$DATASIM_HOME/data/secret.key`（32 字节随机，0600，首次使用生成；可用
//!   `DATASIM_SECRET_KEY_FILE` 指向外部密钥，例如 systemd 的 LoadCredential）。
//!   密钥与数据同机：只防备份/同步泄漏，不抗同权限用户或 root 读取。
//!
//! 语义（绝不把解不开的密文当明文口令用）：
//! - Unix 上读到 `enc:v1:`（Windows DPAPI 密文）→ 视为不可解 → `DECRYPT_FAILED` 占位符 + 错误日志；
//! - Windows 上读到 `enc:kf:v1:`（Linux keyfile 密文）→ 同上；
//! - 不以 `enc:` 开头的按明文原样返回（兼容旧版明文配置）；
//! - `protect` 失败写 Error 日志并返回错误（fail-closed）：序列化层中止保存并上报，
//!   绝不把明文静默写盘；读取端仍兼容历史明文配置（无 `enc:` 前缀原样返回）。

pub const DECRYPT_FAILED: &str = crate::core::dpapi::DECRYPT_FAILED;

/// 同一类问题只写一条错误日志，避免加载多个配置段时刷屏
fn log_issue(msg: &str) {
    use std::sync::atomic::{AtomicBool, Ordering};
    static WARNED: AtomicBool = AtomicBool::new(false);
    if !WARNED.swap(true, Ordering::Relaxed) {
        crate::core::logbus::bus().push(
            crate::core::logbus::Level::Error,
            "配置",
            msg.to_string(),
        );
    }
}

#[cfg(windows)]
pub fn protect(plain: &str) -> Result<String, String> {
    crate::core::dpapi::protect(plain)
}

#[cfg(windows)]
pub fn unprotect(stored: &str) -> String {
    if stored.starts_with("enc:kf:") {
        log_issue("配置中的加密字段是 Linux keyfile 格式（enc:kf:），Windows 无法解密，已重置为占位符，请重新填写相关口令/团体名");
        return DECRYPT_FAILED.to_string();
    }
    crate::core::dpapi::unprotect(stored)
}

#[cfg(unix)]
mod kf {
    use std::path::PathBuf;
    use std::sync::OnceLock;

    use aes_gcm::aead::{Aead, KeyInit};
    use aes_gcm::{Aes256Gcm, Nonce};
    use rand::RngCore;

    pub const PREFIX: &str = "enc:kf:v1:";
    const DPAPI_PREFIX: &str = "enc:v1:";

    pub fn is_kf(stored: &str) -> bool {
        stored.starts_with(PREFIX)
    }

    pub fn is_dpapi(stored: &str) -> bool {
        stored.starts_with(DPAPI_PREFIX)
    }

    fn key_path() -> PathBuf {
        if let Ok(p) = std::env::var("DATASIM_SECRET_KEY_FILE") {
            let p = p.trim();
            if !p.is_empty() {
                return PathBuf::from(p);
            }
        }
        crate::core::util::data_root().join("secret.key")
    }

    fn load_or_create_key() -> Result<[u8; 32], String> {
        static KEY: OnceLock<Result<[u8; 32], String>> = OnceLock::new();
        KEY.get_or_init(|| {
            let path = key_path();
            match std::fs::read(&path) {
                Ok(bytes) => {
                    if bytes.len() == 32 {
                        Ok(bytes.try_into().unwrap_or([0u8; 32]))
                    } else {
                        Err(format!(
                            "密钥文件 {} 长度 {} 不是 32 字节",
                            path.display(),
                            bytes.len()
                        ))
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    let mut key = [0u8; 32];
                    rand::rngs::OsRng.fill_bytes(&mut key);
                    if let Some(parent) = path.parent() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                    let mut opts = std::fs::OpenOptions::new();
                    opts.write(true).create_new(true);
                    {
                        use std::os::unix::fs::OpenOptionsExt;
                        opts.mode(0o600);
                    }
                    match opts.open(&path) {
                        Ok(mut f) => {
                            use std::io::Write;
                            if let Err(e) = f.write_all(&key) {
                                return Err(format!(
                                    "写入密钥文件 {} 失败：{e}",
                                    path.display()
                                ));
                            }
                            crate::core::util::restrict_file_0600(&path);
                            Ok(key)
                        }
                        // 竞态：别的进程刚建好，重读一次
                        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                            match std::fs::read(&path) {
                                Ok(b) if b.len() == 32 => Ok(b.try_into().unwrap_or([0u8; 32])),
                                _ => Err(format!(
                                    "密钥文件 {} 被并发创建但内容无效",
                                    path.display()
                                )),
                            }
                        }
                        Err(e) => Err(format!("创建密钥文件 {} 失败：{e}", path.display())),
                    }
                }
                Err(e) => Err(format!("读取密钥文件 {} 失败：{e}", path.display())),
            }
        })
        .clone()
    }

    fn hex(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            s.push_str(&format!("{b:02x}"));
        }
        s
    }

    fn from_hex(s: &str) -> Option<Vec<u8>> {
        let b = s.as_bytes();
        if b.len() % 2 != 0 {
            return None;
        }
        let mut out = Vec::with_capacity(b.len() / 2);
        for pair in b.chunks(2) {
            let hi = (pair[0] as char).to_digit(16)?;
            let lo = (pair[1] as char).to_digit(16)?;
            out.push(((hi << 4) | lo) as u8);
        }
        Some(out)
    }

    pub fn protect(plain: &str) -> Result<String, String> {
        if plain.is_empty() {
            return Ok(String::new());
        }
        let key = load_or_create_key()?;
        let cipher = Aes256Gcm::new_from_slice(&key)
            .map_err(|e| format!("初始化 AES-256-GCM 失败：{e}"))?;
        let mut nonce_bytes = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ct = cipher
            .encrypt(nonce, plain.as_bytes())
            .map_err(|e| format!("AES-256-GCM 加密失败：{e}"))?;
        let mut out = Vec::with_capacity(12 + ct.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ct);
        Ok(format!("{PREFIX}{}", hex(&out)))
    }

    pub fn unprotect(stored: &str) -> Result<String, String> {
        let Some(h) = stored.strip_prefix(PREFIX) else {
            return Err("不是 enc:kf:v1: 前缀".to_string());
        };
        let raw = from_hex(h).ok_or_else(|| "密文不是合法 hex".to_string())?;
        if raw.len() < 12 + 16 {
            return Err("密文长度不足".to_string());
        }
        let key = load_or_create_key()?;
        let cipher = Aes256Gcm::new_from_slice(&key)
            .map_err(|e| format!("初始化 AES-256-GCM 失败：{e}"))?;
        let nonce = Nonce::from_slice(&raw[..12]);
        let pt = cipher
            .decrypt(nonce, &raw[12..])
            .map_err(|_| "AES-256-GCM 认证失败（密钥不符或密文被篡改）".to_string())?;
        String::from_utf8(pt).map_err(|_| "解密结果不是 UTF-8".to_string())
    }
}

#[cfg(unix)]
pub fn protect(plain: &str) -> Result<String, String> {
    if plain.is_empty() {
        return Ok(String::new());
    }
    match kf::protect(plain) {
        Ok(s) => Ok(s),
        Err(e) => {
            let msg = format!(
                "敏感配置字段加密失败（{e}），已拒绝保存，请检查 data/secret.key 所在目录的写权限"
            );
            log_issue(&msg);
            Err(msg)
        }
    }
}

#[cfg(unix)]
pub fn unprotect(stored: &str) -> String {
    if kf::is_kf(stored) {
        return match kf::unprotect(stored) {
            Ok(s) => s,
            Err(e) => {
                log_issue(&format!(
                    "配置中的加密字段无法解密（{e}），已重置为占位符，请重新填写相关口令/团体名"
                ));
                DECRYPT_FAILED.to_string()
            }
        };
    }
    if kf::is_dpapi(stored) {
        log_issue("配置中的加密字段来自 Windows DPAPI（enc:v1:），Linux 无法解密，已重置为占位符，请重新填写相关口令/团体名");
        return DECRYPT_FAILED.to_string();
    }
    stored.to_string()
}

/// 供 `#[serde(with = ...)]` 使用的加解密包装（字符串字段）。
pub mod serde_str {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &str, s: S) -> Result<S::Ok, S::Error> {
        let enc = super::protect(v).map_err(serde::ser::Error::custom)?;
        s.serialize_str(&enc)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
        let s = String::deserialize(d)?;
        Ok(super::unprotect(&s))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let c = protect("s3cret-口令").expect("加密应成功");
        assert!(c.starts_with("enc:kf:v1:"));
        assert!(!c.contains("s3cret"));
        assert_eq!(unprotect(&c), "s3cret-口令");
        assert_eq!(unprotect("plain-text"), "plain-text");
        assert_eq!(protect("").expect("空串应直接成功"), "");
        // DPAPI 密文在 Linux 上一律视为不可解
        assert_eq!(unprotect("enc:v1:aabbcc"), DECRYPT_FAILED);
        // 篡改密文
        let mut tampered = c.clone();
        let n = tampered.len();
        tampered.replace_range(n - 1..n, if &tampered[n - 1..] == "0" { "1" } else { "0" });
        assert_eq!(unprotect(&tampered), DECRYPT_FAILED);
    }
}
