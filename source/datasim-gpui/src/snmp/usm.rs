//! SNMPv3 USM（User-based Security Model）实现。
//!
//! 覆盖 RFC 3414（MD5/SHA-1 + DES）与 RFC 7860（SHA-2 系列）、RFC 3826（AES-128/192/256）。
//! 主要能力：口令派生密钥、密钥本地化、消息认证（HMAC）、报文加解密。

use aes::cipher::{AsyncStreamCipher, KeyIvInit};
use anyhow::{bail, Result};
use cbc::cipher::{block_padding::NoPadding, BlockDecryptMut, BlockEncryptMut};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Digest;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthProto {
    Md5,
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

impl AuthProto {
    pub const ALL: &'static [AuthProto] = &[
        AuthProto::Md5,
        AuthProto::Sha1,
        AuthProto::Sha224,
        AuthProto::Sha256,
        AuthProto::Sha384,
        AuthProto::Sha512,
    ];

    pub fn label(&self) -> &'static str {
        match self {
            AuthProto::Md5 => "HMAC-MD5-96",
            AuthProto::Sha1 => "HMAC-SHA1-96",
            AuthProto::Sha224 => "HMAC-SHA224-128",
            AuthProto::Sha256 => "HMAC-SHA256-192",
            AuthProto::Sha384 => "HMAC-SHA384-256",
            AuthProto::Sha512 => "HMAC-SHA512-384",
        }
    }

    /// 认证参数截断长度（RFC 3414 / RFC 7860）
    pub fn mac_len(&self) -> usize {
        match self {
            AuthProto::Md5 | AuthProto::Sha1 => 12,
            AuthProto::Sha224 => 16,
            AuthProto::Sha256 => 24,
            AuthProto::Sha384 => 32,
            AuthProto::Sha512 => 48,
        }
    }

    fn hash(&self, data: &[u8]) -> Vec<u8> {
        match self {
            AuthProto::Md5 => md5::Md5::digest(data).to_vec(),
            AuthProto::Sha1 => sha1::Sha1::digest(data).to_vec(),
            AuthProto::Sha224 => sha2::Sha224::digest(data).to_vec(),
            AuthProto::Sha256 => sha2::Sha256::digest(data).to_vec(),
            AuthProto::Sha384 => sha2::Sha384::digest(data).to_vec(),
            AuthProto::Sha512 => sha2::Sha512::digest(data).to_vec(),
        }
    }

    /// 完整 HMAC（未截断）
    fn hmac(&self, key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
        macro_rules! do_hmac {
            ($t:ty) => {{
                let mut mac = Hmac::<$t>::new_from_slice(key)
                    .map_err(|e| anyhow::anyhow!("HMAC 初始化失败: {e}"))?;
                mac.update(data);
                mac.finalize().into_bytes().to_vec()
            }};
        }
        Ok(match self {
            AuthProto::Md5 => do_hmac!(md5::Md5),
            AuthProto::Sha1 => do_hmac!(sha1::Sha1),
            AuthProto::Sha224 => do_hmac!(sha2::Sha224),
            AuthProto::Sha256 => do_hmac!(sha2::Sha256),
            AuthProto::Sha384 => do_hmac!(sha2::Sha384),
            AuthProto::Sha512 => do_hmac!(sha2::Sha512),
        })
    }

    /// 计算消息认证参数（截断后的 HMAC）
    pub fn auth_param(&self, localized_key: &[u8], message: &[u8]) -> Result<Vec<u8>> {
        let mac = self.hmac(localized_key, message)?;
        Ok(mac[..self.mac_len().min(mac.len())].to_vec())
    }
}

/// 常量时间字节比较：用于 community、SNMPv3 HMAC 等秘密值的校验。
///
/// 长度不同直接返回 false（长度本身不是秘密），长度相同时遍历全部字节后再判定，
/// 避免因前缀匹配长度不同而提前返回造成计时侧信道。
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    std::hint::black_box(diff) == 0
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PrivProto {
    None,
    Des,
    Aes128,
    Aes192,
    Aes256,
}

impl PrivProto {
    pub const ALL: &'static [PrivProto] = &[
        PrivProto::None,
        PrivProto::Des,
        PrivProto::Aes128,
        PrivProto::Aes192,
        PrivProto::Aes256,
    ];

    pub fn label(&self) -> &'static str {
        match self {
            PrivProto::None => "不加密",
            PrivProto::Des => "DES-CBC",
            PrivProto::Aes128 => "AES-128-CFB",
            PrivProto::Aes192 => "AES-192-CFB",
            PrivProto::Aes256 => "AES-256-CFB",
        }
    }

    pub fn needs_key(&self) -> bool {
        !matches!(self, PrivProto::None)
    }

    /// 隐私参数（salt）长度
    pub fn priv_param_len(&self) -> usize {
        match self {
            PrivProto::None => 0,
            PrivProto::Des => 8,
            _ => 8,
        }
    }
}

/// 口令 → 密钥（RFC 3414 A.2.1）：把口令重复到 1MB 再哈希。
/// 口令长度必须 ≥ 8（RFC 3414 要求；空口令不再静默变成全零密钥，而是报错）。
pub fn password_to_key(proto: AuthProto, password: &str) -> Result<Vec<u8>> {
    const ONE_MB: usize = 1_048_576;
    let pass = password.as_bytes();
    if pass.len() < 8 {
        bail!("SNMPv3 口令长度至少 8 个字符（RFC 3414）");
    }
    let mut buf: Vec<u8> = Vec::with_capacity(ONE_MB + pass.len());
    while buf.len() < ONE_MB {
        buf.extend_from_slice(pass);
    }
    buf.truncate(ONE_MB);
    Ok(proto.hash(&buf))
}

/// 密钥本地化（RFC 3414 A.2.2）：H(Ku || engineID || Ku)
pub fn localize_key(proto: AuthProto, ku: &[u8], engine_id: &[u8]) -> Vec<u8> {
    let mut data = Vec::with_capacity(ku.len() * 2 + engine_id.len());
    data.extend_from_slice(ku);
    data.extend_from_slice(engine_id);
    data.extend_from_slice(ku);
    proto.hash(&data)
}

/// AES-192/256 的密钥扩展（业界通用做法：重复哈希原始本地化密钥）
fn extend_key(proto: AuthProto, k: &[u8], target: usize) -> Vec<u8> {
    if k.len() >= target {
        return k[..target].to_vec();
    }
    let mut out = k.to_vec();
    while out.len() < target {
        out.extend_from_slice(&proto.hash(k));
    }
    out.truncate(target);
    out
}

/// 加密：返回（密文, 隐私参数）
pub fn encrypt(
    priv_proto: PrivProto,
    auth_proto: AuthProto,
    priv_key: &[u8],
    boots: u32,
    time: u32,
    salt: u64,
    plaintext: &[u8],
) -> Result<(Vec<u8>, Vec<u8>)> {
    match priv_proto {
        PrivProto::None => Ok((plaintext.to_vec(), Vec::new())),
        PrivProto::Des => {
            if priv_key.len() < 16 {
                bail!("DES 需要 16 字节本地化密钥");
            }
            let des_key = &priv_key[0..8];
            let pre_iv = &priv_key[8..16];
            // salt = boots(4) || counter(4)
            let mut salt_bytes = Vec::with_capacity(8);
            salt_bytes.extend_from_slice(&boots.to_be_bytes());
            salt_bytes.extend_from_slice(&(salt as u32).to_be_bytes());
            let mut iv = [0u8; 8];
            for i in 0..8 {
                iv[i] = pre_iv[i] ^ salt_bytes[i];
            }
            // 补零到 8 字节倍数
            let mut data = plaintext.to_vec();
            while data.len() % 8 != 0 {
                data.push(0);
            }
            let ct = cbc::Encryptor::<des::Des>::new(des_key.into(), (&iv).into())
                .encrypt_padded_vec_mut::<NoPadding>(&data);
            Ok((ct, salt_bytes))
        }
        PrivProto::Aes128 | PrivProto::Aes192 | PrivProto::Aes256 => {
            let key_len = match priv_proto {
                PrivProto::Aes128 => 16,
                PrivProto::Aes192 => 24,
                PrivProto::Aes256 => 32,
                _ => unreachable!(),
            };
            if priv_key.len() < 16 {
                bail!("AES 需要至少 16 字节本地化密钥");
            }
            let key = extend_key(auth_proto, priv_key, key_len);
            let salt_bytes = salt.to_be_bytes();
            let mut iv = [0u8; 16];
            iv[0..4].copy_from_slice(&boots.to_be_bytes());
            iv[4..8].copy_from_slice(&time.to_be_bytes());
            iv[8..16].copy_from_slice(&salt_bytes);

            let mut buf = plaintext.to_vec();
            match priv_proto {
                PrivProto::Aes128 => {
                    cfb_mode::Encryptor::<aes::Aes128>::new(key.as_slice().into(), (&iv).into())
                        .encrypt(&mut buf)
                }
                PrivProto::Aes192 => {
                    cfb_mode::Encryptor::<aes::Aes192>::new(key.as_slice().into(), (&iv).into())
                        .encrypt(&mut buf)
                }
                _ => cfb_mode::Encryptor::<aes::Aes256>::new(key.as_slice().into(), (&iv).into())
                    .encrypt(&mut buf),
            };
            Ok((buf, salt_bytes.to_vec()))
        }
    }
}

/// 解密
pub fn decrypt(
    priv_proto: PrivProto,
    auth_proto: AuthProto,
    priv_key: &[u8],
    boots: u32,
    time: u32,
    priv_params: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    match priv_proto {
        PrivProto::None => Ok(ciphertext.to_vec()),
        PrivProto::Des => {
            if priv_key.len() < 16 || priv_params.len() != 8 {
                bail!("DES 参数长度错误");
            }
            let des_key = &priv_key[0..8];
            let pre_iv = &priv_key[8..16];
            let mut iv = [0u8; 8];
            for i in 0..8 {
                iv[i] = pre_iv[i] ^ priv_params[i];
            }
            if ciphertext.len() % 8 != 0 {
                bail!("DES 密文长度非法");
            }
            let pt = cbc::Decryptor::<des::Des>::new(des_key.into(), (&iv).into())
                .decrypt_padded_vec_mut::<NoPadding>(ciphertext)
                .map_err(|e| anyhow::anyhow!("DES 解密失败: {e}"))?;
            Ok(pt)
        }
        PrivProto::Aes128 | PrivProto::Aes192 | PrivProto::Aes256 => {
            let key_len = match priv_proto {
                PrivProto::Aes128 => 16,
                PrivProto::Aes192 => 24,
                PrivProto::Aes256 => 32,
                _ => unreachable!(),
            };
            if priv_key.len() < 16 || priv_params.len() != 8 {
                bail!("AES 参数长度错误");
            }
            let key = extend_key(auth_proto, priv_key, key_len);
            let mut iv = [0u8; 16];
            iv[0..4].copy_from_slice(&boots.to_be_bytes());
            iv[4..8].copy_from_slice(&time.to_be_bytes());
            iv[8..16].copy_from_slice(priv_params);

            let mut buf = ciphertext.to_vec();
            match priv_proto {
                PrivProto::Aes128 => {
                    cfb_mode::Decryptor::<aes::Aes128>::new(key.as_slice().into(), (&iv).into())
                        .decrypt(&mut buf)
                }
                PrivProto::Aes192 => {
                    cfb_mode::Decryptor::<aes::Aes192>::new(key.as_slice().into(), (&iv).into())
                        .decrypt(&mut buf)
                }
                _ => cfb_mode::Decryptor::<aes::Aes256>::new(key.as_slice().into(), (&iv).into())
                    .decrypt(&mut buf),
            };
            Ok(buf)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::constant_time_eq;

    #[test]
    fn constant_time_eq_identical_and_different() {
        assert!(constant_time_eq(b"public", b"public"));
        assert!(constant_time_eq(b"", b""));
        assert!(!constant_time_eq(b"public", b"privat"));
        assert!(!constant_time_eq(b"public", b"Public"));
        assert!(!constant_time_eq(b"0123456789abcdef", b"0123456789abcdee"));
        assert!(!constant_time_eq(b"0123456789abcdef", b"X123456789abcdef"));
    }

    #[test]
    fn constant_time_eq_handles_nul_bytes() {
        assert!(constant_time_eq(b"abc\0def", b"abc\0def"));
        assert!(!constant_time_eq(b"abc\0def", b"abc\0deg"));
        assert!(!constant_time_eq(b"abc\0def", b"abc\0de\0"));
        assert!(!constant_time_eq(b"abc\0def", b"abcXdef"));
        // NUL 不能被当作 C 字符串结束符截断比较
        assert!(!constant_time_eq(b"abc\0def", b"abc\0"));
    }

    #[test]
    fn constant_time_eq_rejects_length_mismatch() {
        assert!(!constant_time_eq(b"public", b"public\0"));
        assert!(!constant_time_eq(b"public\0", b"public"));
        assert!(!constant_time_eq(b"", b"\0"));
        assert!(!constant_time_eq(b"abc", b""));
        assert!(!constant_time_eq(&[0u8; 12], &[0u8; 24]));
    }
}
