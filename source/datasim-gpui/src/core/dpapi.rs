//! Windows DPAPI 加解密（当前用户作用域），用于敏感配置字段落盘加密。
//!
//! 加密结果以 `enc:v1:<hex>` 字符串保存；读取时若不以该前缀开头则原样返回
//! （兼容旧版明文配置）。
//!
//! 跨平台入口是 `crate::core::secret`：Windows 转调本模块（DPAPI），Linux/Unix 用
//! keyfile + AES-256-GCM（`enc:kf:v1:`）。本模块非 Windows 下没有 DPAPI：`protect` 对非空
//! 明文返回错误（fail-closed），`unprotect` 仅为兼容保留原文透传桩；业务代码一律走 `core::secret`。
//!
//! 加密失败时绝不回退为明文：`protect` 返回错误，由配置序列化层中止保存并上报。

#[cfg(windows)]
const PREFIX: &str = "enc:v1:";

/// 非 Windows 无 DPAPI：非空明文拒绝加密（fail-closed）；空串沿用不加密约定
#[cfg(not(windows))]
pub fn protect(plain: &str) -> Result<String, String> {
    if plain.is_empty() {
        Ok(String::new())
    } else {
        Err("敏感配置字段加密失败（DPAPI 仅在 Windows 可用），已拒绝保存".to_string())
    }
}

/// 加密一段文本；空串不处理（避免空串被加密后仍显示为非空）。
/// 失败时返回错误（fail-closed），绝不返回明文让调用方落盘。
#[cfg(windows)]
pub fn protect(plain: &str) -> Result<String, String> {
    let res = protect_sealed(plain, protect_raw);
    if let Err(e) = &res {
        log_dpapi_issue(e);
    }
    res
}

/// 可注入加密实现的 fail-closed 核心逻辑（便于单测模拟 DPAPI 不可用）。
#[cfg(windows)]
fn protect_sealed<F>(plain: &str, seal: F) -> Result<String, String>
where
    F: FnOnce(&[u8]) -> Option<Vec<u8>>,
{
    if plain.is_empty() {
        return Ok(String::new());
    }
    match seal(plain.as_bytes()) {
        Some(cipher) => Ok(format!("{PREFIX}{}", hex(&cipher))),
        None => Err("敏感配置字段加密失败（DPAPI 不可用），已拒绝保存；请检查当前 Windows 用户环境".to_string()),
    }
}

/// 解密失败时的占位值：绝不把 `enc:v1:` 密文当作真实口令/团体名继续参与比较或密钥派生。
/// 占位值带着非 ASCII 且带 `!` 前缀，既不会与任何真实的 SNMP 团体名/口令相同，界面上也能一眼看出异常。
pub const DECRYPT_FAILED: &str = "!解密失败-请重新填写!";

/// 解密一段文本；没有 `enc:v1:` 前缀（旧明文）时原样返回；带前缀但解密失败（如换了 Windows 用户/机器）
/// 时写一条错误日志并返回 [`DECRYPT_FAILED`] 占位值，由用户重新填写。
#[cfg(not(windows))]
pub fn unprotect(stored: &str) -> String {
    stored.to_string()
}

#[cfg(windows)]
pub fn unprotect(stored: &str) -> String {
    let Some(hexpart) = stored.strip_prefix(PREFIX) else {
        return stored.to_string();
    };
    match from_hex(hexpart).and_then(|b| unprotect_raw(&b)) {
        Some(plain) => String::from_utf8_lossy(&plain).to_string(),
        None => {
            log_dpapi_issue("配置中的加密字段无法解密（可能更换了 Windows 用户或机器），已重置为占位符，请在界面重新填写相关口令/团体名");
            DECRYPT_FAILED.to_string()
        }
    }
}

/// 同一类问题只写一条错误日志，避免加载多个配置段时刷屏
#[cfg(windows)]
fn log_dpapi_issue(msg: &str) {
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
fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

#[cfg(windows)]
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

#[cfg(windows)]
mod ffi {
    use std::ffi::c_void;

    #[repr(C)]
    pub struct DataBlob {
        pub cb_data: u32,
        pub pb_data: *mut u8,
    }

    #[link(name = "crypt32")]
    extern "system" {
        pub fn CryptProtectData(
            p_data_in: *const DataBlob,
            sz_data_descr: *const u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *const c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;
        pub fn CryptUnprotectData(
            p_data_in: *const DataBlob,
            ppsz_data_descr: *mut *mut u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *const c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        pub fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    }
}

#[cfg(windows)]
const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;

#[cfg(windows)]
fn protect_raw(plain: &[u8]) -> Option<Vec<u8>> {
    unsafe {
        let mut input = plain.to_vec();
        let in_blob = ffi::DataBlob {
            cb_data: input.len() as u32,
            pb_data: input.as_mut_ptr(),
        };
        let mut out_blob = ffi::DataBlob {
            cb_data: 0,
            pb_data: std::ptr::null_mut(),
        };
        let ok = ffi::CryptProtectData(
            &in_blob,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        );
        if ok == 0 || out_blob.pb_data.is_null() {
            return None;
        }
        let v = std::slice::from_raw_parts(out_blob.pb_data, out_blob.cb_data as usize).to_vec();
        ffi::LocalFree(out_blob.pb_data as *mut std::ffi::c_void);
        Some(v)
    }
}

#[cfg(windows)]
fn unprotect_raw(cipher: &[u8]) -> Option<Vec<u8>> {
    unsafe {
        let mut input = cipher.to_vec();
        let in_blob = ffi::DataBlob {
            cb_data: input.len() as u32,
            pb_data: input.as_mut_ptr(),
        };
        let mut out_blob = ffi::DataBlob {
            cb_data: 0,
            pb_data: std::ptr::null_mut(),
        };
        let ok = ffi::CryptUnprotectData(
            &in_blob,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        );
        if ok == 0 || out_blob.pb_data.is_null() {
            return None;
        }
        let v = std::slice::from_raw_parts(out_blob.pb_data, out_blob.cb_data as usize).to_vec();
        ffi::LocalFree(out_blob.pb_data as *mut std::ffi::c_void);
        Some(v)
    }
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

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let c = protect("s3cret-口令").expect("DPAPI 加密失败");
        assert!(c.starts_with("enc:v1:"));
        assert!(!c.contains("s3cret"));
        assert_eq!(unprotect(&c), "s3cret-口令");
        assert_eq!(unprotect("plain-text"), "plain-text");
        assert_eq!(protect("").expect("空串不应调用 DPAPI"), "");
        assert_eq!(unprotect("enc:v1:zzzz"), DECRYPT_FAILED);
    }

    #[test]
    fn protect_sealed_formats_ciphertext() {
        let c = protect_sealed("abc", |bytes| {
            assert_eq!(bytes, b"abc");
            Some(vec![0xde, 0xad, 0xbe, 0xef])
        })
        .expect("加密回调成功时应返回密文");
        assert_eq!(c, "enc:v1:deadbeef");
    }

    #[test]
    fn protect_sealed_fails_closed_without_leaking_plaintext() {
        let err = protect_sealed("super-secret-口令", |_| None)
            .expect_err("加密回调失败时必须返回错误");
        assert!(err.contains("DPAPI"), "错误信息应说明原因: {err}");
        assert!(err.contains("拒绝保存"), "错误信息应说明拒绝保存: {err}");
        assert!(!err.contains("super-secret"), "错误信息不得包含明文: {err}");
    }

    #[test]
    fn protect_sealed_skips_empty_plaintext() {
        assert_eq!(protect_sealed("", |_| None).expect("空串应直接成功"), "");
    }
}
