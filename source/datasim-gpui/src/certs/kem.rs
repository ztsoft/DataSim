//! PQC 密钥交换：ML-KEM 密钥对生成与封装/解封装自检。
//!
//! ML-KEM 是 **KEM**（Key Encapsulation Mechanism），不能用于签发 X.509 证书
//! ——`openssl req -x509 -newkey mlkem768` 与 `req -new -key kem.key` 都会报
//! `operation not supported for this keytype`（需要签名，而 KEM 没有签名原语）。
//!
//! 它的用途是**密钥交换**：一方用公钥封装出密文 + 共享密钥，另一方用私钥解封装
//! 得到同一把共享密钥。TLS 1.3 的 `X25519MLKEM768`、`curveSM2MLKEM768` 就是这种用法。
//!
//! 本模块给的是「可带走的试验材料」：一对密钥 + 一次自检，供对端设备/系统联调。

use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};

use super::{engine, gen};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KemAlgo {
    MlKem512,
    MlKem768,
    MlKem1024,
}

impl KemAlgo {
    pub const ALL: &'static [KemAlgo] = &[KemAlgo::MlKem512, KemAlgo::MlKem768, KemAlgo::MlKem1024];

    pub fn label(&self) -> &'static str {
        match self {
            KemAlgo::MlKem512 => "ML-KEM-512",
            KemAlgo::MlKem768 => "ML-KEM-768（推荐）",
            KemAlgo::MlKem1024 => "ML-KEM-1024",
        }
    }

    fn openssl_name(&self) -> &'static str {
        match self {
            KemAlgo::MlKem512 => "mlkem512",
            KemAlgo::MlKem768 => "mlkem768",
            KemAlgo::MlKem1024 => "mlkem1024",
        }
    }

    /// 公钥长度（FIPS 203）
    pub fn pk_bytes(&self) -> u32 {
        match self {
            KemAlgo::MlKem512 => 800,
            KemAlgo::MlKem768 => 1184,
            KemAlgo::MlKem1024 => 1568,
        }
    }

    /// 密文长度（FIPS 203）
    pub fn ct_bytes(&self) -> u32 {
        match self {
            KemAlgo::MlKem512 => 768,
            KemAlgo::MlKem768 => 1088,
            KemAlgo::MlKem1024 => 1568,
        }
    }

    /// 共享密钥长度（FIPS 203 统一 32 字节）
    pub fn secret_bytes(&self) -> u32 {
        32
    }
}

#[allow(dead_code)]
pub struct KemOutput {
    /// 产物目录 `data/keys/<name>/`
    pub dir: PathBuf,
    pub key_path: PathBuf,
    pub pub_path: PathBuf,
    pub ct_path: PathBuf,
    pub ct_len: usize,
    pub secret_len: usize,
    pub log: String,
}

/// 生成密钥对并跑一遍封装/解封装自检。
///
/// `name` 会做文件名净化（只保留字母数字与 `-`/`_`），避免路径穿越。
pub fn generate(algo: KemAlgo, name: &str, engine_path: Option<&Path>) -> Result<KemOutput> {
    let eng = engine::resolve(engine_path).ok_or_else(|| {
        anyhow!(
            "未找到可用的证书生成引擎。请安装 Tongsuo 8.5+ 或 OpenSSL 3.5+，\
             或在上方手动指定可执行文件路径。"
        )
    })?;
    if !engine::supports_pqc(&eng) {
        bail!(
            "当前引擎 {} 不支持后量子算法，需要 Tongsuo 8.5+ 或 OpenSSL 3.5+",
            eng.version
        );
    }
    let openssl = eng.path.clone();

    let safe: String = name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    if safe.is_empty() {
        bail!("请填写名称（仅支持字母、数字、- 和 _）");
    }
    let dir = crate::core::util::data_root().join("keys").join(&safe);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).with_context(|| format!("创建目录失败: {}", dir.display()))?;

    let key_path = dir.join(format!("{safe}.key"));
    let pub_path = dir.join(format!("{safe}.pub"));
    let ct_path = dir.join("ciphertext.bin");
    let s1 = dir.join(".secret1.bin");
    let s2 = dir.join(".secret2.bin");

    let p = |x: &Path| x.display().to_string();
    let mut log = String::new();

    // 1) 生成 ML-KEM 私钥（PKCS#8）
    log.push_str(&gen::run(
        &openssl,
        &[
            "genpkey".into(),
            "-algorithm".into(),
            algo.openssl_name().into(),
            "-out".into(),
            p(&key_path),
        ],
    )?);

    // 2) 导出公钥
    log.push_str(&gen::run(
        &openssl,
        &[
            "pkey".into(),
            "-in".into(),
            p(&key_path),
            "-pubout".into(),
            "-out".into(),
            p(&pub_path),
        ],
    )?);

    // 3) 封装：用公钥生成密文 + 共享密钥
    log.push_str(&gen::run(
        &openssl,
        &[
            "pkeyutl".into(),
            "-encap".into(),
            "-inkey".into(),
            p(&pub_path),
            "-pubin".into(),
            "-secret".into(),
            p(&s1),
            "-out".into(),
            p(&ct_path),
        ],
    )?);

    // 4) 解封装：用私钥还原共享密钥
    log.push_str(&gen::run(
        &openssl,
        &[
            "pkeyutl".into(),
            "-decap".into(),
            "-inkey".into(),
            p(&key_path),
            "-in".into(),
            p(&ct_path),
            "-secret".into(),
            p(&s2),
        ],
    )?);

    let ct_len = std::fs::metadata(&ct_path).map(|m| m.len() as usize).unwrap_or(0);
    let secret_len = std::fs::metadata(&s2).map(|m| m.len() as usize).unwrap_or(0);

    // 5) 自检：两侧共享密钥必须逐字节相同
    let a = std::fs::read(&s1).context("读取共享密钥失败")?;
    let b = std::fs::read(&s2).context("读取解封装结果失败")?;
    let same = a == b;
    let _ = std::fs::remove_file(&s1);
    let _ = std::fs::remove_file(&s2);
    if !same {
        bail!(
            "自检失败：封装与解封装得到的共享密钥不一致（密文 {} 字节）",
            ct_len
        );
    }

    // 长度与 FIPS 203 的期望值对一下，防止引擎实现走偏
    if ct_len as u32 != algo.ct_bytes() {
        log.push_str(&format!(
            "注意：密文长度 {} 与 FIPS 203 期望 {} 不一致\n",
            ct_len,
            algo.ct_bytes()
        ));
    }

    Ok(KemOutput {
        dir,
        key_path,
        pub_path,
        ct_path,
        ct_len,
        secret_len,
        log,
    })
}
