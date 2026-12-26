//! 证书与密钥生成（调用 openssl 3.x，支持国密 SM2/SM3）。
//!
//! 说明：X.509 证书只能承载**非对称**公钥。SM4/AES 属对称算法，
//! 无法放入证书，因此这里单独提供对称测试密钥的生成。

use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};

use super::engine;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Digest {
    Sha256,
    Sha384,
    Sha512,
}

impl Digest {
    pub const ALL: &'static [Digest] = &[Digest::Sha256, Digest::Sha384, Digest::Sha512];
    pub fn label(&self) -> &'static str {
        match self {
            Digest::Sha256 => "SHA-256",
            Digest::Sha384 => "SHA-384",
            Digest::Sha512 => "SHA-512",
        }
    }
    fn flag(&self) -> &'static str {
        match self {
            Digest::Sha256 => "-sha256",
            Digest::Sha384 => "-sha384",
            Digest::Sha512 => "-sha512",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EcCurve {
    P256,
    P384,
    P521,
}

impl EcCurve {
    pub const ALL: &'static [EcCurve] = &[EcCurve::P256, EcCurve::P384, EcCurve::P521];
    pub fn label(&self) -> &'static str {
        match self {
            EcCurve::P256 => "P-256 (secp256r1)",
            EcCurve::P384 => "P-384 (secp384r1)",
            EcCurve::P521 => "P-521 (secp521r1)",
        }
    }
    fn openssl_name(&self) -> &'static str {
        match self {
            EcCurve::P256 => "P-256",
            EcCurve::P384 => "P-384",
            EcCurve::P521 => "P-521",
        }
    }
}

/// SLH-DSA（FIPS 205）参数集：哈希函数 × 安全级别 × 速度取舍。
///
/// 名字里 `s` = small/slow（签名短、签得慢），`f` = fast（签名长、签得快）。
/// openssl 的算法名必须带连字符：`slh-dsa-sha2-128s`；
/// 写成 `slhdsa-sha2-128f` 会报 `unsupported`。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(non_camel_case_types)]
pub enum SlhVariant {
    Sha2_128s,
    Sha2_128f,
    Sha2_192s,
    Sha2_192f,
    Sha2_256s,
    Sha2_256f,
    Shake_128s,
    Shake_128f,
    Shake_192s,
    Shake_192f,
    Shake_256s,
    Shake_256f,
}

impl SlhVariant {
    pub const ALL: &'static [SlhVariant] = &[
        SlhVariant::Sha2_128s,
        SlhVariant::Sha2_128f,
        SlhVariant::Sha2_192s,
        SlhVariant::Sha2_192f,
        SlhVariant::Sha2_256s,
        SlhVariant::Sha2_256f,
        SlhVariant::Shake_128s,
        SlhVariant::Shake_128f,
        SlhVariant::Shake_192s,
        SlhVariant::Shake_192f,
        SlhVariant::Shake_256s,
        SlhVariant::Shake_256f,
    ];

    pub fn label(&self) -> &'static str {
        match self {
            SlhVariant::Sha2_128s => "SLH-DSA-SHA2-128s",
            SlhVariant::Sha2_128f => "SLH-DSA-SHA2-128f",
            SlhVariant::Sha2_192s => "SLH-DSA-SHA2-192s",
            SlhVariant::Sha2_192f => "SLH-DSA-SHA2-192f",
            SlhVariant::Sha2_256s => "SLH-DSA-SHA2-256s",
            SlhVariant::Sha2_256f => "SLH-DSA-SHA2-256f",
            SlhVariant::Shake_128s => "SLH-DSA-SHAKE-128s",
            SlhVariant::Shake_128f => "SLH-DSA-SHAKE-128f",
            SlhVariant::Shake_192s => "SLH-DSA-SHAKE-192s",
            SlhVariant::Shake_192f => "SLH-DSA-SHAKE-192f",
            SlhVariant::Shake_256s => "SLH-DSA-SHAKE-256s",
            SlhVariant::Shake_256f => "SLH-DSA-SHAKE-256f",
        }
    }

    fn openssl_name(&self) -> &'static str {
        match self {
            SlhVariant::Sha2_128s => "slh-dsa-sha2-128s",
            SlhVariant::Sha2_128f => "slh-dsa-sha2-128f",
            SlhVariant::Sha2_192s => "slh-dsa-sha2-192s",
            SlhVariant::Sha2_192f => "slh-dsa-sha2-192f",
            SlhVariant::Sha2_256s => "slh-dsa-sha2-256s",
            SlhVariant::Sha2_256f => "slh-dsa-sha2-256f",
            SlhVariant::Shake_128s => "slh-dsa-shake-128s",
            SlhVariant::Shake_128f => "slh-dsa-shake-128f",
            SlhVariant::Shake_192s => "slh-dsa-shake-192s",
            SlhVariant::Shake_192f => "slh-dsa-shake-192f",
            SlhVariant::Shake_256s => "slh-dsa-shake-256s",
            SlhVariant::Shake_256f => "slh-dsa-shake-256f",
        }
    }

    /// 签名长度（字节，FIPS 205 附录），用来提示证书体积
    pub fn sig_bytes(&self) -> u32 {
        match self {
            SlhVariant::Sha2_128s | SlhVariant::Shake_128s => 7856,
            SlhVariant::Sha2_128f | SlhVariant::Shake_128f => 17088,
            SlhVariant::Sha2_192s | SlhVariant::Shake_192s => 16224,
            SlhVariant::Sha2_192f | SlhVariant::Shake_192f => 35664,
            SlhVariant::Sha2_256s | SlhVariant::Shake_256s => 29792,
            SlhVariant::Sha2_256f | SlhVariant::Shake_256f => 49856,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum GenAlgo {
    Rsa { bits: u32, digest: Digest },
    Ec { curve: EcCurve, digest: Digest },
    Ed25519,
    /// 国密 SM2 签名 + SM3 摘要
    Sm2,
    /// 后量子签名：ML-DSA（FIPS 204，格基），level = 44 / 65 / 87
    MlDsa { level: u8 },
    /// 后量子签名：SLH-DSA（FIPS 205，哈希签名）
    SlhDsa { variant: SlhVariant },
}

impl GenAlgo {
    pub fn label(&self) -> String {
        match self {
            GenAlgo::Rsa { bits, digest } => format!("RSA-{bits} / {}", digest.label()),
            GenAlgo::Ec { curve, digest } => format!("EC {} / {}", curve.label(), digest.label()),
            GenAlgo::Ed25519 => "Ed25519".to_string(),
            GenAlgo::Sm2 => "SM2 / SM3（国密）".to_string(),
            GenAlgo::MlDsa { level } => format!("ML-DSA-{level}（后量子）"),
            GenAlgo::SlhDsa { variant } => format!("{}（后量子）", variant.label()),
        }
    }

    /// 是否为后量子算法（需要 OpenSSL 3.5+，铜锁不支持）
    pub fn is_pqc(&self) -> bool {
        matches!(self, GenAlgo::MlDsa { .. } | GenAlgo::SlhDsa { .. })
    }
}

/// 证书用途（国密双证书：签名证书 / 加密证书）
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyPurpose {
    Signing,
    Encipher,
}

impl KeyPurpose {
    pub fn label(&self) -> &'static str {
        match self {
            KeyPurpose::Signing => "签名证书",
            KeyPurpose::Encipher => "加密证书",
        }
    }
    fn key_usage(&self) -> &'static str {
        match self {
            KeyPurpose::Signing => "critical,digitalSignature,nonRepudiation",
            KeyPurpose::Encipher => "critical,keyEncipherment,dataEncipherment,keyAgreement",
        }
    }
}

#[derive(Clone, Debug)]
pub struct GenRequest {
    pub name: String,
    pub algo: GenAlgo,
    pub cn: String,
    pub org: String,
    pub ou: String,
    pub country: String,
    pub state: String,
    pub locality: String,
    /// 逗号或分号分隔的 DNS 名称
    pub san_dns: String,
    /// 逗号或分号分隔的 IP 地址
    pub san_ip: String,
    pub days: u32,
    pub is_ca: bool,
    /// 是否同时生成对称密钥（AES/SM4）
    pub sym_algo: Option<SymAlgo>,
    /// 是否把对称密钥写入证书扩展（非标准，测试用途）
    pub embed_sym: bool,
    /// 是否导出 PKCS#12（私钥由对称算法加密保护）
    pub export_p12: bool,
    pub p12_cipher: P12Cipher,
    pub p12_password: String,
    /// 指定生成引擎（None 表示自动探测，铜锁优先）
    pub engine_path: Option<PathBuf>,
    /// 生成国密双证书（签名 + 加密两张，仅 SM2 有效）
    pub dual_cert: bool,
    /// 单张证书的用途（由 dual_cert 流程内部设置）
    pub purpose: Option<KeyPurpose>,
}

impl Default for GenRequest {
    fn default() -> Self {
        Self {
            name: "gen-cert".into(),
            algo: GenAlgo::Rsa {
                bits: 2048,
                digest: Digest::Sha256,
            },
            cn: "datasim-test".into(),
            org: "DataSim".into(),
            ou: String::new(),
            country: "CN".into(),
            state: String::new(),
            locality: String::new(),
            san_dns: "localhost".into(),
            san_ip: "127.0.0.1".into(),
            days: 365,
            is_ca: false,
            sym_algo: None,
            embed_sym: false,
            export_p12: false,
            p12_cipher: P12Cipher::Aes256,
            p12_password: String::new(),
            engine_path: None,
            dual_cert: false,
            purpose: None,
        }
    }
}

/// PKCS#12 私钥保护算法（对称加密）
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum P12Cipher {
    Aes128,
    Aes256,
    Sm4,
}

impl P12Cipher {
    pub const ALL: &'static [P12Cipher] = &[P12Cipher::Aes256, P12Cipher::Aes128, P12Cipher::Sm4];
    pub fn label(&self) -> &'static str {
        match self {
            P12Cipher::Aes128 => "AES-128-CBC",
            P12Cipher::Aes256 => "AES-256-CBC",
            P12Cipher::Sm4 => "SM4-CBC（国密）",
        }
    }
    fn openssl_name(&self) -> &'static str {
        match self {
            P12Cipher::Aes128 => "AES-128-CBC",
            P12Cipher::Aes256 => "AES-256-CBC",
            P12Cipher::Sm4 => "SM4-CBC",
        }
    }
}

pub struct GenOutput {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    /// 同时生成的对称密钥（原始字节）
    pub sym_key: Option<Vec<u8>>,
    /// 导出的 PKCS#12 路径
    pub p12_path: Option<PathBuf>,
    /// 非致命警告（如 p12 导出失败）
    pub warnings: Vec<String>,
    pub log: String,
    /// 实际使用的引擎描述
    pub engine: String,
    /// 双证书模式下的附加证书（加密证书）
    pub extra_certs: Vec<(KeyPurpose, PathBuf, PathBuf)>,
    /// 需要调用方额外清理的临时目录
    pub extra_cleanup: Vec<PathBuf>,
}

/// 探测可用引擎（铜锁优先），返回可执行文件路径
#[allow(dead_code)]
pub fn locate_openssl() -> Option<PathBuf> {
    engine::resolve(None).map(|e| e.path)
}

/// 引擎版本描述（如 "铜锁 Tongsuo（国密） · Tongsuo 8.4.0"）
#[allow(dead_code)]
pub fn openssl_version() -> Option<String> {
    engine::resolve(None)
        .map(|e| format!("{} · {}", e.kind.label(), e.version))
}

/// 子进程超时上限：证书生成（RSA-4096 / SLH-DSA 等）最长约几十秒，给 120 秒
const RUN_TIMEOUT_SECS: u64 = 120;

/// 参数脱敏：`-passout` / `-passin` 的下一项替换为 `***`，并把任何 `pass:` 值掩码；
/// 错误消息里只使用脱敏后的参数串，避免口令进入界面状态 / MCP 结果 / 日志。
fn redact_args(args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    let mut mask_next = false;
    for a in args {
        if mask_next {
            out.push("***".to_string());
            mask_next = false;
            continue;
        }
        let lower = a.to_ascii_lowercase();
        if lower == "-passout" || lower == "-passin" {
            out.push(a.clone());
            mask_next = true;
            continue;
        }
        if lower.starts_with("pass:") || lower.starts_with("pass=") {
            out.push("pass:***".to_string());
            continue;
        }
        out.push(a.clone());
    }
    out
}

pub(super) fn run(openssl: &Path, args: &[String]) -> Result<String> {
    run_input(openssl, args, None)
}

/// 执行 openssl 子进程；`stdin_data` 用于 `-passout stdin` 方式传口令（不进命令行）
fn run_input(openssl: &Path, args: &[String], stdin_data: Option<&str>) -> Result<String> {
    // 隐藏窗口：证书生成由界面触发，不能闪黑窗
    let mut cmd = crate::core::proc::hidden(openssl);
    // 自编译的铜锁把 OPENSSLDIR 烤成编译时的 --prefix（例如 D:/tmp/tongsuo/install-ntls/ssl），
    // 分发到 tools\tongsuo 后该路径不存在，会报 "Can't open .../openssl.cnf"。
    // 这里按 <exe>\..\ssl\openssl.cnf 的布局显式指定。
    if let Some(base) = openssl.parent().and_then(|p| p.parent()) {
        let conf = base.join("ssl").join("openssl.cnf");
        if conf.is_file() {
            cmd.env("OPENSSL_CONF", &conf);
        }
    }
    cmd.args(args);
    let timeout = std::time::Duration::from_secs(RUN_TIMEOUT_SECS);
    let out = crate::core::proc::output_with_timeout_input(
        &mut cmd,
        timeout,
        stdin_data.map(|s| s.as_bytes()),
    )
    .with_context(|| format!("无法执行 {}", openssl.display()))?;
    let Some(out) = out else {
        bail!(
            "openssl 执行超时（{RUN_TIMEOUT_SECS} 秒）已终止（参数 {}）",
            redact_args(args).join(" ")
        );
    };
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    if !out.status.success() {
        bail!(
            "openssl 执行失败（参数 {}）：\n{}",
            redact_args(args).join(" "),
            if stderr.trim().is_empty() { &stdout } else { &stderr }
        );
    }
    Ok(format!("{}\n{}", stdout, stderr))
}

fn build_subject(req: &GenRequest) -> Result<String> {
    let fields = [
        ("CN", req.cn.trim()),
        ("O", req.org.trim()),
        ("OU", req.ou.trim()),
        ("C", req.country.trim()),
        ("ST", req.state.trim()),
        ("L", req.locality.trim()),
    ];
    let mut s = String::new();
    for (k, v) in fields {
        if v.is_empty() {
            continue;
        }
        if v.contains('/') || v.contains('\n') {
            bail!("主题字段 {k} 不能包含 '/' 或换行");
        }
        s.push_str(&format!("/{k}={v}"));
    }
    if s.is_empty() {
        bail!("至少需要填写 CN（通用名称）");
    }
    Ok(s)
}

fn build_san(dns: &str, ip: &str) -> Option<String> {
    let mut items: Vec<String> = Vec::new();
    for d in dns.split([',', ';', ' ']).map(|s| s.trim()).filter(|s| !s.is_empty()) {
        items.push(format!("DNS:{d}"));
    }
    for i in ip.split([',', ';', ' ']).map(|s| s.trim()).filter(|s| !s.is_empty()) {
        items.push(format!("IP:{i}"));
    }
    if items.is_empty() {
        None
    } else {
        Some(items.join(","))
    }
}

/// 生成证书（双证书模式下自动生成签名与加密两张）
pub fn generate(req: &GenRequest) -> Result<GenOutput> {
    // 口令经 `-passout stdin` 传递时 openssl 只读取第一行：含换行的口令会被静默截断，导致产物与回报口令不一致
    if req.p12_password.contains('\n') || req.p12_password.contains('\r') {
        bail!("PKCS#12 口令不能包含换行符（openssl 从标准输入只读取第一行，换行会导致口令不一致）");
    }
    if req.dual_cert {
        if !matches!(req.algo, GenAlgo::Sm2) {
            bail!("国密双证书仅支持 SM2 算法");
        }
        // 签名证书
        let mut r_sign = req.clone();
        r_sign.dual_cert = false;
        r_sign.purpose = Some(KeyPurpose::Signing);
        let sign = generate_single(&r_sign)?;

        // 加密证书（失败时把签名证书的临时目录也清掉）
        let mut r_enc = req.clone();
        r_enc.dual_cert = false;
        r_enc.purpose = Some(KeyPurpose::Encipher);
        let enc = match generate_single(&r_enc) {
            Ok(v) => v,
            Err(e) => {
                if let Some(d) = sign.cert_path.parent() {
                    let _ = std::fs::remove_dir_all(d);
                }
                return Err(e);
            }
        };

        let mut out = sign;
        out.extra_certs = vec![(
            KeyPurpose::Encipher,
            enc.cert_path.clone(),
            enc.key_path.clone(),
        )];
        // 加密证书的临时目录需要保留到调用方复制完成，这里不清理；
        // 由调用方在入库后统一清理（见 extra_cleanup）
        out.extra_cleanup.push(
            enc.cert_path
                .parent()
                .map(|p| p.to_path_buf())
                .unwrap_or_default(),
        );
        out.warnings.extend(enc.warnings);
        return Ok(out);
    }
    generate_single(req)
}

/// 生成单张自签名证书 + 私钥；失败或 panic 时清理临时目录（避免未加密私钥残留在 %TEMP%）。
/// 用 DropGuard 做 RAII 清理：成功路径由调用方持有 `cert_path`（存放在该临时目录）继续使用，故成功时 disarm。
fn generate_single(req: &GenRequest) -> Result<GenOutput> {
    // RAII：无论返回 Err 还是 panic unwind，都清理本轮创建的临时目录（避免未加密私钥残留在 %TEMP%）；
    // 成功时 disarm —— 目录里的 cert/key 还要交给调用方入库，由调用方在完成后清理。
    let holder: std::rc::Rc<std::cell::RefCell<Option<std::path::PathBuf>>> =
        std::rc::Rc::new(std::cell::RefCell::new(None));
    let h = holder.clone();
    let guard = crate::core::task::DropGuard::new(move || {
        if let Some(d) = h.borrow_mut().take() {
            let _ = std::fs::remove_dir_all(&d);
        }
    });
    let res = generate_single_inner(req, &holder);
    if res.is_ok() {
        let _ = holder.borrow_mut().take();
        guard.disarm();
    }
    res
}

fn generate_single_inner(
    req: &GenRequest,
    created_tmp: &std::cell::RefCell<Option<std::path::PathBuf>>,
) -> Result<GenOutput> {
    let eng = engine::resolve(req.engine_path.as_deref()).ok_or_else(|| {
        anyhow!(
            "未找到可用的证书生成引擎。请安装铜锁 Tongsuo 或 OpenSSL 3.x，\
             或在上方手动指定可执行文件路径。"
        )
    })?;
    let openssl = eng.path.clone();

    let tmp = std::env::temp_dir().join(format!("datasim-gen-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&tmp).context("创建临时目录失败")?;
    // Linux：临时目录含未加密私钥，仅属主可进入（0700）
    #[cfg(unix)]
    crate::core::util::restrict_dir_0700(&tmp);
    *created_tmp.borrow_mut() = Some(tmp.clone());
    let key_path = tmp.join("key.pem");
    let cert_path = tmp.join("cert.pem");

    let subj = build_subject(req)?;
    let days = req.days.clamp(1, 36500).to_string();

    let san = build_san(&req.san_dns, &req.san_ip);
    // 对称密钥：一次生成，既写扩展又返回给调用方
    let sym_key: Option<Vec<u8>> = req.sym_algo.map(generate_symmetric);
    let embed = if req.embed_sym { sym_key.as_deref() } else { None };
    let ext_args = build_ext_args(
        san.as_deref(),
        req.is_ca,
        embed,
        req.purpose.map(|p| p.key_usage()),
    );

    let mut log = String::new();

    match &req.algo {
        GenAlgo::Sm2 => {
            // 1) 生成 SM2 私钥
            let args: Vec<String> = vec![
                "genpkey".into(),
                "-algorithm".into(),
                "SM2".into(),
                "-out".into(),
                key_path.display().to_string(),
            ];
            log.push_str(&run(&openssl, &args)?);

            // 2) 自签，摘要固定 SM3
            let mut args: Vec<String> = vec![
                "req".into(),
                "-x509".into(),
                "-new".into(),
                "-key".into(),
                key_path.display().to_string(),
                "-sm3".into(),
                "-out".into(),
                cert_path.display().to_string(),
                "-days".into(),
                days,
                "-subj".into(),
                subj,
            ];
            args.extend(ext_args.clone());
            log.push_str(&run(&openssl, &args)?);
        }
        GenAlgo::Rsa { bits, digest } => {
            let mut args: Vec<String> = vec![
                "req".into(),
                "-x509".into(),
                "-newkey".into(),
                format!("rsa:{bits}"),
                "-nodes".into(),
                "-keyout".into(),
                key_path.display().to_string(),
                "-out".into(),
                cert_path.display().to_string(),
                "-days".into(),
                days,
                "-subj".into(),
                subj,
                digest.flag().into(),
            ];
            args.extend(ext_args.clone());
            log.push_str(&run(&openssl, &args)?);
        }
        GenAlgo::Ec { curve, digest } => {
            let mut args: Vec<String> = vec![
                "req".into(),
                "-x509".into(),
                "-newkey".into(),
                "ec".into(),
                "-pkeyopt".into(),
                format!("ec_paramgen_curve:{}", curve.openssl_name()),
                "-nodes".into(),
                "-keyout".into(),
                key_path.display().to_string(),
                "-out".into(),
                cert_path.display().to_string(),
                "-days".into(),
                days,
                "-subj".into(),
                subj,
                digest.flag().into(),
            ];
            args.extend(ext_args.clone());
            log.push_str(&run(&openssl, &args)?);
        }
        GenAlgo::Ed25519 => {
            let mut args: Vec<String> = vec![
                "req".into(),
                "-x509".into(),
                "-newkey".into(),
                "ed25519".into(),
                "-nodes".into(),
                "-keyout".into(),
                key_path.display().to_string(),
                "-out".into(),
                cert_path.display().to_string(),
                "-days".into(),
                days,
                "-subj".into(),
                subj,
            ];
            args.extend(ext_args.clone());
            log.push_str(&run(&openssl, &args)?);
        }
        // 后量子签名：签名器内部已固定哈希（ML-DSA 用 SHAKE，SLH-DSA 按参数集），
        // 不能也不该再传 -sha256
        GenAlgo::MlDsa { level } => {
            let mut args: Vec<String> = vec![
                "req".into(),
                "-x509".into(),
                "-newkey".into(),
                format!("mldsa{level}"),
                "-nodes".into(),
                "-keyout".into(),
                key_path.display().to_string(),
                "-out".into(),
                cert_path.display().to_string(),
                "-days".into(),
                days,
                "-subj".into(),
                subj,
            ];
            args.extend(ext_args.clone());
            log.push_str(&run(&openssl, &args)?);
        }
        GenAlgo::SlhDsa { variant } => {
            let mut args: Vec<String> = vec![
                "req".into(),
                "-x509".into(),
                "-newkey".into(),
                variant.openssl_name().into(),
                "-nodes".into(),
                "-keyout".into(),
                key_path.display().to_string(),
                "-out".into(),
                cert_path.display().to_string(),
                "-days".into(),
                days,
                "-subj".into(),
                subj,
            ];
            args.extend(ext_args.clone());
            log.push_str(&run(&openssl, &args)?);
        }
    }

    if !cert_path.is_file() || !key_path.is_file() {
        bail!("openssl 未生成预期文件，请检查是否支持该算法");
    }

    // 导出 PKCS#12：私钥由对称算法加密保护
    let mut p12_path = None;
    let mut warnings = Vec::new();
    if req.export_p12 {
        if req.p12_password.trim().is_empty() {
            warnings.push("未设置 PKCS#12 口令，已跳过导出".to_string());
        } else {
            let out_p12 = tmp.join("bundle.p12");
            let args: Vec<String> = vec![
                "pkcs12".into(),
                "-export".into(),
                "-inkey".into(),
                key_path.display().to_string(),
                "-in".into(),
                cert_path.display().to_string(),
                "-out".into(),
                out_p12.display().to_string(),
                // 口令走 stdin（openssl 的 `-passout stdin`），不出现在命令行里
                "-passout".into(),
                "stdin".into(),
                "-keypbe".into(),
                req.p12_cipher.openssl_name().into(),
                "-certpbe".into(),
                req.p12_cipher.openssl_name().into(),
            ];
            match run_input(&openssl, &args, Some(&req.p12_password)) {
                Ok(l) => {
                    log.push_str(&l);
                    if out_p12.is_file() {
                        p12_path = Some(out_p12);
                    }
                }
                Err(e) => warnings.push(format!("PKCS#12 导出失败：{e}")),
            }
        }
    }

    Ok(GenOutput {
        cert_path,
        key_path,
        sym_key,
        p12_path,
        warnings,
        log,
        engine: format!("{} · {}", eng.kind.label(), eng.version),
        extra_certs: Vec::new(),
        extra_cleanup: Vec::new(),
    })
}

/// 把 SAN / 基本约束 / 密钥用法转成 -addext 参数
fn build_ext_args(
    san: Option<&str>,
    is_ca: bool,
    embed_sym: Option<&[u8]>,
    key_usage: Option<&str>,
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if let Some(s) = san {
        out.push("-addext".to_string());
        out.push(format!("subjectAltName={s}"));
    }
    out.push("-addext".to_string());
    out.push(format!(
        "basicConstraints=critical,CA:{}",
        if is_ca { "TRUE" } else { "FALSE" }
    ));
    out.push("-addext".to_string());
    out.push(match key_usage {
        Some(k) => format!("keyUsage={k}"),
        None => {
            if is_ca {
                "keyUsage=critical,keyCertSign,cRLSign,digitalSignature".to_string()
            } else {
                "keyUsage=critical,digitalSignature,keyEncipherment".to_string()
            }
        }
    });
    if !is_ca {
        out.push("-addext".to_string());
        out.push("extendedKeyUsage=serverAuth,clientAuth".to_string());
    }
    // 对称密钥以 OCTET STRING 形式写入私有扩展（非标准，仅供测试）
    if let Some(k) = embed_sym {
        out.push("-addext".to_string());
        out.push(format!(
            "{OID_SYM_KEY}=DER:{}",
            octet_string_der_hex(k)
        ));
    }
    out
}

/// 私有扩展 OID：内嵌对称密钥
pub const OID_SYM_KEY: &str = "1.3.6.1.4.1.99999.1.100";

/// 构造 OCTET STRING 的 DER 十六进制串（openssl -addext 的 DER: 语法）
fn octet_string_der_hex(data: &[u8]) -> String {
    let mut parts: Vec<String> = vec!["04".to_string()];
    let len = data.len();
    if len < 0x80 {
        parts.push(format!("{len:02X}"));
    } else {
        parts.push("81".to_string());
        parts.push(format!("{len:02X}"));
    }
    for b in data {
        parts.push(format!("{b:02X}"));
    }
    parts.join(":")
}

// ---------------- 对称密钥 ----------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SymAlgo {
    Aes128,
    Aes192,
    Aes256,
    Sm4,
}

impl SymAlgo {
    pub const ALL: &'static [SymAlgo] = &[SymAlgo::Aes128, SymAlgo::Aes192, SymAlgo::Aes256, SymAlgo::Sm4];
    pub fn label(&self) -> &'static str {
        match self {
            SymAlgo::Aes128 => "AES-128",
            SymAlgo::Aes192 => "AES-192",
            SymAlgo::Aes256 => "AES-256",
            SymAlgo::Sm4 => "SM4-128（国密）",
        }
    }
    pub fn key_len(&self) -> usize {
        match self {
            SymAlgo::Aes128 | SymAlgo::Sm4 => 16,
            SymAlgo::Aes192 => 24,
            SymAlgo::Aes256 => 32,
        }
    }
}

/// 生成对称密钥（仅用于测试对称加密，不能写入 X.509 证书）
pub fn generate_symmetric(algo: SymAlgo) -> Vec<u8> {
    use rand::RngCore;
    let mut buf = vec![0u8; algo.key_len()];
    rand::thread_rng().fill_bytes(&mut buf);
    buf
}

pub fn hex_encode(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02X}")).collect()
}

/// 启动时清理历史遗留的证书生成临时目录（`%TEMP%\datasim-gen-*`）：
/// 只清理超过 1 小时未改动的目录，避免误删同时运行的其它实例正在使用的目录。
pub fn cleanup_stale_tmp() {
    let dir = std::env::temp_dir();
    let Ok(rd) = std::fs::read_dir(&dir) else {
        return;
    };
    let now = std::time::SystemTime::now();
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if !name.starts_with("datasim-gen-") {
            continue;
        }
        let p = e.path();
        if !p.is_dir() {
            continue;
        }
        let old = e
            .metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| now.duration_since(t).ok())
            .map(|d| d.as_secs() > 3600)
            .unwrap_or(false);
        if old {
            let _ = std::fs::remove_dir_all(&p);
        }
    }
}
