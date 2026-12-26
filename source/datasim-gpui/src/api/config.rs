//! `api.json` 配置段：无头版 REST API 的监听地址、TLS 模式、证书来源与客户端鉴权。
//!
//! 落盘在 `data/config/api.json`，由 `datasim daemon` 启动时读取；MCP `get_config` /
//! `patch_config` 与 REST `/api/v1/config/api` 共用同一份配置（口令字段 `key_password`
//! 走 `core::secret`：Linux `enc:kf:v1:` / Windows `enc:v1:`，空串不加密；读取接口打码为 `***`）。

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// 默认监听地址（只监听回环：要对外提供服务需显式改 listen 并开着 TLS）
pub const DEFAULT_LISTEN: &str = "127.0.0.1:18765";
/// tls_mode 取值（`tlcp` 为国密 TLCP 双证书，见 `headless::daemon`）
pub const TLS_MODES: &[&str] = &["tls", "off", "tlcp"];
/// 服务端证书来源
pub const CERT_SOURCES: &[&str] = &["auto", "store", "file"];
/// 客户端证书鉴权
pub const CLIENT_AUTHS: &[&str] = &["none", "optional", "require"];
/// 自签证书算法
pub const SELF_SIGNED_ALGOS: &[&str] = &["ec-p256", "rsa2048", "sm2"];

/// 自签证书生成参数（`cert_source = "auto"` 时由 daemon 使用）
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(default)]
pub struct SelfSigned {
    /// `ec-p256`（默认）| `rsa2048` | `sm2`
    pub algo: String,
    /// 有效期天数（1–3650，默认 825）
    pub days: u32,
    /// 主题备用名（DNS 名或 IP）
    pub san: Vec<String>,
}

impl Default for SelfSigned {
    fn default() -> Self {
        Self {
            algo: "ec-p256".to_string(),
            days: 825,
            san: vec!["localhost".to_string(), "127.0.0.1".to_string()],
        }
    }
}

/// REST API 配置段（`data/config/api.json`）
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(default)]
pub struct ApiConfig {
    /// 监听地址，形如 `127.0.0.1:18765`
    pub listen: String,
    /// `tls`（默认）| `off` | `tlcp`
    pub tls_mode: String,
    /// `auto`（默认）| `store` | `file`
    pub cert_source: String,
    /// `store`：`data/certs/<cert_id>.crt` / `.key`
    pub cert_id: String,
    /// `store` + `tls_mode=tlcp`：加密证书条目名（缺省 `<cert_id>-enc`）
    #[serde(default)]
    pub enc_cert_id: String,
    /// `file`：证书 PEM 绝对路径（必须位于 `$DATASIM_HOME/pki` 或 `data/certs` 之内）
    pub cert_file: String,
    /// `file`：私钥 PEM 绝对路径（同上）
    pub key_file: String,
    /// `file`：可选证书链 PEM（同上）
    pub chain_file: String,
    /// 私钥口令（空串表示私钥未加密）；落盘走 `core::secret`
    #[serde(with = "crate::core::secret::serde_str")]
    pub key_password: String,
    /// `none`（默认）| `optional` | `require`
    pub client_auth: String,
    /// `client_auth != none` 时必填：客户端 CA 证书 PEM 绝对路径
    pub client_ca_file: String,
    /// 自签证书参数
    pub self_signed: SelfSigned,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            listen: DEFAULT_LISTEN.to_string(),
            tls_mode: "tls".to_string(),
            cert_source: "auto".to_string(),
            cert_id: String::new(),
            enc_cert_id: String::new(),
            cert_file: String::new(),
            key_file: String::new(),
            chain_file: String::new(),
            key_password: String::new(),
            client_auth: "none".to_string(),
            client_ca_file: String::new(),
            self_signed: SelfSigned::default(),
        }
    }
}

/// 部署根目录（其下是 `data/ logs/ run/ pki/`）。
///
/// Unix：`$DATASIM_HOME`（见 `core::util::home_root`）；Windows 桌面版没有 `home_root`，
/// 无头版在 Windows 上仅用于开发期编译校验，`DATASIM_HOME` 优先、否则退回数据根目录。
#[cfg(unix)]
pub fn home_dir() -> PathBuf {
    crate::core::util::home_root()
}

#[cfg(not(unix))]
pub fn home_dir() -> PathBuf {
    if let Ok(h) = std::env::var("DATASIM_HOME") {
        let h = h.trim();
        if !h.is_empty() {
            return PathBuf::from(h);
        }
    }
    crate::core::util::data_root()
}

/// 读取 `api` 配置段（文件不存在/损坏时按 `core::config::load` 的约定回退默认值）
pub fn load_api_config() -> ApiConfig {
    crate::core::config::load("api")
}

/// 校验 `cert_file` / `key_file` / `chain_file`：非空、绝对、无 `..`、
/// real_path 后必须位于 `$DATASIM_HOME/pki` 或 `data/certs` 之内、存在且可读。
fn check_pki_file(raw: &str, field: &str) -> Result<PathBuf, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(format!("{field} 不能为空"));
    }
    if s.contains("..") {
        return Err(format!("{field} 不能包含 ..（{s}）"));
    }
    let p = Path::new(s);
    if !p.is_absolute() {
        return Err(format!("{field} 必须是绝对路径（{s}）"));
    }
    let real = crate::core::util::real_path(p);
    let pki = crate::core::util::real_path(&home_dir().join("pki"));
    let certs = crate::core::util::real_path(&crate::core::util::data_root().join("certs"));
    if !crate::core::util::path_within(&real, &pki) && !crate::core::util::path_within(&real, &certs) {
        return Err(format!(
            "{field} 必须位于 {} 或 {} 之内（{s}）",
            pki.display(),
            certs.display()
        ));
    }
    match std::fs::File::open(&real) {
        Ok(_) => Ok(real),
        Err(e) => Err(format!("{field} 不存在或不可读（{s}）：{e}")),
    }
}

/// TLCP 加密证书条目名：`enc_cert_id` 非空用它，否则缺省 `<cert_id>-enc`
pub fn tlcp_enc_cert_id(cfg: &ApiConfig) -> String {
    let e = cfg.enc_cert_id.trim();
    if e.is_empty() {
        format!("{}-enc", cfg.cert_id.trim())
    } else {
        e.to_string()
    }
}

/// 校验 `api` 配置段；返回第一条不合法的原因（中文，可直接回给调用方）
pub fn validate_api_cfg(cfg: &ApiConfig) -> Result<(), String> {
    // 1) listen：必须是 SocketAddr（端口 0–65535，允许 `127.0.0.1:0`）
    let listen = cfg.listen.trim();
    let addr: SocketAddr = listen
        .parse()
        .map_err(|_| format!("listen 必须形如 127.0.0.1:18765（当前 {listen:?}）"))?;

    // 2) tls_mode：非回环监听不允许关闭 TLS
    let tls_mode = cfg.tls_mode.trim();
    if !TLS_MODES.contains(&tls_mode) {
        return Err(format!(
            "tls_mode 只能是 {}（当前 {tls_mode:?}）",
            TLS_MODES.join(" / ")
        ));
    }
    if !addr.ip().is_loopback() && tls_mode == "off" {
        return Err(format!(
            "非回环监听不允许关闭 TLS：listen={listen} 时 tls_mode 不能为 off"
        ));
    }

    // 3) cert_source
    let source = cfg.cert_source.trim();
    if !CERT_SOURCES.contains(&source) {
        return Err(format!(
            "cert_source 只能是 {}（当前 {source:?}）",
            CERT_SOURCES.join(" / ")
        ));
    }
    if tls_mode == "tlcp" && source == "file" {
        return Err(
            "TLCP 需 SM2 双证书：cert_source 用 auto（自签双证书）或 store（cert_id + enc_cert_id，缺省 <cert_id>-enc）"
                .to_string(),
        );
    }
    match source {
        "store" => {
            let id = cfg.cert_id.trim();
            if id.is_empty() {
                return Err("cert_source=store 时 cert_id 不能为空".to_string());
            }
            if id.contains('/') || id.contains('\\') || id.contains("..") {
                return Err(format!(
                    "cert_id 只能是证书库里的条目名（不含路径分隔符）：{id:?}"
                ));
            }
            let dir = crate::core::util::data_root().join("certs");
            for ext in ["crt", "key"] {
                let p = dir.join(format!("{id}.{ext}"));
                if !p.is_file() {
                    return Err(format!(
                        "证书库里缺少 {}（cert_id={id}，请先用 list_certs / generate_cert 确认）",
                        p.display()
                    ));
                }
            }
            if tls_mode == "tlcp" {
                let enc = tlcp_enc_cert_id(cfg);
                if enc.contains('/') || enc.contains('\\') || enc.contains("..") {
                    return Err(format!(
                        "enc_cert_id 只能是证书库里的条目名（不含路径分隔符）：{enc:?}"
                    ));
                }
                for ext in ["crt", "key"] {
                    let p = dir.join(format!("{enc}.{ext}"));
                    if !p.is_file() {
                        return Err(format!(
                            "证书库里缺少 TLCP 加密证书 {}（enc_cert_id={enc}，可用 `datasim cert generate --algo sm2 --dual-cert` 生成 SM2 双证书）",
                            p.display()
                        ));
                    }
                }
            }
        }
        "file" => {
            check_pki_file(&cfg.cert_file, "cert_file")?;
            check_pki_file(&cfg.key_file, "key_file")?;
            if !cfg.chain_file.trim().is_empty() {
                check_pki_file(&cfg.chain_file, "chain_file")?;
            }
        }
        // auto：由 daemon 生成自签证书，无外部文件约束
        _ => {}
    }

    // 4) client_auth
    let client_auth = cfg.client_auth.trim();
    if !CLIENT_AUTHS.contains(&client_auth) {
        return Err(format!(
            "client_auth 只能是 {}（当前 {client_auth:?}）",
            CLIENT_AUTHS.join(" / ")
        ));
    }
    if client_auth != "none" {
        let f = cfg.client_ca_file.trim();
        if f.is_empty() {
            return Err(format!("client_auth={client_auth} 时 client_ca_file 不能为空"));
        }
        if f.contains("..") {
            return Err(format!("client_ca_file 不能包含 ..（{f}）"));
        }
        let p = Path::new(f);
        if !p.is_absolute() {
            return Err(format!("client_ca_file 必须是绝对路径（{f}）"));
        }
        if !p.is_file() {
            return Err(format!("client_ca_file 不存在：{f}"));
        }
    }

    // 5) self_signed
    let ss = &cfg.self_signed;
    let algo = ss.algo.trim();
    if !SELF_SIGNED_ALGOS.contains(&algo) {
        return Err(format!(
            "self_signed.algo 只能是 {}（当前 {algo:?}）",
            SELF_SIGNED_ALGOS.join(" / ")
        ));
    }
    if ss.days < 1 || ss.days > 3650 {
        return Err(format!(
            "self_signed.days 必须在 1–3650 之间（当前 {}）",
            ss.days
        ));
    }
    for (i, san) in ss.san.iter().enumerate() {
        if san.trim().is_empty() {
            return Err(format!("self_signed.san[{i}] 不能为空"));
        }
    }
    Ok(())
}

/// 把 `cert_source` 解析成具体的（证书, 私钥, 可选证书链）文件路径，供 daemon 起 TLS 用。
///
/// - `store` → `data/certs/<cert_id>.crt` / `.key`；
/// - `file` → 配置里的三个绝对路径（`chain_file` 为空时第三项为 `None`）；
/// - `auto` → `Ok(None)`（由调用方生成自签证书并自行存放）。
pub fn resolve_cert_files(cfg: &ApiConfig) -> Result<Option<(PathBuf, PathBuf, Option<PathBuf>)>, String> {
    match cfg.cert_source.trim() {
        "store" => {
            let id = cfg.cert_id.trim();
            let dir = crate::core::util::data_root().join("certs");
            Ok(Some((
                dir.join(format!("{id}.crt")),
                dir.join(format!("{id}.key")),
                None,
            )))
        }
        "file" => {
            let cert = PathBuf::from(cfg.cert_file.trim());
            let key = PathBuf::from(cfg.key_file.trim());
            let chain = {
                let c = cfg.chain_file.trim();
                if c.is_empty() {
                    None
                } else {
                    Some(PathBuf::from(c))
                }
            };
            Ok(Some((cert, key, chain)))
        }
        _ => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid() {
        let cfg = ApiConfig::default();
        assert_eq!(cfg.listen, "127.0.0.1:18765");
        assert_eq!(cfg.tls_mode, "tls");
        assert_eq!(cfg.cert_source, "auto");
        assert_eq!(cfg.client_auth, "none");
        assert_eq!(cfg.self_signed.algo, "ec-p256");
        assert_eq!(cfg.self_signed.days, 825);
        assert!(validate_api_cfg(&cfg).is_ok(), "{:?}", validate_api_cfg(&cfg));
    }

    #[test]
    fn listen_and_tls_mode_rules() {
        let mut cfg = ApiConfig::default();
        cfg.listen = "not-an-addr".into();
        let e = validate_api_cfg(&cfg).unwrap_err();
        assert!(e.contains("listen 必须形如 127.0.0.1:18765"), "{e}");

        // 允许端口 0
        cfg.listen = "127.0.0.1:0".into();
        assert!(validate_api_cfg(&cfg).is_ok());

        // 端口越界
        cfg.listen = "127.0.0.1:70000".into();
        assert!(validate_api_cfg(&cfg).is_err());

        // 非回环 + off → 拒绝
        cfg.listen = "0.0.0.0:18765".into();
        cfg.tls_mode = "off".into();
        let e = validate_api_cfg(&cfg).unwrap_err();
        assert!(e.contains("非回环监听不允许关闭 TLS"), "{e}");

        // 非回环 + tls → 允许
        cfg.tls_mode = "tls".into();
        assert!(validate_api_cfg(&cfg).is_ok());

        cfg.tls_mode = "weird".into();
        assert!(validate_api_cfg(&cfg).is_err());
    }

    #[test]
    fn store_and_client_auth_rules() {
        let mut cfg = ApiConfig::default();
        cfg.cert_source = "store".into();
        assert!(validate_api_cfg(&cfg).is_err(), "cert_id 为空应报错");
        cfg.cert_id = "no-such-cert-xyz".into();
        assert!(validate_api_cfg(&cfg).is_err(), "文件不存在应报错");
        cfg.cert_id = "../etc/passwd".into();
        assert!(validate_api_cfg(&cfg).is_err(), "路径分隔符应报错");

        let mut cfg = ApiConfig::default();
        cfg.client_auth = "require".into();
        assert!(validate_api_cfg(&cfg).is_err(), "client_ca_file 为空应报错");
        cfg.client_ca_file = "relative/ca.pem".into();
        assert!(validate_api_cfg(&cfg).is_err(), "相对路径应报错");
        cfg.client_ca_file = "/tmp/../etc/ca.pem".into();
        assert!(validate_api_cfg(&cfg).is_err(), ".. 应报错");
        cfg.client_auth = "bogus".into();
        assert!(validate_api_cfg(&cfg).is_err());
    }

    #[test]
    fn file_source_must_stay_inside_pki_dirs() {
        let mut cfg = ApiConfig::default();
        cfg.cert_source = "file".into();
        cfg.cert_file = "/etc/passwd".into();
        cfg.key_file = "/etc/shadow".into();
        assert!(validate_api_cfg(&cfg).is_err());
        cfg.cert_file = "relative.pem".into();
        assert!(validate_api_cfg(&cfg).is_err());
    }

    #[test]
    fn tlcp_requires_auto_or_store_dual_certs() {
        let mut cfg = ApiConfig::default();
        cfg.tls_mode = "tlcp".into();
        cfg.cert_source = "auto".into();
        assert!(validate_api_cfg(&cfg).is_ok(), "{:?}", validate_api_cfg(&cfg));

        cfg.cert_source = "file".into();
        let e = validate_api_cfg(&cfg).unwrap_err();
        assert!(e.contains("TLCP 需 SM2 双证书"), "{e}");

        // store 缺 cert_id / 缺文件仍沿用原有校验
        cfg.cert_source = "store".into();
        cfg.cert_id = String::new();
        assert!(validate_api_cfg(&cfg).is_err());

        // tlcp_enc_cert_id 缺省 = <cert_id>-enc
        cfg.cert_id = "demo".into();
        cfg.enc_cert_id = String::new();
        assert_eq!(tlcp_enc_cert_id(&cfg), "demo-enc");
        cfg.enc_cert_id = "custom-enc".into();
        assert_eq!(tlcp_enc_cert_id(&cfg), "custom-enc");
    }

    #[test]
    fn self_signed_rules() {
        let mut cfg = ApiConfig::default();
        cfg.self_signed.algo = "rsa1024".into();
        assert!(validate_api_cfg(&cfg).is_err());
        cfg.self_signed.algo = "rsa2048".into();
        cfg.self_signed.days = 0;
        assert!(validate_api_cfg(&cfg).is_err());
        cfg.self_signed.days = 3651;
        assert!(validate_api_cfg(&cfg).is_err());
        cfg.self_signed.days = 3650;
        cfg.self_signed.san = vec!["localhost".into(), "  ".into()];
        assert!(validate_api_cfg(&cfg).is_err());
    }
}
