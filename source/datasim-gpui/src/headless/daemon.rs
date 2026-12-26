//! `datasim daemon`：常驻 REST API 服务端（HTTPS / HTTP + Bearer Token），以及 `datasim api …` 运维子命令。
//!
//! - 前台 `datasim daemon [--foreground]`（systemd 用）；后台 `--detach` 重新拉起自身并等 `run/daemon.json` 就绪；
//! - 单实例：`run/datasim.lock`（flock LOCK_EX|LOCK_NB），抢不到锁时读 `run/datasim.pid` 报「已有 daemon 在运行」；
//! - 访问令牌：`--token` > `DATASIM_API_TOKEN` > `run/api_token`（不存在则生成 32 字节随机 hex，0600）；
//! - TLS：`cert_source=auto` 用 `$HOME/pki/api-server.{crt,key}`（缺失则调 openssl / 铜锁自签，引擎缺失直接报错不降级），
//!   `store` / `file` 读已有 PEM；`SIGHUP` 热重载证书与 mTLS 配置（失败保留旧材料）；`tls_mode=off` 仅回环可用（除非 `--allow-remote`）；
//! - TLCP（国密）：`tls_mode=tlcp` 用 `gm_tlcp::TlcpAcceptor` + SM2 双证书（`cert_source=auto` 自签
//!   `pki/api-server{,-enc}.{crt,key}`，或 `store` 的 `cert_id` + `enc_cert_id`（缺省 `<cert_id>-enc`）；
//!   `client_auth != none` 时 `client_ca_file` 作为客户端证书锚点）；`daemon.json` 仍以 sign 证书为信任锚；
//! - mTLS：`client_auth=optional|require` 在 Linux 上用 OpenSSL `SslAcceptor` 校验客户端证书（信任锚 = `client_ca_file`），
//!   握手阶段校验失败直接断开；客户端证书 CN 写入访问日志（`{client}[cn=…]`）；非 unix 平台告警降级为 none；
//! - `run/daemon.json` 字段：`{pid, version, url, listen, tls:{mode, certFile, spkiSha256}, tokenFile}`（0600，tmp+rename）。
//!
//! 平台差异（flock / kill / SIGHUP / 文件权限）全部 `#[cfg(unix)]` 门控，Windows 上只做编译校验。

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use chrono::Local;
use sha2::{Digest, Sha256};

use crate::api::client::{daemon_info_path, ApiClient, DaemonInfo, DaemonTls};
use crate::api::config::{
    home_dir, load_api_config, resolve_cert_files, tlcp_enc_cert_id, validate_api_cfg, ApiConfig,
    DEFAULT_LISTEN,
};
use crate::api::server::ServerState;
use crate::certs::gen::{Digest as GenDigest, EcCurve, GenAlgo, GenRequest, KeyPurpose};
use crate::core::logbus::{bus, Level};
use crate::headless::local::EngineHost;

/// 握手超时：明文打 TLS 端口 / 客户端不完成握手时不长期占着任务
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
/// `--detach` 等 `run/daemon.json` 就绪的上限
const DETACH_WAIT: Duration = Duration::from_secs(6);

// ---------------------------------------------------------------------------
// 路径与权限
// ---------------------------------------------------------------------------

fn run_dir() -> PathBuf {
    home_dir().join("run")
}
fn pki_dir() -> PathBuf {
    home_dir().join("pki")
}
fn logs_dir() -> PathBuf {
    home_dir().join("logs")
}
fn daemon_log() -> PathBuf {
    logs_dir().join("daemon.log")
}
fn pid_file() -> PathBuf {
    run_dir().join("datasim.pid")
}
fn lock_file() -> PathBuf {
    run_dir().join("datasim.lock")
}
fn token_file_path() -> PathBuf {
    run_dir().join("api_token")
}

/// 收紧权限（unix：设成指定 mode；其它平台无操作）
#[cfg(unix)]
fn set_mode(p: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode));
}

#[cfg(not(unix))]
fn set_mode(_p: &Path, _mode: u32) {}

// ---------------------------------------------------------------------------
// 入口：`datasim daemon …`
// ---------------------------------------------------------------------------

#[derive(Default)]
struct RunOpts {
    foreground: bool,
    detach: bool,
    listen: Option<String>,
    token: Option<String>,
    allow_remote: bool,
    tls: Option<String>,
    tls_cert_id: Option<String>,
    tls_cert: Option<String>,
    tls_key: Option<String>,
}

const RUN_USAGE: &str = "用法：datasim daemon [--foreground] [--detach] [--listen ADDR] [--token TOKEN] [--allow-remote] [--tls tls|off|tlcp] [--tls-cert-id ID | --tls-cert FILE --tls-key FILE]";

fn split_opt(a: &str) -> (&str, Option<&str>) {
    if a.starts_with("--") {
        if let Some((k, v)) = a.split_once('=') {
            return (k, Some(v));
        }
    }
    (a, None)
}

fn opt_val(
    args: &[String],
    i: &mut usize,
    key: &str,
    inline: Option<&str>,
) -> Result<String, String> {
    if let Some(v) = inline {
        *i += 1;
        return Ok(v.to_string());
    }
    match args.get(*i + 1) {
        Some(v) => {
            *i += 2;
            Ok(v.clone())
        }
        None => Err(format!("{key} 缺少参数值")),
    }
}

fn parse_run_opts(args: &[String]) -> Result<RunOpts, String> {
    let mut o = RunOpts::default();
    let mut i = 0;
    while i < args.len() {
        let (key, inline) = split_opt(&args[i]);
        match key {
            "--foreground" => {
                o.foreground = true;
                i += 1;
            }
            "--detach" => {
                o.detach = true;
                i += 1;
            }
            "--allow-remote" => {
                o.allow_remote = true;
                i += 1;
            }
            "--listen" => o.listen = Some(opt_val(args, &mut i, key, inline)?),
            "--token" => o.token = Some(opt_val(args, &mut i, key, inline)?),
            "--tls" => o.tls = Some(opt_val(args, &mut i, key, inline)?),
            "--tls-cert-id" => o.tls_cert_id = Some(opt_val(args, &mut i, key, inline)?),
            "--tls-cert" => o.tls_cert = Some(opt_val(args, &mut i, key, inline)?),
            "--tls-key" => o.tls_key = Some(opt_val(args, &mut i, key, inline)?),
            other => {
                return Err(format!(
                    "未知选项：{other}\n{RUN_USAGE}"
                ))
            }
        }
    }
    if o.tls_cert.is_some() != o.tls_key.is_some() {
        return Err("--tls-cert 与 --tls-key 必须同时给出".to_string());
    }
    if o.tls_cert_id.is_some() && o.tls_cert.is_some() {
        return Err("--tls-cert-id 与 --tls-cert/--tls-key 不能同时给出".to_string());
    }
    Ok(o)
}

/// 有效配置 = `api.json`（`load_api_config`）叠加 CLI 覆盖与环境变量
fn effective_config(o: &RunOpts) -> ApiConfig {
    let mut cfg = load_api_config();
    // listen：--listen > DATASIM_LISTEN > api.json > DEFAULT_LISTEN
    if let Some(l) = o.listen.as_ref() {
        cfg.listen = l.clone();
    } else if let Ok(l) = std::env::var("DATASIM_LISTEN") {
        let l = l.trim();
        if !l.is_empty() {
            cfg.listen = l.to_string();
        }
    }
    if cfg.listen.trim().is_empty() {
        cfg.listen = DEFAULT_LISTEN.to_string();
    }
    // tls_mode：--tls > api.json > tls
    if let Some(t) = o.tls.as_ref() {
        cfg.tls_mode = t.clone();
    }
    if cfg.tls_mode.trim().is_empty() {
        cfg.tls_mode = "tls".to_string();
    }
    // 证书来源覆盖（相对路径按当前目录转绝对，便于 validate 的 pki 目录约束检查）
    if let (Some(c), Some(k)) = (o.tls_cert.as_ref(), o.tls_key.as_ref()) {
        cfg.cert_source = "file".to_string();
        cfg.cert_file = abs_path(c);
        cfg.key_file = abs_path(k);
    }
    if let Some(id) = o.tls_cert_id.as_ref() {
        cfg.cert_source = "store".to_string();
        cfg.cert_id = id.clone();
    }
    cfg
}

/// `datasim daemon …` 入口：返回进程退出码
pub fn run(args: &[String]) -> i32 {
    let o = match parse_run_opts(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("datasim daemon：{e}");
            return 2;
        }
    };
    if o.detach && o.foreground {
        eprintln!("--detach 与 --foreground 不能同时给出");
        return 2;
    }
    let cfg = effective_config(&o);
    if let Err(e) = validate_api_cfg(&cfg) {
        eprintln!("配置不合法：{e}");
        return 2;
    }
    if o.detach {
        detach(args)
    } else {
        foreground(cfg, &o)
    }
}

// ---------------------------------------------------------------------------
// --detach：重新拉起自身（--foreground），等 run/daemon.json 就绪
// ---------------------------------------------------------------------------

fn detach(args: &[String]) -> i32 {
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("无法确定当前可执行文件路径：{e}");
            return 1;
        }
    };
    let mut child_args: Vec<String> = vec!["daemon".to_string(), "--foreground".to_string()];
    for a in args {
        if a == "--detach" {
            continue;
        }
        child_args.push(a.clone());
    }
    let log_path = daemon_log();
    if let Some(d) = log_path.parent() {
        if let Err(e) = std::fs::create_dir_all(d) {
            eprintln!("无法创建日志目录 {}：{e}", d.display());
            return 1;
        }
    }
    let logf = match std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
    {
        Ok(f) => f,
        Err(e) => {
            eprintln!("无法打开日志文件 {}：{e}", log_path.display());
            return 1;
        }
    };
    let logf_err = match logf.try_clone() {
        Ok(f) => f,
        Err(e) => {
            eprintln!("无法复制日志文件句柄 {}：{e}", log_path.display());
            return 1;
        }
    };
    let mut cmd = std::process::Command::new(&exe);
    cmd.args(&child_args);
    cmd.stdin(std::process::Stdio::null());
    cmd.stdout(std::process::Stdio::from(logf));
    cmd.stderr(std::process::Stdio::from(logf_err));
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("拉起后台 daemon 失败：{e}");
            return 1;
        }
    };
    let child_pid = child.id();
    let deadline = Instant::now() + DETACH_WAIT;
    loop {
        if let Ok(info) = ApiClient::daemon_info() {
            if info.pid == child_pid {
                println!(
                    "datasim daemon 已在后台启动：{}（pid {}）",
                    info.url, info.pid
                );
                if info.token_file.is_empty() {
                    println!("Token：由 --token / DATASIM_API_TOKEN 提供（未落盘）");
                } else {
                    println!("Token 文件：{}", info.token_file);
                }
                return 0;
            }
        }
        if let Ok(Some(st)) = child.try_wait() {
            eprintln!(
                "后台 daemon 启动失败（进程已退出：{st}），请查看日志 {}",
                log_path.display()
            );
            return 1;
        }
        if Instant::now() >= deadline {
            eprintln!(
                "等待后台 daemon 就绪超时（{} 秒），请查看日志 {}",
                DETACH_WAIT.as_secs(),
                log_path.display()
            );
            return 1;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

// ---------------------------------------------------------------------------
// 单实例锁 / pid 文件 / 令牌
// ---------------------------------------------------------------------------

#[cfg_attr(not(unix), allow(dead_code))]
enum LockError {
    Busy,
    Io(String),
}

#[cfg(unix)]
fn acquire_lock(path: &Path) -> Result<std::fs::File, LockError> {
    use std::os::unix::io::AsRawFd;
    let f = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .open(path)
        .map_err(|e| LockError::Io(format!("{}：{e}", path.display())))?;
    // File 由调用方持有到 daemon 退出（进程结束内核自动释放）
    let rc = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        Ok(f)
    } else {
        Err(LockError::Busy)
    }
}

#[cfg(not(unix))]
fn acquire_lock(path: &Path) -> Result<std::fs::File, LockError> {
    std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .open(path)
        .map_err(|e| LockError::Io(format!("{}：{e}", path.display())))
}

/// `run/datasim.pid` 与 `run/daemon.json` 的 RAII 清理（异常返回也不留脏文件）
struct RunFiles;

impl RunFiles {
    fn write_pid() -> Result<Self, String> {
        let p = pid_file();
        std::fs::write(&p, std::process::id().to_string())
            .map_err(|e| format!("写入 {} 失败：{e}", p.display()))?;
        set_mode(&p, 0o600);
        Ok(RunFiles)
    }
}

impl Drop for RunFiles {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(pid_file());
        let _ = std::fs::remove_file(daemon_info_path());
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

/// 把令牌写进 `run/api_token`（0600，目录 0700）；内容已经是 `t` 时不重写
fn write_token_file(p: &Path, t: &str) -> Result<(), String> {
    if let Ok(raw) = std::fs::read_to_string(p) {
        if raw.trim().trim_start_matches('\u{feff}') == t {
            return Ok(());
        }
    }
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d).map_err(|e| format!("无法创建 {}：{e}", d.display()))?;
        set_mode(d, 0o700);
    }
    std::fs::write(p, format!("{t}\n")).map_err(|e| format!("写入令牌文件 {} 失败：{e}", p.display()))?;
    set_mode(p, 0o600);
    Ok(())
}

/// 访问令牌：`--token` > `DATASIM_API_TOKEN` > `run/api_token`（不存在则生成 32 字节随机 hex）。
/// 无论来源如何，最终令牌都会落到 `run/api_token`（0600）并在 `daemon.json` 的 `tokenFile`
/// 里给出路径——`ApiClient::discover()` 只从 tokenFile 读令牌，否则内联令牌起的 daemon 客户端全都发现不了。
fn resolve_token(arg: Option<&str>) -> Result<(String, String), String> {
    let p = token_file_path();
    let explicit = arg
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .or_else(|| {
            std::env::var("DATASIM_API_TOKEN")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        });
    if let Some(t) = explicit {
        write_token_file(&p, &t)?;
        return Ok((t, p.display().to_string()));
    }
    if let Ok(raw) = std::fs::read_to_string(&p) {
        let t = raw.trim().trim_start_matches('\u{feff}').to_string();
        if !t.is_empty() {
            return Ok((t, p.display().to_string()));
        }
    }
    use rand::RngCore;
    let mut buf = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    let t = hex_lower(&buf);
    write_token_file(&p, &t)?;
    println!("已生成访问令牌：{}", p.display());
    Ok((t, p.display().to_string()))
}

// ---------------------------------------------------------------------------
// TLS 材料：自签证书 / 证书库 / 指定文件 → native-tls acceptor + spkiSha256
// ---------------------------------------------------------------------------

/// API 监听用的 TLS 接受器（SIGHUP 热重载时整体替换）
#[derive(Clone)]
enum ApiAcceptor {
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

struct TlsSetup {
    acceptor: ApiAcceptor,
    mode: String,
    cert_file: String,
    /// `tlcp` 时的加密证书路径（其它模式为空串；仅用于启动日志）
    enc_cert_file: String,
    spki_sha256: String,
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

fn spki_sha256_of_der(der: &[u8]) -> Result<String, String> {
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
fn build_tls_setup(cfg: &ApiConfig) -> Result<TlsSetup, String> {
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
fn peer_cert_cn(cert: &openssl::x509::X509) -> Option<String> {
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

fn warn_plaintext_if_needed(mode: &str, allow_remote: bool) {
    if mode == "off" && allow_remote {
        let msg = "tls_mode=off 且 --allow-remote 生效：API 以明文对外提供，请确认网络可信";
        bus().push(Level::Warn, "daemon", msg);
        eprintln!("{msg}");
    }
}

// ---------------------------------------------------------------------------
// daemon.json
// ---------------------------------------------------------------------------

fn write_daemon_info(info: &DaemonInfo) -> Result<(), String> {
    let p = daemon_info_path();
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d).map_err(|e| format!("无法创建 {}：{e}", d.display()))?;
        set_mode(d, 0o700);
    }
    let text = serde_json::to_string_pretty(info)
        .map_err(|e| format!("daemon.json 序列化失败：{e}"))?;
    let tmp = p.with_extension("json.tmp");
    std::fs::write(&tmp, format!("{text}\n"))
        .map_err(|e| format!("写入 {} 失败：{e}", tmp.display()))?;
    set_mode(&tmp, 0o600);
    std::fs::rename(&tmp, &p).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("写入 {} 失败：{e}", p.display())
    })
}

// ---------------------------------------------------------------------------
// 前台：锁 → token → 监听 → TLS → 服务循环（信号 / 热重载 / accept）
// ---------------------------------------------------------------------------

fn foreground(cfg: ApiConfig, o: &RunOpts) -> i32 {
    // 1) run/ 目录与单实例锁
    let run = run_dir();
    if let Err(e) = std::fs::create_dir_all(&run) {
        eprintln!("无法创建 {}：{e}", run.display());
        return 1;
    }
    set_mode(&run, 0o700);
    let lock_path = lock_file();
    let _lock = match acquire_lock(&lock_path) {
        Ok(f) => f,
        Err(LockError::Busy) => {
            let pid = std::fs::read_to_string(pid_file())
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "未知".to_string());
            eprintln!("已有 daemon 在运行（pid {pid}）");
            return 1;
        }
        Err(LockError::Io(e)) => {
            eprintln!("无法锁定 {lock_path:?}：{e}");
            return 1;
        }
    };
    set_mode(&lock_path, 0o600);
    // 2) pid 文件（Drop 时清理 pid 与 daemon.json）
    let _files = match RunFiles::write_pid() {
        Ok(f) => f,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    // 3) 访问令牌
    let (token, token_file) = match resolve_token(o.token.as_deref()) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    // 4) 监听地址预检（validate 已查格式；这里查非回环必须显式 --allow-remote）
    let listen_eff = cfg.listen.trim().to_string();
    let addr: SocketAddr = match listen_eff.parse() {
        Ok(a) => a,
        Err(_) => {
            eprintln!("listen 必须形如 127.0.0.1:18765（当前 {listen_eff:?}）");
            return 2;
        }
    };
    if !addr.ip().is_loopback() && !o.allow_remote {
        eprintln!("非回环监听必须同时给 --allow-remote（默认只监听 127.0.0.1）");
        return 2;
    }
    // 5) TLS 材料（auto 时生成 / 复用自签证书；失败直接报错，不静默降级）
    let tls = match build_tls_setup(&cfg) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    warn_plaintext_if_needed(&tls.mode, o.allow_remote);
    // 6) 进 tokio 运行时
    crate::engine::tokiort().block_on(serve(o, token, token_file, listen_eff, tls))
}

async fn serve(
    o: &RunOpts,
    token: String,
    token_file: String,
    listen_eff: String,
    tls: TlsSetup,
) -> i32 {
    let listener = match tokio::net::TcpListener::bind(&listen_eff).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!(
                "监听 {listen_eff} 失败：{e}（换个端口试试：--listen 127.0.0.1:18766，或让系统分配：--listen 127.0.0.1:0）"
            );
            return 2;
        }
    };
    let actual = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| listen_eff.clone());
    let scheme = if tls.mode == "tls" || tls.mode == "tlcp" {
        "https"
    } else {
        "http"
    };
    let url = format!("{scheme}://{actual}");
    let pid = std::process::id();
    let mut info = DaemonInfo {
        pid,
        version: crate::changelog::VERSION.to_string(),
        url: url.clone(),
        listen: actual.clone(),
        tls: DaemonTls {
            mode: tls.mode.clone(),
            cert_file: tls.cert_file.clone(),
            spki_sha256: tls.spki_sha256.clone(),
        },
        token_file: token_file.clone(),
    };
    if let Err(e) = write_daemon_info(&info) {
        eprintln!("{e}");
        return 1;
    }
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
    let state = Arc::new(ServerState {
        host: Arc::new(EngineHost::start()),
        token,
        listen: actual.clone(),
        allow_remote: o.allow_remote,
        started: Instant::now(),
        shutdown: shutdown_tx,
    });
    let acceptor: Arc<RwLock<ApiAcceptor>> = Arc::new(RwLock::new(tls.acceptor));

    let start_msg = if tls.mode == "tlcp" {
        format!(
            "daemon 已启动：{url}（pid {pid}，TLS:tlcp 双证书：sign={} enc={}）",
            tls.cert_file, tls.enc_cert_file
        )
    } else {
        format!("daemon 已启动：{url}（pid {pid}，TLS:{}）", tls.mode)
    };
    bus().push(Level::Ok, "daemon", start_msg.clone());
    eprintln!("{start_msg}");
    if token_file.is_empty() {
        eprintln!("访问令牌由 --token / DATASIM_API_TOKEN 提供（未落盘 run/api_token）");
    } else {
        eprintln!("Token 文件：{token_file}");
    }

    let mut sig_rx = spawn_signals();
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => break,
            sig = wait_signal(&mut sig_rx) => match sig {
                Sig::Hup => reload_tls(o, &mut info, &acceptor),
                Sig::Term | Sig::Int => break,
                Sig::None => {}
            },
            res = listener.accept() => match res {
                Ok((tcp, peer)) => {
                    let acc: ApiAcceptor = match acceptor.read() {
                        Ok(g) => g.clone(),
                        Err(e) => e.into_inner().clone(),
                    };
                    let st = state.clone();
                    match acc {
                        ApiAcceptor::Native(a) => {
                            tokio::spawn(async move {
                                match tokio::time::timeout(HANDSHAKE_TIMEOUT, a.accept(tcp)).await {
                                    Ok(Ok(s)) => crate::api::server::serve_conn(s, peer, st).await,
                                    // 握手失败（明文打 TLS 端口 / 不受信客户端 / 超时）：忽略
                                    _ => {}
                                }
                            });
                        }
                        ApiAcceptor::Off => {
                            tokio::spawn(async move {
                                crate::api::server::serve_conn(tcp, peer, st).await;
                            });
                        }
                        ApiAcceptor::Tlcp(a) => {
                            // TLCP（国密双证书）握手：gm-tlcp 自带握手超时（HANDSHAKE_TIMEOUT）；
                            // 握手失败（明文打 TLCP 端口 / 不受信客户端 / mTLS 校验失败）直接断开
                            tokio::spawn(async move {
                                match a.accept(tcp).await {
                                    Ok(s) => crate::api::server::serve_conn(s, peer, st).await,
                                    Err(_) => {}
                                }
                            });
                        }
                        #[cfg(unix)]
                        ApiAcceptor::OpenSsl(a) => {
                            // 阻塞握手 + 阻塞请求处理放阻塞线程池，避免占住 reactor
                            let std_stream = match tcp.into_std() {
                                Ok(s) => s,
                                Err(_) => continue,
                            };
                            // tokio TcpStream::into_std 仍是 nonblocking，必须切回阻塞模式
                            if std_stream.set_nonblocking(false).is_err() {
                                continue;
                            }
                            let _ = std_stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
                            let _ = std_stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT));
                            tokio::task::spawn_blocking(move || {
                                // 握手：client_auth=require 时无证书 / 不受信证书 / 超时都在这里失败
                                // → 直接断开连接（对端看到 TLS 握手失败），不写 HTTP 响应
                                let mut ssl = match a.accept(std_stream) {
                                    Ok(s) => s,
                                    Err(_) => return,
                                };
                                // 握手完成：清掉 socket 超时，避免长工具调用（generate_cert 150s）被误伤
                                let _ = ssl.get_ref().set_read_timeout(None);
                                let _ = ssl.get_ref().set_write_timeout(None);
                                let cn = ssl.ssl().peer_certificate().and_then(|c| peer_cert_cn(&c));
                                crate::api::server::serve_conn_sync(&mut ssl, peer, cn, &st);
                                // ssl drop → 发送 close_notify
                            });
                        }
                    }
                }
                Err(_) => {}
            },
        }
    }

    // 给在途连接一点收尾时间：`POST /api/v1/shutdown` 的响应由连接任务写回，
    // 主循环收到退出信号后若立刻返回，进程退出可能把还没写完的响应掐断（对端 RemoteDisconnected）
    tokio::time::sleep(Duration::from_millis(200)).await;

    // 优雅退出清理
    let _ = std::fs::remove_file(daemon_info_path());
    drop(state);
    let stop_msg = "daemon 已停止";
    bus().push(Level::Ok, "daemon", stop_msg);
    eprintln!("{stop_msg}");
    0
}

/// SIGHUP：按当前配置（含 CLI 覆盖）重建 TLS 材料（含 client_auth / client_ca_file）与 spki，
/// 成功才替换；失败保留旧材料
fn reload_tls(
    o: &RunOpts,
    info: &mut DaemonInfo,
    acceptor: &Arc<RwLock<ApiAcceptor>>,
) {
    let cfg = effective_config(o);
    match build_tls_setup(&cfg) {
        Ok(setup) => {
            match acceptor.write() {
                Ok(mut g) => *g = setup.acceptor,
                Err(e) => *e.into_inner() = setup.acceptor,
            }
            info.tls.mode = setup.mode.clone();
            info.tls.cert_file = setup.cert_file.clone();
            info.tls.spki_sha256 = setup.spki_sha256.clone();
            if let Err(e) = write_daemon_info(info) {
                let msg = format!("TLS 证书热重载：写 daemon.json 失败：{e}");
                bus().push(Level::Error, "daemon", msg.clone());
                eprintln!("{msg}");
            }
            warn_plaintext_if_needed(&setup.mode, o.allow_remote);
            let msg = if setup.spki_sha256.is_empty() {
                format!("TLS 配置已热重载（TLS:{}）", setup.mode)
            } else {
                format!("TLS 证书已热重载（spki {}）", setup.spki_sha256)
            };
            bus().push(Level::Ok, "daemon", msg.clone());
            eprintln!("{msg}");
        }
        Err(e) => {
            let msg = format!("TLS 证书热重载失败：{e}（继续使用旧证书）");
            bus().push(Level::Error, "daemon", msg.clone());
            eprintln!("{msg}");
        }
    }
}

// ---------------------------------------------------------------------------
// 信号：SIGTERM / SIGINT 退出，SIGHUP 热重载
// ---------------------------------------------------------------------------

#[cfg_attr(not(unix), allow(dead_code))]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Sig {
    Term,
    Int,
    Hup,
    None,
}

/// 拉起信号监听的独立任务（unix）；其它平台返回 None（信号分支永不触发）
#[cfg(unix)]
fn spawn_signals() -> Option<tokio::sync::mpsc::Receiver<Sig>> {
    use tokio::signal::unix::{signal, SignalKind};
    let (tx, rx) = tokio::sync::mpsc::channel::<Sig>(16);
    tokio::spawn(async move {
        let mut term = match signal(SignalKind::terminate()) {
            Ok(s) => Some(s),
            Err(e) => {
                eprintln!("监听 SIGTERM 失败：{e}");
                None
            }
        };
        let mut int = match signal(SignalKind::interrupt()) {
            Ok(s) => Some(s),
            Err(e) => {
                eprintln!("监听 SIGINT 失败：{e}");
                None
            }
        };
        let mut hup = match signal(SignalKind::hangup()) {
            Ok(s) => Some(s),
            Err(e) => {
                eprintln!("监听 SIGHUP 失败：{e}");
                None
            }
        };
        loop {
            tokio::select! {
                _ = recv_opt(&mut term) => {
                    if tx.send(Sig::Term).await.is_err() { break; }
                }
                _ = recv_opt(&mut int) => {
                    if tx.send(Sig::Int).await.is_err() { break; }
                }
                _ = recv_opt(&mut hup) => {
                    if tx.send(Sig::Hup).await.is_err() { break; }
                }
            }
        }
    });
    Some(rx)
}

#[cfg(not(unix))]
fn spawn_signals() -> Option<tokio::sync::mpsc::Receiver<Sig>> {
    None
}

#[cfg(unix)]
async fn recv_opt(s: &mut Option<tokio::signal::unix::Signal>) {
    let Some(sig) = s.as_mut() else {
        return std::future::pending::<()>().await;
    };
    let got = sig.recv().await;
    if got.is_none() {
        // 流已关闭（正常不会发生）：不再轮询该分支，避免 select! 空转
        *s = None;
    }
}

/// 等下一个信号；信号通道关闭后永久挂起（避免 select! 空转）
async fn wait_signal(rx: &mut Option<tokio::sync::mpsc::Receiver<Sig>>) -> Sig {
    let Some(r) = rx.as_mut() else {
        return std::future::pending::<Sig>().await;
    };
    let got = r.recv().await;
    match got {
        Some(s) => s,
        None => {
            *rx = None;
            Sig::None
        }
    }
}

// ---------------------------------------------------------------------------
// `datasim api …` 子命令
// ---------------------------------------------------------------------------

const API_USAGE: &str = "用法：datasim api <info|tls> …\n  datasim api info\n  datasim api tls status\n  datasim api tls self-signed [--force] [--algo ec-p256|rsa2048|sm2] [--days N] [--san a,b]\n  datasim api tls use <cert-id>\n  datasim api tls set --cert FILE --key FILE [--chain FILE] [--key-password P] [--client-ca FILE] [--require-client-cert]\n  datasim api tls reload";

/// `datasim api …` 入口：`rest[0]` 是 `info` 或 `tls`
pub fn api_command(rest: &[String]) -> i32 {
    let Some(sub) = rest.first().map(String::as_str) else {
        eprintln!("{API_USAGE}");
        return 2;
    };
    match sub {
        "info" => api_info(),
        "tls" => api_tls(&rest[1..]),
        "-h" | "--help" | "help" => {
            println!("{API_USAGE}");
            0
        }
        other => {
            eprintln!("未知 api 子命令：{other}（可用：info / tls）\n{API_USAGE}");
            2
        }
    }
}

fn arg_err(msg: &str) -> i32 {
    eprintln!("datasim api：{msg}");
    2
}

/// 当前配置下服务端证书文件路径（auto → `$HOME/pki/api-server.crt`）
fn configured_cert_path(cfg: &ApiConfig) -> Option<PathBuf> {
    match cfg.cert_source.trim() {
        "auto" => Some(pki_dir().join("api-server.crt")),
        "store" => {
            let id = cfg.cert_id.trim();
            if id.is_empty() {
                None
            } else {
                Some(
                    crate::core::util::data_root()
                        .join("certs")
                        .join(format!("{id}.crt")),
                )
            }
        }
        "file" => {
            let f = cfg.cert_file.trim();
            if f.is_empty() {
                None
            } else {
                Some(PathBuf::from(f))
            }
        }
        _ => None,
    }
}

/// 当前配置下 TLCP 加密证书文件路径（auto → `$HOME/pki/api-server-enc.crt`，store → `<enc_cert_id>.crt`）
fn configured_enc_cert_path(cfg: &ApiConfig) -> Option<PathBuf> {
    match cfg.cert_source.trim() {
        "auto" => Some(pki_dir().join("api-server-enc.crt")),
        "store" => {
            if cfg.cert_id.trim().is_empty() {
                None
            } else {
                Some(
                    crate::core::util::data_root()
                        .join("certs")
                        .join(format!("{}.crt", tlcp_enc_cert_id(cfg))),
                )
            }
        }
        _ => None,
    }
}

fn q(s: &str) -> String {
    if s.contains(' ') {
        format!("\"{s}\"")
    } else {
        s.to_string()
    }
}

fn print_curl_examples(url: &str, cert_file: &str, token_file: &str) {
    let base = url.trim_end_matches('/');
    println!("调试用 curl 示例：");
    if token_file.is_empty() {
        println!("  export TOKEN=<启动 daemon 时给定的 --token 或 DATASIM_API_TOKEN>");
    } else {
        println!("  export TOKEN=$(cat {})", q(token_file));
    }
    let mut opts = String::new();
    if base.starts_with("https://") {
        if cert_file.is_empty() {
            opts = " --cacert <服务端证书 PEM>".to_string();
        } else {
            opts = format!(" --cacert {}", q(cert_file));
        }
    }
    println!("  curl{opts} {base}/health");
    println!("  curl{opts} -H \"Authorization: Bearer $TOKEN\" {base}/api/v1/status");
}

fn api_info() -> i32 {
    let cfg = load_api_config();
    let cfg_cert = configured_cert_path(&cfg);
    match ApiClient::daemon_info() {
        Ok(info) => {
            println!("datasim daemon 正在运行");
            println!("  地址：{}", info.url);
            println!("  listen：{}", info.listen);
            println!("  pid：{}", info.pid);
            println!("  版本：{}", info.version);
            println!("  TLS：{}", info.tls.mode);
            if !info.tls.cert_file.is_empty() {
                println!("  证书：{}", info.tls.cert_file);
            }
            if !info.tls.spki_sha256.is_empty() {
                println!("  spkiSha256：{}", info.tls.spki_sha256);
            }
            if info.token_file.is_empty() {
                println!("  Token：由启动参数 --token 或环境变量 DATASIM_API_TOKEN 提供（未落盘）");
            } else {
                println!("  Token 文件：{}", info.token_file);
            }
            print_curl_examples(&info.url, &info.tls.cert_file, &info.token_file);
        }
        Err(e) => {
            println!("daemon 未运行（未发现 run/daemon.json）");
            println!("  原因：{e}");
            println!(
                "  当前配置（api.json）：listen={} tls_mode={} cert_source={}",
                if cfg.listen.trim().is_empty() {
                    DEFAULT_LISTEN
                } else {
                    cfg.listen.trim()
                },
                cfg.tls_mode,
                cfg.cert_source
            );
            if let Some(crt) = &cfg_cert {
                println!(
                    "  证书文件（{}）：{}",
                    crt.display(),
                    if crt.is_file() { "存在" } else { "不存在" }
                );
            }
            println!("  启动：datasim daemon --detach");
            let scheme = if cfg.tls_mode.trim() == "off" {
                "http"
            } else {
                "https"
            };
            let listen = if cfg.listen.trim().is_empty() {
                DEFAULT_LISTEN
            } else {
                cfg.listen.trim()
            };
            let url = format!("{scheme}://{listen}");
            print_curl_examples(
                &url,
                &cfg_cert
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default(),
                &token_file_path().display().to_string(),
            );
        }
    }
    0
}

fn api_tls(args: &[String]) -> i32 {
    let Some(sub) = args.first().map(String::as_str) else {
        eprintln!("{API_USAGE}");
        return 2;
    };
    match sub {
        "status" => api_tls_status(),
        "self-signed" => api_tls_self_signed(&args[1..]),
        "use" => api_tls_use(&args[1..]),
        "set" => api_tls_set(&args[1..]),
        "reload" => api_tls_reload(),
        other => {
            eprintln!("未知 api tls 子命令：{other}（可用：status / self-signed / use / set / reload）");
            2
        }
    }
}

fn ip_from_san(b: &[u8]) -> String {
    match b.len() {
        4 => std::net::Ipv4Addr::new(b[0], b[1], b[2], b[3]).to_string(),
        16 => {
            let mut o = [0u8; 16];
            o.copy_from_slice(b);
            std::net::Ipv6Addr::from(o).to_string()
        }
        _ => format!("（未知 IP 扩展 {}）", hex_lower(b)),
    }
}

/// 解析证书并返回要打印的若干行（CN / SAN / 有效期 / 剩余天数 / 指纹 / spkiSha256）
fn cert_status_lines(path: &Path) -> Result<Vec<String>, String> {
    use x509_parser::extensions::GeneralName;
    use x509_parser::prelude::*;
    let der = crate::certs::load_cert_der(path).map_err(|e| format!("{e}"))?;
    let (_, cert) = X509Certificate::from_der(&der).map_err(|e| format!("X.509 解析失败：{e}"))?;
    let mut out: Vec<String> = Vec::new();
    let cn = cert
        .subject()
        .iter_common_name()
        .filter_map(|a| a.as_str().ok())
        .collect::<Vec<_>>()
        .join(", ");
    out.push(format!(
        "  CN：{}",
        if cn.is_empty() { "（无）" } else { &cn }
    ));
    let mut dns: Vec<String> = Vec::new();
    let mut ips: Vec<String> = Vec::new();
    if let Ok(Some(ext)) = cert.subject_alternative_name() {
        for gn in &ext.value.general_names {
            match gn {
                GeneralName::DNSName(d) => dns.push((*d).to_string()),
                GeneralName::IPAddress(b) => ips.push(ip_from_san(b)),
                _ => {}
            }
        }
    }
    out.push(format!(
        "  SAN (DNS)：{}",
        if dns.is_empty() {
            "（无）".to_string()
        } else {
            dns.join(", ")
        }
    ));
    out.push(format!(
        "  SAN (IP)：{}",
        if ips.is_empty() {
            "（无）".to_string()
        } else {
            ips.join(", ")
        }
    ));
    let v = cert.validity();
    let nb = v
        .not_before
        .to_rfc2822()
        .unwrap_or_else(|_| v.not_before.to_string());
    let na = v
        .not_after
        .to_rfc2822()
        .unwrap_or_else(|_| v.not_after.to_string());
    out.push(format!("  notBefore：{nb}"));
    out.push(format!("  notAfter：{na}"));
    let days_left = (v.not_after.timestamp() - Local::now().timestamp()) / 86400;
    out.push(format!("  剩余天数：{days_left}"));
    if days_left < 0 {
        out.push(format!(
            "  警告：证书已过期 {} 天，建议 `datasim api tls self-signed --force` 或 `datasim api tls use <id>`",
            -days_left
        ));
    } else if days_left < 30 {
        out.push(format!(
            "  警告：将在 {days_left} 天内到期，建议 `datasim api tls self-signed --force` 或 `datasim api tls use <id>`"
        ));
    }
    let mut h = Sha256::new();
    h.update(&der);
    let fp = h.finalize();
    out.push(format!("  证书指纹（DER SHA-256）：{}", hex_lower(fp.as_slice())));
    out.push(format!("  spkiSha256：{}", spki_sha256_of_der(&der)?));
    Ok(out)
}

fn api_tls_status() -> i32 {
    let cfg = load_api_config();
    println!("tls_mode：{}", cfg.tls_mode);
    println!("cert_source：{}", cfg.cert_source);
    match cfg.cert_source.trim() {
        "store" => {
            println!("cert_id：{}", cfg.cert_id);
            if cfg.tls_mode.trim() == "tlcp" {
                println!("enc_cert_id：{}", tlcp_enc_cert_id(&cfg));
            }
        }
        "file" => {
            println!("cert_file：{}", cfg.cert_file);
            println!("key_file：{}", cfg.key_file);
            if !cfg.chain_file.trim().is_empty() {
                println!("chain_file：{}", cfg.chain_file);
            }
        }
        _ => {}
    }
    println!("client_auth：{}", cfg.client_auth);

    let mut rc = 0;
    match configured_cert_path(&cfg) {
        Some(crt) if crt.is_file() => match cert_status_lines(&crt) {
            Ok(lines) => {
                println!("证书：{}", crt.display());
                for l in lines {
                    println!("{l}");
                }
            }
            Err(e) => {
                eprintln!("解析证书失败（{}）：{e}", crt.display());
                rc = 2;
            }
        },
        Some(crt) => {
            if cfg.cert_source.trim() == "auto" {
                println!(
                    "证书：尚未生成（{}；首次 `datasim daemon` 启动或 `datasim api tls self-signed` 时生成）",
                    crt.display()
                );
            } else {
                println!("证书：文件不存在（{}）", crt.display());
            }
        }
        None => println!("证书：当前 cert_source 下没有可解析的证书路径"),
    }
    if cfg.tls_mode.trim() == "tlcp" {
        match configured_enc_cert_path(&cfg) {
            Some(crt) if crt.is_file() => match cert_status_lines(&crt) {
                Ok(lines) => {
                    println!("TLCP 加密证书：{}", crt.display());
                    for l in lines {
                        println!("{l}");
                    }
                }
                Err(e) => {
                    eprintln!("解析加密证书失败（{}）：{e}", crt.display());
                    rc = 2;
                }
            },
            Some(crt) => println!(
                "TLCP 加密证书：{}（{}）",
                crt.display(),
                if cfg.cert_source.trim() == "auto" {
                    "尚未生成（首次 `datasim daemon` 启动或 `datasim api tls self-signed` 时生成）"
                } else {
                    "文件不存在"
                }
            ),
            None => println!("TLCP 加密证书：当前 cert_source 下没有可解析的证书路径"),
        }
    }
    match ApiClient::daemon_info() {
        Ok(info) => println!("daemon：运行中（pid {}，{}）", info.pid, info.url),
        Err(_) => println!("daemon：未运行"),
    }
    rc
}

/// 向正在运行的 daemon 发 SIGHUP（有则发；没有则提示下次启动生效）
fn sighup_if_running() {
    match ApiClient::daemon_info() {
        Ok(info) => match send_sighup(info.pid) {
            Ok(()) => println!("已向 daemon(pid {}) 发送 SIGHUP 热重载", info.pid),
            Err(e) => eprintln!("提示：{e}；请重启 daemon 使新配置生效"),
        },
        Err(_) => println!("daemon 未运行：下次启动 `datasim daemon` 时生效"),
    }
}

fn api_tls_self_signed(args: &[String]) -> i32 {
    let mut force = false;
    let mut algo: Option<String> = None;
    let mut days: Option<u32> = None;
    let mut san: Option<Vec<String>> = None;
    let mut i = 0;
    while i < args.len() {
        let (key, inline) = split_opt(&args[i]);
        match key {
            "--force" => {
                force = true;
                i += 1;
            }
            "--algo" => match opt_val(args, &mut i, key, inline) {
                Ok(v) => algo = Some(v),
                Err(e) => return arg_err(&e),
            },
            "--days" => match opt_val(args, &mut i, key, inline)
                .and_then(|v| v.trim().parse::<u32>().map_err(|_| format!("--days 需要整数（当前 {v:?}）")))
            {
                Ok(v) => days = Some(v),
                Err(e) => return arg_err(&e),
            },
            "--san" => match opt_val(args, &mut i, key, inline) {
                Ok(v) => {
                    san = Some(
                        v.split(',')
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect(),
                    )
                }
                Err(e) => return arg_err(&e),
            },
            other => return arg_err(&format!("未知选项：{other}")),
        }
    }
    let mut cfg = load_api_config();
    if let Some(a) = algo {
        cfg.self_signed.algo = a;
    }
    if let Some(d) = days {
        cfg.self_signed.days = d;
    }
    if let Some(s) = san {
        if s.is_empty() {
            return arg_err("--san 不能为空（例如 --san localhost,127.0.0.1,datasim.lan）");
        }
        cfg.self_signed.san = s;
    }
    if let Err(e) = validate_api_cfg(&cfg) {
        eprintln!("配置不合法：{e}");
        return 2;
    }
    if let Err(e) = crate::core::config::save("api", &cfg) {
        eprintln!("保存 api.json 失败：{e}");
        return 2;
    }
    let tlcp_mode = cfg.tls_mode.trim() == "tlcp";
    if force {
        let pki = pki_dir();
        let files: &[&str] = if tlcp_mode {
            &[
                "api-server.crt",
                "api-server.key",
                "api-server-enc.crt",
                "api-server-enc.key",
            ]
        } else {
            &["api-server.crt", "api-server.key"]
        };
        for f in files {
            let p = pki.join(f);
            if p.is_file() {
                if let Err(e) = std::fs::remove_file(&p) {
                    eprintln!("删除旧证书失败（{}）：{e}", p.display());
                    return 2;
                }
            }
        }
    }
    if tlcp_mode {
        // TLCP：SM2 双证书（签名 + 加密），算法固定 SM2，忽略 self_signed.algo
        return match ensure_self_signed_tlcp(&cfg) {
            Ok((crt, key, enc_crt, enc_key, spki)) => {
                println!("TLCP 自签双证书已就绪");
                println!("  签名证书：{}", crt.display());
                println!("  签名私钥：{}", key.display());
                println!("  加密证书：{}", enc_crt.display());
                println!("  加密私钥：{}", enc_key.display());
                println!("  spkiSha256：{spki}");
                if let Ok(lines) = cert_status_lines(&crt) {
                    println!("签名证书：");
                    for l in lines.iter().filter(|l| !l.contains("spkiSha256")) {
                        println!("{l}");
                    }
                }
                if let Ok(lines) = cert_status_lines(&enc_crt) {
                    println!("加密证书：");
                    for l in lines.iter().filter(|l| !l.contains("spkiSha256")) {
                        println!("{l}");
                    }
                }
                sighup_if_running();
                0
            }
            Err(e) => {
                eprintln!("{e}");
                2
            }
        };
    }
    match ensure_self_signed(&cfg) {
        Ok((crt, key, spki)) => {
            println!("自签证书已就绪");
            println!("  证书：{}", crt.display());
            println!("  私钥：{}", key.display());
            println!("  spkiSha256：{spki}");
            if let Ok(lines) = cert_status_lines(&crt) {
                for l in lines.iter().filter(|l| !l.contains("spkiSha256")) {
                    println!("{l}");
                }
            }
            sighup_if_running();
            0
        }
        Err(e) => {
            eprintln!("{e}");
            2
        }
    }
}

fn api_tls_use(args: &[String]) -> i32 {
    let Some(id) = args.first().map(|s| s.trim()).filter(|s| !s.is_empty()) else {
        eprintln!("用法：datasim api tls use <cert-id>（证书库里的条目名，见 datasim cert list）");
        return 2;
    };
    if args.len() > 1 {
        return arg_err(&format!("多余的参数：{}", args[1]));
    }
    let mut cfg = load_api_config();
    cfg.cert_source = "store".to_string();
    cfg.cert_id = id.to_string();
    // 换签名证书条目后加密证书条目回到缺省 `<id>-enc`
    cfg.enc_cert_id.clear();
    let tlcp_mode = cfg.tls_mode.trim() == "tlcp";
    if let Err(e) = validate_api_cfg(&cfg) {
        eprintln!("配置不合法：{e}");
        return 2;
    }
    if let Err(e) = crate::core::config::save("api", &cfg) {
        eprintln!("保存 api.json 失败：{e}");
        return 2;
    }
    let dir = crate::core::util::data_root().join("certs");
    println!("已把服务端证书切换到证书库条目：{id}");
    println!("  证书：{}", dir.join(format!("{id}.crt")).display());
    println!("  私钥：{}", dir.join(format!("{id}.key")).display());
    if tlcp_mode {
        let enc_id = tlcp_enc_cert_id(&cfg);
        println!("  TLCP 加密证书：{}", dir.join(format!("{enc_id}.crt")).display());
        println!("  TLCP 加密私钥：{}", dir.join(format!("{enc_id}.key")).display());
    }
    sighup_if_running();
    0
}

fn abs_path(s: &str) -> String {
    let t = s.trim();
    let p = Path::new(t);
    if p.is_absolute() {
        t.to_string()
    } else {
        std::env::current_dir()
            .map(|d| d.join(p))
            .unwrap_or_else(|_| p.to_path_buf())
            .display()
            .to_string()
    }
}

fn api_tls_set(args: &[String]) -> i32 {
    let mut cert: Option<String> = None;
    let mut key: Option<String> = None;
    let mut chain: Option<String> = None;
    let mut key_password: Option<String> = None;
    let mut client_ca: Option<String> = None;
    let mut require_client = false;
    let mut i = 0;
    while i < args.len() {
        let (k, inline) = split_opt(&args[i]);
        match k {
            "--cert" => match opt_val(args, &mut i, k, inline) {
                Ok(v) => cert = Some(v),
                Err(e) => return arg_err(&e),
            },
            "--key" => match opt_val(args, &mut i, k, inline) {
                Ok(v) => key = Some(v),
                Err(e) => return arg_err(&e),
            },
            "--chain" => match opt_val(args, &mut i, k, inline) {
                Ok(v) => chain = Some(v),
                Err(e) => return arg_err(&e),
            },
            "--key-password" => match opt_val(args, &mut i, k, inline) {
                Ok(v) => key_password = Some(v),
                Err(e) => return arg_err(&e),
            },
            "--client-ca" => match opt_val(args, &mut i, k, inline) {
                Ok(v) => client_ca = Some(v),
                Err(e) => return arg_err(&e),
            },
            "--require-client-cert" => {
                require_client = true;
                i += 1;
            }
            other => return arg_err(&format!("未知选项：{other}")),
        }
    }
    let (Some(cert), Some(key)) = (cert, key) else {
        eprintln!("用法：datasim api tls set --cert FILE --key FILE [--chain FILE] [--key-password P] [--client-ca FILE] [--require-client-cert]");
        return 2;
    };
    let mut cfg = load_api_config();
    if cfg.tls_mode.trim() == "tlcp" {
        eprintln!(
            "tls_mode=tlcp 不支持 cert_source=file（TLCP 需 SM2 双证书）：请用 `datasim api tls self-signed`（auto）或 `datasim api tls use <cert-id>`（store）"
        );
        return 2;
    }
    cfg.cert_source = "file".to_string();
    cfg.cert_file = abs_path(&cert);
    cfg.key_file = abs_path(&key);
    cfg.chain_file = chain.map(|c| abs_path(&c)).unwrap_or_default();
    if let Some(p) = key_password {
        cfg.key_password = p;
    }
    if let Some(ca) = client_ca {
        cfg.client_ca_file = abs_path(&ca);
    }
    if require_client {
        cfg.client_auth = "require".to_string();
    }
    if let Err(e) = validate_api_cfg(&cfg) {
        eprintln!("配置不合法：{e}");
        return 2;
    }
    if let Err(e) = crate::core::config::save("api", &cfg) {
        eprintln!("保存 api.json 失败：{e}");
        return 2;
    }
    println!("已把服务端证书切换到文件：");
    println!("  证书：{}", cfg.cert_file);
    println!("  私钥：{}", cfg.key_file);
    if !cfg.chain_file.is_empty() {
        println!("  证书链：{}", cfg.chain_file);
    }
    println!("  client_auth：{}", cfg.client_auth);
    if !cfg.key_password.is_empty() {
        println!("  提示：带口令的私钥 v1 暂不支持（daemon 启动会报错），建议改用无口令 PEM");
    }
    sighup_if_running();
    0
}

fn api_tls_reload() -> i32 {
    match ApiClient::daemon_info() {
        Ok(info) => match send_sighup(info.pid) {
            Ok(()) => {
                println!(
                    "已向 daemon(pid {}) 发送 SIGHUP；稍后用 `datasim api info` 确认新的 spkiSha256",
                    info.pid
                );
                0
            }
            Err(e) => {
                eprintln!("{e}");
                1
            }
        },
        Err(_) => {
            eprintln!("daemon 未运行（未发现 run/daemon.json），无需热重载");
            3
        }
    }
}

// ---------------------------------------------------------------------------
// 平台相关：SIGHUP 通知
// ---------------------------------------------------------------------------

#[cfg(unix)]
fn send_sighup(pid: u32) -> Result<(), String> {
    let rc = unsafe { libc::kill(pid as i32, libc::SIGHUP) };
    if rc == 0 {
        Ok(())
    } else {
        Err(format!(
            "向 pid {pid} 发送 SIGHUP 失败：{}",
            std::io::Error::last_os_error()
        ))
    }
}

#[cfg(not(unix))]
fn send_sighup(pid: u32) -> Result<(), String> {
    let _ = pid;
    Err("仅 Linux 支持 SIGHUP 热重载".to_string())
}
