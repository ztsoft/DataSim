//! `datasim api …` 子命令：查看运行信息与证书状态、签发自签、切换证书来源、触发 SIGHUP 热重载。

use std::path::{Path, PathBuf};

use chrono::Local;
use sha2::{Digest, Sha256};

use crate::api::client::ApiClient;
use crate::api::config::{load_api_config, tlcp_enc_cert_id, validate_api_cfg, ApiConfig, DEFAULT_LISTEN};
use super::tls::spki_sha256_of_der;
use super::{
    ensure_self_signed, ensure_self_signed_tlcp, hex_lower, opt_val, pki_dir, split_opt,
    token_file_path,
};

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

pub(super) fn abs_path(s: &str) -> String {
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
